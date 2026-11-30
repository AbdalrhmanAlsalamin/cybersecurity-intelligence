"""Correlation & deduplication engine.

This module is the only code that creates or modifies vulnerability records, so
the "exactly one record per CVE" guarantee is enforced in one place:

* the CVE id is the primary key; GHSA ids are stored as aliases that resolve to it
* every piece of evidence is *merged into* the existing record
* mentions are de-duplicated by canonical URL
* syndicated / mirrored articles (same story, different site) are detected by
  title similarity and URL canonicalisation and do NOT count as independent sources
* independent sources are counted per organisation, never per URL
* evidence without a CVE id is kept in a separate "unverified" area keyed by a
  validated identifier (GHSA id, pending CVE id) or a story fingerprint; it is
  never fuzzy-merged into a confirmed CVE
"""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any, Callable

from src.common.text import (canonical_url, clean_url, fingerprint, is_valid_cve, jaccard, organisation_for,
                             title_tokens)
from src.common.timeutil import iso, parse_dt, utcnow
from src.data_sources.base import (KIND_ADVISORY, KIND_EPSS, KIND_EXPLOIT, KIND_KEV, KIND_MENTION,
                                   KIND_VENDOR, Evidence)
from src.processing.normalize import reference_exploit_links

log = logging.getLogger("cvi.correlate")

SYNDICATION_KINDS = {"news", "community", "research"}
OFFICIAL_FIELDS = ("description", "published", "last_modified", "nvd_status", "source_identifier", "cve_tags",
                   "cvss", "cvss_all", "cwes", "affected", "references", "rejected")


def _empty_record(cid: str, now: str) -> dict[str, Any]:
    return {
        "id": cid,
        "status": "confirmed",
        "description": None, "published": None, "last_modified": None, "nvd_status": None,
        "source_identifier": None, "cve_tags": [], "cvss": None, "cvss_all": [], "cwes": [],
        "affected": [], "references": [], "rejected": False,
        "kev": None, "epss": None, "exploits": [], "advisories": [],
        "exploitation": {"status": None, "evidence": []},
        "zero_day": {"flag": False, "evidence": []},
        "aliases": [], "mentions": [], "sources": [], "source_count": 0, "attention": False,
        "adopted": None, "first_seen": now, "last_updated": now, "history": [],
    }


class Correlator:
    def __init__(self, db, settings, now=None):
        self.db = db
        self.settings = settings
        self.now = now or utcnow()
        self.now_iso = iso(self.now)
        self.threshold = int(settings.get("correlation.attention_threshold", 3))
        self.sim = float(settings.get("correlation.title_similarity_threshold", 0.82))
        self.mirrors = settings.get("correlation.mirror_domains", {}) or {}
        self.adopt_on = set(settings.get("correlation.adopt_on", ["kev", "vendor_exploited", "exploit"]))
        ts = parse_dt(settings.get("tracking_start", "2026-11-01"))
        self.tracking_start = ts
        self.new_ids: set[str] = set()
        self.changes: dict[str, list[dict[str, Any]]] = {}
        self.new_unverified: set[str] = set()
        self.promoted: set[str] = set()
        self.pending: dict[str, list[Evidence]] = {}
        self.stats = {"official_new": 0, "official_updated": 0, "rejected_skipped": 0, "evidence": 0,
                      "duplicate_mentions": 0, "syndicated": 0, "adopted": 0, "unverified": 0}

    # ------------------------------------------------------------ helpers
    def _change(self, rec: dict, ctype: str, text: str, important: bool) -> None:
        if rec["id"] in self.new_ids and ctype not in ("kev", "exploitation", "attention", "zero_day"):
            return  # brand-new record: no need to list every field as a change
        entry = {"type": ctype, "text": text, "important": important}
        self.changes.setdefault(rec["id"], []).append(entry)
        hist = rec.setdefault("history", [])
        if not hist or hist[-1].get("at") != self.now_iso:
            hist.append({"at": self.now_iso, "changes": []})
        hist[-1]["changes"].append(text)
        del hist[:-25]
        rec["last_updated"] = self.now_iso

    def _org(self, ev: Evidence) -> str:
        # Feeds configured with an explicit org keep it; mirrors are folded for URL-derived orgs
        return self.mirrors.get(ev.org, ev.org)

    # ----------------------------------------------------- official data
    def apply_official(self, records: list[dict[str, Any]], origin: str = "nvd", allow_old: bool = False) -> None:
        for off in records:
            cid = off["id"]
            rec = self.db.get(cid)
            if rec is None:
                if off.get("rejected"):
                    self.stats["rejected_skipped"] += 1
                    continue
                published = parse_dt(off.get("published"))
                if not allow_old and self.tracking_start and (published is None or published < self.tracking_start):
                    # e.g. an old CVE that NVD modified today: outside the tracked period
                    self.stats.setdefault("old_skipped", 0)
                    self.stats["old_skipped"] += 1
                    continue
                rec = _empty_record(cid, self.now_iso)
                self.db.add(rec)
                self.new_ids.add(cid)
                self.stats["official_new"] += 1
                if self.tracking_start and (parse_dt(off.get("published")) or self.now) < self.tracking_start:
                    rec["adopted"] = rec.get("adopted") or "published before tracking start; added on new activity"
            else:
                self.stats["official_updated"] += 1
            self._merge_official(rec, off)
            self._promote_unverified(cid, rec)

    def _merge_official(self, rec: dict, off: dict) -> None:
        old_cvss = rec.get("cvss") or {}
        new_cvss = off.get("cvss") or {}
        if rec["id"] not in self.new_ids:
            if (old_cvss.get("score"), old_cvss.get("severity")) != (new_cvss.get("score"), new_cvss.get("severity")) and new_cvss:
                before = f"{old_cvss.get('score')} {old_cvss.get('severity') or ''}".strip() if old_cvss else "none"
                self._change(rec, "cvss", f"CVSS {before} → {new_cvss.get('score')} {new_cvss.get('severity')} (v{new_cvss.get('version')})", True)
            if off.get("nvd_status") and off.get("nvd_status") != rec.get("nvd_status"):
                self._change(rec, "status", f"NVD status {rec.get('nvd_status')} → {off['nvd_status']}", off["nvd_status"] == "Rejected")
            if off.get("description") and rec.get("description") and off["description"] != rec["description"]:
                self._change(rec, "description", "Description updated", False)
            if set(off.get("cwes") or []) - set(rec.get("cwes") or []):
                self._change(rec, "cwe", f"CWE set to {', '.join(off['cwes'])}", False)
            new_refs = {r["url"] for r in off.get("references") or []} - {r["url"] for r in rec.get("references") or []}
            if new_refs:
                tags = {t for r in off["references"] if r["url"] in new_refs for t in r.get("tags", [])}
                imp = bool(tags & {"Patch", "Exploit", "Mitigation"})
                self._change(rec, "references", f"{len(new_refs)} new reference(s){' (' + ', '.join(sorted(tags & {'Patch', 'Exploit', 'Mitigation', 'Vendor Advisory'})) + ')' if tags else ''}", imp)
        # Keep non-NVD affected entries (e.g. GHSA packages), replace NVD CPE-derived ones
        other_affected = [a for a in rec.get("affected") or [] if a.get("source") != "nvd-cpe"]
        for f in OFFICIAL_FIELDS:
            if f in off and off[f] is not None:
                rec[f] = off[f]
        rec["affected"] = (off.get("affected") or []) + other_affected
        rec["last_updated"] = self.now_iso if rec["id"] in self.new_ids else rec.get("last_updated", self.now_iso)
        # NVD's own mention (official source)
        self._add_mention(rec, {
            "org": "nvd", "org_name": "NIST National Vulnerability Database", "kind": "official", "type": "official",
            "url": f"https://nvd.nist.gov/vuln/detail/{rec['id']}", "title": None, "published": off.get("published"),
        })
        # Exploit links curated by NVD reference tags
        for x in reference_exploit_links(off.get("references") or []):
            self._add_exploit(rec, x, announce=rec["id"] not in self.new_ids)
        # KEV fields relayed by NVD
        if off.get("kev_nvd") and not rec.get("kev"):
            k = dict(off["kev_nvd"], source="CISA KEV (as relayed by NVD)")
            self._set_kev(rec, k, "https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
        self._recount(rec)

    # ----------------------------------------------------------- evidence
    def apply_evidence(self, evidence: list[Evidence]) -> None:
        for ev in evidence:
            self.stats["evidence"] += 1
            cves = [i for i in ev.identifiers if i.startswith("CVE-") and is_valid_cve(i)]
            ghsas = [i for i in ev.identifiers if i.startswith("GHSA-")]
            # Register GHSA -> CVE aliases (validated identifiers only)
            if len(cves) == 1 and ghsas and ev.evidence_type == KIND_ADVISORY:
                for g in ghsas:
                    prev = self.db.aliases.get(g)
                    if prev and prev != cves[0]:
                        log.warning("Alias conflict: %s maps to %s and %s; keeping %s", g, prev, cves[0], prev)
                        continue
                    self.db.aliases[g] = cves[0]
            if not cves:
                cves = sorted({self.db.aliases[g] for g in ghsas if g in self.db.aliases})
            if ev.evidence_type == KIND_EPSS:
                for cid in cves:
                    rec = self.db.get(cid)
                    if rec:
                        self._set_epss(rec, ev.data)
                continue
            if not cves:
                self._unverified(ev, ghsas)
                continue
            for cid in cves:
                rec = self.db.get(cid)
                if rec is not None:
                    self.attach(rec, ev)
                    for g in ghsas:
                        if g in self.db.unverified:
                            self._merge_unverified_into(rec, g)
                else:
                    self.pending.setdefault(cid, []).append(ev)

    def _adoption_reason(self, evs: list[Evidence]) -> str | None:
        for ev in evs:
            in_window = ev.data.get("in_window")
            if ev.evidence_type == KIND_KEV and in_window and "kev" in self.adopt_on:
                return f"added to CISA KEV on {ev.data.get('date_added')}"
            if ev.evidence_type == KIND_VENDOR and ev.exploited and in_window and "vendor_exploited" in self.adopt_on:
                return f"{ev.org_name} reports exploitation"
            if ev.evidence_type == KIND_EXPLOIT and in_window and "exploit" in self.adopt_on:
                return f"new public exploit ({ev.org_name})"
        return None

    def resolve_pending(self, lookup: Callable[[list[str]], tuple[dict[str, dict], list[str]]] | None,
                        max_lookups: int) -> None:
        """Resolve CVE ids seen in evidence but not yet in the database."""
        if not self.pending:
            return
        tracking_year = self.tracking_start.year if self.tracking_start else self.now.year
        candidates: list[tuple[int, str]] = []
        for cid, evs in self.pending.items():
            reason = self._adoption_reason(evs)
            recent_id = int(cid.split("-")[1]) >= tracking_year - 1
            fresh_mention = any(e.data.get("in_window") and e.evidence_type in (KIND_MENTION, KIND_ADVISORY, KIND_VENDOR) for e in evs)
            if reason:
                candidates.append((0, cid))
            elif recent_id and fresh_mention:
                candidates.append((1, cid))
        candidates.sort()
        # Previously deferred lookups go first among equals
        deferred = [c for c in self.db.state.get("pending_lookups", []) if c in self.pending]
        order = deferred + [c for _, c in candidates if c not in deferred]
        to_lookup, overflow = order[:max_lookups], order[max_lookups:]
        self.db.state["pending_lookups"] = overflow[:2000]
        found, missing = (lookup(to_lookup) if (lookup and to_lookup) else ({}, list(to_lookup) if not lookup else []))
        for cid, off in found.items():
            evs = self.pending.get(cid, [])
            reason = self._adoption_reason(evs)
            published = parse_dt(off.get("published"))
            in_scope = bool(published and self.tracking_start and published >= self.tracking_start)
            if not in_scope and not reason:
                continue
            if off.get("rejected"):
                continue
            self.apply_official([off], allow_old=bool(reason))
            rec = self.db.get(cid)
            if rec and not in_scope:
                rec["adopted"] = reason
                self.stats["adopted"] += 1
            if rec is None:
                continue
            for ev in evs:
                self.attach(rec, ev)
        for cid in missing:
            for ev in self.pending.get(cid, []):
                if ev.data.get("in_window") or ev.evidence_type in (KIND_KEV,):
                    self._unverified(ev, [], pending_cve=cid)

    # --------------------------------------------------------------- attach
    def _add_mention(self, rec: dict, m: dict) -> bool:
        url = m.get("url")
        can = canonical_url(url)
        for existing in rec["mentions"]:
            if can and canonical_url(existing.get("url")) == can:
                self.stats["duplicate_mentions"] += 1
                return False
            if not can and existing["org"] == m["org"] and existing.get("type") == m.get("type"):
                return False
        m = dict(m, url=clean_url(url), first_seen=self.now_iso, syndicated_of=None)
        # Syndication / mirrored content: same story published by another org
        # The earliest-published copy is treated as the original; later copies are syndicated.
        if m.get("kind") in SYNDICATION_KINDS and m.get("title"):
            toks = title_tokens(m["title"])
            for existing in rec["mentions"]:
                if existing["org"] == m["org"] or existing.get("kind") not in SYNDICATION_KINDS or existing.get("syndicated_of"):
                    continue
                if jaccard(toks, title_tokens(existing.get("title"))) >= self.sim:
                    self.stats["syndicated"] += 1
                    new_pub = m.get("published") or "9999"
                    old_pub = existing.get("published") or "9999"
                    if new_pub < old_pub:
                        old_org = existing["org"]
                        for other in rec["mentions"]:
                            if other is existing or other.get("syndicated_of") == old_org:
                                other["syndicated_of"] = m["org"]
                    else:
                        m["syndicated_of"] = existing["org"]
                    break
        rec["mentions"].append(m)
        return True

    def attach(self, rec: dict, ev: Evidence) -> None:
        org = self._org(ev)
        if ev.counts_as_source:
            added = self._add_mention(rec, {
                "org": org, "org_name": ev.org_name, "kind": ev.source_kind, "type": ev.evidence_type,
                "url": ev.url, "title": ev.title, "published": ev.published,
            })
        else:
            added = False
        t = ev.evidence_type
        if t == KIND_KEV:
            self._set_kev(rec, dict(ev.data, source="CISA KEV catalog"), ev.url)
        elif t == KIND_EXPLOIT:
            self._add_exploit(rec, {"source": ev.org_name, "url": ev.url, "title": ev.title,
                                    "type": ev.data.get("exploit_type"), "published": ev.published},
                              announce=rec["id"] not in self.new_ids)
        elif t == KIND_VENDOR:
            self._add_advisory(rec, ev)
            if ev.exploited:
                self._exploitation(rec, "confirmed", ev.org_name, ev.url, "Vendor states the vulnerability is exploited")
            if ev.zero_day:
                note = "Exploited before fix" if ev.exploited else "Publicly disclosed before fix"
                self._zero_day(rec, ev.org_name, ev.url, f"{note} (vendor exploit-status flags)")
        elif t == KIND_ADVISORY:
            self._add_advisory(rec, ev)
            for a in ev.data.get("affected") or []:
                key = (a.get("vendor"), a.get("product"))
                if not any((x.get("vendor"), x.get("product")) == key for x in rec["affected"]):
                    rec["affected"].append(a)
            gid = ev.data.get("ghsa_id")
            if gid:
                gid = "GHSA-" + gid[5:].lower()
                if gid not in rec["aliases"]:
                    rec["aliases"].append(gid)
            if not rec.get("cvss") and ev.data.get("cvss_score") is not None:
                # NVD has not scored it yet: show the advisory's score, labelled with its source
                from src.processing.normalize import severity_from_score
                vec = ev.data.get("cvss_vector") or ""
                ver = "4.0" if vec.startswith("CVSS:4.0") else "3.1" if vec.startswith("CVSS:3.1") else "3.0" if vec.startswith("CVSS:3.0") else None
                rec["cvss"] = {"score": ev.data["cvss_score"], "severity": severity_from_score(ev.data["cvss_score"], ver) or ev.data.get("severity"),
                               "version": ver, "vector": vec or None, "source": "GitHub Advisory Database", "type": "Secondary"}
            if not rec.get("cwes") and ev.data.get("cwes"):
                rec["cwes"] = list(ev.data["cwes"])
        elif t == KIND_MENTION:
            if ev.exploited:
                self._exploitation(rec, "reported", ev.org_name, ev.url, "Source reports in-the-wild exploitation")
            if ev.zero_day:
                self._zero_day(rec, ev.org_name, ev.url, "Source describes it as a zero-day")
            if added and rec["id"] not in self.new_ids and ev.source_kind in ("news", "community", "research", "government"):
                self._change(rec, "mention", f"New coverage: {ev.org_name}", False)
        self._recount(rec)

    def _set_kev(self, rec: dict, data: dict, url: str | None) -> None:
        had = bool(rec.get("kev"))
        kev = {k: data.get(k) for k in ("date_added", "due_date", "vendor", "product", "name", "required_action",
                                        "ransomware_use", "notes", "source")}
        if rec.get("kev"):
            # keep the richer CISA catalog entry over the NVD-relayed one
            for k, v in kev.items():
                if v and (not rec["kev"].get(k) or data.get("source") == "CISA KEV catalog"):
                    rec["kev"][k] = v
        else:
            rec["kev"] = kev
        self._exploitation(rec, "confirmed", "CISA KEV", url, f"Listed in CISA KEV (added {kev.get('date_added') or 'date not available'})")
        if not had:
            self._change(rec, "kev", f"Added to CISA KEV ({kev.get('date_added') or 'date not available'})", True)

    def _set_epss(self, rec: dict, data: dict) -> None:
        old = rec.get("epss") or {}
        new = {"score": data.get("score"), "percentile": data.get("percentile"), "date": data.get("date")}
        rec["epss"] = new
        if rec["id"] in self.new_ids or new["score"] is None:
            return
        prev = old.get("score")
        if prev is None:
            if new["score"] >= 0.1:
                self._change(rec, "epss", f"EPSS first scored at {new['score']:.3f}", True)
        elif abs(new["score"] - prev) >= 0.1:
            self._change(rec, "epss", f"EPSS {prev:.3f} → {new['score']:.3f}", True)

    def _add_exploit(self, rec: dict, x: dict, announce: bool) -> None:
        can = canonical_url(x.get("url"))
        if any(canonical_url(e.get("url")) == can for e in rec["exploits"]):
            return
        rec["exploits"].append(x)
        if announce:
            self._change(rec, "exploit", f"New exploit/PoC: {x.get('source')} ({x.get('type') or 'link'})", True)

    def _add_advisory(self, rec: dict, ev: Evidence) -> None:
        can = canonical_url(ev.url)
        if ev.url and not any(canonical_url(a.get("url")) == can for a in rec["advisories"]):
            rec["advisories"].append({"source": ev.org_name, "url": ev.url, "title": ev.title, "published": ev.published})

    def _exploitation(self, rec: dict, level: str, source: str, url: str | None, note: str) -> None:
        ex = rec.setdefault("exploitation", {"status": None, "evidence": []})
        if not any(e.get("source") == source and e.get("url") == url for e in ex["evidence"]):
            ex["evidence"].append({"source": source, "url": url, "note": note, "level": level})
        before = ex.get("status")
        if level == "confirmed" or before is None:
            ex["status"] = "confirmed" if (level == "confirmed" or before == "confirmed") else level
        if before != ex["status"]:
            label = "Active exploitation confirmed" if ex["status"] == "confirmed" else "Exploitation reported"
            self._change(rec, "exploitation", f"{label} ({source})", True)

    def _zero_day(self, rec: dict, source: str, url: str | None, note: str) -> None:
        z = rec.setdefault("zero_day", {"flag": False, "evidence": []})
        if not any(e.get("source") == source and e.get("url") == url for e in z["evidence"]):
            z["evidence"].append({"source": source, "url": url, "note": note})
        if not z["flag"]:
            z["flag"] = True
            self._change(rec, "zero_day", f"Zero-day indicator ({source})", True)

    def _recount(self, rec: dict) -> None:
        orgs: dict[str, dict] = {}
        for m in rec["mentions"]:
            if m.get("syndicated_of"):
                continue
            o = orgs.setdefault(m["org"], {"org": m["org"], "name": m.get("org_name"), "kind": m.get("kind"), "urls": []})
            if m.get("url") and m["url"] not in o["urls"]:
                o["urls"].append(m["url"])
        rec["sources"] = sorted(orgs.values(), key=lambda o: (o["kind"] != "official", o["name"] or ""))
        before = rec.get("attention", False)
        rec["source_count"] = len(orgs)
        rec["attention"] = rec["source_count"] >= self.threshold
        if rec["attention"] and not before:
            self._change(rec, "attention", f"ATTENTION – Multiple Sources ({rec['source_count']})", True)

    # ----------------------------------------------------------- unverified
    def _unverified(self, ev: Evidence, ghsas: list[str], pending_cve: str | None = None) -> None:
        if not ev.counts_as_source:
            return
        if pending_cve:
            key, kind = pending_cve, "pending_cve"
        elif ghsas:
            key, kind = ghsas[0], "advisory"
        else:
            if ev.evidence_type != KIND_MENTION:
                return
            key, kind = None, "news"
            toks = title_tokens(ev.title)
            for k, u in self.db.unverified.items():
                if u.get("kind") == "news" and u.get("status") != "expired" and jaccard(toks, title_tokens(u.get("title"))) >= self.sim:
                    key = k
                    break
            key = key or f"NEWS-{fingerprint(ev.title)}"
        item = self.db.unverified.get(key)
        if item is None:
            item = {"key": key, "kind": kind, "status": "unverified", "title": ev.title, "identifiers": sorted(set(ev.identifiers)),
                    "first_seen": self.now_iso, "last_updated": self.now_iso, "mentions": [], "sources": [],
                    "source_count": 0, "attention": False, "exploited_reported": False, "zero_day_reported": False,
                    "cvss": None, "severity": None, "affected": []}
            self.db.unverified[key] = item
            self.new_unverified.add(key)
            self.stats["unverified"] += 1
        if ev.evidence_type == KIND_ADVISORY:
            item["severity"] = ev.data.get("severity")
            if ev.data.get("cvss_score") is not None:
                item["cvss"] = ev.data.get("cvss_score")
            item["affected"] = ev.data.get("affected") or item["affected"]
            item["description"] = (ev.summary or "")[:1000] or item.get("description")
        self._add_mention(item, {"org": self._org(ev), "org_name": ev.org_name, "kind": ev.source_kind,
                                 "type": ev.evidence_type, "url": ev.url, "title": ev.title, "published": ev.published})
        item["exploited_reported"] = item["exploited_reported"] or ev.exploited
        item["zero_day_reported"] = item["zero_day_reported"] or ev.zero_day
        item["last_updated"] = self.now_iso
        orgs = {m["org"] for m in item["mentions"] if not m.get("syndicated_of")}
        item["source_count"] = len(orgs)
        item["attention"] = len(orgs) >= self.threshold
        item["sources"] = sorted(orgs)

    def _merge_unverified_into(self, rec: dict, key: str) -> None:
        item = self.db.unverified.pop(key, None)
        if not item:
            return
        for m in item.get("mentions", []):
            self._add_mention(rec, {k: m.get(k) for k in ("org", "org_name", "kind", "type", "url", "title", "published")})
        if item.get("exploited_reported"):
            self._exploitation(rec, "reported", "earlier unverified reports", None, "Reported before confirmation")
        if key.startswith("GHSA-") and key not in rec["aliases"]:
            rec["aliases"].append(key)
        self.promoted.add(rec["id"])
        self._recount(rec)

    def _promote_unverified(self, cid: str, rec: dict) -> None:
        if cid in self.db.unverified:
            self._merge_unverified_into(rec, cid)
        for alias in list(rec.get("aliases", [])):
            if alias in self.db.unverified:
                self._merge_unverified_into(rec, alias)

    def prune_aliases(self) -> None:
        """Keep only aliases whose CVE is in the database (others are re-learnt when it is added)."""
        for alias, target in list(self.db.aliases.items()):
            if target not in self.db.records:
                del self.db.aliases[alias]

    def expire_unverified(self, days: int = 30) -> None:
        cutoff = self.now - timedelta(days=days)
        for item in self.db.unverified.values():
            last = parse_dt(item.get("last_updated"))
            if item.get("status") != "expired" and last and last < cutoff:
                item["status"] = "expired"
