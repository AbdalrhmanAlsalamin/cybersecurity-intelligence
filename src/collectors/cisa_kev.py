"""CISA Known Exploited Vulnerabilities catalog (authoritative active-exploitation signal)."""
from __future__ import annotations

from datetime import timedelta

from src.common.http import HttpError
from src.common.text import normalize_cve
from src.common.timeutil import iso, parse_dt
from src.data_sources.base import KIND_KEV, BaseCollector, CollectContext, CollectResult


class CisaKevCollector(BaseCollector):
    type_name = "cisa_kev"

    def collect(self, ctx: CollectContext) -> CollectResult:
        res = CollectResult()
        try:
            data = ctx.http.get_json(self.conf["url"])
        except HttpError as exc:
            res.errors.append(f"CISA KEV: {exc}")
            return res
        start = ctx.window_start - timedelta(days=1)
        for v in data.get("vulnerabilities", []) or []:
            cid = normalize_cve(v.get("cveID", ""))
            if not cid:
                continue
            added = parse_dt(v.get("dateAdded"))
            in_window = bool(added and start <= added <= ctx.window_end + timedelta(days=1))
            res.evidence.append(
                self.evidence(
                    evidence_type=KIND_KEV,
                    identifiers=[cid],
                    url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cid}",
                    title=v.get("vulnerabilityName"),
                    published=iso(added),
                    exploited=True,
                    data={
                        "date_added": v.get("dateAdded"),
                        "due_date": v.get("dueDate"),
                        "vendor": v.get("vendorProject"),
                        "product": v.get("product"),
                        "name": v.get("vulnerabilityName"),
                        "required_action": v.get("requiredAction"),
                        "ransomware_use": v.get("knownRansomwareCampaignUse"),
                        "notes": v.get("notes"),
                        "cwes": v.get("cwes") or [],
                        "in_window": in_window,
                    },
                )
            )
        res.stats = {"catalog_version": data.get("catalogVersion"), "entries": len(res.evidence)}
        return res
