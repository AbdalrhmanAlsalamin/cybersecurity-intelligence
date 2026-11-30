"""Microsoft Security Response Center CVRF API (vendor advisories, no key required).

Each monthly security-update document lists CVEs with an "Exploit Status"
threat entry such as "Publicly Disclosed:No;Exploited:Yes;...". Microsoft calls
a vulnerability a zero-day when it was publicly disclosed or exploited before an
official fix was available, which these flags capture at release time.
"""
from __future__ import annotations

from datetime import timedelta

from src.common.http import HttpError
from src.common.text import normalize_cve
from src.common.timeutil import iso, parse_dt
from src.data_sources.base import KIND_VENDOR, BaseCollector, CollectContext, CollectResult


def parse_exploit_status(text: str) -> dict[str, str]:
    out = {}
    for part in (text or "").split(";"):
        if ":" in part:
            k, _, v = part.partition(":")
            out[k.strip().lower()] = v.strip()
    return out


class MSRCCollector(BaseCollector):
    type_name = "msrc"

    def collect(self, ctx: CollectContext) -> CollectResult:
        res = CollectResult()
        base = self.conf.get("url", "https://api.msrc.microsoft.com/cvrf/v3.0").rstrip("/")
        headers = {"Accept": "application/json"}
        try:
            updates = ctx.http.get_json(f"{base}/updates", headers=headers).get("value", [])
        except HttpError as exc:
            res.errors.append(f"MSRC updates: {exc}")
            return res
        lo = ctx.window_start - timedelta(days=2)
        # Old monthly documents keep getting minor revisions, so only documents first
        # released in (or shortly before) the window are read; revisions to recent
        # documents (<= 62 days old) are still picked up.
        recent = ctx.window_start - timedelta(days=62)
        docs = []
        for u in updates:
            cur = parse_dt(u.get("CurrentReleaseDate"))
            init = parse_dt(u.get("InitialReleaseDate"))
            if init and init < recent:
                continue
            if (init and lo <= init <= ctx.window_end) or (cur and cur >= lo):
                docs.append(u)
        for u in docs:
            url = u.get("CvrfUrl") or f"{base}/cvrf/{u.get('ID')}"
            try:
                doc = ctx.http.get_json(url, headers=headers)
            except HttpError as exc:
                res.errors.append(f"MSRC {u.get('ID')}: {exc}")
                continue
            for v in doc.get("Vulnerability", []) or []:
                cid = normalize_cve(v.get("CVE", ""))
                if not cid:
                    continue
                status = {}
                severity = None
                for t in v.get("Threats", []) or []:
                    desc = (t.get("Description") or {}).get("Value", "")
                    if t.get("Type") == 1 and "Exploited" in desc:
                        status = parse_exploit_status(desc)
                    elif t.get("Type") == 3 and desc and not severity:
                        severity = desc
                exploited = status.get("exploited", "").lower() == "yes"
                disclosed = status.get("publicly disclosed", "").lower() == "yes"
                revs = v.get("RevisionHistory") or []
                first = min((parse_dt(r.get("Date")) for r in revs if parse_dt(r.get("Date"))), default=None)
                res.evidence.append(
                    self.evidence(
                        evidence_type=KIND_VENDOR,
                        identifiers=[cid],
                        url=f"https://msrc.microsoft.com/update-guide/vulnerability/{cid}",
                        title=(v.get("Title") or {}).get("Value"),
                        published=iso(first) if first else u.get("InitialReleaseDate"),
                        exploited=exploited,
                        zero_day=exploited or disclosed,
                        data={
                            "vendor": "Microsoft",
                            "document": u.get("ID"),
                            "exploit_status": status,
                            "publicly_disclosed": disclosed,
                            "vendor_severity": severity,
                            "in_window": bool(first and first >= lo),
                        },
                    )
                )
        res.stats = {"documents": len(docs), "cves": len(res.evidence)}
        return res
