"""NIST NVD CVE API 2.0 collector (primary, authoritative source).

Docs: https://nvd.nist.gov/developers/vulnerabilities
* Max 120-day range per query, max 2000 results/page.
* Without an API key: 5 requests / rolling 30 s; with a key: 50 / 30 s.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta
from typing import Any, Iterable

from src.common.http import HttpError
from src.common.timeutil import split_windows
from src.data_sources.base import BaseCollector, CollectContext, CollectResult
from src.processing.normalize import normalize_nvd

NVD_HOST = "services.nvd.nist.gov"


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


class NVDCollector(BaseCollector):
    type_name = "nvd"

    def _setup(self, ctx: CollectContext) -> dict[str, str]:
        key = os.environ.get("NVD_API_KEY", "").strip()
        ctx.http.set_rate_limit(NVD_HOST, 0.7 if key else 6.5, retry_on_403=True)
        return {"apiKey": key} if key else {}

    def _paged(self, ctx: CollectContext, params: dict[str, Any], headers: dict[str, str]) -> Iterable[dict]:
        url = self.conf.get("url", "https://services.nvd.nist.gov/rest/json/cves/2.0")
        per_page = int(self.conf.get("results_per_page", 2000))
        start = 0
        total = None
        while total is None or start < total:
            q = dict(params, resultsPerPage=per_page, startIndex=start)
            data = ctx.http.get_json(url, params=q, headers=headers)
            total = int(data.get("totalResults", 0))
            vulns = data.get("vulnerabilities", []) or []
            for v in vulns:
                yield v
            if not vulns:
                break
            start += len(vulns)
        self.log.info("NVD query %s returned %s results", {k: v for k, v in params.items()}, total)

    def collect(self, ctx: CollectContext) -> CollectResult:
        headers = self._setup(ctx)
        res = CollectResult()
        records: dict[str, dict] = {}
        end = min(ctx.window_end, datetime.now(ctx.window_end.tzinfo))
        queries = [("pubStartDate", "pubEndDate")]
        if ctx.mode != "backfill":
            queries.append(("lastModStartDate", "lastModEndDate"))
        for start_key, end_key in queries:
            for ws, we in split_windows(ctx.window_start, end, 119):
                try:
                    for item in self._paged(ctx, {start_key: _fmt(ws), end_key: _fmt(we)}, headers):
                        rec = normalize_nvd(item)
                        records[rec["id"]] = rec          # dedupe across overlapping queries
                except HttpError as exc:
                    res.errors.append(f"NVD {start_key} {ws:%Y-%m-%d}..{we:%Y-%m-%d}: {exc}")
                    self.log.error("NVD query failed: %s", exc)
        res.official = list(records.values())
        res.stats = {"records": len(records)}
        return res

    def lookup(self, ctx: CollectContext, cve_ids: list[str]) -> tuple[dict[str, dict], list[str]]:
        """Resolve individual CVE ids. Returns (found records, ids NVD does not know)."""
        headers = self._setup(ctx)
        url = self.conf.get("url", "https://services.nvd.nist.gov/rest/json/cves/2.0")
        found: dict[str, dict] = {}
        missing: list[str] = []
        for cid in cve_ids:
            try:
                data = ctx.http.get_json(url, params={"cveId": cid}, headers=headers)
            except HttpError as exc:
                if exc.status == 404:
                    missing.append(cid)
                else:
                    self.log.warning("NVD lookup %s failed: %s", cid, exc)
                continue
            vulns = data.get("vulnerabilities") or []
            if vulns:
                rec = normalize_nvd(vulns[0])
                found[rec["id"]] = rec
            else:
                missing.append(cid)
        return found, missing


def default_window(now: datetime, hours: int) -> tuple[datetime, datetime]:
    return now - timedelta(hours=hours), now
