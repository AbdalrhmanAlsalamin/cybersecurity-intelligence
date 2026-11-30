"""GitHub Advisory Database (reviewed advisories only).

Only GitHub-*reviewed* advisories are used. "Unreviewed" advisories are bulk
imports of NVD data and would be mirrored content, not an independent source.
Docs: https://docs.github.com/en/rest/security-advisories/global-advisories
"""
from __future__ import annotations

import os
import re

from src.common.http import HttpError
from src.common.text import normalize_cve
from src.data_sources.base import KIND_ADVISORY, BaseCollector, CollectContext, CollectResult

_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


class GitHubAdvisoryCollector(BaseCollector):
    type_name = "ghsa"

    def _pages(self, ctx: CollectContext, params: dict, headers: dict):
        url = self.conf.get("url", "https://api.github.com/advisories")
        q: dict | None = dict(params, per_page=100)
        pages = 0
        while url and pages < 100:
            resp = ctx.http.get(url, params=q, headers=headers)
            pages += 1
            for adv in resp.json() or []:
                yield adv
            m = _NEXT_RE.search(resp.headers.get("Link", ""))
            url, q = (m.group(1), None) if m else (None, None)

    def collect(self, ctx: CollectContext) -> CollectResult:
        res = CollectResult()
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        token = os.environ.get("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        rng = f"{ctx.window_start:%Y-%m-%d}..{ctx.window_end:%Y-%m-%d}"
        filters = [{"published": rng}]
        if ctx.mode != "backfill":
            filters.append({"updated": rng})
        seen: dict[str, dict] = {}
        for f in filters:
            try:
                for adv in self._pages(ctx, dict(f, type="reviewed"), headers):
                    seen[adv.get("ghsa_id", "")] = adv
            except HttpError as exc:
                res.errors.append(f"GitHub advisories {f}: {exc}")
        for ghsa, adv in seen.items():
            if not ghsa or adv.get("withdrawn_at"):
                continue
            cve = normalize_cve(adv.get("cve_id") or "")
            ids = [cve] if cve else []
            ids.append("GHSA-" + ghsa[5:].lower())
            affected = []
            for v in adv.get("vulnerabilities") or []:
                pkg = v.get("package") or {}
                if pkg.get("name"):
                    affected.append({
                        "vendor": pkg.get("ecosystem"),
                        "product": pkg.get("name"),
                        "versions": [x for x in [v.get("vulnerable_version_range")] if x],
                        "fixed": v.get("first_patched_version"),
                        "source": "ghsa",
                    })
            cvss = adv.get("cvss") or {}
            res.evidence.append(
                self.evidence(
                    evidence_type=KIND_ADVISORY,
                    identifiers=ids,
                    url=adv.get("html_url"),
                    title=adv.get("summary"),
                    published=adv.get("published_at"),
                    summary=adv.get("description"),
                    data={
                        "ghsa_id": ghsa,
                        "severity": (adv.get("severity") or "").upper() or None,
                        "cvss_score": cvss.get("score"),
                        "cvss_vector": cvss.get("vector_string"),
                        "cwes": [c.get("cwe_id") for c in adv.get("cwes") or [] if c.get("cwe_id")],
                        "affected": affected,
                        "references": adv.get("references") or [],
                        "updated": adv.get("updated_at"),
                        "in_window": True,  # queried by publication/update date for this window
                    },
                )
            )
        res.stats = {"advisories": len(res.evidence)}
        return res
