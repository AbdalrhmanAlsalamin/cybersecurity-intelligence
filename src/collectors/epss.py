"""FIRST EPSS (Exploit Prediction Scoring System) enrichment.

Tries the daily bulk CSV first (one download covers every CVE), then falls back
to the official API in batches. EPSS never counts as an independent reporting
source; it is enrichment only. New CVEs often have no score for 1-2 days -> the
record simply shows "Not available" until a later run fills it in.
"""
from __future__ import annotations

import csv
import gzip
import io

from src.common.http import HttpError
from src.data_sources.base import KIND_EPSS, BaseCollector, CollectContext, CollectResult


class EPSSCollector(BaseCollector):
    type_name = "epss"
    phase = "enrich"

    def _bulk(self, ctx: CollectContext) -> tuple[dict[str, tuple[float, float]], str | None]:
        for url in self.conf.get("bulk_urls", []) or []:
            try:
                resp = ctx.http.get(url, timeout=120)
            except HttpError as exc:
                self.log.warning("EPSS bulk %s unavailable: %s", url, exc)
                continue
            raw = resp.content
            try:
                text = gzip.decompress(raw).decode("utf-8")
            except OSError:
                text = raw.decode("utf-8", errors="replace")
            score_date = None
            lines = text.splitlines()
            if lines and lines[0].startswith("#"):
                # e.g. "#model_version:v2025.03.14,score_date:2026-11-30T00:00:00+0000"
                for part in lines[0].lstrip("#").split(","):
                    if part.startswith("score_date:"):
                        score_date = part.split(":", 1)[1][:10]
                lines = lines[1:]
            out = {}
            for row in csv.DictReader(io.StringIO("\n".join(lines))):
                try:
                    out[row["cve"].upper()] = (float(row["epss"]), float(row["percentile"]))
                except (KeyError, ValueError):
                    continue
            if out:
                self.log.info("EPSS bulk file loaded: %d scores (%s)", len(out), score_date)
                return out, score_date
        return {}, None

    def _api(self, ctx: CollectContext, ids: list[str]) -> tuple[dict[str, tuple[float, float]], str | None]:
        url = self.conf.get("api_url", "https://api.first.org/data/v1/epss")
        batch = int(ctx.settings.get("enrichment.epss_api_batch", 100))
        out: dict[str, tuple[float, float]] = {}
        score_date = None
        for i in range(0, len(ids), batch):
            chunk = ids[i : i + batch]
            try:
                data = ctx.http.get_json(url, params={"cve": ",".join(chunk)})
            except HttpError as exc:
                self.log.warning("EPSS API batch failed: %s", exc)
                continue
            for row in data.get("data", []) or []:
                try:
                    out[row["cve"].upper()] = (float(row["epss"]), float(row["percentile"]))
                    score_date = row.get("date") or score_date
                except (KeyError, ValueError):
                    continue
        return out, score_date

    def collect(self, ctx: CollectContext) -> CollectResult:
        res = CollectResult()
        ids = sorted(ctx.tracked_ids)
        if not ids:
            return res
        scores, score_date = self._bulk(ctx)
        if not scores:
            scores, score_date = self._api(ctx, ids)
        if not scores:
            res.errors.append("EPSS: no data from bulk file or API")
            return res
        for cid in ids:
            if cid in scores:
                s, p = scores[cid]
                res.evidence.append(
                    self.evidence(
                        evidence_type=KIND_EPSS,
                        identifiers=[cid],
                        counts_as_source=False,
                        data={"score": s, "percentile": p, "date": score_date},
                    )
                )
        res.stats = {"scored": len(res.evidence), "requested": len(ids)}
        return res
