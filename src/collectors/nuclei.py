"""ProjectDiscovery nuclei-templates CVE index (public PoC / detection templates)."""
from __future__ import annotations

import json

from src.common.http import HttpError
from src.common.text import normalize_cve
from src.data_sources.base import KIND_EXPLOIT, BaseCollector, CollectContext, CollectResult


class NucleiCollector(BaseCollector):
    type_name = "nuclei"

    def collect(self, ctx: CollectContext) -> CollectResult:
        res = CollectResult()
        try:
            text = ctx.http.get(self.conf["url"], timeout=120).text
        except HttpError as exc:
            res.errors.append(f"Nuclei templates: {exc}")
            return res
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            cid = normalize_cve(row.get("ID", ""))
            if not cid:
                continue
            info = row.get("Info") or {}
            path = row.get("file_path") or ""
            res.evidence.append(
                self.evidence(
                    evidence_type=KIND_EXPLOIT,
                    identifiers=[cid],
                    url=f"https://github.com/projectdiscovery/nuclei-templates/blob/main/{path}" if path else
                        "https://github.com/projectdiscovery/nuclei-templates",
                    title=info.get("Name") or cid,
                    data={"exploit_type": "PoC / detection template", "in_window": False},
                )
            )
        res.stats = {"templates": len(res.evidence)}
        return res
