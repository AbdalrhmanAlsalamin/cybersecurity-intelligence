"""Rapid7 Metasploit Framework module metadata (weaponised exploit modules)."""
from __future__ import annotations

from src.common.http import HttpError
from src.common.text import extract_cves
from src.common.timeutil import iso, parse_dt
from src.data_sources.base import KIND_EXPLOIT, BaseCollector, CollectContext, CollectResult


class MetasploitCollector(BaseCollector):
    type_name = "metasploit"

    def collect(self, ctx: CollectContext) -> CollectResult:
        res = CollectResult()
        try:
            data = ctx.http.get_json(self.conf["url"], timeout=180)
        except HttpError as exc:
            res.errors.append(f"Metasploit: {exc}")
            return res
        for name, mod in (data or {}).items():
            cves = extract_cves(" ".join(str(r) for r in mod.get("references", []) or []))
            if not cves or mod.get("type") not in ("exploit", "auxiliary"):
                continue
            path = mod.get("path") or ""
            added = parse_dt(mod.get("mod_time"))
            res.evidence.append(
                self.evidence(
                    evidence_type=KIND_EXPLOIT,
                    identifiers=cves,
                    url=f"https://github.com/rapid7/metasploit-framework/blob/master{path}" if path.startswith("/") else
                        f"https://github.com/rapid7/metasploit-framework/blob/master/{path}",
                    title=mod.get("name") or name,
                    published=iso(added),
                    data={
                        "exploit_type": "metasploit module" if mod.get("type") == "exploit" else "metasploit auxiliary/scanner",
                        "rank": mod.get("rank"),
                        # mod_time changes whenever a module is edited, so it is not a
                        # reliable "new exploit" date: never used to adopt old CVEs.
                        "in_window": False,
                    },
                )
            )
        res.stats = {"modules_with_cve": len(res.evidence)}
        return res
