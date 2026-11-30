"""MITRE CWE catalog -> data/reference/cwe-names.json (used to name weaknesses)."""
from __future__ import annotations

import csv
import io
import json
import zipfile
from datetime import timedelta

from src.common.http import HttpError
from src.common.timeutil import iso, parse_dt, utcnow
from src.data_sources.base import BaseCollector, CollectContext, CollectResult


def cwe_path(ctx_settings) -> "object":
    return ctx_settings.data_dir / "reference" / "cwe-names.json"


class CWECatalogCollector(BaseCollector):
    type_name = "cwe"
    phase = "enrich"

    def collect(self, ctx: CollectContext) -> CollectResult:
        res = CollectResult()
        path = cwe_path(ctx.settings)
        if path.exists():
            try:
                meta = json.loads(path.read_text(encoding="utf-8")).get("_meta", {})
                fetched = parse_dt(meta.get("fetched"))
                if fetched and utcnow() - fetched < timedelta(days=int(self.conf.get("refresh_days", 30))):
                    return res
            except (ValueError, OSError):
                pass
        try:
            raw = ctx.http.get(self.conf["url"], timeout=120).content
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                name = next(n for n in zf.namelist() if n.endswith(".csv"))
                text = zf.read(name).decode("utf-8", errors="replace")
        except (HttpError, zipfile.BadZipFile, StopIteration) as exc:
            res.errors.append(f"CWE catalog: {exc}")
            return res
        names = {}
        for row in csv.DictReader(io.StringIO(text)):
            cid = (row.get("CWE-ID") or "").strip()
            if cid.isdigit():
                names[f"CWE-{cid}"] = (row.get("Name") or "").strip()
        if names:
            path.parent.mkdir(parents=True, exist_ok=True)
            payload = {"_meta": {"fetched": iso(utcnow()), "source": self.conf["url"], "count": len(names)}, **dict(sorted(names.items()))}
            path.write_text(json.dumps(payload, indent=0, ensure_ascii=False), encoding="utf-8")
        res.stats = {"cwe_names": len(names)}
        return res


def load_cwe_names(settings) -> dict[str, str]:
    path = cwe_path(settings)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return {}
    data.pop("_meta", None)
    return data
