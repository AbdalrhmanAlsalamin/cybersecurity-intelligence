"""Persistent master database.

Layout (all JSON, deterministic ordering so Git diffs stay small):

    data/master-cves.json        index: one entry per CVE id + alias map + totals
    data/cves/YYYY-MM/DD.json    full records, sharded by NVD publication day (UTC)
    data/unverified.json         disclosures not (yet) confirmed by NVD
    data/state.json              run bookkeeping (last successful window, pending lookups)

Why shards: CVE volume is ~15,000+ per month (about 40 MB of records), so a
single file would pass GitHub's 100 MB file limit within weeks. Daily shards
stay around 1-2 MB each. The index (master-cves.json) is still the single
source of truth for "which CVEs exist": a CVE id can appear in it only once,
and each record lives in exactly one shard, derived from its immutable
publication date.
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Iterable

from src.common.timeutil import iso, utcnow

log = logging.getLogger("cvi.store")
SCHEMA_VERSION = 1


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _dump_records(records: dict[str, dict], header: dict[str, Any]) -> str:
    """One record per line: compact on disk, readable diffs in Git."""
    head = json.dumps(header, ensure_ascii=False, sort_keys=True)[:-1]
    if not records:
        return head + ', "records": {}}\n'
    lines = [
        f"{json.dumps(k)}: {json.dumps(records[k], ensure_ascii=False, sort_keys=True, separators=(',', ':'))}"
        for k in sorted(records, key=cve_sort_key)
    ]
    return head + ', "records": {\n' + ",\n".join(lines) + "\n}}\n"


def cve_sort_key(cid: str):
    parts = cid.split("-")
    if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
        return (0, int(parts[1]), int(parts[2]), cid)
    return (1, 0, 0, cid)


class DuplicateRecordError(RuntimeError):
    pass


class Database:
    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.records: dict[str, dict] = {}
        self.aliases: dict[str, str] = {}
        self.unverified: dict[str, dict] = {}
        self.state: dict[str, Any] = {}
        self.meta: dict[str, Any] = {}

    # ------------------------------------------------------------- paths
    @property
    def index_path(self) -> Path:
        return self.data_dir / "master-cves.json"

    @property
    def shard_dir(self) -> Path:
        return self.data_dir / "cves"

    @property
    def unverified_path(self) -> Path:
        return self.data_dir / "unverified.json"

    @property
    def state_path(self) -> Path:
        return self.data_dir / "state.json"

    # -------------------------------------------------------------- load
    def load(self) -> "Database":
        if self.index_path.exists():
            idx = json.loads(self.index_path.read_text(encoding="utf-8"))
            self.aliases = idx.get("aliases", {})
            self.meta = {k: v for k, v in idx.items() if k not in ("cves", "aliases")}
        for shard in sorted(self.shard_dir.rglob("*.json")):
            data = json.loads(shard.read_text(encoding="utf-8"))
            for cid, rec in (data.get("records") or {}).items():
                if cid in self.records:
                    # Self-heal: keep the most recently updated copy, never two.
                    keep = max(self.records[cid], rec, key=lambda r: r.get("last_updated") or "")
                    log.warning("Duplicate %s found in shard %s; keeping most recent copy", cid, shard.name)
                    self.records[cid] = keep
                else:
                    self.records[cid] = rec
        if self.unverified_path.exists():
            self.unverified = json.loads(self.unverified_path.read_text(encoding="utf-8")).get("items", {})
        if self.state_path.exists():
            self.state = json.loads(self.state_path.read_text(encoding="utf-8"))
        # A confirmed CVE can never also be listed as unverified.
        for cid in list(self.unverified):
            if cid in self.records:
                del self.unverified[cid]
        return self

    # ----------------------------------------------------------- access
    def __contains__(self, cid: str) -> bool:
        return cid in self.records

    def get(self, cid: str) -> dict | None:
        return self.records.get(cid)

    def add(self, rec: dict) -> None:
        cid = rec["id"]
        if cid in self.records:
            raise DuplicateRecordError(f"{cid} already exists; use the correlation engine to merge")
        self.records[cid] = rec

    def resolve(self, identifier: str) -> str | None:
        if identifier in self.records:
            return identifier
        return self.aliases.get(identifier)

    def purge_before(self, day: str) -> int:
        """Drop CVEs published before `day` (YYYY-MM-DD) and aliases pointing to them."""
        old = [cid for cid, r in self.records.items() if (r.get("published") or "9999")[:10] < day]
        for cid in old:
            del self.records[cid]
        gone = set(old)
        self.aliases = {a: t for a, t in self.aliases.items() if t not in gone}
        return len(old)

    def active(self) -> Iterable[dict]:
        return (r for r in self.records.values() if not r.get("rejected"))

    @staticmethod
    def shard_of(rec: dict) -> str:
        p = rec.get("published") or ""
        return f"{p[:7]}/{p[8:10]}" if len(p) >= 10 else "unknown/unknown"

    # -------------------------------------------------------------- save
    def save(self) -> None:
        shards: dict[str, dict[str, dict]] = {}
        for cid, rec in self.records.items():
            shards.setdefault(self.shard_of(rec), {})[cid] = rec
        existing = {p for p in self.shard_dir.rglob("*.json")}
        written = set()
        for key, recs in shards.items():
            path = self.shard_dir / f"{key}.json"
            _atomic_write(path, _dump_records(recs, {"schema_version": SCHEMA_VERSION, "shard": key, "count": len(recs)}))
            written.add(path)
        for stale in existing - written:
            # Every record was just written to its current shard, so a file not written
            # now only holds outdated copies (e.g. old layout). Git history keeps it.
            log.info("Removing outdated shard file %s", stale.relative_to(self.data_dir))
            stale.unlink()

        sev: dict[str, int] = {}
        index = {}
        for cid in sorted(self.records, key=cve_sort_key):
            r = self.records[cid]
            s = (r.get("cvss") or {}).get("severity") or "NOT AVAILABLE"
            if not r.get("rejected"):
                sev[s] = sev.get(s, 0) + 1
            index[cid] = {
                "shard": self.shard_of(r),
                "published": r.get("published"),
                "severity": (r.get("cvss") or {}).get("severity"),
                "cvss": (r.get("cvss") or {}).get("score"),
                "kev": bool(r.get("kev")),
                "epss": (r.get("epss") or {}).get("score"),
                "source_count": r.get("source_count", 0),
                "attention": bool(r.get("attention")),
                "rejected": bool(r.get("rejected")),
                "last_updated": r.get("last_updated"),
            }
        header = {
            "schema_version": SCHEMA_VERSION,
            "generated_at": iso(utcnow()),
            "description": "Master index: exactly one entry per CVE. Full records are in data/cves/<shard>.json (shard = YYYY-MM/DD of publication).",
            "total_cves": len(index),
            "severity_counts": dict(sorted(sev.items())),
            "unverified_count": sum(1 for u in self.unverified.values() if u.get("status") != "expired"),
            "aliases": dict(sorted(self.aliases.items())),
        }
        _atomic_write(self.index_path, _dump_records(index, header).replace('"records":', '"cves":', 1))
        _atomic_write(self.unverified_path, json.dumps(
            {"schema_version": SCHEMA_VERSION, "items": dict(sorted(self.unverified.items()))},
            ensure_ascii=False, indent=1, sort_keys=True) + "\n")
        _atomic_write(self.state_path, json.dumps(self.state, indent=2, sort_keys=True) + "\n")


def load_index(data_dir: Path) -> dict:
    p = Path(data_dir) / "master-cves.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
