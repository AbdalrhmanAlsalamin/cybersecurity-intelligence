"""Integrity checks run before every commit. Any failure stops the commit."""
from __future__ import annotations

import csv
import json
import re
from pathlib import Path

from src.common.text import is_valid_cve

_ROW_RE = re.compile(r"^\| \[(CVE-\d{4}-\d{4,7})\]\(")


def validate_database(data_dir: Path) -> list[str]:
    problems: list[str] = []
    data_dir = Path(data_dir)
    idx_path = data_dir / "master-cves.json"
    if not idx_path.exists():
        return problems  # nothing collected yet
    index = json.loads(idx_path.read_text(encoding="utf-8"))
    idx_ids = set(index.get("cves", {}))
    seen: dict[str, str] = {}
    for shard_path in sorted((data_dir / "cves").rglob("*.json")):
        recs = json.loads(shard_path.read_text(encoding="utf-8")).get("records", {})
        shard = shard_path.relative_to(data_dir / "cves").with_suffix("")
        for cid, rec in recs.items():
            if cid in seen:
                problems.append(f"{cid} stored twice ({seen[cid]} and {shard})")
            seen[cid] = str(shard)
            if rec.get("id") != cid:
                problems.append(f"{shard}: key {cid} != record id {rec.get('id')}")
            if not is_valid_cve(cid):
                problems.append(f"Invalid CVE id {cid!r} in {shard}")
            if index["cves"].get(cid, {}).get("shard") and index["cves"][cid]["shard"] != shard.as_posix():
                problems.append(f"{cid}: index says shard {index['cves'][cid]['shard']}, found in {shard}")
            for d in ("published", "last_modified"):
                v = rec.get(d)
                if v and not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", v):
                    problems.append(f"{cid}: malformed {d} {v!r}")
            urls = [m.get("url") for m in rec.get("mentions", []) if m.get("url")]
            if len(urls) != len(set(urls)):
                problems.append(f"{cid}: duplicate mention URLs")
            if rec.get("source_count") != len(rec.get("sources", [])):
                problems.append(f"{cid}: source_count does not match sources")
    if set(seen) != idx_ids:
        missing = sorted(idx_ids - set(seen))[:5]
        extra = sorted(set(seen) - idx_ids)[:5]
        problems.append(f"Index/shard mismatch (in index only: {missing}, in shards only: {extra})")
    for alias, target in (index.get("aliases") or {}).items():
        if target not in seen:
            problems.append(f"Alias {alias} points to unknown {target}")
    unv_path = data_dir / "unverified.json"
    if unv_path.exists():
        for key in json.loads(unv_path.read_text(encoding="utf-8")).get("items", {}):
            if key in seen:
                problems.append(f"{key} is both confirmed and unverified")
    return problems


def validate_report_csv(path: Path) -> list[str]:
    with open(path, newline="", encoding="utf-8") as fh:
        ids = [row["CVE ID"] for row in csv.DictReader(fh)]
    dupes = sorted({i for i in ids if ids.count(i) > 1}) if len(ids) != len(set(ids)) else []
    return [f"{path.name}: duplicate rows {dupes[:10]}"] if dupes else []


def validate_report_md(path: Path) -> list[str]:
    """The main CVE table of a report must list each CVE once."""
    problems = []
    section, ids = None, []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            if ids and len(ids) != len(set(ids)):
                problems.append(f"{path.name} [{section}]: duplicate rows")
            section, ids = line, []
            continue
        m = _ROW_RE.match(line)
        if m:
            ids.append(m.group(1))
    if ids and len(ids) != len(set(ids)):
        problems.append(f"{path.name} [{section}]: duplicate rows")
    return problems


def validate_all(root: Path, data_dir: Path, reports_dir: Path) -> list[str]:
    problems = validate_database(data_dir)
    for p in Path(reports_dir).rglob("*.csv"):
        if "history" not in p.parts:
            problems += validate_report_csv(p)
    for p in Path(reports_dir).rglob("*.md"):
        if "history" not in p.parts:
            problems += validate_report_md(p)
    return problems
