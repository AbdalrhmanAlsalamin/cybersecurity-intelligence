"""Convert NVD CVE API 2.0 objects into the platform's canonical record fields.

Only data that is present in the source is copied. Missing values stay ``None``
(rendered as "Not available"); nothing is guessed.
"""
from __future__ import annotations

from typing import Any

from src.common.timeutil import iso, parse_dt

CVSS_ORDER = [("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")]
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4}

NVD_SPECIAL_CWES = {
    "NVD-CWE-Other": "Other (NVD: weakness not in CWE list used by NVD)",
    "NVD-CWE-noinfo": "Insufficient Information (NVD)",
}


def severity_from_score(score: float | None, version: str | None) -> str | None:
    """Official qualitative rating scale (FIRST CVSS v3/v4; NVD for v2)."""
    if score is None:
        return None
    if version == "2.0":
        return "HIGH" if score >= 7.0 else "MEDIUM" if score >= 4.0 else "LOW"
    if score == 0:
        return "NONE"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _metric_entry(m: dict[str, Any], version: str) -> dict[str, Any]:
    data = m.get("cvssData", {}) or {}
    score = data.get("baseScore")
    sev = data.get("baseSeverity") or m.get("baseSeverity") or severity_from_score(score, version)
    return {
        "version": data.get("version") or version,
        "score": score,
        "severity": (sev or "").upper() or None,
        "vector": data.get("vectorString"),
        "source": m.get("source"),
        "type": m.get("type"),
    }


def pick_cvss(metrics: dict[str, Any]) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Return (display metric, all metrics). Newest CVSS version wins; NVD 'Primary' preferred."""
    all_metrics: list[dict[str, Any]] = []
    chosen = None
    for key, ver in CVSS_ORDER:
        entries = [_metric_entry(m, ver) for m in (metrics or {}).get(key, []) or []]
        all_metrics.extend(entries)
        if chosen is None and entries:
            primary = [e for e in entries if e.get("type") == "Primary"]
            chosen = (primary or entries)[0]
    return chosen, all_metrics


def parse_cpe(criteria: str) -> tuple[str | None, str | None, str | None]:
    parts = criteria.split(":")
    if len(parts) < 6:
        return None, None, None
    vendor, product, version = parts[3], parts[4], parts[5]
    clean = lambda v: None if v in ("*", "-", "") else v.replace("\\", "")  # noqa: E731
    return clean(vendor), clean(product), clean(version)


def version_range(match: dict[str, Any], exact: str | None) -> str:
    bits = []
    if match.get("versionStartIncluding"):
        bits.append(f">= {match['versionStartIncluding']}")
    if match.get("versionStartExcluding"):
        bits.append(f"> {match['versionStartExcluding']}")
    if match.get("versionEndIncluding"):
        bits.append(f"<= {match['versionEndIncluding']}")
    if match.get("versionEndExcluding"):
        bits.append(f"< {match['versionEndExcluding']}")
    if bits:
        return ", ".join(bits)
    return exact or "all versions (per CPE)"


def parse_affected(configurations: list[dict[str, Any]], limit: int = 60) -> list[dict[str, Any]]:
    affected: dict[tuple[str, str], list[str]] = {}
    for conf in configurations or []:
        for node in conf.get("nodes", []) or []:
            if node.get("negate"):
                continue
            for match in node.get("cpeMatch", []) or []:
                if not match.get("vulnerable"):
                    continue
                vendor, product, exact = parse_cpe(match.get("criteria", ""))
                if not vendor or not product:
                    continue
                vr = version_range(match, exact)
                lst = affected.setdefault((vendor, product), [])
                if vr not in lst:
                    lst.append(vr)
    out = [{"vendor": v, "product": p, "versions": vers[:20], "source": "nvd-cpe"} for (v, p), vers in affected.items()]
    return out[:limit]


def normalize_nvd(item: dict[str, Any]) -> dict[str, Any]:
    cve = item.get("cve", item)
    cid = cve["id"].upper()
    desc = next((d.get("value") for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    chosen, all_metrics = pick_cvss(cve.get("metrics", {}))

    cwes: list[str] = []
    for w in cve.get("weaknesses", []) or []:
        for d in w.get("description", []) or []:
            v = d.get("value")
            if v and v not in cwes:
                cwes.append(v)

    refs = []
    seen = set()
    for r in cve.get("references", []) or []:
        url = r.get("url")
        if not url or url in seen:
            continue
        seen.add(url)
        refs.append({"url": url, "tags": r.get("tags", []) or [], "source": r.get("source")})

    kev_from_nvd = None
    if cve.get("cisaExploitAdd"):
        kev_from_nvd = {
            "date_added": cve.get("cisaExploitAdd"),
            "due_date": cve.get("cisaActionDue"),
            "required_action": cve.get("cisaRequiredAction"),
            "name": cve.get("cisaVulnerabilityName"),
        }

    published = parse_dt(cve.get("published"))
    return {
        "id": cid,
        "description": desc,
        "published": iso(published),
        "last_modified": iso(parse_dt(cve.get("lastModified"))),
        "nvd_status": cve.get("vulnStatus"),
        "source_identifier": cve.get("sourceIdentifier"),
        "cve_tags": [t for tag in cve.get("cveTags", []) or [] for t in tag.get("tags", []) or []],
        "cvss": chosen,
        "cvss_all": all_metrics,
        "cwes": cwes,
        "affected": parse_affected(cve.get("configurations", [])),
        "references": refs,
        "kev_nvd": kev_from_nvd,
        "rejected": (cve.get("vulnStatus") == "Rejected"),
    }


def reference_exploit_links(refs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """NVD-tagged 'Exploit' references are genuine exploit/PoC links curated by NVD."""
    return [
        {"source": "NVD reference (tag: Exploit)", "url": r["url"], "title": None, "type": "reference"}
        for r in refs
        if "Exploit" in (r.get("tags") or [])
    ]
