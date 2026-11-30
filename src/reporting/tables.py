"""Shared row building, sorting and Markdown/CSV rendering for every report."""
from __future__ import annotations

import csv
import io
from typing import Any, Iterable

from src.common.text import truncate
from src.processing.normalize import NVD_SPECIAL_CWES, SEVERITY_RANK

NA = "Not available"

COLUMNS = ["CVE ID", "Published Date", "Severity", "CVSS", "Vendor/Product", "Description", "Affected Versions",
           "CWE", "EPSS", "Exploit Status", "Source Count", "Attention"]

CSV_COLUMNS = COLUMNS + ["CVSS Version", "CVSS Vector", "CWE Name", "EPSS Percentile", "CISA KEV", "KEV Date Added",
                         "KEV Due Date", "Ransomware Use", "Active Exploitation", "Zero-Day Indicator", "NVD Status",
                         "Last Modified", "Sources", "Exploit Links", "Advisory Links", "News & Discussion Links",
                         "Aliases", "NVD URL"]


def severity_of(rec: dict) -> str | None:
    return ((rec.get("cvss") or {}).get("severity") or "").upper() or None


def sort_key(rec: dict):
    sev = severity_of(rec)
    rank = SEVERITY_RANK.get(sev, 9) if sev else 9
    # severity first, then newest publication first
    return (rank, "".join(chr(0x10FFFF - ord(c)) for c in (rec.get("published") or "")), rec["id"])


def sort_records(records: Iterable[dict]) -> list[dict]:
    return sorted(records, key=sort_key)


def exploit_status(rec: dict) -> str:
    ex = rec.get("exploitation") or {}
    if rec.get("kev"):
        return "Actively exploited (CISA KEV)"
    if ex.get("status") == "confirmed":
        return "Exploited (vendor confirmed)"
    kinds = [(e.get("type") or "").lower() for e in rec.get("exploits") or []]
    if ex.get("status") == "reported":
        return "Exploitation reported (unconfirmed)"
    if any(k and "template" not in k for k in kinds):
        return "Public exploit available"
    if kinds:
        return "PoC / detection template"
    return "No public exploit found"


def vendor_product(rec: dict, limit: int = 3) -> str:
    items = []
    for a in rec.get("affected") or []:
        label = f"{a.get('vendor') or '?'} / {a.get('product')}"
        if label not in items:
            items.append(label)
    if not items:
        kev = rec.get("kev") or {}
        if kev.get("vendor") or kev.get("product"):
            items.append(f"{kev.get('vendor') or '?'} / {kev.get('product') or '?'}")
    if not items:
        return NA
    more = f" (+{len(items) - limit} more)" if len(items) > limit else ""
    return "; ".join(items[:limit]) + more


def affected_versions(rec: dict, limit: int = 3) -> str:
    out = []
    for a in rec.get("affected") or []:
        vers = ", ".join(a.get("versions") or [])
        if vers:
            out.append(f"{a.get('product')}: {vers}" + (f" (fixed {a['fixed']})" if a.get("fixed") else ""))
    if not out:
        return NA
    more = f" (+{len(out) - limit} more)" if len(out) > limit else ""
    return "; ".join(out[:limit]) + more


def cwe_text(rec: dict, names: dict[str, str] | None = None, with_names: bool = False) -> str:
    cwes = rec.get("cwes") or []
    if not cwes:
        return NA
    if not with_names:
        return ", ".join(cwes)
    names = names or {}
    return "; ".join(f"{c}: {names.get(c) or NVD_SPECIAL_CWES.get(c) or NA}" for c in cwes)


def epss_text(rec: dict, pct: bool = False) -> str:
    e = rec.get("epss") or {}
    if e.get("score") is None:
        return NA
    if pct:
        return f"{e['percentile'] * 100:.1f}th" if e.get("percentile") is not None else NA
    return f"{e['score'] * 100:.2f}%"


def attention_text(rec: dict) -> str:
    return f"ATTENTION – Multiple Sources ({rec.get('source_count', 0)})" if rec.get("attention") else "—"


def links_of(rec: dict, kinds: set[str], include_syndicated: bool = False) -> list[str]:
    """Article / discussion links (KEV catalogue entries and vendor advisories are listed separately)."""
    return [m["url"] for m in rec.get("mentions") or []
            if m.get("kind") in kinds and m.get("url") and m.get("type") == "mention"
            and (include_syndicated or not m.get("syndicated_of"))]


def nvd_url(cid: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cid}"


def md_escape(s: Any) -> str:
    return str(s if s is not None else NA).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def row(rec: dict, desc_len: int = 220) -> dict[str, str]:
    cvss = rec.get("cvss") or {}
    return {
        "CVE ID": rec["id"],
        "Published Date": (rec.get("published") or NA)[:10],
        "Severity": severity_of(rec) or NA,
        "CVSS": f"{cvss['score']} (v{cvss.get('version') or '?'})" if cvss.get("score") is not None else NA,
        "Vendor/Product": vendor_product(rec),
        "Description": truncate(rec.get("description"), desc_len) or NA,
        "Affected Versions": affected_versions(rec),
        "CWE": cwe_text(rec),
        "EPSS": epss_text(rec),
        "Exploit Status": exploit_status(rec),
        "Source Count": str(rec.get("source_count", 0)),
        "Attention": attention_text(rec),
    }


def markdown_table(records: list[dict], desc_len: int = 220, link_extras: bool = True) -> str:
    if not records:
        return "_None._\n"
    out = ["| " + " | ".join(COLUMNS) + " |", "|" + "---|" * len(COLUMNS)]
    for rec in records:
        r = row(rec, desc_len)
        r["CVE ID"] = f"[{rec['id']}]({nvd_url(rec['id'])})"
        if link_extras:
            extras = []
            for i, x in enumerate((rec.get("exploits") or [])[:3], 1):
                extras.append(f"[exploit{i}]({x['url']})")
            for i, a in enumerate((rec.get("advisories") or [])[:2], 1):
                extras.append(f"[advisory{i}]({a['url']})")
            news = links_of(rec, {"news", "community", "research", "government"})[:3]
            for i, u in enumerate(news, 1):
                extras.append(f"[news{i}]({u})")
            if extras:
                r["Exploit Status"] = md_escape(r["Exploit Status"]) + "<br>" + " ".join(extras)
                cells = [r[c] if c in ("CVE ID", "Exploit Status") else md_escape(r[c]) for c in COLUMNS]
                out.append("| " + " | ".join(cells) + " |")
                continue
        cells = [r[c] if c == "CVE ID" else md_escape(r[c]) for c in COLUMNS]
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out) + "\n"


def csv_rows(records: list[dict], cwe_names: dict[str, str]) -> list[dict[str, str]]:
    rows = []
    for rec in records:
        r = row(rec, desc_len=100000)
        cvss = rec.get("cvss") or {}
        kev = rec.get("kev") or {}
        ex = rec.get("exploitation") or {}
        r.update({
            "CVSS Version": cvss.get("version") or NA,
            "CVSS Vector": cvss.get("vector") or NA,
            "CWE Name": cwe_text(rec, cwe_names, with_names=True),
            "EPSS Percentile": epss_text(rec, pct=True),
            "CISA KEV": "Yes" if kev else "No",
            "KEV Date Added": kev.get("date_added") or (NA if kev else ""),
            "KEV Due Date": kev.get("due_date") or (NA if kev else ""),
            "Ransomware Use": kev.get("ransomware_use") or (NA if kev else ""),
            "Active Exploitation": {"confirmed": "Confirmed", "reported": "Reported (unconfirmed)"}.get(ex.get("status"), "No evidence in monitored sources"),
            "Zero-Day Indicator": "Yes" if (rec.get("zero_day") or {}).get("flag") else "No",
            "NVD Status": rec.get("nvd_status") or NA,
            "Last Modified": rec.get("last_modified") or NA,
            "Sources": "; ".join(s.get("name") or s["org"] for s in rec.get("sources") or []) or NA,
            "Exploit Links": " ".join(x["url"] for x in rec.get("exploits") or []) or NA,
            "Advisory Links": " ".join(a["url"] for a in rec.get("advisories") or []) or NA,
            "News & Discussion Links": " ".join(links_of(rec, {"news", "community", "research", "government"}, include_syndicated=True)) or NA,
            "Aliases": ", ".join(rec.get("aliases") or []) or NA,
            "NVD URL": nvd_url(rec["id"]),
        })
        rows.append(r)
    return rows


def to_csv(records: list[dict], cwe_names: dict[str, str]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for r in csv_rows(records, cwe_names):
        w.writerow(r)
    return buf.getvalue()


def severity_counts(records: Iterable[dict]) -> dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "NONE": 0, NA: 0}
    for r in records:
        counts[severity_of(r) or NA] = counts.get(severity_of(r) or NA, 0) + 1
    return counts


def stats_table(counts: dict[str, int]) -> str:
    total = sum(counts.values())
    lines = ["| Severity | Count |", "|---|---|"]
    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", NA):
        if counts.get(k) or k in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            lines.append(f"| {k.title() if k != NA else NA} | {counts.get(k, 0)} |")
    lines.append(f"| **Total** | **{total}** |")
    return "\n".join(lines) + "\n"


def unverified_table(items: list[dict]) -> str:
    items = [i for i in items if i.get("status") != "expired"]
    if not items:
        return "_No unverified disclosures in this period._\n"
    items.sort(key=lambda i: (-i.get("source_count", 0), i.get("first_seen") or ""))
    out = ["| Identifier | Type | Title | Sources | Exploitation reported | Zero-day reported | First seen | Links |",
           "|---|---|---|---|---|---|---|---|"]
    kind_label = {"pending_cve": "CVE not yet in NVD", "advisory": "Advisory without CVE", "news": "News report (no identifier)"}
    for i in items:
        links = " ".join(f"[{n}]({m['url']})" for n, m in enumerate(i.get("mentions", [])[:4], 1) if m.get("url"))
        out.append("| " + " | ".join([
            md_escape(i["key"]), kind_label.get(i.get("kind"), i.get("kind")), md_escape(truncate(i.get("title"), 120) or NA),
            f"{i.get('source_count', 0)}" + (" ⚠️ ATTENTION" if i.get("attention") else ""),
            "Yes" if i.get("exploited_reported") else "No", "Yes" if i.get("zero_day_reported") else "No",
            (i.get("first_seen") or "")[:10], links or NA]) + " |")
    return "\n".join(out) + "\n"


def assert_unique(records: list[dict]) -> None:
    ids = [r["id"] for r in records]
    if len(ids) != len(set(ids)):
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        raise ValueError(f"Duplicate CVE rows in report: {dupes[:10]}")
