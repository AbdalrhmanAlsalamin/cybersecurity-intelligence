"""All report pages.

Layout (everything browsable directly on GitHub, every page < 400 KB):

    reports/README.md                       start page: one drop-down per month listing its days
    reports/YYYY/MM-Month/README.md         monthly report, built from that month's daily CVE data
    reports/YYYY/MM-Month/YYYY-MM-DD.md     all CVEs published that day, one drop-down per severity
    reports/YYYY/MM-Month/CVE-Report-YYYY-MM.csv   complete month as a download
    reports/updates/YYYY-MM-DD.md           what changed in each daily run
"""
from __future__ import annotations

import json
import logging
import re
import shutil
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

from src.common.text import truncate
from src.common.timeutil import iso, month_bounds, month_folder, parse_dt, utcnow
from src.reporting.tables import (NA, assert_unique, attention_text, exploit_status, markdown_table, md_escape,
                                  nvd_url, severity_counts, severity_of, sort_records, stats_table, to_csv,
                                  unverified_table)

log = logging.getLogger("cvi.reports")


class ReportExistsError(RuntimeError):
    pass


def _tidy_md(text: str) -> str:
    """Guarantee blank lines around headings and between blocks so GitHub renders correctly."""
    out: list[str] = []
    for line in text.split("\n"):
        is_heading = line.startswith("#")
        is_table = line.startswith("|")
        prev = out[-1] if out else ""
        if out and prev != "" and (is_heading or prev.startswith("#") or (is_table and not prev.startswith("|"))
                                   or (not is_table and prev.startswith("|") and line != "")):
            out.append("")
        out.append(line)
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip() + "\n"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_tidy_md(text) if path.suffix == ".md" else text, encoding="utf-8")


def notable(records: list[dict], limit: int = 15) -> list[dict]:
    """Critical/High, KEV, exploited, zero-day and attention CVEs, most significant first."""
    def score(r):
        return (
            0 if r.get("kev") else 1,
            0 if (r.get("exploitation") or {}).get("status") == "confirmed" else 1,
            0 if (r.get("zero_day") or {}).get("flag") else 1,
            0 if r.get("attention") else 1,
            {"CRITICAL": 0, "HIGH": 1}.get(severity_of(r) or "", 2),
            -((r.get("epss") or {}).get("score") or 0),
            r["id"],
        )
    sel = [r for r in records if r.get("kev") or r.get("attention") or (r.get("zero_day") or {}).get("flag")
           or (r.get("exploitation") or {}).get("status") or severity_of(r) in ("CRITICAL",)]
    return sorted(sel, key=score)[:limit]


def executive_summary(records: list[dict], unverified: list[dict], period: str) -> str:
    c = severity_counts(records)
    kev = [r for r in records if r.get("kev")]
    exploited = [r for r in records if (r.get("exploitation") or {}).get("status")]
    zd = [r for r in records if (r.get("zero_day") or {}).get("flag")]
    att = [r for r in records if r.get("attention")]
    pub = [r for r in records if any("template" not in (x.get("type") or "") for x in r.get("exploits") or [])]
    lines = [
        f"- **{len(records)}** unique CVEs in {period} (each CVE listed once).",
        f"- **{c['CRITICAL']}** Critical, **{c['HIGH']}** High, **{c['MEDIUM']}** Medium, **{c['LOW']}** Low"
        + (f", **{c[NA]}** not yet scored" if c.get(NA) else "") + ".",
        f"- **{len(kev)}** in CISA KEV; **{len(exploited)}** with exploitation evidence; **{len(zd)}** with zero-day indicators.",
        f"- **{len(pub)}** with a public exploit or PoC in monitored exploit databases.",
        f"- **{len(att)}** flagged **ATTENTION – Multiple Sources**.",
        f"- **{len([u for u in unverified if u.get('status') != 'expired'])}** unverified disclosures awaiting confirmation.",
    ]
    return "\n".join(lines) + "\n"


def highlight_list(records: list[dict]) -> str:
    if not records:
        return "_None._\n"
    out = []
    for r in records:
        tags = []
        if r.get("kev"):
            tags.append("CISA KEV")
        if (r.get("exploitation") or {}).get("status") == "confirmed" and not r.get("kev"):
            tags.append("Exploited (vendor)")
        if (r.get("exploitation") or {}).get("status") == "reported":
            tags.append("Exploitation reported")
        if (r.get("zero_day") or {}).get("flag"):
            tags.append("Zero-day indicator")
        if r.get("attention"):
            tags.append(attention_text(r))
        cv = r.get("cvss") or {}
        sev = f"{severity_of(r) or NA} {cv.get('score') if cv.get('score') is not None else ''}".strip()
        srcs = ", ".join(f"[{s.get('name') or s['org']}]({s['urls'][0]})" if s.get("urls") else (s.get("name") or s["org"])
                         for s in r.get("sources") or [])
        out.append(f"- **[{r['id']}]({nvd_url(r['id'])})** — {sev} — {' · '.join(tags) or exploit_status(r)}  \n"
                   f"  {md_escape(truncate(r.get('description'), 260))}  \n  Sources ({r.get('source_count', 0)}): {srcs or NA}")
    return "\n".join(out) + "\n"


def attention_section(records: list[dict]) -> str:
    att = [r for r in records if r.get("attention")]
    if not att:
        return "_No CVE reached the multiple-source threshold._\n"
    out = ["| CVE ID | Severity | Source Count | Independent sources |", "|---|---|---|---|"]
    for r in sort_records(att):
        srcs = "<br>".join(f"[{md_escape(s.get('name') or s['org'])}]({s['urls'][0]})" if s.get("urls") else md_escape(s.get("name") or s["org"])
                           for s in r.get("sources") or [])
        out.append(f"| [{r['id']}]({nvd_url(r['id'])}) | {severity_of(r) or NA} | {r.get('source_count')} | {srcs} |")
    return "\n".join(out) + "\n"


def kev_section(records: list[dict]) -> str:
    rows = [r for r in records if r.get("kev") or (r.get("exploitation") or {}).get("status")]
    if not rows:
        return "_No active exploitation evidence for these CVEs._\n"
    out = ["| CVE ID | Severity | Status | CISA KEV added | KEV due | Ransomware | Evidence |", "|---|---|---|---|---|---|---|"]
    for r in sort_records(rows):
        k = r.get("kev") or {}
        ev = " ".join(f"[{md_escape(e['source'])}]({e['url']})" for e in (r.get("exploitation") or {}).get("evidence", [])[:3] if e.get("url"))
        out.append(f"| [{r['id']}]({nvd_url(r['id'])}) | {severity_of(r) or NA} | {exploit_status(r)} | {k.get('date_added') or ('—' if not k else NA)} | "
                   f"{k.get('due_date') or ('—' if not k else NA)} | {k.get('ransomware_use') or ('—' if not k else NA)} | {ev or NA} |")
    return "\n".join(out) + "\n"


LEGEND = (
    "**Legend.** *Not available* = the monitored sources do not provide this value (nothing is estimated). "
    "*Source Count* = number of independent organisations reporting the CVE (syndicated/mirrored copies are not counted). "
    "*ATTENTION – Multiple Sources* = Source Count ≥ threshold in `config/settings.yaml`. "
    "EPSS = probability of exploitation in the next 30 days (FIRST). Severity/CVSS from NVD; when NVD has not scored a CVE yet, "
    "a reviewed GitHub advisory score is shown and labelled in the CSV.\n"
)



# GitHub only displays Markdown/CSV files as formatted pages when they are small
# (about 512 KB). Every page is kept under PAGE_LIMIT; a very busy day is split into parts.
PAGE_LIMIT = 400_000
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", NA]
SEVERITY_LABEL = {"CRITICAL": "🔴 Critical", "HIGH": "🟠 High", "MEDIUM": "🟡 Medium", "LOW": "🟢 Low", "NONE": "⚪ None", NA: "⚫ Not scored yet"}


def tracking_start(settings) -> str:
    return str(settings.get("tracking_start", "2026-11-01"))[:10]


def visible_records(settings, db) -> list[dict]:
    """Only CVEs published on/after tracking_start are ever displayed."""
    start = tracking_start(settings)
    return [r for r in db.active() if (r.get("published") or "")[:10] >= start]


def month_dir(settings, year: int, month: int) -> Path:
    return settings.reports_dir / f"{year}" / month_folder(year, month)


def day_file(settings, day: str, part: int = 1) -> Path:
    y, m = int(day[:4]), int(day[5:7])
    return month_dir(settings, y, m) / (day + (f"-part{part}" if part > 1 else "") + ".md")


def _by_day(records: list[dict]) -> dict[str, list[dict]]:
    days: dict[str, list[dict]] = {}
    for r in records:
        days.setdefault(r["published"][:10], []).append(r)
    return days


def _counts_cells(recs: list[dict]) -> str:
    c = severity_counts(recs)
    return (f"{len(recs)} | {c['CRITICAL']} | {c['HIGH']} | {c['MEDIUM']} | {c['LOW']} | {c.get(NA, 0)} | "
            f"{sum(1 for r in recs if r.get('kev'))} | {sum(1 for r in recs if r.get('attention'))}")


DAY_TABLE_HEAD = "| Day | CVEs | Critical | High | Medium | Low | Not scored | CISA KEV | Attention |\n|---|---|---|---|---|---|---|---|---|\n"


def _parts_of(settings, day: str) -> int:
    n = 1
    while day_file(settings, day, n + 1).exists():
        n += 1
    return n


def day_rows(settings, by_day: dict[str, list[dict]], link_prefix: str) -> str:
    rows = []
    for day in sorted(by_day, reverse=True):
        parts = _parts_of(settings, day)
        extra = "".join(f" [p{j}]({link_prefix}{day}-part{j}.md)" for j in range(2, parts + 1))
        rows.append(f"| [{day}]({link_prefix}{day}.md){extra} | {_counts_cells(by_day[day])} |")
    return DAY_TABLE_HEAD + "\n".join(rows) + "\n"


# ------------------------------------------------------------- day pages
def _severity_dropdowns(recs: list[dict], desc: int) -> str:
    groups: dict[str, list[dict]] = {}
    for r in recs:
        groups.setdefault(severity_of(r) or NA, []).append(r)
    out = []
    for sev in SEVERITY_ORDER:
        if sev not in groups:
            continue
        opened = " open" if sev in ("CRITICAL",) else ""
        out.append(f"<details{opened}>\n<summary><b>{SEVERITY_LABEL[sev]} ({len(groups[sev])})</b></summary>\n\n"
                   + markdown_table(sort_records(groups[sev]), desc) + "\n</details>\n")
    return "\n".join(out)


def build_day_pages(settings, db, days: set[str] | None = None) -> list[str]:
    by_day = _by_day(visible_records(settings, db))
    targets = sorted(by_day) if days is None else sorted(d for d in days if d in by_day)
    desc = int(settings.get("reports.description_max_chars", 220))
    written = []
    for day in targets:
        recs = sort_records(by_day[day])
        assert_unique(recs)
        c = severity_counts(recs)
        y, m = int(day[:4]), int(day[5:7])
        head = (f"# CVEs published on {day}\n\n"
                f"[⬅ All months](../../README.md) · [{datetime(y, m, 1):%B %Y} report](README.md)\n\n"
                f"**{len(recs)} CVEs** · Critical {c['CRITICAL']} · High {c['HIGH']} · Medium {c['MEDIUM']} · Low {c['LOW']}"
                + (f" · Not scored yet {c[NA]}" if c.get(NA) else "")
                + f" · CISA KEV {sum(1 for r in recs if r.get('kev'))} · Attention {sum(1 for r in recs if r.get('attention'))}\n\n"
                "Click a severity to expand its table. Dates are UTC (NVD publication time).\n")
        parts: list[list[dict]] = [[]]
        size = 0
        for r in recs:
            row_len = len(markdown_table([r], desc).split("\n", 2)[2].encode("utf-8"))
            if parts[-1] and size + row_len > PAGE_LIMIT - 10000:
                parts.append([])
                size = 0
            parts[-1].append(r)
            size += row_len
        for i, chunk in enumerate(parts, 1):
            nav = ""
            if len(parts) > 1:
                nav = ("\nThis day has too many CVEs for one GitHub page: "
                       + " · ".join(f"**part {j}**" if j == i else f"[part {j}]({day_file(settings, day, j).name})"
                                    for j in range(1, len(parts) + 1)) + "\n")
            _write(day_file(settings, day, i), head + nav + "\n" + _severity_dropdowns(chunk, desc) + "\n---\n" + LEGEND)
            written.append(str(day_file(settings, day, i).relative_to(settings.root)))
        n = len(parts) + 1
        while day_file(settings, day, n).exists():
            day_file(settings, day, n).unlink()
            n += 1
    return written


# ------------------------------------------------------------- monthly
class _Meta:
    """Monthly report status lives in data/state.json (no extra files in reports/)."""

    @staticmethod
    def get(db, key: str) -> dict:
        return (db.state.get("monthly_reports") or {}).get(key, {})

    @staticmethod
    def set(db, key: str, value: dict) -> None:
        db.state.setdefault("monthly_reports", {})[key] = value


def monthly_paths(settings, year: int, month: int) -> dict[str, Path]:
    base = month_dir(settings, year, month)
    return {"dir": base, "md": base / "README.md", "csv": base / f"CVE-Report-{year}-{month:02d}.csv"}


def build_monthly(settings, db, year: int, month: int, final: bool, force: bool = False) -> dict[str, Any]:
    """Monthly report = summary of the month's daily CVE data. A FINAL report is never
    overwritten unless force=True (then the previous files are kept under history/)."""
    key = f"{year}-{month:02d}"
    paths = monthly_paths(settings, year, month)
    meta_prev = _Meta.get(db, key)
    if meta_prev.get("status") == "final":
        if not force:
            raise ReportExistsError(f"Final report for {key} already exists; use --force to regenerate")
        hist = paths["dir"] / "history"
        stamp = (meta_prev.get("generated_at") or iso(utcnow())).replace(":", "").replace("-", "")
        for p in (paths["md"], paths["csv"]):
            if p.exists():
                hist.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, hist / f"{p.stem}.final-{stamp}{p.suffix}")
    start, end = month_bounds(year, month)
    recs = sort_records([r for r in visible_records(settings, db) if (p := parse_dt(r.get("published"))) and start <= p <= end])
    assert_unique(recs)
    by_day = _by_day(recs)
    build_day_pages(settings, db, set(by_day))
    unv = [u for u in db.unverified.values() if (f := parse_dt(u.get("first_seen"))) and start <= f <= end + timedelta(days=1)]
    c = severity_counts(recs)
    label = f"{datetime(year, month, 1):%B %Y}"
    status = "FINAL" if final else "in progress — updated every day until the month ends"
    md = [
        f"# CVE Report — {label}\n",
        f"[⬅ All months](../../README.md) · Status: **{status}** · Updated {iso(utcnow())} · "
        f"[Download all {len(recs)} CVEs (CSV)]({paths['csv'].name})\n\n",
        "This report is built from the month's daily CVE pages below; every CVE appears once, on the day NVD published it.\n",
        "## Summary\n", executive_summary(recs, unv, label),
        "## Severity\n", stats_table(c),
        "## CVEs by day\n",
        "<details open>\n<summary><b>Open a day</b> (click to collapse)</summary>\n\n" + day_rows(settings, by_day, "") + "\n</details>\n",
        "## Most important vulnerabilities\n",
        "<details open>\n<summary><b>Top " + str(min(25, len(notable(recs, 25)))) + "</b></summary>\n\n" + highlight_list(notable(recs, 25)) + "\n</details>\n",
        "## Active exploitation & CISA KEV\n",
        "<details>\n<summary><b>" + str(sum(1 for r in recs if r.get('kev') or (r.get('exploitation') or {}).get('status'))) + " CVEs</b></summary>\n\n" + kev_section(recs) + "\n</details>\n",
        "## ATTENTION – Multiple Sources\n",
        "<details>\n<summary><b>" + str(sum(1 for r in recs if r.get('attention'))) + " CVEs</b></summary>\n\n" + attention_section(recs) + "\n</details>\n",
        "## Unverified disclosures\n",
        "<details>\n<summary><b>" + str(len([u for u in unv if u.get('status') != 'expired'])) + " items</b> reported but not (yet) confirmed by NVD — never counted above</summary>\n\n"
        + unverified_table(unv) + "\n</details>\n",
        "\n---\n", LEGEND,
    ]
    _write(paths["md"], "".join(md))
    from src.collectors.cwe import load_cwe_names
    _write(paths["csv"], to_csv(recs, load_cwe_names(settings)))
    meta = {"status": "final" if final else "interim", "year": year, "month": month, "generated_at": iso(utcnow()),
            "total": len(recs), "severity_counts": c, "kev": sum(1 for r in recs if r.get("kev")),
            "attention": sum(1 for r in recs if r.get("attention")),
            "unverified": len([u for u in unv if u.get("status") != "expired"])}
    _Meta.set(db, key, meta)
    return {"md": str(paths["md"].relative_to(settings.root)), "csv": str(paths["csv"].relative_to(settings.root)),
            "meta": meta, "notable": [r["id"] for r in notable(recs, 15)],
            "attention": [r["id"] for r in recs if r.get("attention")]}


# ------------------------------------------------------------- start page
def build_index(settings, db) -> str:
    recs = visible_records(settings, db)
    months: dict[str, list[dict]] = {}
    for r in recs:
        months.setdefault(r["published"][:7], []).append(r)
    updates = sorted((settings.reports_dir / "updates").glob("*.md"), reverse=True)[:31]
    out = ["# CVE Intelligence Reports\n",
           f"Updated {iso(utcnow())} · **{len(recs)} CVEs** published since {tracking_start(settings)} · "
           "click a month to list its days, then click a day to see its CVE table.\n"]
    for i, mk in enumerate(sorted(months, reverse=True)):
        y, m = int(mk[:4]), int(mk[5:7])
        mrecs = months[mk]
        c = severity_counts(mrecs)
        meta = _Meta.get(db, mk)
        folder = f"{y}/{month_folder(y, m)}/"
        out.append(
            f"<details{' open' if i == 0 else ''}>\n<summary><b>{datetime(y, m, 1):%B %Y}</b> — {len(mrecs)} CVEs "
            f"(Critical {c['CRITICAL']}, High {c['HIGH']}) · {meta.get('status', 'interim')}</summary>\n\n"
            f"**[Monthly report]({folder}README.md)** · [CSV download]({folder}CVE-Report-{y}-{m:02d}.csv)\n\n"
            + day_rows(settings, _by_day(mrecs), folder) + "\n</details>\n")
    if updates:
        out.append("\n<details>\n<summary><b>Daily update logs</b> (new CVEs, important changes, alerts per run)</summary>\n\n"
                   + "\n".join(f"- [{p.stem}](updates/{p.name})" for p in updates) + "\n\n</details>\n")
    path = settings.reports_dir / "README.md"
    _write(path, "\n".join(out))
    return str(path.relative_to(settings.root))


# ------------------------------------------------------------- daily update log
def build_daily(settings, db, corr, local_day: date, window: tuple[datetime, datetime], errors: list[str]) -> dict[str, Any]:
    start = tracking_start(settings)
    shown = lambda r: r and not r.get("rejected") and (r.get("published") or "")[:10] >= start  # noqa: E731
    new = sort_records([db.get(c) for c in corr.new_ids if shown(db.get(c))])
    assert_unique(new)
    important = {c: [x for x in corr.changes[c] if x["important"]] for c in corr.changes if c not in corr.new_ids and shown(db.get(c))}
    important = {c: v for c, v in important.items() if v}
    upd_records = sort_records([db.get(c) for c in important])
    crit_high = [r for r in new if severity_of(r) in ("CRITICAL", "HIGH")]
    unverified_new = [db.unverified[k] for k in corr.new_unverified if k in db.unverified]
    w0, w1 = window
    new_days = _by_day(new)
    md = [
        f"# Daily update — {local_day.isoformat()}\n",
        f"[⬅ All months](../README.md) · Collection window (UTC) `{iso(w0)}` → `{iso(w1)}`\n",
        "## Summary\n",
        executive_summary(new, unverified_new, "this run's new CVEs"),
        f"- **{len(important)}** earlier CVEs received important updates.\n",
        "## New CVEs by publication day\n",
        (DAY_TABLE_HEAD + "\n".join(
            f"| [{d}](../{day_file(settings, d).relative_to(settings.reports_dir).as_posix()}) | {_counts_cells(new_days[d])} |"
            for d in sorted(new_days, reverse=True)) + "\n") if new_days else "_None._\n",
        "## Alerts: active exploitation, zero-days, KEV\n", kev_section(new + upd_records),
        "## ATTENTION – Multiple Sources\n", attention_section(new + upd_records),
        f"## Important updates to earlier CVEs ({len(important)})\n",
    ]
    if important:
        md.append("<details open>\n<summary><b>Show changes</b></summary>\n\n| CVE ID | Severity | Changes |\n|---|---|---|\n")
        for r in upd_records:
            md.append(f"| [{r['id']}]({nvd_url(r['id'])}) | {severity_of(r) or NA} | {md_escape('; '.join(x['text'] for x in important[r['id']]))} |\n")
        md.append("\n</details>\n")
    else:
        md.append("_None._\n")
    md += ["\n## Unverified disclosures (new in this run)\n", unverified_table(unverified_new)]
    if errors:
        md += ["\n## Source issues during this run\n", "\n".join(f"- {md_escape(e)}" for e in errors) + "\n"]
    path = settings.reports_dir / "updates" / f"{local_day:%Y-%m-%d}.md"
    _write(path, "".join(md))
    return {
        "md": str(path.relative_to(settings.root)),
        "new": [r["id"] for r in new], "crit_high": [r["id"] for r in crit_high],
        "important_updates": {c: [x["text"] for x in v] for c, v in important.items()},
        "unverified_new": [u["key"] for u in unverified_new],
    }
