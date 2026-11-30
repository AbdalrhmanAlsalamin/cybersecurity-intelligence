"""Daily report, monthly archive and continuously updated dashboard."""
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


# ------------------------------------------------------------------ daily
def build_daily(settings, db, corr, local_day: date, window: tuple[datetime, datetime], errors: list[str]) -> dict[str, Any]:
    new = sort_records([db.get(c) for c in corr.new_ids if db.get(c) and not db.get(c).get("rejected")])
    assert_unique(new)
    updated_ids = [c for c in corr.changes if c not in corr.new_ids and db.get(c)]
    important = {c: [x for x in corr.changes[c] if x["important"]] for c in updated_ids}
    important = {c: v for c, v in important.items() if v}
    upd_records = sort_records([db.get(c) for c in important])
    crit_high = [r for r in new if severity_of(r) in ("CRITICAL", "HIGH")]
    unverified_new = [db.unverified[k] for k in corr.new_unverified if k in db.unverified]
    limit = int(settings.get("reports.daily_table_limit", 300))
    desc = int(settings.get("reports.description_max_chars", 220))
    w0, w1 = window
    md = [
        f"# Daily Vulnerability Intelligence — {local_day.isoformat()}\n",
        f"Collection window (UTC): `{iso(w0)}` → `{iso(w1)}` · Generated {iso(utcnow())}\n",
        "## Executive summary\n",
        executive_summary(new, unverified_new, "this run's new CVEs"),
        f"- **{len(important)}** existing CVEs received important updates.\n",
        "## Alerts: active exploitation, zero-days, KEV\n",
        kev_section(new + upd_records),
        "## ATTENTION – Multiple Sources\n",
        attention_section(new + upd_records),
        "## Highlights\n",
        highlight_list(notable(new + upd_records, 20)),
        f"## New CVEs ({len(new)})\n",
        markdown_table(new[:limit], desc),
        (f"\n_{len(new) - limit} more rows are in the CSV file._\n" if len(new) > limit else ""),
        f"## Important updates to existing CVEs ({len(important)})\n",
    ]
    if important:
        md.append("| CVE ID | Severity | Changes |\n|---|---|---|\n")
        for r in upd_records:
            md.append(f"| [{r['id']}]({nvd_url(r['id'])}) | {severity_of(r) or NA} | {md_escape('; '.join(x['text'] for x in important[r['id']]))} |\n")
    else:
        md.append("_None._\n")
    md += ["\n## Unverified disclosures (new today)\n", unverified_table(unverified_new)]
    if errors:
        md += ["\n## Source issues during this run\n", "\n".join(f"- {md_escape(e)}" for e in errors) + "\n"]
    md += ["\n---\n", LEGEND]
    base = settings.reports_dir / "daily" / f"{local_day:%Y}" / f"{local_day:%m}"
    md_path = base / f"{local_day:%Y-%m-%d}.md"
    csv_path = base / f"{local_day:%Y-%m-%d}-new-cves.csv"
    from src.collectors.cwe import load_cwe_names
    _write(md_path, "".join(md))
    _write(csv_path, to_csv(new, load_cwe_names(settings)))
    return {
        "md": str(md_path.relative_to(settings.root)), "csv": str(csv_path.relative_to(settings.root)),
        "new": [r["id"] for r in new], "crit_high": [r["id"] for r in crit_high],
        "important_updates": {c: [x["text"] for x in v] for c, v in important.items()},
        "unverified_new": [u["key"] for u in unverified_new],
    }


# ----------------------------------------------------------------- monthly
def monthly_paths(settings, year: int, month: int) -> dict[str, Path]:
    base = settings.reports_dir / f"{year}" / month_folder(year, month)
    stem = f"CVE-Report-{year}-{month:02d}"
    return {"dir": base, "md": base / f"{stem}.md", "csv": base / f"{stem}.csv", "meta": base / f"{stem}.meta.json"}


def build_monthly(settings, db, year: int, month: int, final: bool, force: bool = False) -> dict[str, Any]:
    """Write the month archive. Final reports are never overwritten unless force=True,
    and even then the previous version is preserved under history/."""
    paths = monthly_paths(settings, year, month)
    if paths["meta"].exists():
        meta = json.loads(paths["meta"].read_text(encoding="utf-8"))
        if meta.get("status") == "final" and not force:
            raise ReportExistsError(f"Final report for {year}-{month:02d} already exists; use --force to regenerate")
        hist = paths["dir"] / "history"
        stamp = (meta.get("generated_at") or iso(utcnow())).replace(":", "").replace("-", "")
        for key in ("md", "csv", "meta"):
            if paths[key].exists():
                hist.mkdir(parents=True, exist_ok=True)
                dest = hist / f"{paths[key].stem}.{meta.get('status', 'interim')}-{stamp}{paths[key].suffix}"
                if not dest.exists():
                    shutil.copy2(paths[key], dest)
    start, end = month_bounds(year, month)
    recs = [r for r in db.active() if (p := parse_dt(r.get("published"))) and start <= p <= end]
    recs = sort_records(recs)
    assert_unique(recs)
    unv = [u for u in db.unverified.values() if (f := parse_dt(u.get("first_seen"))) and start <= f <= end + timedelta(days=1)]
    c = severity_counts(recs)
    status = "FINAL" if final else "INTERIM (month in progress; regenerated daily until finalised on the 1st)"
    from src.collectors.cwe import load_cwe_names
    cwe_names = load_cwe_names(settings)
    md = [
        f"# CVE Report — {datetime(year, month, 1):%B %Y}\n",
        f"Status: **{status}** · Generated {iso(utcnow())} · CVEs published {start:%Y-%m-%d} to {end:%Y-%m-%d} (UTC)\n",
        "## Executive summary\n", executive_summary(recs, unv, f"{datetime(year, month, 1):%B %Y}"),
        "## Severity statistics\n", stats_table(c),
        "## Most important vulnerabilities\n", highlight_list(notable(recs, 25)),
        "## Active exploitation & CISA KEV\n", kev_section(recs),
        "## ATTENTION – Multiple Sources\n", attention_section(recs),
        f"## All CVEs ({len(recs)}) — sorted by severity, then publication date\n",
        markdown_table(recs, int(settings.get("reports.description_max_chars", 220))),
        "\n## Unverified disclosures\n",
        "Items below were reported by monitored sources but are not (yet) confirmed by NVD. They are never counted in the tables above.\n\n",
        unverified_table(unv), "\n---\n", LEGEND,
    ]
    _write(paths["md"], "".join(md))
    _write(paths["csv"], to_csv(recs, cwe_names))
    meta = {"status": "final" if final else "interim", "year": year, "month": month, "generated_at": iso(utcnow()),
            "total": len(recs), "severity_counts": c, "kev": sum(1 for r in recs if r.get("kev")),
            "attention": sum(1 for r in recs if r.get("attention")),
            "unverified": len([u for u in unv if u.get("status") != "expired"])}
    _write(paths["meta"], json.dumps(meta, indent=2) + "\n")
    update_monthly_index(settings)
    return {"md": str(paths["md"].relative_to(settings.root)), "csv": str(paths["csv"].relative_to(settings.root)),
            "meta": meta, "notable": [r["id"] for r in notable(recs, 15)],
            "attention": [r["id"] for r in recs if r.get("attention")]}


def update_monthly_index(settings) -> None:
    rows = []
    for meta_path in sorted(settings.reports_dir.glob("[0-9][0-9][0-9][0-9]/*/CVE-Report-*.meta.json"), reverse=True):
        m = json.loads(meta_path.read_text(encoding="utf-8"))
        rel = meta_path.parent.relative_to(settings.reports_dir)
        stem = meta_path.name.replace(".meta.json", "")
        sc = m.get("severity_counts", {})
        rows.append(f"| {m['year']}-{m['month']:02d} | {m['status']} | {m['total']} | {sc.get('CRITICAL', 0)} | {sc.get('HIGH', 0)} | "
                    f"{sc.get('MEDIUM', 0)} | {sc.get('LOW', 0)} | {m.get('kev', 0)} | {m.get('attention', 0)} | "
                    f"[Markdown](../{rel}/{stem}.md) · [CSV](../{rel}/{stem}.csv) |")
    text = ("# Monthly archives\n\n| Month | Status | CVEs | Critical | High | Medium | Low | KEV | Attention | Files |\n"
            "|---|---|---|---|---|---|---|---|---|---|\n" + "\n".join(rows) + "\n")
    _write(settings.reports_dir / "monthly" / "README.md", text)


# --------------------------------------------------------------- dashboard
def build_dashboard(settings, db) -> str:
    days = int(settings.get("reports.dashboard_days", 30))
    cutoff = utcnow() - timedelta(days=days)
    recent = [r for r in db.active() if (p := parse_dt(r.get("published"))) and p >= cutoff]
    recent_ids = {r["id"] for r in recent}
    hot = [r for r in db.active() if (r.get("kev") or r.get("attention")) and r["id"] not in recent_ids
           and (parse_dt(r.get("last_updated")) or cutoff) >= cutoff]
    recs = sort_records(recent)
    assert_unique(recs + hot)
    unv = [u for u in db.unverified.values() if u.get("status") != "expired"]
    from src.collectors.cwe import load_cwe_names
    _write(settings.reports_dir / "dashboard.csv", to_csv(recs, load_cwe_names(settings)))
    max_rows = int(settings.get("reports.dashboard_max_rows", 1500))
    table_recs, note = recs, ""
    if len(recs) > max_rows:
        table_recs = [r for r in recs if severity_of(r) in ("CRITICAL", "HIGH") or r.get("kev") or r.get("attention")
                      or (r.get("exploitation") or {}).get("status")]
        note = (f"\n_Showing {len(table_recs)} Critical/High/KEV/exploited/attention CVEs of {len(recs)}. "
                f"The complete table is in [dashboard.csv](dashboard.csv)._\n")
    md = [
        "# CVE Intelligence Dashboard\n",
        f"Updated {iso(utcnow())} · CVEs published in the last {days} days · Database total: {sum(1 for _ in db.active())} CVEs\n",
        "## Executive summary\n", executive_summary(recs, unv, f"the last {days} days"),
        "## Severity statistics\n", stats_table(severity_counts(recs)),
        "## Active exploitation & CISA KEV\n", kev_section(recs),
        "## ATTENTION – Multiple Sources\n", attention_section(recs),
        "## Older CVEs with new KEV / multi-source activity\n", markdown_table(sort_records(hot)) if hot else "_None._\n",
        f"## CVE table (last {days} days)\n", note, markdown_table(table_recs, int(settings.get("reports.description_max_chars", 220))),
        "\n## Unverified disclosures\n", unverified_table(unv), "\n---\n", LEGEND,
        "\nMonthly archives: [reports/monthly](monthly/README.md)\n",
    ]
    path = settings.reports_dir / "dashboard.md"
    _write(path, "".join(md))
    return str(path.relative_to(settings.root))
