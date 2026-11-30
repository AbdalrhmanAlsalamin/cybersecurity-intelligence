"""Build daily / monthly / failure email bodies (plain text + HTML)."""
from __future__ import annotations

import html
from typing import Any

from src.common.text import truncate
from src.reporting.tables import NA, attention_text, exploit_status, severity_of, vendor_product

SEV_COLOR = {"CRITICAL": "#7b0000", "HIGH": "#c0392b", "MEDIUM": "#d68910", "LOW": "#2e86c1"}


def brief(rec: dict) -> dict[str, Any]:
    cv = rec.get("cvss") or {}
    return {
        "id": rec["id"], "severity": severity_of(rec) or NA,
        "cvss": cv.get("score") if cv.get("score") is not None else NA,
        "product": vendor_product(rec, 2), "description": truncate(rec.get("description"), 200) or NA,
        "exploit": exploit_status(rec), "kev": bool(rec.get("kev")),
        "zero_day": bool((rec.get("zero_day") or {}).get("flag")),
        "epss": f"{rec['epss']['score'] * 100:.2f}%" if (rec.get("epss") or {}).get("score") is not None else NA,
        "source_count": rec.get("source_count", 0), "attention": attention_text(rec) if rec.get("attention") else "",
        "sources": [{"name": s.get("name") or s["org"], "url": (s.get("urls") or [None])[0]} for s in rec.get("sources") or []],
    }


def _link(base: str | None, sha: str | None, path: str | None) -> str | None:
    if not base or not path:
        return None
    return f"{base}/blob/{sha or 'main'}/{path}"


def _rows_html(rows: list[dict]) -> str:
    if not rows:
        return "<p><i>None.</i></p>"
    out = ['<table cellpadding="6" cellspacing="0" border="1" style="border-collapse:collapse;font-size:13px">',
           "<tr style='background:#f0f0f0'><th>CVE</th><th>Severity</th><th>CVSS</th><th>Vendor/Product</th>"
           "<th>Exploit status</th><th>EPSS</th><th>Sources</th><th>Description</th></tr>"]
    for r in rows:
        color = SEV_COLOR.get(r["severity"], "#555")
        srcs = ", ".join(f'<a href="{html.escape(s["url"])}">{html.escape(s["name"])}</a>' if s.get("url") else html.escape(s["name"])
                         for s in r.get("sources", []))
        att = f'<br><b style="color:#c0392b">{html.escape(r["attention"])}</b>' if r.get("attention") else ""
        out.append(
            f'<tr><td><a href="https://nvd.nist.gov/vuln/detail/{r["id"]}">{r["id"]}</a></td>'
            f'<td style="color:{color};font-weight:bold">{r["severity"]}</td><td>{r["cvss"]}</td>'
            f'<td>{html.escape(str(r["product"]))}</td><td>{html.escape(r["exploit"])}</td><td>{r["epss"]}</td>'
            f'<td>{r["source_count"]}: {srcs}{att}</td><td>{html.escape(r["description"])}</td></tr>')
    out.append("</table>")
    return "".join(out)


def _rows_text(rows: list[dict]) -> str:
    if not rows:
        return "  None.\n"
    return "".join(f"  - {r['id']} [{r['severity']} {r['cvss']}] {r['product']} | {r['exploit']} | EPSS {r['epss']} | "
                   f"sources {r['source_count']}{' | ' + r['attention'] if r['attention'] else ''}\n    {r['description']}\n" for r in rows)


def _wrap(title: str, body: str) -> str:
    return (f"<html><body style='font-family:Segoe UI,Arial,sans-serif;color:#222'>"
            f"<h2 style='margin-bottom:4px'>{html.escape(title)}</h2>{body}"
            f"<hr><p style='font-size:11px;color:#777'>Automated message from the cybersecurity-intelligence workflow. "
            f"Values shown as “Not available” are missing from the sources; nothing is estimated.</p></body></html>")


def compose_daily(s: dict, repo: str | None, sha: str | None, prefix: str, max_rows: int) -> tuple[str, str, str]:
    d = s["daily"]
    rows = d.get("rows", {})
    get = lambda ids: [rows[i] for i in ids if i in rows][:max_rows]  # noqa: E731
    alerts = get(d.get("alert_ids", []))
    att = get(d.get("attention_ids", []))
    ch = get(d.get("crit_high", []))
    upd = d.get("important_updates", {})
    links = {
        "Daily report": _link(repo, sha, d.get("md")), "New CVEs (CSV)": _link(repo, sha, d.get("csv")),
        "Dashboard": _link(repo, sha, s.get("dashboard")), "Master database": _link(repo, sha, "data/master-cves.json"),
    }
    if s.get("monthly"):
        links["Monthly report (Markdown)"] = _link(repo, sha, s["monthly"].get("md"))
        links["Monthly report (CSV)"] = _link(repo, sha, s["monthly"].get("csv"))
    n_new = len(d.get("new", []))
    subject = (f"{prefix} {s['local_date']}: {n_new} new CVEs, {len(d.get('crit_high', []))} Critical/High, "
               f"{len(d.get('alert_ids', []))} exploitation alerts, {len(d.get('attention_ids', []))} multi-source")
    text = [f"Daily vulnerability intelligence — {s['local_date']} (window {s['window'][0]} → {s['window'][1]} UTC)\n",
            f"New CVEs: {n_new}\nCritical/High: {len(d.get('crit_high', []))}\nImportant updates to existing CVEs: {len(upd)}\n"
            f"New unverified disclosures: {len(d.get('unverified_new', []))}\n",
            "\nACTIVE EXPLOITATION / ZERO-DAY / KEV ALERTS\n", _rows_text(alerts),
            "\nATTENTION – MULTIPLE SOURCES\n", _rows_text(att),
            "\nNEW CRITICAL & HIGH CVEs\n", _rows_text(ch),
            "\nIMPORTANT UPDATES\n", "".join(f"  - {k}: {'; '.join(v)}\n" for k, v in list(upd.items())[:max_rows]) or "  None.\n",
            "\nLINKS\n", "".join(f"  {k}: {v}\n" for k, v in links.items() if v),
            f"  Repository: {repo}\n" if repo else ""]
    if s.get("errors"):
        text.append("\nSOURCE ISSUES (run continued without them)\n" + "".join(f"  - {e}\n" for e in s["errors"]))
    body = [f"<p>Window {s['window'][0]} → {s['window'][1]} UTC · <b>{n_new}</b> new CVEs · <b>{len(d.get('crit_high', []))}</b> Critical/High · "
            f"<b>{len(upd)}</b> important updates · <b>{len(d.get('unverified_new', []))}</b> new unverified disclosures</p>",
            "<h3>🚨 Active exploitation, zero-day & CISA KEV alerts</h3>", _rows_html(alerts),
            "<h3>⚠️ ATTENTION – Multiple Sources</h3>", _rows_html(att),
            "<h3>New Critical & High CVEs</h3>", _rows_html(ch),
            "<h3>Important updates to existing CVEs</h3>",
            ("<ul>" + "".join(f"<li><a href='https://nvd.nist.gov/vuln/detail/{k}'>{k}</a>: {html.escape('; '.join(v))}</li>"
                              for k, v in list(upd.items())[:max_rows]) + "</ul>") if upd else "<p><i>None.</i></p>",
            "<h3>Links</h3><ul>" + "".join(f"<li><a href='{v}'>{k}</a></li>" for k, v in links.items() if v)
            + (f"<li><a href='{repo}'>GitHub repository</a></li>" if repo else "") + "</ul>"]
    if s.get("errors"):
        body.append("<h4>Source issues (run continued without them)</h4><ul>" + "".join(f"<li>{html.escape(e)}</li>" for e in s["errors"]) + "</ul>")
    return subject, "".join(text), _wrap(f"Daily Vulnerability Intelligence — {s['local_date']}", "".join(body))


def compose_monthly(s: dict, repo: str | None, sha: str | None, prefix: str, max_rows: int) -> tuple[str, str, str]:
    m = s["monthly"]
    meta = m["meta"]
    sc = meta["severity_counts"]
    rows = m.get("rows", {})
    imp = [rows[i] for i in m.get("notable", []) if i in rows][:max_rows]
    att = [rows[i] for i in m.get("attention", []) if i in rows][:max_rows]
    label = f"{meta['year']}-{meta['month']:02d}"
    subject = f"{prefix} Monthly archive {label} ({meta['status']}): {meta['total']} CVEs, {sc.get('CRITICAL', 0)} Critical, {sc.get('HIGH', 0)} High"
    md_link, csv_link = _link(repo, sha, m.get("md")), _link(repo, sha, m.get("csv"))
    text = (f"Monthly CVE archive {label} — status {meta['status']}\n\nTotal CVEs: {meta['total']}\n"
            f"Critical: {sc.get('CRITICAL', 0)}  High: {sc.get('HIGH', 0)}  Medium: {sc.get('MEDIUM', 0)}  Low: {sc.get('LOW', 0)}  "
            f"Not scored: {sc.get(NA, 0)}\nCISA KEV: {meta.get('kev', 0)}  Multiple-source alerts: {meta.get('attention', 0)}\n"
            f"\nIMPORTANT VULNERABILITIES\n{_rows_text(imp)}\nMULTIPLE-SOURCE ALERTS\n{_rows_text(att)}\n"
            f"Markdown: {md_link}\nCSV: {csv_link}\nRepository: {repo}\n")
    body = (f"<p>Status: <b>{meta['status']}</b> · Total CVEs: <b>{meta['total']}</b></p>"
            f"<table cellpadding='6' border='1' style='border-collapse:collapse'><tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Not scored</th><th>CISA KEV</th><th>Multi-source</th></tr>"
            f"<tr><td>{sc.get('CRITICAL', 0)}</td><td>{sc.get('HIGH', 0)}</td><td>{sc.get('MEDIUM', 0)}</td><td>{sc.get('LOW', 0)}</td><td>{sc.get(NA, 0)}</td>"
            f"<td>{meta.get('kev', 0)}</td><td>{meta.get('attention', 0)}</td></tr></table>"
            f"<h3>Important vulnerabilities</h3>{_rows_html(imp)}<h3>⚠️ Multiple-source alerts</h3>{_rows_html(att)}"
            f"<h3>Archives</h3><ul><li><a href='{md_link}'>Markdown report</a></li><li><a href='{csv_link}'>CSV report</a></li>"
            f"<li><a href='{repo}'>GitHub repository</a></li></ul>")
    return subject, text, _wrap(f"Monthly CVE Archive — {label}", body)


def compose_failure(stage: str, run_url: str | None, details: str | None, prefix: str) -> tuple[str, str, str]:
    subject = f"{prefix} FAILED at stage: {stage}"
    text = (f"The vulnerability intelligence workflow failed.\n\nFailed stage: {stage}\n"
            f"Details: {details or 'see workflow log'}\nWorkflow run: {run_url or 'Not available'}\n\n"
            "No success notification was sent for this run. Data committed by earlier runs is unchanged.\n")
    body = (f"<p><b>Failed stage:</b> {html.escape(stage)}</p><p><b>Details:</b> {html.escape(details or 'see workflow log')}</p>"
            + (f"<p><a href='{run_url}'>Open the workflow run</a></p>" if run_url else "")
            + "<p>No success notification was sent for this run. Data committed by earlier runs is unchanged.</p>")
    return subject, text, _wrap("Workflow failure", body)
