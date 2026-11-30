"""End-to-end tests of collection, correlation, deduplication, reporting and validation (fully offline)."""
from __future__ import annotations

import csv
import json
import shutil
from pathlib import Path

import pytest

from src.config.settings import load_settings
from src.pipeline import run
from src.processing.store import Database
from src.processing.validate import validate_all
from tests.fakes import (FakeResponse, cwe_zip, epss_gz, exploitdb_csv, kev_feed, nvd_item, nvd_route, rss)

ROOT = Path(__file__).resolve().parents[1]
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"

C1, C2, C3, C4, CNEW = "CVE-2026-41001", "CVE-2026-41002", "CVE-2026-41003", "CVE-2026-41004", "CVE-2026-49999"
LOG4J = "CVE-2021-44228"


@pytest.fixture()
def settings(tmp_path):
    shutil.copytree(ROOT / "config", tmp_path / "config")
    return load_settings(tmp_path)


def routes(nvd_items_pub, nvd_items_mod=None, lookups=None, extra_rss=None):
    def by_query(params):
        if "lastModStartDate" in params:
            return nvd_items_mod or []
        return nvd_items_pub

    bleeping = rss([
        (f"Hackers exploit Acme Widget zero-day {C1} in attacks", "https://www.bleepingcomputer.com/news/security/acme-zero-day/?utm_source=rss",
         "Mon, 10 Nov 2026 12:00:00 GMT", f"Acme patched {C1}, which is actively exploited."),
        ("Acme Widget patch notes", "https://www.bleepingcomputer.com/news/security/acme-widget-notes/",
         "Mon, 10 Nov 2026 13:00:00 GMT", f"Also mentions {CNEW} reported by researchers."),
    ] + (extra_rss or []))
    thn = rss([  # syndicated copy of the same story -> must NOT add an independent source
        (f"Hackers Exploit Acme Widget Zero-Day {C1} in Attacks", "https://feeds.feedburner.com/~r/TheHackersNews/~3/abc",
         "Mon, 10 Nov 2026 14:00:00 GMT", f"{C1} exploited."),
        ("Unnamed browser zero-day exploited in the wild", "https://thehackernews.com/2026/11/browser-0day.html",
         "Tue, 11 Nov 2026 08:00:00 GMT", "No CVE yet."),
    ])
    return {
        NVD: nvd_route(by_query, lookups or {}),
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json": kev_feed([
            (C1, "Acme", "Widget", "2026-11-10"), (LOG4J, "Apache", "Log4j2", "2026-11-12"),
            ("CVE-2019-0001", "Old", "Thing", "2020-01-01")]),
        "https://www.cisa.gov/cybersecurity-advisories/all.xml": rss([]),
        "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz": epss_gz({C1: (0.91, 0.99), C2: (0.02, 0.5), LOG4J: (0.97, 1.0)}),
        "https://cwe.mitre.org/data/csv/1000.csv.zip": cwe_zip(),
        "https://api.github.com/advisories": lambda u, p: FakeResponse([
            {"ghsa_id": "GHSA-abcd-efgh-jkmp", "cve_id": C2, "html_url": "https://github.com/advisories/GHSA-abcd-efgh-jkmp",
             "summary": "Widget-lib SSRF", "description": "SSRF", "severity": "high", "published_at": "2026-11-05T00:00:00Z",
             "updated_at": "2026-11-05T00:00:00Z", "withdrawn_at": None, "cvss": {"score": 8.1, "vector_string": "CVSS:3.1/AV:N"},
             "cwes": [{"cwe_id": "CWE-918"}], "references": [],
             "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "widget-lib"}, "vulnerable_version_range": "< 1.2.3", "first_patched_version": "1.2.3"}]},
            {"ghsa_id": "GHSA-qrst-vwxc-fghj", "cve_id": None, "html_url": "https://github.com/advisories/GHSA-qrst-vwxc-fghj",
             "summary": "Prototype pollution in tinypkg", "description": "No CVE assigned", "severity": "medium",
             "published_at": "2026-11-06T00:00:00Z", "updated_at": "2026-11-06T00:00:00Z", "withdrawn_at": None, "cvss": {},
             "cwes": [], "references": [], "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "tinypkg"}, "vulnerable_version_range": "<= 0.4"}]},
        ]),
        "https://api.msrc.microsoft.com/cvrf/v3.0/updates": {"value": [
            {"ID": "2026-Nov", "InitialReleaseDate": "2026-11-11T08:00:00Z", "CurrentReleaseDate": "2026-11-11T08:00:00Z",
             "CvrfUrl": "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov"}]},
        "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov": {"Vulnerability": [
            {"CVE": C1, "Title": {"Value": "Acme Widget on Windows RCE"}, "RevisionHistory": [{"Date": "2026-11-11T08:00:00"}],
             "Threats": [{"Type": 1, "Description": {"Value": "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected"}}]}]},
        "https://www.zerodayinitiative.com/rss/published/": rss([]),
        "https://gitlab.com/exploit-database/exploitdb": exploitdb_csv([
            ("52001", "Acme Widget 2.4.0 - RCE", "2026-11-15", C1), ("40000", "Old thing", "2016-01-01", "CVE-2015-0001")]),
        "https://raw.githubusercontent.com/rapid7/metasploit-framework": {},
        "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates": json.dumps(
            {"ID": C2, "Info": {"Name": "Widget-lib SSRF"}, "file_path": f"http/cves/2026/{C2}.yaml"}),
        "https://feeds.feedburner.com/TheHackersNews": thn,
        "https://www.bleepingcomputer.com/feed/": bleeping,
        "https://www.securityweek.com/feed/": rss([]),
        "https://www.darkreading.com/rss.xml": rss([]),
        "https://krebsonsecurity.com/feed/": rss([]),
        "https://isc.sans.edu/rssfeed_full.xml": rss([]),
        "https://hn.algolia.com/api/v1/search_by_date": lambda u, p: {"nbPages": 1, "hits": [
            {"objectID": "4242", "title": f"Acme Widget {C1} exploited", "url": "https://www.bleepingcomputer.com/news/security/acme-zero-day/",
             "created_at": "2026-11-10T15:00:00Z", "points": 300, "num_comments": 120}] if p.get("query") == "CVE" else []},
    }


def base_pub():
    return [
        nvd_item(C1, "2026-11-09T10:00:00.000", 9.8, "CRITICAL"),
        nvd_item(C1, "2026-11-09T10:00:00.000", 9.8, "CRITICAL"),  # duplicate in the feed itself
        nvd_item(C2, "2026-11-04T10:00:00.000", None, None, status="Awaiting Analysis", cwe=None, product="widget-lib"),
        nvd_item(C3, "2026-11-03T10:00:00.000", 5.0, "MEDIUM", status="Rejected"),
        nvd_item(C4, "2026-11-20T10:00:00.000", 4.3, "MEDIUM", version="4.0", cwe="CWE-787"),
    ]


LOOKUPS = {LOG4J: nvd_item(LOG4J, "2021-12-10T10:15:09.143", 10.0, "CRITICAL", vendor="apache", product="log4j", cwe="CWE-502")}


def load(settings):
    return Database(settings.data_dir).load()


def test_backfill_end_to_end(settings):
    http = __import__("tests.fakes", fromlist=["FakeHttp"]).FakeHttp(routes(base_pub(), lookups=LOOKUPS))
    from datetime import date
    summary = run(settings, "backfill", date(2026, 11, 1), date(2026, 11, 30), http=http)
    db = load(settings)

    # exactly one record per CVE; rejected CVE never stored; old KEV CVE adopted
    assert set(db.records) == {C1, C2, C4}
    assert LOG4J not in db.records and "CVE-2019-0001" not in db.records   # nothing published before 2026-11-01

    r1 = db.records[C1]
    orgs = {s["org"] for s in r1["sources"]}
    assert orgs == {"nvd", "cisa", "microsoft", "exploit-db", "bleepingcomputer.com", "hacker-news"}
    assert r1["source_count"] == 6 and r1["attention"] is True
    # The Hacker News copy is recognised as syndicated and not counted
    syn = [m for m in r1["mentions"] if m["org"] == "thehackernews.com"]
    assert syn and syn[0]["syndicated_of"] == "bleepingcomputer.com"
    assert r1["kev"]["date_added"] == "2026-11-10"
    assert r1["exploitation"]["status"] == "confirmed"
    assert r1["zero_day"]["flag"] is True
    assert r1["epss"]["score"] == 0.91
    assert any("exploit-db.com/exploits/52001" in x["url"] for x in r1["exploits"])

    r2 = db.records[C2]
    assert r2["cvss"]["source"] == "GitHub Advisory Database"  # NVD has not scored it; labelled fallback
    assert "GHSA-abcd-efgh-jkmp" in r2["aliases"] and db.aliases["GHSA-abcd-efgh-jkmp"] == C2
    assert any(a["source"] == "ghsa" for a in r2["affected"])

    # unverified: advisory with no CVE, CVE unknown to NVD, news without identifier
    kinds = {k: v["kind"] for k, v in db.unverified.items()}
    assert kinds["GHSA-qrst-vwxc-fghj"] == "advisory"
    assert kinds[CNEW] == "pending_cve"
    assert any(v == "news" for v in kinds.values())

    # reports
    month_dir = settings.reports_dir / "2026" / "11-November"
    md, csv_path = month_dir / "README.md", month_dir / "CVE-Report-2026-11.csv"
    assert md.exists() and csv_path.exists()
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8")))
    ids = [r["CVE ID"] for r in rows]
    assert sorted(ids) == sorted([C1, C2, C4]) and len(ids) == len(set(ids))
    assert ids[0] == C1  # critical first
    by = {r["CVE ID"]: r for r in rows}
    assert by[C2]["CWE"] == "CWE-918"
    assert by[C4]["EPSS"] == "Not available"
    assert by[C1]["Attention"].startswith("ATTENTION – Multiple Sources (6)")
    text = md.read_text(encoding="utf-8")
    assert f"[{C1}](https://nvd.nist.gov/vuln/detail/{C1})" in text and "Unverified disclosures" in text
    assert (settings.reports_dir / "README.md").exists()
    assert not list(settings.reports_dir.rglob("*.meta.json")) and not (settings.reports_dir / "dashboard.md").exists()
    assert validate_all(settings.root, settings.data_dir, settings.reports_dir) == []
    assert summary["validation"] == "passed"


def test_backfill_is_idempotent(settings):
    from datetime import date

    from tests.fakes import FakeHttp
    run(settings, "backfill", date(2026, 11, 1), date(2026, 11, 30), http=FakeHttp(routes(base_pub(), lookups=LOOKUPS)))
    first = load(settings)
    run(settings, "backfill", date(2026, 11, 1), date(2026, 11, 30), http=FakeHttp(routes(base_pub(), lookups=LOOKUPS)))
    second = load(settings)
    assert set(first.records) == set(second.records)
    for cid in first.records:
        assert len(second.records[cid]["mentions"]) == len(first.records[cid]["mentions"]), cid
        assert second.records[cid]["source_count"] == first.records[cid]["source_count"]
    assert set(first.unverified) == set(second.unverified)


def test_daily_updates_and_promotion(settings):
    from datetime import date

    from tests.fakes import FakeHttp
    run(settings, "backfill", date(2026, 11, 1), date(2026, 11, 30), http=FakeHttp(routes(base_pub(), lookups=LOOKUPS)))
    assert CNEW in load(settings).unverified
    modified = [nvd_item(C2, "2026-11-04T10:00:00.000", 9.1, "CRITICAL", product="widget-lib", last_mod="2026-11-30T05:00:00.000"),
                nvd_item(CNEW, "2026-11-29T10:00:00.000", 7.5, "HIGH", product="gadget")]
    summary = run(settings, "daily", http=FakeHttp(routes(modified, modified, lookups=LOOKUPS)))
    db = load(settings)
    assert CNEW in db.records and CNEW not in db.unverified          # promoted, not duplicated
    assert any(m["org"] == "bleepingcomputer.com" for m in db.records[CNEW]["mentions"])
    assert db.records[C2]["cvss"]["score"] == 9.1 and db.records[C2]["cvss"]["source"] == "nvd@nist.gov"
    upd = summary["daily"]["important_updates"]
    assert C2 in upd and any("CVSS" in t for t in upd[C2])
    assert CNEW in summary["daily"]["new"]
    assert (settings.root / summary["daily"]["md"]).exists()
    assert validate_all(settings.root, settings.data_dir, settings.reports_dir) == []


def test_unavailable_sources_do_not_break_run(settings):
    from datetime import date

    from src.common.http import HttpError
    from tests.fakes import FakeHttp
    r = routes(base_pub(), lookups=LOOKUPS)
    for k in list(r):
        if "nvd" not in k:
            r[k] = HttpError("HTTP 503", 503)
    summary = run(settings, "backfill", date(2026, 11, 1), date(2026, 11, 30), http=FakeHttp(r))
    assert summary["errors"]
    assert set(load(settings).records) == {C1, C2, C4}


def test_final_monthly_report_protected(settings):
    from datetime import date

    from src.reporting.builders import ReportExistsError, build_monthly
    from tests.fakes import FakeHttp
    run(settings, "backfill", date(2026, 11, 1), date(2026, 11, 30), http=FakeHttp(routes(base_pub(), lookups=LOOKUPS)))
    db = load(settings)
    build_monthly(settings, db, 2026, 11, final=True)
    with pytest.raises(ReportExistsError):
        build_monthly(settings, db, 2026, 11, final=True)
    build_monthly(settings, db, 2026, 11, final=True, force=True)
    db.save()
    hist = list((settings.reports_dir / "2026" / "11-November" / "history").glob("*"))
    assert any(".final-" in p.name for p in hist)


def test_backfill_aborts_when_nvd_fails(settings):
    from datetime import date

    from src.common.http import HttpError
    from tests.fakes import FakeHttp
    r = routes(base_pub(), lookups=LOOKUPS)
    r[NVD] = HttpError("HTTP 503", 503)
    with pytest.raises(RuntimeError, match="NVD"):
        run(settings, "backfill", date(2026, 11, 1), date(2026, 11, 30), http=FakeHttp(r))
    assert not (settings.reports_dir / "2026" / "11-November").exists()


def test_alias_to_untracked_cve_is_pruned(settings):
    from datetime import date

    from tests.fakes import FakeHttp
    r = routes(base_pub(), lookups=LOOKUPS)
    adv = r["https://api.github.com/advisories"]
    def with_extra(u, p):
        resp = adv(u, p)
        data = resp.json() + [{"ghsa_id": "GHSA-cfgh-jmpq-rvwx", "cve_id": "CVE-2026-77777", "html_url": "https://github.com/advisories/GHSA-cfgh-jmpq-rvwx",
                               "summary": "x", "description": "x", "severity": "low", "published_at": "2026-11-07T00:00:00Z",
                               "updated_at": "2026-11-07T00:00:00Z", "withdrawn_at": None, "cvss": {}, "cwes": [], "references": [], "vulnerabilities": []}]
        return FakeResponse(data)
    r["https://api.github.com/advisories"] = with_extra
    run(settings, "backfill", date(2026, 11, 1), date(2026, 11, 30), http=FakeHttp(r))
    db = load(settings)
    assert "GHSA-cfgh-jmpq-rvwx" not in db.aliases
    assert "CVE-2026-77777" in db.unverified  # NVD does not know it yet -> unverified, not lost


def test_day_pages_render_every_cve_once(settings):
    import re
    from datetime import date

    from src.reporting.builders import PAGE_LIMIT
    from tests.fakes import FakeHttp
    run(settings, "backfill", date(2026, 11, 1), date(2026, 11, 30), http=FakeHttp(routes(base_pub(), lookups=LOOKUPS)))
    pages = sorted((settings.reports_dir / "2026" / "11-November").glob("2026-11-*.md"))
    ids = [m for p in pages for m in re.findall(r"^\| \[(CVE-[\d-]+)\]", p.read_text(), re.M)]
    assert sorted(ids) == sorted([C1, C2, C4]) and len(ids) == len(set(ids))
    assert all(p.stat().st_size < PAGE_LIMIT for p in pages)
    index = (settings.reports_dir / "README.md").read_text()
    assert "[2026-11-09](2026/11-November/2026-11-09.md)" in index and "<details open>" in index
    day = (settings.reports_dir / "2026" / "11-November" / "2026-11-09.md").read_text()
    assert "<summary><b>🔴 Critical (1)</b></summary>" in day
    month = (settings.reports_dir / "2026" / "11-November" / "README.md").read_text()
    assert "[2026-11-20](2026-11-20.md)" in month
