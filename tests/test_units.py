from __future__ import annotations

import logging

from src.common.logsetup import RedactingFilter
from src.common.text import canonical_url, extract_cves, extract_ghsa, jaccard, organisation_for, title_tokens
from src.processing.normalize import normalize_nvd, severity_from_score
from src.reporting.tables import markdown_table, sort_records
from tests.fakes import nvd_item


def test_extract_cves_variants():
    text = "Fixes CVE-2026-1234, cve-2026-12345 and CVE‑2025‑0001 (dup CVE-2026-1234). Not CVE-26-1."
    assert extract_cves(text) == ["CVE-2026-1234", "CVE-2026-12345", "CVE-2025-0001"]
    assert extract_ghsa("see GHSA-CFGH-jmpq-rvwx") == ["GHSA-cfgh-jmpq-rvwx"]


def test_canonical_url_and_orgs():
    a = canonical_url("http://www.Example.com/news/x/?utm_source=rss&b=2&a=1#frag")
    b = canonical_url("https://example.com/news/x?a=1&b=2")
    assert a == b
    mirrors = {"feeds.feedburner.com": "thehackernews.com"}
    assert organisation_for("https://feeds.feedburner.com/~r/x", mirrors) == "thehackernews.com"
    assert organisation_for("https://news.bbc.co.uk/x") == "bbc.co.uk"


def test_syndication_similarity():
    a = title_tokens("Hackers exploit Acme Widget zero-day CVE-2026-1 in attacks")
    b = title_tokens("Hackers Exploit Acme Widget Zero-Day CVE-2026-1 in Attacks!")
    c = title_tokens("Microsoft November Patch Tuesday fixes 60 flaws")
    assert jaccard(a, b) == 1.0 and jaccard(a, c) < 0.2


def test_normalize_and_severity():
    rec = normalize_nvd(nvd_item("CVE-2026-1", "2026-11-01T00:00:00.000", 9.8, "CRITICAL"))
    assert rec["cvss"]["score"] == 9.8 and rec["cvss"]["version"] == "3.1"
    assert rec["affected"][0] == {"vendor": "acme", "product": "widget", "versions": ["< 2.4.1"], "source": "nvd-cpe"}
    assert rec["published"] == "2026-11-01T00:00:00Z"
    assert severity_from_score(7.0, "3.1") == "HIGH" and severity_from_score(None, "3.1") is None


def test_sort_and_markdown_escape():
    recs = [{"id": "CVE-2026-2", "published": "2026-11-02T00:00:00Z", "cvss": {"severity": "HIGH", "score": 7.5}},
            {"id": "CVE-2026-1", "published": "2026-11-01T00:00:00Z", "cvss": {"severity": "CRITICAL", "score": 9.8}},
            {"id": "CVE-2026-3", "published": "2026-11-03T00:00:00Z", "cvss": {"severity": "HIGH", "score": 8.0},
             "description": "a | b"}]
    assert [r["id"] for r in sort_records(recs)] == ["CVE-2026-1", "CVE-2026-3", "CVE-2026-2"]
    table = markdown_table(sort_records(recs))
    assert "a \\| b" in table and "Not available" in table


def test_log_redaction():
    f = RedactingFilter(["supersecretvalue"])
    rec = logging.LogRecord("x", logging.INFO, "", 0, "key supersecretvalue apiKey=abc123 Authorization: Bearer tok", (), None)
    f.filter(rec)
    assert "supersecretvalue" not in rec.msg and "abc123" not in rec.msg and "tok" not in rec.msg


def test_schedule_guard(tmp_path, monkeypatch, capsys):
    import shutil
    from pathlib import Path

    from src.config.settings import load_settings
    from src.main import cmd_schedule_check
    shutil.copytree(Path(__file__).resolve().parents[1] / "config", tmp_path / "config")
    s = load_settings(tmp_path)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)

    class A:  # noqa: D401
        cron, event = "0 6 * * *", "schedule"
    cmd_schedule_check(A, s)
    assert "should_run=true" in capsys.readouterr().out  # Amman is UTC+3
    A.cron = "0 5 * * *"
    cmd_schedule_check(A, s)
    assert "should_run=false" in capsys.readouterr().out
