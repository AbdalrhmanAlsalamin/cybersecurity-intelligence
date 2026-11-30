"""Plugin contract shared by every data source.

A collector turns one external source into two kinds of output:

* ``official``  – complete, authoritative CVE records (only NVD produces these)
* ``evidence``  – ``Evidence`` items: "source X says something about identifier Y".

The correlation engine (src/processing/correlate.py) is the ONLY place that
creates or modifies database records, which is what guarantees one record per CVE.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from src.common.http import HttpClient
    from src.config.settings import Settings

# Evidence kinds understood by the correlation engine
KIND_MENTION = "mention"            # article / advisory / discussion mentioning the vuln
KIND_KEV = "kev"                    # CISA KEV entry
KIND_EXPLOIT = "exploit"            # public exploit / module / detection template
KIND_VENDOR = "vendor_advisory"     # vendor advisory (may carry exploited flags)
KIND_ADVISORY = "advisory"          # advisory DB entry (GHSA etc.) with affected packages
KIND_EPSS = "epss"                  # enrichment only, never counted as a source


@dataclass
class Evidence:
    source_key: str
    org: str
    org_name: str
    source_kind: str                 # official/government/vendor/advisory/exploit/research/news/community/enrichment
    evidence_type: str               # one of KIND_*
    identifiers: list[str]           # CVE-..., GHSA-..., or empty
    url: str | None = None
    title: str | None = None
    published: str | None = None     # ISO UTC
    summary: str | None = None
    data: dict[str, Any] = field(default_factory=dict)
    counts_as_source: bool = True
    exploited: bool = False          # source explicitly states in-the-wild exploitation
    zero_day: bool = False           # source explicitly calls it a zero-day


@dataclass
class CollectResult:
    official: list[dict[str, Any]] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)


@dataclass
class CollectContext:
    settings: "Settings"
    http: "HttpClient"
    window_start: datetime
    window_end: datetime
    mode: str                        # daily | backfill | monthly
    tracked_ids: set[str] = field(default_factory=set)   # CVE ids already in the DB
    shared: dict = field(default_factory=dict)           # per-run budgets shared between collectors
    log: logging.Logger = field(default_factory=lambda: logging.getLogger("cvi.collect"))


class BaseCollector:
    """Subclass and implement ``collect``. Register in config/sources.yaml."""

    type_name = "base"
    #: collectors in "enrich" phase run after official records are merged and
    #: receive the full set of tracked ids (e.g. EPSS, CWE)
    phase = "collect"

    def __init__(self, key: str, conf: dict[str, Any]):
        self.key = key
        self.conf = conf
        self.org = conf.get("org", key)
        self.org_name = conf.get("org_name", key)
        self.kind = conf.get("kind", "news")
        self.log = logging.getLogger(f"cvi.source.{key}")

    def evidence(self, **kw: Any) -> Evidence:
        kw.setdefault("source_key", self.key)
        kw.setdefault("org", self.org)
        kw.setdefault("org_name", self.org_name)
        kw.setdefault("source_kind", self.kind)
        return Evidence(**kw)

    def collect(self, ctx: CollectContext) -> CollectResult:  # pragma: no cover - interface
        raise NotImplementedError
