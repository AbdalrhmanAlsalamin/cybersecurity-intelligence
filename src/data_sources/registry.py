"""Build collector instances from config/sources.yaml."""
from __future__ import annotations

import importlib
import logging
import os
from typing import Any

from src.data_sources.base import BaseCollector

log = logging.getLogger("cvi.registry")

BUILTIN_TYPES = {
    "nvd": "src.collectors.nvd:NVDCollector",
    "cisa_kev": "src.collectors.cisa_kev:CisaKevCollector",
    "epss": "src.collectors.epss:EPSSCollector",
    "cwe": "src.collectors.cwe:CWECatalogCollector",
    "ghsa": "src.collectors.ghsa:GitHubAdvisoryCollector",
    "msrc": "src.collectors.msrc:MSRCCollector",
    "exploitdb": "src.collectors.exploitdb:ExploitDBCollector",
    "metasploit": "src.collectors.metasploit:MetasploitCollector",
    "nuclei": "src.collectors.nuclei:NucleiCollector",
    "rss": "src.collectors.rss:RSSCollector",
    "hackernews": "src.collectors.hackernews:HackerNewsCollector",
}


def _import(path: str) -> type[BaseCollector]:
    module_name, _, cls_name = path.partition(":")
    if not cls_name:
        module_name, _, cls_name = path.rpartition(".")
    cls = getattr(importlib.import_module(module_name), cls_name)
    if not issubclass(cls, BaseCollector):
        raise TypeError(f"{path} is not a BaseCollector subclass")
    return cls


def build_collectors(sources: dict[str, dict[str, Any]], only: set[str] | None = None) -> list[BaseCollector]:
    collectors: list[BaseCollector] = []
    for key, conf in sources.items():
        if only and key not in only:
            continue
        if not conf.get("enabled", True):
            log.info("Source %s disabled in config", key)
            continue
        required = conf.get("requires") or []
        if isinstance(required, str):
            required = [required]
        missing = [r for r in required if not os.environ.get(r)]
        if missing:
            log.warning("Source %s skipped: missing environment variable(s) %s", key, ", ".join(missing))
            continue
        target = conf.get("class") or BUILTIN_TYPES.get(conf.get("type", ""))
        if not target:
            log.error("Source %s has unknown type %r and no class", key, conf.get("type"))
            continue
        try:
            collectors.append(_import(target)(key, conf))
        except Exception as exc:  # a broken plugin must not break the run
            log.error("Could not load source %s (%s): %s", key, target, exc)
    return collectors
