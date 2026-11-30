"""Generic RSS 2.0 / Atom collector for news sites, government and research feeds.

Add a feed by adding an entry with ``type: rss`` to config/sources.yaml.
CVE / GHSA identifiers are extracted from the title and summary; when
``fetch_articles: true`` and the summary has no identifier but the title looks
vulnerability-related, the article body (<article> element only, to avoid
"related stories" sidebars) is fetched, within a per-run budget.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import timedelta

from src.common.http import HttpError
from src.common.text import (EXPLOITED_RE, VULN_KEYWORDS_RE, ZERO_DAY_RE, extract_cves, extract_ghsa,
                             strip_html)
from src.common.timeutil import iso, parse_dt
from src.data_sources.base import KIND_MENTION, BaseCollector, CollectContext, CollectResult

NS = {
    "atom": "http://www.w3.org/2005/Atom",
    "content": "http://purl.org/rss/1.0/modules/content/",
    "dc": "http://purl.org/dc/elements/1.1/",
}
_ARTICLE_RE = re.compile(r"(?is)<article\b.*?</article>")


def _text(el, path: str) -> str:
    found = el.find(path, NS)
    return (found.text or "").strip() if found is not None and found.text else ""


def parse_feed(xml_text: str) -> list[dict]:
    """Return [{title, link, published, summary}] for RSS 2.0 and Atom feeds."""
    xml_text = xml_text.lstrip("﻿ \n\r\t")
    root = ET.fromstring(xml_text)
    items = []
    if root.tag.endswith("rss") or root.find("channel") is not None:
        for it in root.iter("item"):
            items.append({
                "title": _text(it, "title"),
                "link": _text(it, "link") or _text(it, "guid"),
                "published": _text(it, "pubDate") or _text(it, "dc:date"),
                "summary": _text(it, "content:encoded") or _text(it, "description"),
            })
    else:
        for it in root.iter("{http://www.w3.org/2005/Atom}entry"):
            link = ""
            for l in it.findall("atom:link", NS):
                if l.get("rel", "alternate") == "alternate":
                    link = l.get("href", "")
                    break
            items.append({
                "title": _text(it, "atom:title"),
                "link": link,
                "published": _text(it, "atom:published") or _text(it, "atom:updated"),
                "summary": _text(it, "atom:content") or _text(it, "atom:summary"),
            })
    return items


class RSSCollector(BaseCollector):
    type_name = "rss"

    def _fetch_article(self, ctx: CollectContext, url: str) -> str:
        budget = ctx.shared.setdefault("article_budget", int(ctx.settings.get("enrichment.article_fetch_limit", 60)))
        if budget <= 0 or not url:
            return ""
        ctx.shared["article_budget"] = budget - 1
        try:
            html = ctx.http.get(url, timeout=30, headers={"Accept": "text/html"}).text
        except HttpError as exc:
            self.log.info("Article fetch failed (%s): %s", url, exc)
            return ""
        m = _ARTICLE_RE.search(html)
        return strip_html(m.group(0) if m else "")

    def collect(self, ctx: CollectContext) -> CollectResult:
        res = CollectResult()
        try:
            text = ctx.http.get(self.conf["url"], timeout=45).text
            items = parse_feed(text)
        except (HttpError, ET.ParseError) as exc:
            res.errors.append(f"{self.org_name} feed: {exc}")
            return res
        lo = ctx.window_start - timedelta(hours=6)
        kept = 0
        for it in items:
            pub = parse_dt(it.get("published"))
            if pub and not (lo <= pub <= ctx.window_end + timedelta(hours=1)):
                continue
            title = strip_html(it.get("title"))
            summary = strip_html(it.get("summary"))
            ids = extract_cves(title, summary) + extract_ghsa(title, summary)
            body = ""
            if not ids and self.conf.get("fetch_articles") and VULN_KEYWORDS_RE.search(title):
                body = self._fetch_article(ctx, it.get("link"))
                ids = extract_cves(body) + extract_ghsa(body)
            blob = f"{title} {summary} {body}"
            zero_day = bool(ZERO_DAY_RE.search(blob))
            exploited = bool(EXPLOITED_RE.search(blob))
            if not ids and not (zero_day or exploited):
                continue  # not vulnerability intelligence we can correlate
            kept += 1
            res.evidence.append(
                self.evidence(
                    evidence_type=KIND_MENTION,
                    identifiers=ids,
                    url=it.get("link"),
                    title=title,
                    published=iso(pub),
                    summary=summary[:500],
                    exploited=exploited,
                    zero_day=zero_day,
                    data={"in_window": True},
                )
            )
        res.stats = {"items": len(items), "relevant": kept}
        return res
