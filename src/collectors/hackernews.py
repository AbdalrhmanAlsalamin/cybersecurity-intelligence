"""Hacker News (news.ycombinator.com) community discussions via the Algolia HN Search API.

The API supports date ranges, so this source also works for historical backfills.
"""
from __future__ import annotations

from src.common.http import HttpError
from src.common.text import EXPLOITED_RE, ZERO_DAY_RE, extract_cves, extract_ghsa, strip_html
from src.common.timeutil import iso, parse_dt
from src.data_sources.base import KIND_MENTION, BaseCollector, CollectContext, CollectResult


class HackerNewsCollector(BaseCollector):
    type_name = "hackernews"

    def collect(self, ctx: CollectContext) -> CollectResult:
        res = CollectResult()
        url = self.conf.get("url", "https://hn.algolia.com/api/v1/search_by_date")
        lo, hi = int(ctx.window_start.timestamp()), int(ctx.window_end.timestamp())
        stories: dict[str, dict] = {}
        for query in self.conf.get("queries", ["CVE"]):
            page, pages = 0, 1
            while page < pages and page < 20:
                try:
                    data = ctx.http.get_json(url, params={
                        "query": query, "tags": "story", "hitsPerPage": 100, "page": page,
                        "numericFilters": f"created_at_i>={lo},created_at_i<={hi}",
                    })
                except HttpError as exc:
                    res.errors.append(f"Hacker News '{query}': {exc}")
                    break
                for hit in data.get("hits", []) or []:
                    stories[str(hit.get("objectID"))] = hit
                pages = int(data.get("nbPages", 0))
                page += 1
        for sid, hit in stories.items():
            title = hit.get("title") or ""
            text = strip_html(hit.get("story_text"))
            ids = extract_cves(title, hit.get("url"), text) + extract_ghsa(title, hit.get("url"), text)
            blob = f"{title} {text}"
            zero_day, exploited = bool(ZERO_DAY_RE.search(blob)), bool(EXPLOITED_RE.search(blob))
            if not ids and not (zero_day or exploited):
                continue
            res.evidence.append(
                self.evidence(
                    evidence_type=KIND_MENTION,
                    identifiers=ids,
                    url=f"https://news.ycombinator.com/item?id={sid}",
                    title=title,
                    published=iso(parse_dt(hit.get("created_at"))),
                    exploited=exploited,
                    zero_day=zero_day,
                    data={"linked_url": hit.get("url"), "points": hit.get("points"),
                          "comments": hit.get("num_comments"), "in_window": True},
                )
            )
        res.stats = {"stories": len(stories), "relevant": len(res.evidence)}
        return res
