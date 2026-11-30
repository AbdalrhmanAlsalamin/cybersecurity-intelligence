"""Offline fakes for every external API so the whole pipeline runs in tests."""
from __future__ import annotations

import csv
import gzip
import io
import json
import zipfile
from typing import Any, Callable

from src.common.http import HttpError


class FakeResponse:
    def __init__(self, body: Any, status: int = 200, headers: dict | None = None):
        if isinstance(body, (dict, list)):
            self._json, raw = body, json.dumps(body).encode()
        else:
            self._json, raw = None, body if isinstance(body, bytes) else str(body).encode()
        self.content = raw
        self.text = raw.decode("utf-8", errors="replace")
        self.status_code = status
        self.headers = headers or {}

    def json(self):
        return self._json if self._json is not None else json.loads(self.text)


class FakeHttp:
    """Routes by URL prefix. A route value may be a body, or a callable(url, params) -> body."""

    def __init__(self, routes: dict[str, Any]):
        self.routes = routes
        self.calls: list[tuple[str, dict]] = []

    def set_rate_limit(self, *a, **k):
        pass

    def get(self, url: str, params: dict | None = None, **kw):
        self.calls.append((url, params or {}))
        for prefix in sorted(self.routes, key=len, reverse=True):
            if url.startswith(prefix):
                body = self.routes[prefix]
                if callable(body):
                    body = body(url, params or {})
                if isinstance(body, FakeResponse):
                    return body
                if isinstance(body, HttpError):
                    raise body
                return FakeResponse(body)
        raise HttpError(f"HTTP 404 from {url}", 404)

    def get_json(self, url: str, **kw):
        return self.get(url, **kw).json()


# ------------------------------------------------------------------ builders
def nvd_item(cid, published, score=None, severity=None, version="3.1", status="Analyzed", desc=None,
             cwe="CWE-79", vendor="acme", product="widget", end_excl="2.4.1", kev_add=None, refs=None, last_mod=None):
    metrics = {}
    if score is not None:
        key = {"3.1": "cvssMetricV31", "4.0": "cvssMetricV40", "3.0": "cvssMetricV30"}[version]
        metrics[key] = [{"source": "nvd@nist.gov", "type": "Primary",
                         "cvssData": {"version": version, "baseScore": score, "baseSeverity": severity,
                                      "vectorString": f"CVSS:{version}/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]
    cve = {
        "id": cid, "sourceIdentifier": "cna@example.com", "published": published, "lastModified": last_mod or published,
        "vulnStatus": status, "descriptions": [{"lang": "en", "value": desc or f"Test vulnerability {cid} in {product}."}],
        "metrics": metrics,
        "weaknesses": [{"source": "nvd", "type": "Primary", "description": [{"lang": "en", "value": cwe}]}] if cwe else [],
        "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            {"vulnerable": True, "criteria": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*", "versionEndExcluding": end_excl}]}]}],
        "references": refs or [{"url": f"https://{vendor}.example.com/advisory/{cid}", "source": "cna", "tags": ["Vendor Advisory"]}],
    }
    if kev_add:
        cve.update({"cisaExploitAdd": kev_add, "cisaActionDue": "2026-12-01", "cisaRequiredAction": "Apply updates",
                    "cisaVulnerabilityName": f"{product} RCE"})
    return {"cve": cve}


def nvd_route(by_query: Callable[[dict], list[dict]], lookups: dict[str, dict] | None = None):
    lookups = lookups or {}

    def handler(url, params):
        if "cveId" in params:
            item = lookups.get(params["cveId"])
            return {"totalResults": 1 if item else 0, "vulnerabilities": [item] if item else []}
        items = by_query(params)
        start, per = int(params.get("startIndex", 0)), int(params.get("resultsPerPage", 2000))
        return {"totalResults": len(items), "startIndex": start, "vulnerabilities": items[start:start + per]}
    return handler


def kev_feed(entries):
    return {"catalogVersion": "2026.11.30", "vulnerabilities": [
        {"cveID": c, "vendorProject": v, "product": p, "vulnerabilityName": f"{p} vuln", "dateAdded": d,
         "shortDescription": "x", "requiredAction": "Apply mitigations", "dueDate": "2026-12-15",
         "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": []} for c, v, p, d in entries]}


def epss_gz(scores: dict[str, tuple[float, float]]) -> bytes:
    lines = ["#model_version:v2025.03.14,score_date:2026-11-30T00:00:00+0000", "cve,epss,percentile"]
    lines += [f"{c},{s},{p}" for c, (s, p) in scores.items()]
    return gzip.compress("\n".join(lines).encode())


def cwe_zip() -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["CWE-ID", "Name", "Weakness Abstraction"])
    w.writerow(["79", "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')", "Base"])
    w.writerow(["787", "Out-of-bounds Write", "Base"])
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("1000.csv", buf.getvalue())
    return out.getvalue()


def rss(items):
    body = "".join(f"<item><title>{t}</title><link>{l}</link><pubDate>{d}</pubDate><description><![CDATA[{s}]]></description></item>"
                   for t, l, d, s in items)
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>{body}</channel></rss>'


def exploitdb_csv(rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "file", "description", "date_published", "author", "type", "platform", "port", "date_added",
                "date_updated", "verified", "codes", "tags", "aliases", "screenshot_url", "application_url", "source_url"])
    for i, desc, date, codes in rows:
        w.writerow([i, f"exploits/{i}.py", desc, date, "x", "remote", "linux", "", date, date, "1", codes, "", "", "", "", ""])
    return buf.getvalue()
