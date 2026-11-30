"""Identifier extraction, URL canonicalisation and near-duplicate text detection."""
from __future__ import annotations

import hashlib
import html
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

CVE_RE = re.compile(r"\bCVE[-‐‑‒–— ](\d{4})[-‐‑‒–— ](\d{4,7})\b", re.I)
GHSA_RE = re.compile(r"\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b", re.I)
VALID_CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,7})$")

TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
    "fbclid", "gclid", "mc_cid", "mc_eid", "ref", "ref_src", "source", "cmpid", "_ga",
    "rss", "feed", "taid", "mkt_tok",
}

ZERO_DAY_RE = re.compile(r"\b(zero[- ]?day|0[- ]?day)\b", re.I)
EXPLOITED_RE = re.compile(
    r"\b(actively exploited|exploited in the wild|in-the-wild exploitation|under active (?:attack|exploitation)|"
    r"exploitation detected|being exploited|exploited in attacks)\b",
    re.I,
)
VULN_KEYWORDS_RE = re.compile(r"\b(cve|vulnerab|exploit|zero[- ]?day|0[- ]?day|patch|flaw|advisory|rce|bug)\w*", re.I)


def normalize_cve(raw: str) -> str | None:
    m = CVE_RE.search(raw or "")
    if not m:
        return None
    year, num = m.group(1), m.group(2)
    cid = f"CVE-{year}-{num}"
    return cid if is_valid_cve(cid) else None


def is_valid_cve(cid: str) -> bool:
    m = VALID_CVE_RE.match(cid or "")
    if not m:
        return False
    year = int(m.group(1))
    return 1999 <= year <= 2100


def extract_cves(*texts: str | None) -> list[str]:
    seen: dict[str, None] = {}
    for t in texts:
        if not t:
            continue
        for m in CVE_RE.finditer(t):
            cid = f"CVE-{m.group(1)}-{m.group(2)}"
            if is_valid_cve(cid):
                seen.setdefault(cid, None)
    return list(seen)


def extract_ghsa(*texts: str | None) -> list[str]:
    out: dict[str, None] = {}
    for t in texts:
        for m in GHSA_RE.finditer(t or ""):
            g = m.group(0)
            out.setdefault("GHSA-" + g[5:].lower(), None)
    return list(out)


def strip_html(s: str | None) -> str:
    if not s:
        return ""
    s = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", s)
    s = re.sub(r"(?s)<[^>]+>", " ", s)
    s = html.unescape(s)
    return re.sub(r"\s+", " ", s).strip()


def host_of(url: str | None) -> str:
    if not url:
        return ""
    try:
        h = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
    return h[4:] if h.startswith("www.") else h


def canonical_url(url: str | None) -> str:
    """Normalise a URL so mirrors / tracking variants compare equal."""
    if not url:
        return ""
    url = url.strip()
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    scheme = "https"
    host = (parts.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if host.startswith("m.") or host.startswith("amp."):
        host = host.split(".", 1)[1]
    path = re.sub(r"/+", "/", parts.path or "/")
    path = re.sub(r"/amp/?$", "/", path)
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    q = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=False) if k.lower() not in TRACKING_PARAMS]
    q.sort()
    return urlunsplit((scheme, host, path, urlencode(q), ""))


def clean_url(url: str | None) -> str | None:
    """Remove tracking parameters and fragments but keep the URL otherwise intact."""
    if not url:
        return url
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return url
    q = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k.lower() not in TRACKING_PARAMS]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), ""))


def organisation_for(url: str | None, mirror_domains: dict[str, str] | None = None) -> str:
    """Map a URL to an organisation id (registrable domain, mirrors folded)."""
    host = host_of(url)
    mirror_domains = mirror_domains or {}
    for cand in (host, "www." + host):
        if cand in mirror_domains:
            return mirror_domains[cand]
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in {"co", "com", "org", "gov", "ac", "net", "edu"} and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


_STOP = {
    "the", "a", "an", "of", "in", "on", "for", "to", "and", "or", "with", "by", "is", "are", "as", "at",
    "from", "new", "via", "after", "its", "it", "this", "that", "be", "has", "have",
}


def title_tokens(title: str | None) -> frozenset[str]:
    t = strip_html(title).lower()
    t = re.sub(r"[^a-z0-9\- ]+", " ", t)
    return frozenset(w for w in t.split() if w not in _STOP and len(w) > 1)


def jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def fingerprint(title: str | None) -> str:
    return hashlib.sha1(" ".join(sorted(title_tokens(title))).encode()).hexdigest()[:16]


def short_hash(s: str) -> str:
    return hashlib.sha1(s.encode()).hexdigest()[:12]


def truncate(s: str | None, n: int) -> str:
    s = (s or "").strip()
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"
