"""HTTP client with retries, exponential backoff, Retry-After and per-host rate limiting."""
from __future__ import annotations

import logging
import random
import threading
import time
from typing import Any
from urllib.parse import urlsplit

import requests

log = logging.getLogger("cvi.http")

RETRY_STATUSES = {408, 425, 429, 500, 502, 503, 504}
USER_AGENT = "cybersecurity-intelligence/1.0 (+https://github.com; vulnerability-intel-bot)"


class HttpError(RuntimeError):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class HttpClient:
    """Thin wrapper around requests.Session.

    * retries on network errors and 408/425/429/5xx (and NVD's 403 throttling)
    * honours Retry-After
    * enforces a minimum interval per host (configurable, e.g. NVD)
    * never logs headers or query strings (which may contain keys)
    """

    def __init__(self, timeout: float = 60, max_retries: int = 5, backoff: float = 2.0):
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff = backoff
        self._min_interval: dict[str, float] = {}
        self._last_call: dict[str, float] = {}
        self._lock = threading.Lock()
        self.retry_on_403_hosts: set[str] = set()

    def set_rate_limit(self, host: str, min_interval_seconds: float, retry_on_403: bool = False) -> None:
        self._min_interval[host] = min_interval_seconds
        if retry_on_403:
            self.retry_on_403_hosts.add(host)

    def _throttle(self, host: str) -> None:
        interval = self._min_interval.get(host)
        if not interval:
            return
        with self._lock:
            wait = self._last_call.get(host, 0) + interval - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._last_call[host] = time.monotonic()

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        host = urlsplit(url).hostname or ""
        safe_url = url.split("?", 1)[0]
        kwargs.setdefault("timeout", self.timeout)
        last_exc: Exception | None = None
        for attempt in range(1, self.max_retries + 1):
            self._throttle(host)
            try:
                resp = self.session.request(method, url, **kwargs)
            except (requests.ConnectionError, requests.Timeout, requests.exceptions.ChunkedEncodingError,
                    requests.exceptions.ContentDecodingError) as exc:
                last_exc = exc
                delay = self._delay(attempt, None)
                log.warning("Network error on %s (attempt %d/%d): %s; retrying in %.0fs",
                            safe_url, attempt, self.max_retries, type(exc).__name__, delay)
                time.sleep(delay)
                continue
            retryable = resp.status_code in RETRY_STATUSES or (
                resp.status_code == 403 and host in self.retry_on_403_hosts
            )
            if retryable and attempt < self.max_retries:
                delay = self._delay(attempt, resp.headers.get("Retry-After"))
                log.warning("HTTP %d from %s (attempt %d/%d); retrying in %.0fs",
                            resp.status_code, safe_url, attempt, self.max_retries, delay)
                time.sleep(delay)
                continue
            if resp.status_code >= 400:
                raise HttpError(f"HTTP {resp.status_code} from {safe_url}", resp.status_code)
            return resp
        raise HttpError(f"Giving up on {safe_url}: {type(last_exc).__name__ if last_exc else 'retries exhausted'}")

    def _delay(self, attempt: int, retry_after: str | None) -> float:
        if retry_after:
            try:
                return min(float(retry_after), 120.0)
            except ValueError:
                pass
        return min(self.backoff ** attempt + random.uniform(0, 1), 90.0)

    def get(self, url: str, **kwargs: Any) -> requests.Response:
        return self.request("GET", url, **kwargs)

    def get_json(self, url: str, **kwargs: Any) -> Any:
        resp = self.get(url, **kwargs)
        try:
            return resp.json()
        except ValueError as exc:
            raise HttpError(f"Invalid JSON from {url.split('?', 1)[0]}") from exc
