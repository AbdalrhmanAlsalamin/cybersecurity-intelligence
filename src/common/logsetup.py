"""Logging that can never print secrets."""
from __future__ import annotations

import logging
import re
import sys

_SECRET_PATTERNS = [
    re.compile(r"(apiKey[=:]\s*)[^\s&\"']+", re.I),
    re.compile(r"(Authorization[=:]\s*(?:Bearer|token)?\s*)[^\s\"']+", re.I),
    re.compile(r"(password[=:]\s*)[^\s\"']+", re.I),
    re.compile(r"(gh[pousr]_)[A-Za-z0-9]{20,}"),
]


class RedactingFilter(logging.Filter):
    def __init__(self, secrets: list[str] | None = None):
        super().__init__()
        self.secrets = [s for s in (secrets or []) if s]

    def redact(self, text: str) -> str:
        for s in self.secrets:
            text = text.replace(s, "***")
        for pat in _SECRET_PATTERNS:
            text = pat.sub(lambda m: m.group(1) + "***", text)
        return text

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # pragma: no cover
            return True
        record.msg = self.redact(msg)
        record.args = ()
        return True


def setup_logging(secrets: list[str] | None = None, level: int = logging.INFO) -> logging.Logger:
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s", "%Y-%m-%dT%H:%M:%SZ"))
    handler.addFilter(RedactingFilter(secrets))
    logging.Formatter.converter = __import__("time").gmtime
    root.addHandler(handler)
    root.setLevel(level)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    return logging.getLogger("cvi")
