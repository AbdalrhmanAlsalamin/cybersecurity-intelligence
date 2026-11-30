"""Load settings.yaml / sources.yaml and secrets from the environment.

Secrets are read only from environment variables (GitHub Actions Secrets or a
local, git-ignored .env file). They are never written to disk or logs.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = ROOT / "config"

SECRET_ENV_VARS = (
    "NVD_API_KEY",
    "GITHUB_TOKEN",
    "SMTP_PASSWORD",
    "SMTP_USERNAME",
)


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader (local development only; never overrides real env)."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


@dataclass
class Settings:
    raw: dict[str, Any]
    sources: dict[str, dict[str, Any]]
    root: Path = ROOT
    env: dict[str, str] = field(default_factory=dict)

    # ----------------------------------------------------------- helpers
    def get(self, dotted: str, default: Any = None) -> Any:
        node: Any = self.raw
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    @property
    def timezone(self) -> str:
        return self.raw.get("timezone", "Asia/Amman")

    @property
    def data_dir(self) -> Path:
        return self.root / self.get("paths.data_dir", "data")

    @property
    def reports_dir(self) -> Path:
        return self.root / self.get("paths.reports_dir", "reports")

    @property
    def run_dir(self) -> Path:
        return self.root / self.get("paths.run_dir", ".run")

    def secret(self, name: str) -> str | None:
        value = os.environ.get(name, "").strip()
        return value or None

    def secret_values(self) -> list[str]:
        """Values that must be redacted from any log output."""
        names = list(SECRET_ENV_VARS) + ["SMTP_HOST", "EMAIL_TO", "EMAIL_FROM"]
        vals = [os.environ.get(n, "") for n in names]
        return [v for v in vals if v and len(v) >= 6]

    @property
    def repo_url(self) -> str | None:
        server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        repo = os.environ.get("GITHUB_REPOSITORY") or os.environ.get("CVI_REPOSITORY")
        return f"{server}/{repo}" if repo else None

    @property
    def default_branch(self) -> str:
        return os.environ.get("GITHUB_REF_NAME") or os.environ.get("CVI_BRANCH") or "main"


def load_settings(root: Path | None = None) -> Settings:
    root = root or ROOT
    _load_dotenv(root / ".env")
    cfg_dir = root / "config"
    raw = yaml.safe_load((cfg_dir / "settings.yaml").read_text(encoding="utf-8")) or {}
    src = yaml.safe_load((cfg_dir / "sources.yaml").read_text(encoding="utf-8")) or {}
    sources = src.get("sources", {}) or {}
    for key, conf in sources.items():
        conf.setdefault("enabled", True)
        conf.setdefault("org", key)
        conf.setdefault("org_name", key)
        conf.setdefault("kind", "news")
    return Settings(raw=raw, sources=sources, root=root)
