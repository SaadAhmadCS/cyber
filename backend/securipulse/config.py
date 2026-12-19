"""Runtime configuration, read from environment variables.

Every setting has a safe default so the project runs with zero configuration
in a lab. See .env.example for the full list.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default=None):
    """Like os.getenv, but an empty value (e.g. ``VAR=`` in .env or compose)
    counts as unset so the default applies."""
    raw = os.getenv(name)
    return default if raw is None or raw.strip() == "" else raw


def _bool(name: str, default: bool) -> bool:
    raw = _env(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _list(name: str, default: str) -> list[str]:
    return [x.strip().lower() for x in _env(name, default).split(",") if x.strip()]


DATA_DIR = Path(_env("SECURIPULSE_DATA_DIR", Path.cwd() / "data"))


def _secret() -> str:
    """Install-specific secret used to derive domain verification tokens."""
    env = _env("SECURIPULSE_SECRET")
    if env:
        return env
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / ".secret"
    if path.exists():
        return path.read_text().strip()
    value = secrets.token_hex(32)
    path.write_text(value)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return value


@dataclass
class Settings:
    database_url: str = field(default_factory=lambda: _env(
        "SECURIPULSE_DATABASE_URL", f"sqlite:///{DATA_DIR / 'securipulse.db'}"))
    # Hosts that may always be scanned (lab targets). Case-insensitive.
    allowed_hosts: list[str] = field(default_factory=lambda: _list(
        "SECURIPULSE_ALLOWED_HOSTS",
        "localhost,127.0.0.1,::1,juice-shop,dvwa,vulnapp,hardenedapp,host.docker.internal"))
    # Lab mode: allow loopback and RFC1918 private ranges. Turn OFF when the
    # dashboard is hosted on the internet, to prevent SSRF into your own network.
    allow_private_networks: bool = field(default_factory=lambda: _bool(
        "SECURIPULSE_ALLOW_PRIVATE_NETWORKS", True))
    # Public domains require proof of ownership (file or DNS TXT token).
    require_verification: bool = field(default_factory=lambda: _bool(
        "SECURIPULSE_REQUIRE_VERIFICATION", True))
    secret: str = field(default_factory=_secret)

    # Politeness / safety limits for the HTTP engine.
    requests_per_second: float = field(default_factory=lambda: float(_env("SECURIPULSE_RPS", "15")))
    concurrency: int = field(default_factory=lambda: int(_env("SECURIPULSE_CONCURRENCY", "6")))
    timeout: float = field(default_factory=lambda: float(_env("SECURIPULSE_TIMEOUT", "10")))
    max_requests: int = field(default_factory=lambda: int(_env("SECURIPULSE_MAX_REQUESTS", "1500")))
    max_pages: int = field(default_factory=lambda: int(_env("SECURIPULSE_MAX_PAGES", "40")))
    max_concurrent_scans: int = field(default_factory=lambda: int(_env("SECURIPULSE_MAX_CONCURRENT_SCANS", "2")))
    scans_per_minute_per_client: int = field(default_factory=lambda: int(_env("SECURIPULSE_SCANS_PER_MINUTE", "5")))

    # AI remediation (optional). Without a key the built-in knowledge base is used.
    gemini_api_key: str | None = field(default_factory=lambda: _env("GEMINI_API_KEY") or _env("GOOGLE_API_KEY"))
    gemini_model: str = field(default_factory=lambda: _env("SECURIPULSE_GEMINI_MODEL", "gemini-2.5-flash"))

    cors_origins: list[str] = field(default_factory=lambda: [
        x.strip() for x in _env(
            "SECURIPULSE_CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",")
        if x.strip()])

    # Shown on PDF report covers.
    report_author: str = field(default_factory=lambda: _env("SECURIPULSE_REPORT_AUTHOR", "Saad Ahmad (SP24-BCS-052)"))
    report_supervisor: str = field(default_factory=lambda: _env("SECURIPULSE_REPORT_SUPERVISOR", "Dr. Sulma Rashid"))


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings


def reset_settings() -> None:
    """Used by tests after changing environment variables."""
    global _settings
    _settings = None
