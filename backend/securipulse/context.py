"""Shared state passed to every check module during a scan."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

from .config import Settings
from .http import Response, ScanClient
from .models import Finding, InjectionPoint
from .scope import ScopeDecision

EventSink = Callable[[dict[str, Any]], Awaitable[None] | None]


@dataclass
class ScanOptions:
    max_pages: int = 40
    max_depth: int = 3
    port_scan: bool = True
    active_tests: bool = True          # XSS / SQLi probing
    test_post_forms: bool = False      # POST forms may change state; off by default
    extra_headers: dict[str, str] = field(default_factory=dict)  # e.g. session cookie for authenticated scans
    seed_paths: list[str] = field(default_factory=list)          # extra URLs/paths to include
    checks: list[str] | None = None    # restrict to some check modules (None = all)

    @classmethod
    def from_dict(cls, d: dict[str, Any] | None) -> "ScanOptions":
        d = dict(d or {})
        allowed = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        opts = cls(**allowed)
        opts.max_pages = max(1, min(int(opts.max_pages), 200))
        opts.max_depth = max(0, min(int(opts.max_depth), 6))
        return opts


class ScanContext:
    def __init__(self, scope: ScopeDecision, client: ScanClient, options: ScanOptions,
                 settings: Settings, emit: EventSink | None = None):
        self.scope = scope
        self.target = scope.target
        parts = urlsplit(self.target)
        self.origin = f"{parts.scheme}://{parts.netloc}"
        self.host = parts.hostname or ""
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.is_https = parts.scheme == "https"
        self.client = client
        self.options = options
        self.settings = settings
        self._emit = emit
        self.baseline: Response | None = None
        self.pages: dict[str, Response] = {}
        self.injection_points: list[InjectionPoint] = []
        self.api_endpoints: list[str] = []
        self.technologies: dict[str, str] = {}   # name -> evidence/version
        self.findings: list[Finding] = []
        self._fingerprints: set[str] = set()
        self.notes: list[str] = []
        self.soft404: tuple[int, int, str] | None = None   # status, length, title
        self.cancelled = asyncio.Event()
        self.started = time.time()

    # ------------------------------------------------------------------ events
    async def emit(self, kind: str, **data: Any) -> None:
        if self._emit is None:
            return
        event = {"type": kind, "ts": time.time(), **data}
        result = self._emit(event)
        if asyncio.iscoroutine(result):
            await result

    async def log(self, message: str, level: str = "info") -> None:
        await self.emit("log", level=level, message=message)

    # ---------------------------------------------------------------- findings
    async def add(self, finding: Finding) -> bool:
        """Add a finding unless an identical one (same fingerprint) exists."""
        fp = finding.fingerprint
        if fp in self._fingerprints:
            return False
        self._fingerprints.add(fp)
        self.findings.append(finding)
        await self.emit("finding", finding={
            "check_id": finding.check_id, "title": finding.title, "severity": finding.severity,
            "cvss_score": finding.cvss_score, "url": finding.url, "parameter": finding.parameter,
        })
        return True

    def url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return self.origin + (path if path.startswith("/") else "/" + path)

    def is_soft_404(self, resp: Response) -> bool:
        """True if ``resp`` looks like the site's catch-all "not found" page
        (single page apps return HTTP 200 + index.html for every path)."""
        if self.soft404 is None or resp.status != self.soft404[0]:
            return False
        status, length, title = self.soft404
        if length == 0:
            return len(resp.body) == 0
        same_size = abs(len(resp.body) - length) <= max(64, int(length * 0.03))
        from .utils import html_title
        return same_size or (bool(title) and html_title(resp.text) == title)
