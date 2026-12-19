"""Scan orchestrator: runs the phases in order and reports progress."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from .checks import cookies, cors, errors, exposure, fingerprint, headers, ports, sqli, tls, xss
from .config import Settings, get_settings
from .context import EventSink, ScanContext, ScanOptions
from .crawler import Crawler
from .http import BudgetExceeded, ScanClient
from .models import SEVERITY_RANK, Finding, risk_summary
from .remediation import attach_remediation
from .scope import ScopeDecision, ScopeError, check_scope

# (module, phase label, progress weight). Order matters: passive analysis of
# the main page first, then discovery, then active probes, then passive
# analysis of everything collected.
PHASES = [
    (fingerprint, "Fingerprinting technology stack", 4),
    (headers, "Auditing HTTP security headers", 4),
    (tls, "Inspecting SSL/TLS configuration", 6),
    (ports, "Checking common service ports", 6),
    (exposure, "Probing for sensitive files and directories", 16),
    ("crawl", "Crawling pages, forms and JavaScript API routes", 18),
    (cookies, "Auditing cookie security flags", 2),
    (cors, "Testing CORS policy", 6),
    (xss, "Probing for reflected XSS (harmless canary)", 16),
    (sqli, "Probing for error-based SQL injection", 16),
    (errors, "Analysing responses for verbose errors", 4),
]


@dataclass
class ScanResult:
    target: str
    scope: dict[str, Any]
    findings: list[Finding]
    summary: dict[str, Any]
    technologies: dict[str, str]
    stats: dict[str, Any]
    log: list[str] = field(default_factory=list)
    status: str = "completed"
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target, "status": self.status, "error": self.error,
            "scope": self.scope, "summary": self.summary, "technologies": self.technologies,
            "stats": self.stats, "findings": [f.to_dict() for f in self.findings], "log": self.log,
        }


class ScanCancelled(Exception):
    pass


async def run_scan(target: str, options: ScanOptions | None = None, *,
                   settings: Settings | None = None, emit: EventSink | None = None,
                   scope: ScopeDecision | None = None, cancel_event=None) -> ScanResult:
    """Run a full scan. Raises ScopeError if the target is not authorized."""
    settings = settings or get_settings()
    options = options or ScanOptions()
    if scope is None:
        scope = await check_scope(target, settings)
    if not scope.allowed:
        raise ScopeError(scope.reason)

    log: list[str] = []

    async def _emit(event: dict[str, Any]) -> None:
        if event.get("type") == "log":
            log.append(event["message"])
        if emit:
            res = emit(event)
            if hasattr(res, "__await__"):
                await res

    started = time.monotonic()
    async with ScanClient(
        scope.host, scope.addresses, rps=settings.requests_per_second,
        concurrency=settings.concurrency, timeout=settings.timeout,
        max_requests=settings.max_requests, extra_headers=options.extra_headers,
    ) as client:
        ctx = ScanContext(scope, client, options, settings, _emit)
        if cancel_event is not None:
            ctx.cancelled = cancel_event
        await ctx.emit("phase", phase="Connecting to target", progress=1)
        await ctx.log(f"Scope approved ({scope.method}): {scope.reason}")
        ctx.baseline = await client.get(ctx.target)
        if ctx.baseline.status == 0:
            raise ConnectionError(f"Could not reach {ctx.target}: {ctx.baseline.error}")
        await ctx.log(f"Target responded HTTP {ctx.baseline.status} in {ctx.baseline.elapsed:.2f}s")

        total = sum(w for *_, w in PHASES)
        done = 0
        status, error = "completed", None
        for module, label, weight in PHASES:
            name = getattr(module, "__name__", str(module)).rsplit(".", 1)[-1]
            if options.checks and name not in options.checks and module != "crawl":
                done += weight
                continue
            if ctx.cancelled.is_set():
                status, error = "cancelled", "Scan cancelled by user"
                break
            await ctx.emit("phase", phase=label, progress=2 + round(94 * done / total))
            try:
                if module == "crawl":
                    await Crawler(ctx).crawl()
                else:
                    await module.run(ctx)
            except BudgetExceeded as exc:
                await ctx.log(f"{exc}; remaining checks skipped.", "warning")
                status, error = "partial", str(exc)
                break
            except Exception as exc:  # noqa: BLE001 - one broken check must not kill the scan
                await ctx.log(f"Check '{label}' failed: {type(exc).__name__}: {exc}", "error")
            done += weight

        await ctx.emit("phase", phase="Scoring and generating remediation", progress=97)
        findings = sorted(ctx.findings, key=lambda f: (SEVERITY_RANK[f.severity], -f.cvss_score, f.check_id))
        attach_remediation(findings, ctx.technologies)
        summary = risk_summary(findings)
        stats = {
            "requests": client.stats.requests,
            "errors": client.stats.errors,
            "bytes_received": client.stats.bytes_received,
            "duration_seconds": round(time.monotonic() - started, 2),
            "pages_crawled": len(ctx.pages),
            "injection_points": len(ctx.injection_points),
            "api_endpoints": len(ctx.api_endpoints),
        }
        await ctx.emit("phase", phase="Done", progress=100)
        return ScanResult(ctx.target, scope.to_dict(), findings, summary, dict(ctx.technologies),
                          stats, log, status, error)
