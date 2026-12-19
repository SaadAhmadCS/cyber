"""Command line interface.

    python -m securipulse scan http://localhost:3001 --pdf report.pdf --json report.json
    python -m securipulse verify-token example.com
    python -m securipulse serve --port 8000
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import textwrap

from . import __version__
from .config import get_settings
from .context import ScanOptions
from .scope import ScopeError, check_scope, verification_instructions

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;91m", "medium": "\033[1;93m",
          "low": "\033[1;96m", "info": "\033[0;37m"}
RESET, BOLD, DIM, GREEN = "\033[0m", "\033[1m", "\033[2m", "\033[92m"

BANNER = r"""
   ____                       _ ____        _
  / ___|  ___  ___ _   _ _ __(_)  _ \ _   _| |___  ___
  \___ \ / _ \/ __| | | | '__| | |_) | | | | / __|/ _ \
   ___) |  __/ (__| |_| | |  | |  __/| |_| | \__ \  __/
  |____/ \___|\___|\__,_|_|  |_|_|    \__,_|_|___/\___|
"""


def _c(text: str, sev: str, enabled: bool) -> str:
    return f"{COLORS.get(sev, '')}{text}{RESET}" if enabled else text


def _parse_headers(values: list[str]) -> dict[str, str]:
    out = {}
    for v in values or []:
        if ":" not in v:
            raise SystemExit(f"Invalid --header {v!r}; use 'Name: value'")
        k, val = v.split(":", 1)
        out[k.strip()] = val.strip()
    return out


async def _scan(args: argparse.Namespace) -> int:
    color = sys.stdout.isatty() and not args.no_color
    if not args.authorized:
        print("Refusing to scan: confirm you own or are authorized to test the target with --authorized.")
        return 2
    settings = get_settings()
    try:
        scope = await check_scope(args.target, settings)
    except ScopeError as exc:
        print(f"Invalid target: {exc}")
        return 2
    if not scope.allowed:
        print(f"Target not in scope: {scope.reason}")
        return 3

    options = ScanOptions(
        max_pages=args.max_pages, max_depth=args.max_depth, port_scan=not args.no_ports,
        active_tests=not args.passive, test_post_forms=args.allow_post,
        extra_headers=_parse_headers(args.header), seed_paths=args.seed or [],
    )
    from .engine import run_scan

    last_phase = [""]

    def on_event(ev: dict) -> None:
        if args.quiet:
            return
        if ev["type"] == "phase" and ev["phase"] != last_phase[0]:
            last_phase[0] = ev["phase"]
            print(f"{DIM}[{ev['progress']:>3}%]{RESET} {ev['phase']}" if color else f"[{ev['progress']:>3}%] {ev['phase']}")
        elif ev["type"] == "finding":
            f = ev["finding"]
            tag = _c(f" {f['severity'].upper():<8}", f["severity"], color)
            print(f"        {tag} {f['title']}" + (f"  [{f['parameter']}]" if f.get("parameter") else ""))
        elif ev["type"] == "log" and args.verbose:
            print(f"        {DIM if color else ''}- {ev['message']}{RESET if color else ''}")

    if not args.quiet:
        print(BANNER if color else "SecuriPulse")
        print(f"  v{__version__} | target: {scope.target} | scope: {scope.method}\n")
    result = await run_scan(args.target, options, settings=settings, emit=on_event, scope=scope)

    if args.ai:
        from .remediation import GeminiRemediator
        ai = GeminiRemediator(settings)
        for f in result.findings[: args.ai_limit]:
            f.remediation = await ai.remediate(f.to_dict(), result.technologies)

    s = result.summary
    if not args.quiet:
        print("\n" + "=" * 72)
        grade = f"Security score {s['score']}/100  Grade {s['grade']}  Risk {s['risk_level']}"
        print(f"  {BOLD if color else ''}{grade}{RESET if color else ''}")
        print("  " + "  ".join(_c(f"{k.upper()}: {v}", k, color) for k, v in s["counts"].items()))
        st = result.stats
        print(f"  {st['requests']} requests, {st['pages_crawled']} pages, {st['injection_points']} "
              f"injection points, {st['duration_seconds']}s")
        if result.technologies:
            print("  Stack: " + ", ".join(f"{k} {v}".strip() for k, v in result.technologies.items()))
        print("=" * 72)
        for i, f in enumerate(result.findings, 1):
            print(f"\n{i:>2}. " + _c(f"[{f.severity.upper()} {f.cvss_score}]", f.severity, color) + f" {f.title}")
            print(f"    {f.url}" + (f"  param={f.parameter}" if f.parameter else ""))
            print(f"    {f.category} | {f.cwe} | {f.cvss_vector or 'no CVSS (informational)'}")
            if args.verbose and f.remediation:
                for step in f.remediation["steps"]:
                    print(textwrap.fill(step, 88, initial_indent="      - ", subsequent_indent="        "))

    data = result.to_dict()
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, default=str)
        print(f"\n{GREEN if color else ''}JSON report written to {args.json}{RESET if color else ''}")
    if args.pdf:
        from .report.pdf import build_pdf
        import datetime as dt
        data["created_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
        with open(args.pdf, "wb") as fh:
            fh.write(build_pdf(data, settings))
        print(f"{GREEN if color else ''}PDF report written to {args.pdf}{RESET if color else ''}")
    if args.fail_on:
        order = ["info", "low", "medium", "high", "critical"]
        threshold = order.index(args.fail_on)
        if any(order.index(f.severity) >= threshold for f in result.findings):
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="securipulse", description="SecuriPulse web & API vulnerability scanner")
    parser.add_argument("--version", action="version", version=f"SecuriPulse {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="scan a target URL")
    sc.add_argument("target")
    sc.add_argument("--authorized", action="store_true",
                    help="confirm you own the target or have written permission to test it")
    sc.add_argument("--json", help="write JSON report to this file")
    sc.add_argument("--pdf", help="write PDF report to this file")
    sc.add_argument("--max-pages", type=int, default=40)
    sc.add_argument("--max-depth", type=int, default=3)
    sc.add_argument("--no-ports", action="store_true", help="skip the common port check")
    sc.add_argument("--passive", action="store_true", help="no XSS/SQLi probing")
    sc.add_argument("--allow-post", action="store_true", help="also probe POST forms (may change state)")
    sc.add_argument("--header", action="append", help="extra header, e.g. 'Cookie: PHPSESSID=...'")
    sc.add_argument("--seed", action="append", help="extra path or URL to include, e.g. /search?q=test")
    sc.add_argument("--ai", action="store_true", help="enrich findings with Gemini (needs GEMINI_API_KEY)")
    sc.add_argument("--ai-limit", type=int, default=10)
    sc.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                    help="exit code 1 if a finding at or above this severity exists (for CI pipelines)")
    sc.add_argument("-v", "--verbose", action="store_true")
    sc.add_argument("-q", "--quiet", action="store_true")
    sc.add_argument("--no-color", action="store_true")

    vt = sub.add_parser("verify-token", help="show the ownership token for a public domain")
    vt.add_argument("host")

    sv = sub.add_parser("serve", help="run the API server")
    sv.add_argument("--host", default=os.getenv("SECURIPULSE_HOST", "127.0.0.1"))
    sv.add_argument("--port", type=int, default=int(os.getenv("SECURIPULSE_PORT", "8000")))

    args = parser.parse_args(argv)
    if args.cmd == "scan":
        return asyncio.run(_scan(args))
    if args.cmd == "verify-token":
        info = verification_instructions(args.host)
        print(f"Token for {info['host']}: {info['token']}\n")
        print(f"Option 1 - file:  serve {info['file']['path']} containing the token")
        print(f"Option 2 - DNS:   TXT record on {info['dns']['name']} = {info['dns']['value']}")
        return 0
    if args.cmd == "serve":
        import uvicorn
        uvicorn.run("securipulse.api:app", host=args.host, port=args.port)
        return 0
    return 1
