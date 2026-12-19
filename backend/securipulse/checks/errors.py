"""Verbose error / stack trace disclosure (passive).

Runs after crawling and probing and looks through every response the scanner
received for framework stack traces and debug pages.
"""

from __future__ import annotations

import re

from ..context import ScanContext
from ..cvss import V
from ..models import Finding
from ..utils import snippet

NAME = "Error disclosure"
A05 = "A05:2021 Security Misconfiguration"

SIGNATURES = [
    (re.compile(r"Traceback \(most recent call last\)"), "Python traceback"),
    (re.compile(r"at [\w$.<>]+ \((?:/|[A-Z]:\\)[^)]+\.(?:js|ts):\d+:\d+\)"), "Node.js stack trace"),
    (re.compile(r"Exception in thread \"|at java\.|at org\.springframework\.", re.I), "Java stack trace"),
    (re.compile(r"<b>(?:Fatal error|Warning|Notice|Parse error)</b>:.+? in <b>/", re.I | re.S), "PHP error"),
    (re.compile(r"Server Error in '/' Application|System\.Web\.HttpException"), "ASP.NET error"),
    (re.compile(r"Whoops! There was an error|Illuminate\\\\"), "Laravel debug page"),
    (re.compile(r"You're seeing this error because you have <code>DEBUG = True</code>"), "Django debug page"),
]
WERKZEUG_DEBUGGER = re.compile(r"Werkzeug Debugger|__debugger__=yes", re.I)


async def run(ctx: ScanContext) -> None:
    reported: set[str] = set()
    for resp in list(ctx.client.history):
        if not resp.body or resp.status == 0:
            continue
        text = resp.text[:300_000]
        if WERKZEUG_DEBUGGER.search(text):
            await ctx.add(Finding(
                "errors.debugger", "Interactive debugger exposed (Werkzeug)", A05, "CWE-489", resp.url,
                "The Werkzeug interactive debugger is enabled. Anyone who reaches it can execute "
                "arbitrary Python code on the server.",
                evidence=snippet(text, "Werkzeug"), cvss_vector=V["rce"], confidence="firm"))
        for rx, label in SIGNATURES:
            m = rx.search(text)
            if m and label not in reported:
                reported.add(label)
                await ctx.add(Finding(
                    "errors.stack_trace", f"Verbose error message ({label})", A05, "CWE-209", resp.url,
                    "The application returns internal error details (stack traces, file paths, "
                    "library versions, sometimes SQL queries) to the client. This helps attackers map "
                    "the code and confirm injection points.",
                    evidence=snippet(text, m.group(0), 160),
                    cvss_vector=V["info_medium"], confidence="confirmed",
                    request=f"{resp.method} {resp.url} -> HTTP {resp.status}"))
