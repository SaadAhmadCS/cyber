"""Reflected Cross-Site Scripting detection (active, non-destructive).

Method, for every discovered parameter:

1. Send a unique alphanumeric canary (e.g. ``sp4k2x9q1m``). If it is not
   reflected in the response, stop: the parameter cannot cause reflected XSS.
2. Send ``<canary><spx<id>>`` - a made-up, harmless HTML element. If the
   element comes back *unencoded* inside an HTML response, the application
   writes user input into HTML without output encoding: an attacker could
   inject ``<script>`` instead. No script is ever sent.
3. If the canary sits inside a tag attribute or a <script> block, send
   ``<canary>"'`` and check whether the quotes come back unencoded, which
   allows breaking out of the attribute/string.

This never stores anything (only GET requests unless POST testing is enabled)
and never executes code in any browser.
"""

from __future__ import annotations

import asyncio
import re

from ..context import ScanContext
from ..cvss import V
from ..models import Finding
from ..utils import canary, snippet
from .injection_common import describe, send, testable_points

NAME = "Reflected XSS"
A03 = "A03:2021 Injection"


def _context(text: str, marker: str) -> str:
    idx = text.find(marker)
    if idx < 0:
        return "unknown"
    before = text[:idx]
    if before.lower().rfind("<script") > before.lower().rfind("</script"):
        return "inside <script> block"
    last_lt, last_gt = before.rfind("<"), before.rfind(">")
    if last_lt > last_gt:
        return "inside an HTML tag attribute"
    return "HTML body"


async def _test(ctx: ScanContext, point) -> None:
    c = canary("sp", 10)
    r1 = await send(ctx, point, c)
    if r1.status == 0 or c not in r1.text:
        return
    tag = canary("spx", 6)
    # Probe 1: angle brackets only (HTML body context). Quotes are kept out of
    # this probe on purpose: they can break unrelated SQL on the same parameter
    # and hide the reflection behind an error page.
    payload = f"{c}<{tag}>"
    r2 = await send(ctx, point, payload)
    if r2.status and r2.is_html and f"<{tag}>" in r2.text:
        text = r2.text
        where = _context(text, f"<{tag}>")
        await ctx.add(Finding(
            "xss.reflected", "Reflected Cross-Site Scripting (XSS)", A03, "CWE-79", point.url,
            f"The parameter '{point.param}' is reflected into the HTML page without output encoding "
            f"({where}). An attacker can craft a link that runs JavaScript in the victim's browser "
            "to steal session cookies, capture keystrokes or perform actions as the user.",
            evidence=snippet(text, f"<{tag}>", 100), parameter=point.param,
            cvss_vector=V["xss_reflected"], confidence="confirmed",
            request=f"{describe(point)} = {payload!r}"))
        return
    # Probe 2: quotes, for attribute / JavaScript string contexts where < > may be encoded.
    if _context(r1.text, c) == "HTML body":
        return
    payload = f"{c}\"'"
    r3 = await send(ctx, point, payload)
    if r3.status and r3.is_html and (c + '"' in r3.text or c + "'" in r3.text) \
            and _context(r3.text, c) != "HTML body":
        where = _context(r3.text, c)
        await ctx.add(Finding(
            "xss.reflected", "Reflected XSS (attribute/script context)", A03, "CWE-79", point.url,
            f"The parameter '{point.param}' is reflected {where} and quote characters are not "
            "encoded, so an attacker can break out of the string and add event handlers or script.",
            evidence=snippet(r3.text, c, 100), parameter=point.param, cvss_vector=V["xss_reflected"],
            confidence="firm", request=f"{describe(point)} = {payload!r}"))


async def run(ctx: ScanContext) -> None:
    if not ctx.options.active_tests:
        return
    points = testable_points(ctx)
    sem = asyncio.Semaphore(4)

    async def guarded(p):
        async with sem:
            if not ctx.cancelled.is_set():
                await _test(ctx, p)

    await asyncio.gather(*(guarded(p) for p in points))
