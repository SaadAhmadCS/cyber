"""Cookie security flag audit (passive).

Inspects every Set-Cookie header seen during the scan (main page and crawled
pages) for the Secure, HttpOnly and SameSite attributes.
"""

from __future__ import annotations

import re

from ..context import ScanContext
from ..cvss import V
from ..models import Finding

NAME = "Cookie flags"
A05 = "A05:2021 Security Misconfiguration"
A07 = "A07:2021 Identification and Authentication Failures"

SESSION_HINT = re.compile(
    r"sess|sid$|^sid|auth|token|jwt|login|remember|connect\.sid|phpsessid|jsessionid|aspxauth|csrf|xsrf",
    re.I)


def parse_set_cookie(header: str) -> tuple[str, dict[str, str]]:
    parts = [p.strip() for p in header.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs: dict[str, str] = {}
    for p in parts[1:]:
        if not p:
            continue
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return name, attrs


async def run(ctx: ScanContext) -> None:
    seen: dict[str, tuple[str, str]] = {}
    # One fresh, cookie-less request so that authenticated scans (where we send
    # a session cookie) still observe how the server issues new session cookies.
    if "cookie" in {k.lower() for k in ctx.options.extra_headers}:
        await ctx.client.get(ctx.target, headers={"Cookie": ""})
    responses = [r for r in ([ctx.baseline] if ctx.baseline else []) + list(ctx.pages.values())]
    responses += [r for r in ctx.client.history if r.set_cookies]
    for resp in responses:
        for raw in resp.set_cookies:
            name, _ = parse_set_cookie(raw)
            if name and name not in seen:
                seen[name] = (raw, resp.url)

    for name, (raw, url) in seen.items():
        _, attrs = parse_set_cookie(raw)
        # Deletion cookies (expired / max-age=0) do not matter.
        if attrs.get("max-age") == "0":
            continue
        is_session = bool(SESSION_HINT.search(name))
        evidence = f"Set-Cookie: {raw}"[:400]
        if "httponly" not in attrs and is_session:
            await ctx.add(Finding(
                "cookies.httponly", f"Session cookie '{name}' without HttpOnly", A07, "CWE-1004", url,
                f"The cookie '{name}' looks like a session/authentication cookie but is readable from "
                "JavaScript. Any XSS flaw can steal it and hijack the user's session.",
                evidence=evidence, parameter=name, cvss_vector=V["cookie_httponly_session"],
                confidence="confirmed"))
        if ctx.is_https and "secure" not in attrs:
            await ctx.add(Finding(
                "cookies.secure", f"Cookie '{name}' without Secure flag", A05, "CWE-614", url,
                f"The cookie '{name}' may be sent over plaintext HTTP, where it can be intercepted.",
                evidence=evidence, parameter=name, cvss_vector=V["cookie_flag"], confidence="confirmed"))
        samesite = attrs.get("samesite", "").lower()
        if not samesite and is_session:
            await ctx.add(Finding(
                "cookies.samesite", f"Session cookie '{name}' without SameSite attribute", A05,
                "CWE-1275", url,
                f"'{name}' has no explicit SameSite attribute, so older browsers send it on cross-site "
                "requests, which enables Cross-Site Request Forgery (CSRF).",
                evidence=evidence, parameter=name, cvss_vector=V["cookie_samesite"], confidence="firm"))
        elif samesite == "none" and "secure" not in attrs:
            await ctx.add(Finding(
                "cookies.samesite", f"Cookie '{name}' uses SameSite=None without Secure", A05,
                "CWE-1275", url,
                "Browsers reject SameSite=None cookies that are not Secure, and the setting sends the "
                "cookie on every cross-site request.",
                evidence=evidence, parameter=name, cvss_vector=V["cookie_samesite"]))
