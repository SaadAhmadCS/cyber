"""HTTP security header audit (passive).

Checks the main document response for the headers recommended by the OWASP
Secure Headers Project: Content-Security-Policy, Strict-Transport-Security,
X-Frame-Options / frame-ancestors, X-Content-Type-Options, Referrer-Policy and
Permissions-Policy. Also flags weak values (e.g. CSP with 'unsafe-inline').
"""

from __future__ import annotations

import re

from ..context import ScanContext
from ..cvss import V
from ..models import Finding

NAME = "Security headers"
A05 = "A05:2021 Security Misconfiguration"


def _csp_directives(csp: str) -> dict[str, str]:
    out = {}
    for part in csp.split(";"):
        part = part.strip()
        if not part:
            continue
        name, _, value = part.partition(" ")
        out[name.lower()] = value.strip().lower()
    return out


async def run(ctx: ScanContext) -> None:
    resp = ctx.baseline
    if resp is None or resp.status == 0:
        return
    url = resp.url
    hdr_dump = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())[:800]

    csp = resp.header("content-security-policy")
    csp_ro = resp.header("content-security-policy-report-only")
    directives = _csp_directives(csp) if csp else {}
    if not csp:
        desc = ("The response has no Content-Security-Policy header. CSP is the main browser-side "
                "defence that limits which scripts may run, so any XSS flaw becomes fully exploitable.")
        if csp_ro:
            desc += " A report-only policy exists but is not enforced."
        await ctx.add(Finding(
            "headers.csp_missing", "Content-Security-Policy header missing", A05, "CWE-693",
            url, desc, evidence=hdr_dump, cvss_vector=V["missing_csp"], confidence="confirmed"))
    else:
        script_src = directives.get("script-src", directives.get("default-src", ""))
        weak = [w for w in ("'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:", "https:")
                if re.search(r"(^|\s)" + re.escape(w) + r"(\s|$)", script_src)]
        if weak and "'strict-dynamic'" not in script_src and "nonce-" not in script_src:
            await ctx.add(Finding(
                "headers.csp_weak", "Weak Content-Security-Policy", A05, "CWE-693", url,
                f"The script-src policy allows {', '.join(weak)}, which lets injected scripts run "
                "and largely defeats the purpose of CSP.",
                evidence=f"Content-Security-Policy: {csp}"[:600], cvss_vector=V["cors_wildcard"]))

    if ctx.is_https:
        hsts = resp.header("strict-transport-security")
        if not hsts:
            await ctx.add(Finding(
                "headers.hsts_missing", "Strict-Transport-Security (HSTS) header missing", A05,
                "CWE-319", url,
                "Without HSTS, a user who types the domain or follows an http:// link can be "
                "downgraded to plaintext HTTP by an attacker on the same network (SSL stripping).",
                evidence=hdr_dump, cvss_vector=V["no_hsts"], confidence="confirmed"))
        else:
            m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
            if not m or int(m.group(1)) < 15552000:
                await ctx.add(Finding(
                    "headers.hsts_short", "HSTS max-age shorter than 180 days", A05, "CWE-319", url,
                    "The HSTS policy expires too quickly to give lasting protection. "
                    "Use at least max-age=31536000 (one year).",
                    evidence=f"Strict-Transport-Security: {hsts}", cvss_vector=V["cors_wildcard"]))

    xfo = resp.header("x-frame-options")
    fa = directives.get("frame-ancestors")
    if resp.is_html and not xfo and not fa:
        await ctx.add(Finding(
            "headers.clickjacking", "Clickjacking protection missing (X-Frame-Options / frame-ancestors)",
            A05, "CWE-1021", url,
            "The page can be embedded in an <iframe> on any site. Attackers can overlay invisible "
            "frames to trick users into clicking buttons (clickjacking).",
            evidence=hdr_dump, cvss_vector=V["clickjacking"], confidence="confirmed"))

    xcto = resp.header("x-content-type-options")
    if not xcto or xcto.strip().lower() != "nosniff":
        await ctx.add(Finding(
            "headers.nosniff_missing", "X-Content-Type-Options: nosniff missing", A05, "CWE-693", url,
            "Browsers may MIME-sniff responses and execute uploaded or user-controlled content as "
            "script or HTML.", evidence=f"X-Content-Type-Options: {xcto or '(absent)'}",
            cvss_vector=V["nosniff"], confidence="confirmed"))

    rp = resp.header("referrer-policy")
    if not rp or rp.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
        await ctx.add(Finding(
            "headers.referrer_policy", "Referrer-Policy missing or permissive", A05, "CWE-200", url,
            "Full URLs (which can contain tokens, IDs or search terms) may leak to third-party sites "
            "through the Referer header.", evidence=f"Referrer-Policy: {rp or '(absent)'}",
            cvss_vector=V["referrer"], confidence="confirmed"))

    pp = resp.header("permissions-policy") or resp.header("feature-policy")
    if not pp:
        await ctx.add(Finding(
            "headers.permissions_policy", "Permissions-Policy header missing", A05, "CWE-693", url,
            "No Permissions-Policy restricts powerful browser features (camera, microphone, "
            "geolocation, payment) for this site and embedded third-party content.",
            evidence="Permissions-Policy: (absent)", cvss_vector=None, confidence="confirmed"))

    xxp = resp.header("x-xss-protection")
    if xxp and xxp.strip().startswith("1"):
        await ctx.add(Finding(
            "headers.xxss_deprecated", "Deprecated X-XSS-Protection header enabled", A05, "CWE-693", url,
            "The legacy XSS auditor has been removed from modern browsers and could itself introduce "
            "information leaks. Set 'X-XSS-Protection: 0' and rely on CSP instead.",
            evidence=f"X-XSS-Protection: {xxp}", cvss_vector=None))
