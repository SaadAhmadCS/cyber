"""CORS misconfiguration check (active, read-only GET requests).

Sends requests with a foreign ``Origin`` header (an unresolvable ``.invalid``
domain, so nothing real is ever contacted) and with ``Origin: null``, and checks
whether the server reflects them in Access-Control-Allow-Origin, especially
together with Access-Control-Allow-Credentials: true.
"""

from __future__ import annotations

from ..context import ScanContext
from ..cvss import V
from ..models import Finding

NAME = "CORS policy"
A05 = "A05:2021 Security Misconfiguration"
A01 = "A01:2021 Broken Access Control"
EVIL = "https://attacker.securipulse.invalid"


async def _probe(ctx: ScanContext, url: str) -> None:
    for origin in (EVIL, "null"):
        resp = await ctx.client.get(url, headers={"Origin": origin}, allow_redirects=False)
        if resp.status == 0:
            return
        acao = (resp.header("access-control-allow-origin") or "").strip()
        acac = (resp.header("access-control-allow-credentials") or "").strip().lower() == "true"
        ev = (f"Request Origin: {origin}\nAccess-Control-Allow-Origin: {acao or '(absent)'}\n"
              f"Access-Control-Allow-Credentials: {resp.header('access-control-allow-credentials') or '(absent)'}")
        if acao == origin and acac:
            await ctx.add(Finding(
                "cors.reflected_credentials",
                "CORS reflects arbitrary origin with credentials" if origin != "null"
                else "CORS trusts the 'null' origin with credentials",
                A01, "CWE-942", url,
                "Any website can make authenticated cross-origin requests to this endpoint and read "
                "the responses with the victim's cookies, e.g. to steal personal data or CSRF tokens.",
                evidence=ev, cvss_vector=V["cors_creds"], confidence="confirmed",
                request=f"GET {url} with Origin: {origin}"))
            return
        if acao == origin:
            await ctx.add(Finding(
                "cors.reflected_origin", "CORS reflects arbitrary Origin header", A05, "CWE-942", url,
                "The server echoes any Origin back in Access-Control-Allow-Origin. Without credentials "
                "the impact is limited to public data, but this pattern often becomes critical once "
                "credentials are enabled.", evidence=ev, cvss_vector=V["cors_reflect"],
                confidence="confirmed", request=f"GET {url} with Origin: {origin}"))
            return
        if acao == "*" and origin == EVIL:
            # Report the wildcard policy once per site and list the endpoints.
            wl = ctx.__dict__.setdefault("_cors_wildcard_urls", [])
            wl.append(url)
            if len(wl) > 1:
                return
            await ctx.add(Finding(
                "cors.wildcard", "CORS allows any origin (Access-Control-Allow-Origin: *)", A05,
                "CWE-942", ctx.origin + "/",
                "Every website may read responses from this endpoint. This is acceptable for truly "
                "public APIs, but dangerous if the endpoint relies on network position or IP "
                "allow-listing for access control.", evidence=ev, cvss_vector=V["cors_wildcard"],
                confidence="confirmed"))
            return


async def run(ctx: ScanContext) -> None:
    urls = [ctx.target]
    # A few API endpoints, which is where CORS matters most.
    json_pages = [u for u, r in ctx.pages.items() if "json" in r.content_type]
    for u in json_pages[:3] + ctx.api_endpoints[:3]:
        if u not in urls:
            urls.append(u)
    for url in urls:
        await _probe(ctx, url)
