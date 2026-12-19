"""Server / technology fingerprinting and information disclosure (passive).

Identifies the technology stack from headers, cookies and HTML. The detected
stack drives stack-specific remediation (Nginx vs Apache vs Express ...).
Version numbers exposed in banners are reported as information disclosure.
"""

from __future__ import annotations

import re

from ..context import ScanContext
from ..cvss import V
from ..models import Finding

NAME = "Fingerprinting"
A05 = "A05:2021 Security Misconfiguration"
VERSION_RE = re.compile(r"\d+\.\d+")

HEADER_TECH = [
    ("server", re.compile(r"nginx(?:/([\d.]+))?", re.I), "Nginx"),
    ("server", re.compile(r"apache(?:/([\d.]+))?", re.I), "Apache"),
    ("server", re.compile(r"microsoft-iis(?:/([\d.]+))?", re.I), "IIS"),
    ("server", re.compile(r"werkzeug(?:/([\d.]+))?", re.I), "Flask/Werkzeug"),
    ("server", re.compile(r"gunicorn(?:/([\d.]+))?", re.I), "Gunicorn"),
    ("server", re.compile(r"uvicorn", re.I), "Uvicorn"),
    ("server", re.compile(r"cloudflare", re.I), "Cloudflare"),
    ("server", re.compile(r"caddy", re.I), "Caddy"),
    ("x-powered-by", re.compile(r"php(?:/([\d.]+))?", re.I), "PHP"),
    ("x-powered-by", re.compile(r"express", re.I), "Express"),
    ("x-powered-by", re.compile(r"next\.js", re.I), "Next.js"),
    ("x-powered-by", re.compile(r"asp\.net", re.I), "ASP.NET"),
    ("x-powered-by", re.compile(r"flask(?:/([\d.]+))?", re.I), "Flask"),
    ("x-aspnet-version", re.compile(r"([\d.]+)"), "ASP.NET"),
]
COOKIE_TECH = {
    "phpsessid": "PHP", "jsessionid": "Java", "connect.sid": "Express",
    "csrftoken": "Django", "laravel_session": "Laravel",
    "asp.net_sessionid": "ASP.NET", "session": "Flask",
}
HTML_TECH = [
    (re.compile(r"/_next/static/", re.I), "Next.js"),
    (re.compile(r"__NEXT_DATA__", re.I), "Next.js"),
    (re.compile(r"ng-version=|<app-root", re.I), "Angular"),
    (re.compile(r"data-reactroot|react-dom", re.I), "React"),
    (re.compile(r"wp-content/|wp-includes/", re.I), "WordPress"),
    (re.compile(r"csrfmiddlewaretoken", re.I), "Django"),
    (re.compile(r"juice.?shop", re.I), "OWASP Juice Shop"),
    (re.compile(r"Damn Vulnerable Web Application", re.I), "DVWA"),
]
GENERATOR_RE = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)


def detect(ctx: ScanContext) -> None:
    responses = ([ctx.baseline] if ctx.baseline else []) + list(ctx.pages.values())
    for resp in responses:
        if resp is None or resp.status == 0:
            continue
        for header, rx, tech in HEADER_TECH:
            val = resp.header(header)
            if val and (m := rx.search(val)):
                version = m.group(1) if m.groups() and m.group(1) else ""
                ctx.technologies.setdefault(tech, version)
        for raw in resp.set_cookies:
            name = raw.split("=", 1)[0].strip().lower()
            if name in COOKIE_TECH:
                ctx.technologies.setdefault(COOKIE_TECH[name], "")
        if resp.is_html:
            text = resp.text[:200_000]
            for rx, tech in HTML_TECH:
                if rx.search(text):
                    ctx.technologies.setdefault(tech, "")
            if m := GENERATOR_RE.search(text):
                ctx.technologies.setdefault(m.group(1).split(" ")[0], m.group(1))
    if "Flask/Werkzeug" in ctx.technologies:
        ctx.technologies.setdefault("Flask", "")


async def run(ctx: ScanContext) -> None:
    detect(ctx)
    resp = ctx.baseline
    if resp is None or resp.status == 0:
        return
    for header in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        val = resp.header(header)
        if not val:
            continue
        if header == "server" and not VERSION_RE.search(val):
            continue  # "Server: nginx" without version is fine
        await ctx.add(Finding(
            f"info.banner_{header.replace('-', '_')}",
            f"Technology/version disclosed in '{header}' header", A05, "CWE-200", resp.url,
            f"The response header '{header}: {val}' tells attackers exactly which software "
            "(and often which version) runs the site, so they can look up matching public exploits.",
            evidence=f"{header}: {val}", parameter=header, cvss_vector=V["info_low"],
            confidence="confirmed"))
    if ctx.technologies:
        await ctx.log("Detected stack: " + ", ".join(
            f"{k} {v}".strip() for k, v in ctx.technologies.items()))
