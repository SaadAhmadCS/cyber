"""Sensitive file and directory exposure (active, read-only GET requests).

Requests a curated list of well-known sensitive paths. A path is only reported
when the response CONTENT matches what that file really looks like (e.g. a
``.git/HEAD`` must start with ``ref:``), and when it differs from the site's
catch-all "not found" page. This content validation is what keeps the false
positive rate low on single page applications that answer 200 OK for any URL.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import Callable

from ..context import ScanContext
from ..cvss import V
from ..http import Response
from ..models import Finding
from ..utils import html_title, snippet

NAME = "Sensitive file exposure"
A05 = "A05:2021 Security Misconfiguration"
A01 = "A01:2021 Broken Access Control"

DIR_LISTING_RE = re.compile(r"<title>\s*(Index of /|listing directory /|Directory listing for /)", re.I)
ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}\s*=\s*\S", re.M)


def _not_html(r: Response) -> bool:
    head = r.body[:512].lower()
    return b"<html" not in head and b"<!doctype" not in head


@dataclass
class Probe:
    path: str
    check_id: str
    title: str
    validate: Callable[[Response], bool]
    vector: str | None
    description: str
    cwe: str = "CWE-538"
    category: str = A05


PROBES: list[Probe] = [
    Probe("/.git/HEAD", "exposure.git", "Git repository exposed (/.git/)",
          lambda r: r.text.lstrip().startswith("ref: refs/") or bool(re.fullmatch(r"[0-9a-f]{40}\s*", r.text)),
          V["source_exposed"],
          "The .git directory is publicly readable. Attackers can download the full source code and "
          "history, including any committed secrets, with tools like git-dumper."),
    Probe("/.git/config", "exposure.git", "Git repository exposed (/.git/)",
          lambda r: "[core]" in r.text and _not_html(r), V["source_exposed"],
          "The .git directory is publicly readable. Attackers can download the full source code."),
    Probe("/.env", "exposure.env", "Environment file (.env) with secrets exposed",
          lambda r: _not_html(r) and len(ENV_LINE_RE.findall(r.text)) >= 2, V["secrets_exposed"],
          "The .env file is downloadable. It usually contains database passwords, API keys and "
          "signing secrets, which lead directly to a full compromise.", "CWE-312"),
    Probe("/.env.production", "exposure.env", "Environment file (.env) with secrets exposed",
          lambda r: _not_html(r) and len(ENV_LINE_RE.findall(r.text)) >= 2, V["secrets_exposed"],
          "A production .env file is downloadable and likely contains live secrets.", "CWE-312"),
    Probe("/.svn/entries", "exposure.svn", "Subversion metadata exposed (/.svn/)",
          lambda r: _not_html(r) and (r.text.strip()[:2].isdigit() or "svn:" in r.text),
          V["source_exposed"], "SVN metadata allows reconstruction of the source code."),
    Probe("/.DS_Store", "exposure.ds_store", "macOS .DS_Store file exposed",
          lambda r: r.body[4:8] == b"Bud1", V["info_low"],
          "The .DS_Store file lists file names in the directory, revealing hidden files."),
    Probe("/backup.sql", "exposure.backup", "Database backup/dump downloadable",
          lambda r: _not_html(r) and bool(re.search(r"CREATE TABLE|INSERT INTO", r.text[:20000], re.I)),
          V["secrets_exposed"], "A database dump is publicly downloadable, exposing all stored data.",
          "CWE-530"),
    Probe("/dump.sql", "exposure.backup", "Database backup/dump downloadable",
          lambda r: _not_html(r) and bool(re.search(r"CREATE TABLE|INSERT INTO", r.text[:20000], re.I)),
          V["secrets_exposed"], "A database dump is publicly downloadable, exposing all stored data.",
          "CWE-530"),
    Probe("/db.sql", "exposure.backup", "Database backup/dump downloadable",
          lambda r: _not_html(r) and bool(re.search(r"CREATE TABLE|INSERT INTO", r.text[:20000], re.I)),
          V["secrets_exposed"], "A database dump is publicly downloadable, exposing all stored data.",
          "CWE-530"),
    Probe("/backup.zip", "exposure.backup", "Backup archive downloadable",
          lambda r: r.body[:4] == b"PK\x03\x04", V["source_exposed"],
          "A backup archive is publicly downloadable and may contain source code or data.", "CWE-530"),
    Probe("/config.php.bak", "exposure.config_backup", "Backup of server-side config file exposed",
          lambda r: "<?php" in r.text, V["secrets_exposed"],
          "A backup copy of a PHP configuration file is served as plain text, revealing credentials.",
          "CWE-530"),
    Probe("/wp-config.php.bak", "exposure.config_backup", "Backup of server-side config file exposed",
          lambda r: "<?php" in r.text, V["secrets_exposed"],
          "A backup copy of wp-config.php is served as plain text, revealing database credentials.",
          "CWE-530"),
    Probe("/config/config.inc.php.bak", "exposure.config_backup", "Backup of server-side config file exposed",
          lambda r: "<?php" in r.text, V["secrets_exposed"],
          "A backup copy of a PHP configuration file is served as plain text.", "CWE-530"),
    Probe("/phpinfo.php", "exposure.phpinfo", "phpinfo() page exposed",
          lambda r: "phpinfo()" in r.text or ("PHP Version" in r.text and "PHP License" in r.text),
          V["info_medium"],
          "phpinfo() reveals PHP configuration, loaded modules, environment variables and paths."),
    Probe("/info.php", "exposure.phpinfo", "phpinfo() page exposed",
          lambda r: "phpinfo()" in r.text or ("PHP Version" in r.text and "PHP License" in r.text),
          V["info_medium"],
          "phpinfo() reveals PHP configuration, loaded modules, environment variables and paths."),
    Probe("/server-status", "exposure.server_status", "Apache server-status page exposed",
          lambda r: "Apache Server Status" in r.text, V["info_medium"],
          "server-status shows live requests, client IPs and internal URLs."),
    Probe("/actuator/env", "exposure.actuator", "Spring Boot actuator endpoint exposed",
          lambda r: "propertySources" in r.text or "activeProfiles" in r.text, V["secrets_exposed"],
          "The actuator /env endpoint exposes configuration properties, often including secrets."),
    Probe("/metrics", "exposure.metrics", "Application metrics endpoint exposed",
          lambda r: _not_html(r) and "# HELP " in r.text and "# TYPE " in r.text, V["info_medium"],
          "Prometheus metrics are public. They reveal internal component names, versions, traffic "
          "volumes and sometimes business data."),
    Probe("/swagger.json", "exposure.api_docs", "API documentation (OpenAPI/Swagger) exposed",
          lambda r: '"swagger"' in r.text or '"openapi"' in r.text, V["info_low"],
          "The full API specification is public, which maps every endpoint and parameter for attackers."),
    Probe("/openapi.json", "exposure.api_docs", "API documentation (OpenAPI/Swagger) exposed",
          lambda r: '"swagger"' in r.text or '"openapi"' in r.text, V["info_low"],
          "The full API specification is public, which maps every endpoint and parameter for attackers."),
    Probe("/api-docs/", "exposure.api_docs", "API documentation (OpenAPI/Swagger) exposed",
          lambda r: "swagger-ui" in r.text.lower() or '"openapi"' in r.text, V["info_low"],
          "Interactive API documentation is public, mapping endpoints and parameters for attackers."),
    Probe("/api/docs", "exposure.api_docs", "API documentation (OpenAPI/Swagger) exposed",
          lambda r: "swagger-ui" in r.text.lower() or '"openapi"' in r.text or '"swagger"' in r.text,
          V["info_low"],
          "Interactive API documentation is public, mapping endpoints and parameters for attackers."),
    Probe("/swagger-ui.html", "exposure.api_docs", "API documentation (OpenAPI/Swagger) exposed",
          lambda r: "swagger-ui" in r.text.lower(), V["info_low"],
          "Interactive API documentation is public, mapping endpoints and parameters for attackers."),
    Probe("/admin", "exposure.admin", "Administrative interface publicly reachable",
          lambda r: r.is_html and bool(re.search(r"admin", html_title(r.text), re.I)), None,
          "An admin login page is reachable from the network. Restrict it by IP/VPN and enforce MFA.",
          "CWE-284", A01),
    Probe("/administrator/", "exposure.admin", "Administrative interface publicly reachable",
          lambda r: r.is_html and bool(re.search(r"admin", html_title(r.text), re.I)), None,
          "An admin login page is reachable from the network. Restrict it by IP/VPN and enforce MFA.",
          "CWE-284", A01),
    Probe("/crossdomain.xml", "exposure.crossdomain", "Permissive Flash cross-domain policy",
          lambda r: bool(re.search(r'allow-access-from\s+domain="\*"', r.text)), V["cors_wildcard"],
          "crossdomain.xml allows any domain to read data from this site via legacy plugins."),
]

LISTING_DIRS = ["/ftp", "/backup/", "/backups/", "/uploads/", "/files/", "/config/", "/logs/",
                "/tmp/", "/static/", "/assets/", "/docs/"]


async def _establish_soft404(ctx: ScanContext) -> None:
    from ..utils import canary
    resp = await ctx.client.get(ctx.url(f"/{canary('nf', 12)}.html"), record=False)
    if resp.status:
        ctx.soft404 = (resp.status, len(resp.body), html_title(resp.text))
        if resp.status == 200:
            await ctx.log("Site returns HTTP 200 for unknown paths (single page app); "
                          "content validation is used to avoid false positives.")


async def _check(ctx: ScanContext, probe: Probe) -> None:
    resp = await ctx.client.get(ctx.url(probe.path), allow_redirects=False)
    if resp.status != 200 or not resp.body:
        return
    if ctx.is_soft_404(resp) and probe.check_id not in ("exposure.git", "exposure.env"):
        return
    try:
        ok = probe.validate(resp)
    except Exception:  # noqa: BLE001
        ok = False
    if ok:
        # Several probe paths map to one issue (e.g. /.git/HEAD and /.git/config):
        # report it once per site.
        seen = ctx.__dict__.setdefault("_exposure_seen", set())
        if probe.check_id in seen:
            return
        seen.add(probe.check_id)
        await ctx.add(Finding(
            probe.check_id, probe.title, probe.category, probe.cwe, resp.url, probe.description,
            evidence=f"GET {probe.path} -> 200, {len(resp.body)} bytes\n" + resp.text[:300],
            cvss_vector=probe.vector, confidence="confirmed", request=f"GET {probe.path}"))


async def _check_listing(ctx: ScanContext, path: str) -> None:
    resp = await ctx.client.get(ctx.url(path))
    if resp.status == 200 and resp.is_html and DIR_LISTING_RE.search(resp.text[:4000]):
        await ctx.add(Finding(
            "exposure.dir_listing", f"Directory listing enabled ({path})", A05, "CWE-548", resp.url,
            "The web server lists the contents of this directory, so attackers can browse and download "
            "files that were never meant to be linked (backups, documents, keys).",
            evidence=snippet(resp.text, "<title>", 120), parameter=path, cvss_vector=V["dir_listing"],
            confidence="confirmed", request=f"GET {path}"))


async def _robots(ctx: ScanContext) -> None:
    resp = await ctx.client.get(ctx.url("/robots.txt"), allow_redirects=False)
    if resp.status != 200 or not _not_html(resp):
        return
    hidden = re.findall(r"(?im)^\s*disallow:\s*(/\S+)", resp.text)
    interesting = [p for p in hidden if re.search(r"admin|backup|private|secret|config|ftp|internal|old|test", p, re.I)]
    for p in hidden[:15]:
        path = p.split("*")[0]
        if path and path != "/" and path not in ctx.options.seed_paths:
            ctx.options.seed_paths.append(path)
    if interesting:
        await ctx.add(Finding(
            "exposure.robots", "robots.txt reveals sensitive paths", A05, "CWE-200", resp.url,
            "robots.txt is public and lists paths the owner wanted hidden. It is a map for attackers, "
            "not an access control.", evidence="\n".join(f"Disallow: {p}" for p in interesting[:10]),
            cvss_vector=None, confidence="confirmed"))


async def run(ctx: ScanContext) -> None:
    await _establish_soft404(ctx)
    await _robots(ctx)
    tasks = [_check(ctx, p) for p in PROBES] + [_check_listing(ctx, d) for d in LISTING_DIRS]
    await asyncio.gather(*tasks)
