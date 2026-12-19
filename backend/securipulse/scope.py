"""Ethical guardrails: decide whether a target may be scanned at all.

A target is in scope only if ONE of these holds:

1. Its host name is on the configured allow-list (lab targets such as
   ``localhost``, ``juice-shop``, ``dvwa``), or
2. lab mode is on and every IP it resolves to is loopback or private (RFC1918 /
   ULA), i.e. a machine on your own lab network, or
3. the owner proved control of the domain by publishing an install-specific
   token, either as a file at ``/.well-known/securipulse.txt`` or as a DNS TXT
   record ``securipulse-verification=<token>``.

Some destinations are always refused, whatever the configuration: cloud
metadata endpoints, link-local, multicast, reserved and unspecified addresses,
and non-HTTP schemes. This also protects a hosted SecuriPulse instance from
being abused for SSRF.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

import aiohttp

from .config import Settings, get_settings

VERIFY_PATH = "/.well-known/securipulse.txt"
DNS_PREFIX = "securipulse-verification="

ALWAYS_BLOCKED_HOSTS = {
    "metadata.google.internal", "metadata", "169.254.169.254", "fd00:ec2::254",
}


class ScopeError(Exception):
    """Raised when a target is not authorized for scanning."""


@dataclass
class ScopeDecision:
    allowed: bool
    target: str
    host: str
    reason: str
    method: str = "none"          # allowlist | private-network | file-token | dns-token | none
    addresses: list[str] = field(default_factory=list)
    is_lab: bool = False          # loopback/private/allow-listed target

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def normalize_target(raw: str) -> str:
    """Validate and normalise a user supplied URL. Adds http:// if missing."""
    raw = (raw or "").strip()
    if not raw:
        raise ScopeError("Target URL is empty.")
    if "://" not in raw:
        raw = "http://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise ScopeError("Only http:// and https:// targets are supported.")
    if not parts.hostname:
        raise ScopeError("Target URL has no host name.")
    if parts.username or parts.password:
        raise ScopeError("Credentials inside the URL are not allowed; use an auth header instead.")
    path = parts.path or "/"
    return urlunsplit((parts.scheme, parts.netloc.lower(), path, parts.query, ""))


def verification_token(host: str, settings: Settings | None = None) -> str:
    """Deterministic per-install token the domain owner must publish."""
    settings = settings or get_settings()
    digest = hmac.new(settings.secret.encode(), host.lower().encode(), hashlib.sha256).hexdigest()
    return f"sp-{digest[:32]}"


def verification_instructions(host: str, settings: Settings | None = None) -> dict:
    token = verification_token(host, settings)
    return {
        "host": host,
        "token": token,
        "file": {"path": VERIFY_PATH, "content": token,
                 "example": f"https://{host}{VERIFY_PATH}"},
        "dns": {"type": "TXT", "name": host, "value": f"{DNS_PREFIX}{token}"},
    }


def _is_forbidden_ip(ip: ipaddress._BaseAddress) -> bool:
    return bool(
        ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified
        or str(ip) in ALWAYS_BLOCKED_HOSTS
    )


def _is_lab_ip(ip: ipaddress._BaseAddress) -> bool:
    return bool(ip.is_loopback or ip.is_private) and not _is_forbidden_ip(ip)


async def resolve(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeError(f"Could not resolve host {host!r}: {exc.strerror}") from exc
    return sorted({info[4][0] for info in infos})


async def _check_file_token(target: str, host: str, token: str, timeout: float) -> bool:
    parts = urlsplit(target)
    for scheme in dict.fromkeys([parts.scheme, "https", "http"]):
        url = f"{scheme}://{parts.netloc}{VERIFY_PATH}"
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout)) as s:
                async with s.get(url, allow_redirects=False) as r:
                    if r.status == 200:
                        body = (await r.text(errors="replace"))[:2048]
                        if token in body:
                            return True
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            continue
    return False


async def _check_dns_token(host: str, token: str) -> bool:
    try:
        import dns.asyncresolver  # type: ignore
    except ImportError:
        return False
    try:
        answers = await dns.asyncresolver.resolve(host, "TXT", lifetime=5)
    except Exception:  # noqa: BLE001 - any DNS failure simply means "not verified"
        return False
    for rdata in answers:
        txt = b"".join(rdata.strings).decode(errors="replace")
        if txt.strip() == f"{DNS_PREFIX}{token}":
            return True
    return False


async def check_scope(raw_target: str, settings: Settings | None = None,
                      verify_ownership: bool = True) -> ScopeDecision:
    """Decide whether ``raw_target`` may be scanned. Never raises for policy
    denials (returns allowed=False); raises ScopeError for malformed input."""
    settings = settings or get_settings()
    target = normalize_target(raw_target)
    host = (urlsplit(target).hostname or "").lower()

    if host in ALWAYS_BLOCKED_HOSTS:
        return ScopeDecision(False, target, host, "Cloud metadata endpoints are never scanned.")

    try:
        addresses = await resolve(host)
    except ScopeError as exc:
        return ScopeDecision(False, target, host, str(exc))

    ips = [ipaddress.ip_address(a.split("%")[0]) for a in addresses]
    if any(_is_forbidden_ip(ip) for ip in ips):
        return ScopeDecision(False, target, host,
                             "Target resolves to a link-local, multicast or reserved address; refused.",
                             addresses=addresses)

    all_lab = all(_is_lab_ip(ip) for ip in ips)

    if host in settings.allowed_hosts:
        return ScopeDecision(True, target, host, "Host is on the lab allow-list.",
                             "allowlist", addresses, is_lab=all_lab)

    if all_lab:
        if settings.allow_private_networks:
            return ScopeDecision(True, target, host,
                                 "Target is on a loopback/private lab network.",
                                 "private-network", addresses, is_lab=True)
        return ScopeDecision(False, target, host,
                             "Private network targets are disabled on this instance "
                             "(SECURIPULSE_ALLOW_PRIVATE_NETWORKS=false).", addresses=addresses)

    if not settings.require_verification:
        return ScopeDecision(True, target, host,
                             "Ownership verification disabled by administrator.",
                             "admin-override", addresses)

    if verify_ownership:
        token = verification_token(host, settings)
        if await _check_file_token(target, host, token, settings.timeout):
            return ScopeDecision(True, target, host, "Ownership verified via well-known file.",
                                 "file-token", addresses)
        if await _check_dns_token(host, token):
            return ScopeDecision(True, target, host, "Ownership verified via DNS TXT record.",
                                 "dns-token", addresses)

    return ScopeDecision(
        False, target, host,
        "Public domain without proof of ownership. Publish the verification token at "
        f"{VERIFY_PATH} or as a DNS TXT record, then retry.",
        addresses=addresses)
