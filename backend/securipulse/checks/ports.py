"""Small TCP connect check of common service ports on the authorized host.

This is deliberately limited: ~20 well-known ports, a plain TCP connect (no
banners grabbed, no exploitation), against the already-authorized IP only.
Databases, caches and remote-admin services reachable from the network are
reported; other open ports are listed as informational.
"""

from __future__ import annotations

import asyncio

from ..context import ScanContext
from ..cvss import V
from ..models import Finding

NAME = "Port check"
A05 = "A05:2021 Security Misconfiguration"

PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 1433: "MSSQL", 2375: "Docker API", 3000: "HTTP-alt (Node)",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8000: "HTTP-alt", 8080: "HTTP-proxy", 8443: "HTTPS-alt", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB",
}
RISKY = {21, 23, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}


async def _is_open(ip: str, port: int, timeout: float = 1.5) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def run(ctx: ScanContext) -> None:
    if not ctx.options.port_scan:
        return
    ip = ctx.scope.addresses[0] if ctx.scope.addresses else None
    if not ip:
        return
    sem = asyncio.Semaphore(10)

    async def probe(port: int) -> tuple[int, bool]:
        async with sem:
            return port, await _is_open(ip, port)

    results = await asyncio.gather(*(probe(p) for p in PORTS))
    open_ports = sorted(p for p, ok in results if ok)
    await ctx.emit("ports", open=open_ports)
    if not open_ports:
        return
    ctx.technologies.setdefault("Open ports", ", ".join(map(str, open_ports)))
    for port in open_ports:
        if port in RISKY:
            await ctx.add(Finding(
                "ports.risky_service", f"{PORTS[port]} service reachable on port {port}", A05, "CWE-284",
                f"tcp://{ctx.host}:{port}",
                f"{PORTS[port]} accepts TCP connections from the scanner's network position. Databases, "
                "caches and remote-administration services should never be reachable from untrusted "
                "networks; bind them to localhost or restrict them with a firewall.",
                evidence=f"TCP connect to {ip}:{port} succeeded", parameter=str(port),
                cvss_vector=V["exposed_service"], confidence="confirmed"))
    others = [p for p in open_ports if p not in RISKY and p != ctx.port]
    if others:
        await ctx.add(Finding(
            "ports.open", "Additional open ports", A05, "CWE-200", f"tcp://{ctx.host}",
            "These ports are open besides the scanned web port. Confirm each one is intended.",
            evidence=", ".join(f"{p}/{PORTS[p]}" for p in others), cvss_vector=None,
            confidence="confirmed"))
