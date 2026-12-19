"""Rate-limited, scope-pinned asynchronous HTTP client used by every check.

Safety properties enforced here (not left to individual checks):

* **Scope pinning** - the client resolves ONLY the authorized host, and only to
  the IP addresses that were approved by :mod:`securipulse.scope`. Any attempt to
  connect elsewhere (a redirect to another domain, DNS rebinding) fails at the
  network layer.
* **Rate limiting** - a token-bucket limiter caps requests per second, and a
  semaphore caps concurrency.
* **Request budget** - a hard cap on the total number of requests per scan.
* **Timeouts and size limits** - every request has a total timeout and bodies
  are truncated, so a hostile server cannot stall or exhaust the scanner.
"""

from __future__ import annotations

import asyncio
import socket
import time
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import aiohttp
from aiohttp.abc import AbstractResolver

from . import __version__

USER_AGENT = f"SecuriPulse/{__version__} (+authorized security audit; non-destructive)"
MAX_BODY = 512 * 1024


class BudgetExceeded(Exception):
    pass


class PinnedResolver(AbstractResolver):
    """Resolver that only knows the approved host -> IP mapping."""

    def __init__(self, host: str, addresses: list[str]):
        self.host = host.lower()
        self.addresses = addresses

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET):  # type: ignore[override]
        if host.lower() != self.host:
            raise OSError(f"SecuriPulse scope guard: refusing to connect to out-of-scope host {host!r}")
        out = []
        for addr in self.addresses:
            fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
            out.append({"hostname": host, "host": addr, "port": port, "family": fam,
                        "proto": 0, "flags": socket.AI_NUMERICHOST})
        return out

    async def close(self) -> None:
        return None


class RateLimiter:
    """Simple token bucket: ``rate`` tokens per second, burst of ``rate``."""

    def __init__(self, rate: float):
        self.rate = max(rate, 0.1)
        self.tokens = self.rate
        self.updated = time.monotonic()
        self.lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self.lock:
            while True:
                now = time.monotonic()
                self.tokens = min(self.rate, self.tokens + (now - self.updated) * self.rate)
                self.updated = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                await asyncio.sleep((1 - self.tokens) / self.rate)


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]          # case-insensitive lookups via .header()
    set_cookies: list[str]
    body: bytes
    elapsed: float
    method: str = "GET"
    error: str | None = None

    @property
    def text(self) -> str:
        ctype = self.header("content-type") or ""
        charset = "utf-8"
        if "charset=" in ctype:
            charset = ctype.split("charset=")[-1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    def header(self, name: str) -> str | None:
        name = name.lower()
        for k, v in self.headers.items():
            if k.lower() == name:
                return v
        return None

    @property
    def content_type(self) -> str:
        return (self.header("content-type") or "").split(";")[0].strip().lower()

    @property
    def is_html(self) -> bool:
        return self.content_type in ("text/html", "application/xhtml+xml") or (
            not self.content_type and b"<html" in self.body[:2048].lower())


@dataclass
class ClientStats:
    requests: int = 0
    errors: int = 0
    bytes_received: int = 0
    started: float = field(default_factory=time.monotonic)


class ScanClient:
    def __init__(self, host: str, addresses: list[str], *, rps: float = 15, concurrency: int = 6,
                 timeout: float = 10, max_requests: int = 1500,
                 extra_headers: dict[str, str] | None = None, verify_tls: bool = False):
        self.host = host
        self.addresses = addresses
        self.limiter = RateLimiter(rps)
        self.semaphore = asyncio.Semaphore(concurrency)
        self.timeout = aiohttp.ClientTimeout(total=timeout, sock_connect=min(timeout, 5))
        self.max_requests = max_requests
        self.extra_headers = extra_headers or {}
        self.verify_tls = verify_tls  # TLS is audited separately by the tls check
        self.stats = ClientStats()
        self.history: deque[Response] = deque(maxlen=400)
        self._session: aiohttp.ClientSession | None = None

    async def __aenter__(self) -> "ScanClient":
        connector = aiohttp.TCPConnector(
            resolver=PinnedResolver(self.host, self.addresses),
            ssl=None if self.verify_tls else False,
            limit=20,
        )
        headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        headers.update(self.extra_headers)
        # Cookies are handled manually (extra headers), so we never store
        # cookies set by the target and every request is reproducible.
        self._session = aiohttp.ClientSession(
            connector=connector, timeout=self.timeout, headers=headers,
            cookie_jar=aiohttp.DummyCookieJar())
        return self

    async def __aexit__(self, *exc) -> None:
        if self._session:
            await self._session.close()

    def remaining(self) -> int:
        return self.max_requests - self.stats.requests

    def _in_scope(self, url: str) -> bool:
        host = urlsplit(url).hostname
        return host is None or host.lower() == self.host.lower()

    async def request(self, method: str, url: str, *, params: dict | None = None,
                      data: dict | None = None, headers: dict | None = None,
                      allow_redirects: bool = True, record: bool = True,
                      max_body: int = MAX_BODY) -> Response:
        """Send one request. Redirects are followed manually (max 5) and only
        while they stay on the authorized host, so even an IP-literal redirect
        cannot take the scanner out of scope."""
        if not self._in_scope(url):
            raise ValueError(f"Out-of-scope URL refused: {url}")
        resp = await self._send(method, url, params=params, data=data, headers=headers, max_body=max_body)
        hops = 0
        while allow_redirects and resp.status in (301, 302, 303, 307, 308) and hops < 5:
            location = resp.header("location")
            if not location:
                break
            nxt = urljoin(resp.url, location)
            if not self._in_scope(nxt) or urlsplit(nxt).scheme not in ("http", "https"):
                resp.error = f"redirect to out-of-scope location {nxt} not followed"
                break
            hops += 1
            carried = resp.set_cookies
            if resp.status in (307, 308) and method != "GET":
                resp = await self._send(method, nxt, data=data, headers=headers, max_body=max_body)
            else:
                method, data = "GET", None
                resp = await self._send("GET", nxt, headers=headers, max_body=max_body)
            # keep cookies set on intermediate redirects (e.g. login redirects)
            resp.set_cookies = carried + resp.set_cookies
        if record and resp.status:
            self.history.append(resp)
        return resp

    async def _send(self, method: str, url: str, *, params: dict | None = None,
                    data: dict | None = None, headers: dict | None = None,
                    max_body: int = MAX_BODY) -> Response:
        if self.stats.requests >= self.max_requests:
            raise BudgetExceeded(f"Request budget of {self.max_requests} reached")
        assert self._session is not None, "use 'async with ScanClient(...)'"
        # Reserve the slot before awaiting so concurrent probes cannot overshoot.
        self.stats.requests += 1
        await self.limiter.acquire()
        async with self.semaphore:
            start = time.monotonic()
            try:
                async with self._session.request(
                    method, url, params=params, data=data, headers=headers,
                    allow_redirects=False,
                ) as r:
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in r.content.iter_chunked(65536):
                        chunks.append(chunk)
                        total += len(chunk)
                        if total >= max_body:
                            break
                    body = b"".join(chunks)[:max_body]
                    resp = Response(
                        url=str(r.url), status=r.status,
                        headers={k: v for k, v in r.headers.items() if k.lower() != "set-cookie"},
                        set_cookies=r.headers.getall("Set-Cookie", []),
                        body=body, elapsed=time.monotonic() - start, method=method,
                    )
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
                self.stats.errors += 1
                resp = Response(url=url, status=0, headers={}, set_cookies=[], body=b"",
                                elapsed=time.monotonic() - start, method=method,
                                error=f"{type(exc).__name__}: {exc}"[:300])
        self.stats.bytes_received += len(resp.body)
        return resp

    async def get(self, url: str, **kw) -> Response:
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw) -> Response:
        return await self.request("POST", url, **kw)
