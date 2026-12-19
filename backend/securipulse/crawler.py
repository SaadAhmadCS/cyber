"""Same-origin crawler that discovers pages, query parameters, forms and
API endpoints referenced from JavaScript bundles.

Safety rules:
* only follows links on the authorized origin;
* never follows links whose URL looks state-changing (logout, delete, reset...);
* never records forms that contain password fields (login/password-change
  forms are not fuzzed);
* respects the page budget and depth limit from the scan options.
"""

from __future__ import annotations

import re
from collections import deque
from urllib.parse import parse_qsl, urldefrag, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from .context import ScanContext
from .models import InjectionPoint
from .utils import looks_destructive

SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|avif|css|woff2?|ttf|eot|pdf|zip|gz|mp4|mp3|webm|map)$", re.I)
JS_ENDPOINT_RE = re.compile(r"""["'`](?:\$\{[^}]*\})?(/(?:api|rest|v\d)/[A-Za-z0-9_\-/.]+)(\?[A-Za-z0-9_]+=)?""")


def _strip(url: str) -> str:
    url, _ = urldefrag(url)
    return url


def _base(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path or "/", "", ""))


def _same_origin(ctx: ScanContext, url: str) -> bool:
    p = urlsplit(url)
    return p.scheme in ("http", "https") and f"{p.scheme}://{p.netloc}" == ctx.origin


class Crawler:
    def __init__(self, ctx: ScanContext):
        self.ctx = ctx
        self.seen_urls: set[str] = set()
        self.points: dict[str, InjectionPoint] = {}
        self.js_seen: set[str] = set()

    def _add_point(self, point: InjectionPoint) -> None:
        if looks_destructive(point.url) or looks_destructive(point.param):
            return
        self.points.setdefault(point.key, point)

    def _points_from_url(self, url: str, source: str) -> None:
        params = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
        for name in params:
            self._add_point(InjectionPoint(_base(url), "GET", name, params, source))

    def _parse_forms(self, page_url: str, soup: BeautifulSoup) -> None:
        for form in soup.find_all("form"):
            method = (form.get("method") or "GET").upper()
            if method not in ("GET", "POST"):
                continue
            action = urljoin(page_url, form.get("action") or page_url)
            if not _same_origin(self.ctx, action) or looks_destructive(action):
                continue
            fields: dict[str, str] = {}
            has_password = False
            testable: list[str] = []
            for el in form.find_all(["input", "textarea", "select"]):
                name = el.get("name")
                if not name:
                    continue
                etype = (el.get("type") or "text").lower()
                if etype == "password":
                    has_password = True
                if etype == "file":
                    continue
                if el.name == "select":
                    opt = el.find("option")
                    value = (opt.get("value") if opt else "") or "1"
                elif el.name == "textarea":
                    value = el.text or "test"
                else:
                    value = el.get("value") or ""
                    if not value and etype in ("text", "search", "email", "url", "tel", ""):
                        value = "test"
                    elif not value and etype == "number":
                        value = "1"
                fields[name] = value
                if etype not in ("submit", "hidden", "button", "image", "checkbox", "radio") and el.name != "select":
                    testable.append(name)
                elif etype == "hidden" and not re.search(r"csrf|token|nonce|captcha", name, re.I):
                    testable.append(name)
            if has_password or not fields:
                continue
            for name in testable:
                self._add_point(InjectionPoint(_base(action), method, name, fields, "form"))

    def _extract_js_endpoints(self, text: str) -> None:
        for path, query in JS_ENDPOINT_RE.findall(text):
            path = path.rstrip("/.") or path
            if looks_destructive(path):
                continue
            full = self.ctx.url(path)
            if full not in self.ctx.api_endpoints:
                self.ctx.api_endpoints.append(full)
            if query:
                param = query[1:-1]
                self._add_point(InjectionPoint(full, "GET", param, {param: "test"}, "js"))

    async def crawl(self) -> None:
        ctx = self.ctx
        queue: deque[tuple[str, int]] = deque()
        queue.append((ctx.target, 0))
        for seed in ctx.options.seed_paths:
            url = urljoin(ctx.origin + "/", seed)
            if _same_origin(ctx, url):
                queue.append((url, 1))
                self._points_from_url(url, "seed")

        while queue and len(ctx.pages) < ctx.options.max_pages and not ctx.cancelled.is_set():
            url, depth = queue.popleft()
            url = _strip(url)
            if url in self.seen_urls or SKIP_EXT.search(urlsplit(url).path):
                continue
            self.seen_urls.add(url)
            if looks_destructive(url) and url != ctx.target:
                continue
            resp = ctx.baseline if (url == ctx.target and ctx.baseline) else await ctx.client.get(url)
            if resp.status == 0 or resp.status >= 400 and url != ctx.target:
                continue
            if not _same_origin(ctx, resp.url):
                continue
            ctx.pages[url] = resp
            self._points_from_url(resp.url, "link")
            await ctx.emit("crawl", url=url, pages=len(ctx.pages), points=len(self.points))
            if not resp.is_html:
                continue
            soup = BeautifulSoup(resp.text[:400_000], "html.parser")
            self._parse_forms(resp.url, soup)
            for tag, attr in (("a", "href"), ("link", "href"), ("iframe", "src"), ("frame", "src"), ("area", "href")):
                for el in soup.find_all(tag):
                    href = el.get(attr)
                    if not href or href.startswith(("javascript:", "mailto:", "tel:", "#", "data:")):
                        continue
                    nxt = _strip(urljoin(resp.url, href))
                    if _same_origin(ctx, nxt):
                        self._points_from_url(nxt, "link")
                        if depth + 1 <= ctx.options.max_depth and nxt not in self.seen_urls:
                            queue.append((nxt, depth + 1))
            # JavaScript bundles: single page apps keep their API routes there.
            for script in soup.find_all("script"):
                src = script.get("src")
                if src:
                    js_url = _strip(urljoin(resp.url, src))
                    if _same_origin(ctx, js_url) and js_url not in self.js_seen and len(self.js_seen) < 8:
                        self.js_seen.add(js_url)
                        js = await ctx.client.get(js_url, record=False, max_body=6 * 1024 * 1024)
                        if js.status == 200:
                            self._extract_js_endpoints(js.text)
                elif script.string:
                    self._extract_js_endpoints(script.string)

        ctx.injection_points = list(self.points.values())
        await ctx.log(f"Crawler: {len(ctx.pages)} pages, {len(ctx.injection_points)} injection points, "
                      f"{len(ctx.api_endpoints)} API endpoints from JavaScript")
