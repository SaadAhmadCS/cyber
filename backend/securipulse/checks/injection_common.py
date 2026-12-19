"""Helpers shared by the active injection probes (XSS / SQLi)."""

from __future__ import annotations

from ..context import ScanContext
from ..http import Response
from ..models import InjectionPoint


async def send(ctx: ScanContext, point: InjectionPoint, value: str) -> Response:
    """Send the request for ``point`` with ``point.param`` set to ``value``."""
    params = dict(point.params)
    params[point.param] = value
    if point.method == "POST":
        return await ctx.client.post(point.url, data=params)
    return await ctx.client.get(point.url, params=params)


def testable_points(ctx: ScanContext) -> list[InjectionPoint]:
    pts = [p for p in ctx.injection_points
           if p.method == "GET" or (p.method == "POST" and ctx.options.test_post_forms)]
    # Keep the scan bounded: at most 60 injection points.
    return pts[:60]


def describe(point: InjectionPoint) -> str:
    return f"{point.method} {point.url} parameter '{point.param}' (found via {point.source})"
