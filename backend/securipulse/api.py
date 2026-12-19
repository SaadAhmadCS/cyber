"""FastAPI backend for the SecuriPulse dashboard.

Endpoints (all under /api):
  GET  /health                     service status + whether AI is configured
  POST /scans                      start a scan (requires authorized=true and an in-scope target)
  GET  /scans                      scan history
  GET  /scans/{id}                 scan with findings
  GET  /scans/{id}/events          live progress (Server-Sent Events)
  POST /scans/{id}/cancel          cancel a running scan
  DELETE /scans/{id}               delete a scan
  GET  /scans/{id}/report.pdf      executive PDF report
  GET  /scans/{id}/report.json     machine-readable export
  POST /findings/{id}/ai           AI (Gemini) remediation for one finding, cached
  GET  /compare?a=&b=              new / fixed / persisting findings between two scans
  POST /scope/check                dry-run of the scope guard for a target
  GET  /verification/{host}        ownership token instructions for a public domain
  GET  /audit                      audit log
  GET  /stats                      dashboard statistics
"""

from __future__ import annotations

import asyncio
import json
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select

from . import __version__, db
from .config import get_settings
from .context import ScanOptions
from .engine import run_scan
from .remediation import GeminiRemediator
from .scope import ScopeError, check_scope, verification_instructions

settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    # Scans that were running when the server stopped can never finish.
    with db.session() as s:
        for row in s.scalars(select(db.Scan).where(db.Scan.status.in_(["queued", "running"]))):
            row.status, row.error = "failed", "Server restarted during scan"
        s.commit()
    yield


app = FastAPI(title="SecuriPulse API", version=__version__, lifespan=lifespan,
              description="Automated Web & API Vulnerability Scanner with AI-Driven Remediation")
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=False,
                   allow_methods=["GET", "POST", "DELETE"], allow_headers=["Content-Type"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    """The scanner practises what it preaches: hardened headers on its own API."""
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    resp.headers.setdefault("Cache-Control", "no-store")
    return resp


# --------------------------------------------------------------------- models
class ScanRequest(BaseModel):
    target: str = Field(..., max_length=2048, examples=["http://juice-shop:3000"])
    authorized: bool = Field(False, description="User confirms they own / are authorized to test the target")
    options: dict[str, Any] = Field(default_factory=dict)


class ScopeRequest(BaseModel):
    target: str = Field(..., max_length=2048)


# ------------------------------------------------------------- scan manager
class ScanManager:
    """Runs scans as background tasks and fans out progress events."""

    def __init__(self) -> None:
        self.history: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.subscribers: dict[str, list[asyncio.Queue]] = defaultdict(list)
        self.tasks: dict[str, asyncio.Task] = {}
        self.cancel: dict[str, asyncio.Event] = {}
        self.semaphore = asyncio.Semaphore(settings.max_concurrent_scans)
        self.client_hits: dict[str, deque[float]] = defaultdict(deque)

    def rate_limited(self, client: str) -> bool:
        now = time.time()
        q = self.client_hits[client]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= settings.scans_per_minute_per_client:
            return True
        q.append(now)
        return False

    async def publish(self, scan_id: str, event: dict[str, Any]) -> None:
        if event.get("type") in ("log", "phase", "finding", "status", "ports"):
            hist = self.history[scan_id]
            hist.append(event)
            if len(hist) > 600:
                del hist[:100]
        for q in list(self.subscribers[scan_id]):
            q.put_nowait(event)

    def running(self, scan_id: str) -> bool:
        t = self.tasks.get(scan_id)
        return t is not None and not t.done()

    async def start(self, scan_id: str, target: str, options: ScanOptions, scope, client: str) -> None:
        cancel = asyncio.Event()
        self.cancel[scan_id] = cancel

        async def job() -> None:
            async with self.semaphore:
                with db.session() as s:
                    row = s.get(db.Scan, scan_id)
                    row.status, row.started_at = "running", db.utcnow()
                    s.commit()
                await self.publish(scan_id, {"type": "status", "status": "running", "ts": time.time()})
                try:
                    result = await run_scan(target, options, settings=settings, scope=scope,
                                            emit=lambda ev: self.publish(scan_id, ev), cancel_event=cancel)
                    data = result.to_dict()
                    db.save_result(scan_id, data)
                    db.audit("scan.completed", "info", target=target, client=client, authorized=True,
                             scan_id=scan_id,
                             detail=f"status={result.status} findings={len(result.findings)} "
                                    f"requests={result.stats['requests']}")
                    await self.publish(scan_id, {"type": "status", "status": result.status,
                                                 "summary": result.summary, "ts": time.time()})
                except Exception as exc:  # noqa: BLE001
                    with db.session() as s:
                        row = s.get(db.Scan, scan_id)
                        row.status, row.error, row.finished_at = "failed", str(exc)[:1000], db.utcnow()
                        s.commit()
                    db.audit("scan.failed", "error", target=target, client=client, authorized=True,
                             scan_id=scan_id, detail=str(exc)[:500])
                    await self.publish(scan_id, {"type": "status", "status": "failed", "error": str(exc),
                                                 "ts": time.time()})
                finally:
                    for q in list(self.subscribers[scan_id]):
                        q.put_nowait(None)

        self.tasks[scan_id] = asyncio.create_task(job())


manager = ScanManager()


def _client(request: Request) -> str:
    return request.client.host if request.client else "unknown"


# ------------------------------------------------------------------- routes
@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "version": __version__, "ai_enabled": bool(settings.gemini_api_key),
            "ai_model": settings.gemini_model if settings.gemini_api_key else None,
            "lab_mode": settings.allow_private_networks, "allowed_hosts": settings.allowed_hosts}


@app.post("/api/scope/check")
async def scope_check(req: ScopeRequest) -> dict[str, Any]:
    try:
        decision = await check_scope(req.target, settings)
    except ScopeError as exc:
        raise HTTPException(400, str(exc)) from exc
    out = decision.to_dict()
    if not decision.allowed and decision.host:
        out["verification"] = verification_instructions(decision.host, settings)
    return out


@app.post("/api/scans", status_code=202)
async def create_scan(req: ScanRequest, request: Request) -> dict[str, Any]:
    client = _client(request)
    if not req.authorized:
        db.audit("scan.denied", "denied", target=req.target, client=client,
                 detail="authorization not confirmed")
        raise HTTPException(400, "You must confirm that you own the target or have written permission to test it.")
    if manager.rate_limited(client):
        db.audit("scan.denied", "denied", target=req.target, client=client, authorized=True,
                 detail="rate limit")
        raise HTTPException(429, "Too many scans started from your address; wait a minute.")
    try:
        decision = await check_scope(req.target, settings)
    except ScopeError as exc:
        db.audit("scan.denied", "denied", target=req.target, client=client, authorized=True, detail=str(exc))
        raise HTTPException(400, str(exc)) from exc
    if not decision.allowed:
        db.audit("scan.denied", "denied", target=decision.target, client=client, authorized=True,
                 detail=decision.reason)
        detail: dict[str, Any] = {"message": decision.reason}
        if decision.host:
            detail["verification"] = verification_instructions(decision.host, settings)
        raise HTTPException(403, detail)

    options = ScanOptions.from_dict(req.options)
    with db.session() as s:
        row = db.Scan(target=decision.target, host=decision.host, status="queued",
                      options=req.options, scope=decision.to_dict(), requested_by=client)
        s.add(row)
        s.commit()
        scan_id = row.id
    db.audit("scan.requested", "allowed", target=decision.target, client=client, authorized=True,
             scan_id=scan_id, detail=f"scope={decision.method}: {decision.reason}")
    await manager.start(scan_id, decision.target, options, decision, client)
    return {"id": scan_id, "status": "queued", "target": decision.target, "scope": decision.to_dict()}


@app.get("/api/scans")
async def list_scans(limit: int = Query(50, le=500)) -> list[dict[str, Any]]:
    with db.session() as s:
        rows = s.scalars(select(db.Scan).order_by(db.Scan.created_at.desc()).limit(limit)).all()
        return [r.to_dict() for r in rows]


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str) -> dict[str, Any]:
    scan = db.get_scan(scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found")
    data = scan.to_dict(with_findings=True)
    data["live"] = manager.running(scan_id)
    return data


@app.get("/api/scans/{scan_id}/events")
async def scan_events(scan_id: str, request: Request) -> StreamingResponse:
    if db.get_scan(scan_id) is None:
        raise HTTPException(404, "Scan not found")
    queue: asyncio.Queue = asyncio.Queue()
    replay = list(manager.history.get(scan_id, []))
    live = manager.running(scan_id)
    if live:
        manager.subscribers[scan_id].append(queue)

    async def stream():
        try:
            for ev in replay:
                yield f"data: {json.dumps(ev, default=str)}\n\n"
            if not live:
                scan = db.get_scan(scan_id)
                yield f"data: {json.dumps({'type': 'status', 'status': scan.status if scan else 'unknown'})}\n\n"
                return
            while True:
                if await request.is_disconnected():
                    break
                try:
                    ev = await asyncio.wait_for(queue.get(), timeout=15)
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                if ev is None:
                    break
                yield f"data: {json.dumps(ev, default=str)}\n\n"
        finally:
            if queue in manager.subscribers[scan_id]:
                manager.subscribers[scan_id].remove(queue)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/api/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: str, request: Request) -> dict[str, Any]:
    ev = manager.cancel.get(scan_id)
    if ev is None or not manager.running(scan_id):
        raise HTTPException(409, "Scan is not running")
    ev.set()
    db.audit("scan.cancelled", "info", client=_client(request), scan_id=scan_id)
    return {"id": scan_id, "status": "cancelling"}


@app.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: str, request: Request) -> dict[str, Any]:
    if manager.running(scan_id):
        raise HTTPException(409, "Cancel the scan before deleting it")
    with db.session() as s:
        row = s.get(db.Scan, scan_id)
        if row is None:
            raise HTTPException(404, "Scan not found")
        target = row.target
        s.delete(row)
        s.commit()
    db.audit("scan.deleted", "info", target=target, client=_client(request), scan_id=scan_id)
    return {"deleted": scan_id}


def _export(scan_id: str) -> dict[str, Any]:
    scan = db.get_scan(scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found")
    if scan.status in ("queued", "running"):
        raise HTTPException(409, "Scan is still running")
    return scan.to_dict(with_findings=True)


@app.get("/api/scans/{scan_id}/report.json")
async def report_json(scan_id: str) -> JSONResponse:
    data = _export(scan_id)
    data["generator"] = f"SecuriPulse {__version__}"
    return JSONResponse(data, headers={
        "Content-Disposition": f'attachment; filename="securipulse-{scan_id[:8]}.json"'})


@app.get("/api/scans/{scan_id}/report.pdf")
async def report_pdf(scan_id: str) -> Response:
    from .report.pdf import build_pdf

    data = _export(scan_id)
    pdf = await asyncio.get_running_loop().run_in_executor(None, build_pdf, data, settings)
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="securipulse-report-{scan_id[:8]}.pdf"'})


@app.post("/api/findings/{finding_id}/ai")
async def ai_remediation(finding_id: int, refresh: bool = False) -> dict[str, Any]:
    with db.session() as s:
        row = s.get(db.FindingRow, finding_id)
        if row is None:
            raise HTTPException(404, "Finding not found")
        if row.ai_remediation and not refresh:
            return row.ai_remediation
        technologies = row.scan.technologies or {}
        finding = row.to_dict()
    result = await GeminiRemediator(settings).remediate(finding, technologies)
    if result.get("source") == "gemini":
        with db.session() as s:
            row = s.get(db.FindingRow, finding_id)
            row.ai_remediation = result
            s.commit()
    return result


@app.get("/api/compare")
async def compare(a: str, b: str) -> dict[str, Any]:
    """Compare scan ``a`` (baseline/older) with scan ``b`` (newer)."""
    sa, sb = db.get_scan(a), db.get_scan(b)
    if sa is None or sb is None:
        raise HTTPException(404, "Scan not found")
    fa = {f.fingerprint: f.to_dict() for f in sa.findings}
    fb = {f.fingerprint: f.to_dict() for f in sb.findings}
    return {
        "a": sa.to_dict(), "b": sb.to_dict(),
        "new": [fb[k] for k in fb if k not in fa],
        "fixed": [fa[k] for k in fa if k not in fb],
        "persisting": [fb[k] for k in fb if k in fa],
        "score_delta": (sb.score or 0) - (sa.score or 0),
    }


@app.get("/api/verification/{host}")
async def verification(host: str) -> dict[str, Any]:
    if len(host) > 253 or "/" in host:
        raise HTTPException(400, "Invalid host")
    return verification_instructions(host.lower(), settings)


@app.get("/api/audit")
async def audit_log(limit: int = Query(100, le=1000)) -> list[dict[str, Any]]:
    with db.session() as s:
        rows = s.scalars(select(db.AuditLog).order_by(db.AuditLog.id.desc()).limit(limit)).all()
        return [r.to_dict() for r in rows]


@app.get("/api/stats")
async def stats() -> dict[str, Any]:
    with db.session() as s:
        total = s.scalar(select(func.count(db.Scan.id))) or 0
        completed = s.scalars(select(db.Scan).where(db.Scan.status.in_(["completed", "partial"]))).all()
        sev = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
        for r in completed:
            for k, v in (r.counts or {}).items():
                sev[k] = sev.get(k, 0) + v
        by_check = s.execute(select(db.FindingRow.title, func.count(db.FindingRow.id))
                             .group_by(db.FindingRow.title)
                             .order_by(func.count(db.FindingRow.id).desc()).limit(6)).all()
        denied = s.scalar(select(func.count(db.AuditLog.id)).where(db.AuditLog.outcome == "denied")) or 0
    scores = [r.score for r in completed if r.score is not None]
    return {
        "total_scans": total, "completed_scans": len(completed),
        "average_score": round(sum(scores) / len(scores)) if scores else None,
        "severity_totals": sev, "top_findings": [{"title": t, "count": c} for t, c in by_check],
        "denied_requests": denied, "hosts": len({r.host for r in completed}),
    }


@app.post("/api/admin/purge-history")
async def purge(request: Request) -> dict[str, Any]:
    """Delete all finished scans (audit log is kept)."""
    if _client(request) not in ("127.0.0.1", "::1", "testclient"):
        raise HTTPException(403, "Only allowed from localhost")
    with db.session() as s:
        s.execute(delete(db.Scan).where(db.Scan.status.notin_(["queued", "running"])))
        s.commit()
    db.audit("history.purged", "info", client=_client(request))
    return {"purged": True}
