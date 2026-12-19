"""Persistence layer (SQLAlchemy 2.0).

SQLite by default; set SECURIPULSE_DATABASE_URL to a PostgreSQL URL (for
example a Supabase connection string) to switch without code changes:

    SECURIPULSE_DATABASE_URL=postgresql+psycopg://user:pass@host:5432/postgres
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import (JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text,
                        create_engine, select)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker

from .config import DATA_DIR, get_settings


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class Base(DeclarativeBase):
    pass


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    target: Mapped[str] = mapped_column(String(2048), index=True)
    host: Mapped[str] = mapped_column(String(255), index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")  # queued|running|completed|partial|failed|cancelled
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    grade: Mapped[str | None] = mapped_column(String(2), nullable=True)
    risk_level: Mapped[str | None] = mapped_column(String(20), nullable=True)
    max_cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    counts: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    technologies: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    stats: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    options: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    scope: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    log: Mapped[list | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    requested_by: Mapped[str | None] = mapped_column(String(64), nullable=True)

    findings: Mapped[list["FindingRow"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="FindingRow.order")

    def to_dict(self, with_findings: bool = False) -> dict[str, Any]:
        d = {
            "id": self.id, "target": self.target, "host": self.host, "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "summary": {"score": self.score, "grade": self.grade, "risk_level": self.risk_level,
                        "max_cvss": self.max_cvss, "counts": self.counts or {},
                        "total": sum((self.counts or {}).values())},
            "technologies": self.technologies or {}, "stats": self.stats or {},
            "options": self.options or {}, "scope": self.scope or {}, "error": self.error,
        }
        if with_findings:
            d["findings"] = [f.to_dict() for f in self.findings]
            d["log"] = self.log or []
        return d


class FindingRow(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    order: Mapped[int] = mapped_column(Integer, default=0)
    check_id: Mapped[str] = mapped_column(String(80), index=True)
    fingerprint: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(10), index=True)
    cvss_score: Mapped[float] = mapped_column(Float, default=0.0)
    cvss_vector: Mapped[str | None] = mapped_column(String(80), nullable=True)
    category: Mapped[str] = mapped_column(String(120))
    cwe: Mapped[str] = mapped_column(String(20))
    url: Mapped[str] = mapped_column(String(2048))
    parameter: Mapped[str | None] = mapped_column(String(200), nullable=True)
    description: Mapped[str] = mapped_column(Text)
    evidence: Mapped[str] = mapped_column(Text, default="")
    request: Mapped[str | None] = mapped_column(Text, nullable=True)
    confidence: Mapped[str] = mapped_column(String(12), default="firm")
    remediation: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    ai_remediation: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="findings")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "check_id": self.check_id, "fingerprint": self.fingerprint,
            "title": self.title, "severity": self.severity, "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector, "category": self.category, "cwe": self.cwe,
            "url": self.url, "parameter": self.parameter, "description": self.description,
            "evidence": self.evidence, "request": self.request, "confidence": self.confidence,
            "remediation": self.ai_remediation or self.remediation,
            "kb_remediation": self.remediation, "has_ai": self.ai_remediation is not None,
        }


class AuditLog(Base):
    """Append-only record of every scan request, allowed or refused."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    action: Mapped[str] = mapped_column(String(40))          # scan.requested|scan.denied|scan.completed|...
    target: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    client: Mapped[str | None] = mapped_column(String(64), nullable=True)
    authorized_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    outcome: Mapped[str] = mapped_column(String(20))         # allowed|denied|info|error
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    scan_id: Mapped[str | None] = mapped_column(String(36), nullable=True)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "ts": self.ts.isoformat(), "action": self.action, "target": self.target,
                "client": self.client, "authorized_confirmed": self.authorized_confirmed,
                "outcome": self.outcome, "detail": self.detail, "scan_id": self.scan_id}


_engine = None
_SessionLocal: sessionmaker[Session] | None = None


def init_db(url: str | None = None) -> sessionmaker[Session]:
    global _engine, _SessionLocal
    url = url or get_settings().database_url
    if url.startswith("sqlite:///"):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
    kwargs: dict[str, Any] = {"future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    _engine = create_engine(url, **kwargs)
    Base.metadata.create_all(_engine)
    _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False)
    return _SessionLocal


def session() -> Session:
    if _SessionLocal is None:
        init_db()
    assert _SessionLocal is not None
    return _SessionLocal()


def audit(action: str, outcome: str, *, target: str | None = None, client: str | None = None,
          authorized: bool = False, detail: str | None = None, scan_id: str | None = None) -> None:
    with session() as s:
        s.add(AuditLog(action=action, outcome=outcome, target=target, client=client,
                       authorized_confirmed=authorized, detail=detail, scan_id=scan_id))
        s.commit()


def save_result(scan_id: str, result: dict[str, Any]) -> None:
    """Store a finished ScanResult (as dict) on an existing Scan row."""
    with session() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            return
        summ = result["summary"]
        scan.status = result["status"]
        scan.error = result.get("error")
        scan.finished_at = utcnow()
        scan.score, scan.grade, scan.risk_level = summ["score"], summ["grade"], summ["risk_level"]
        scan.max_cvss, scan.counts = summ["max_cvss"], summ["counts"]
        scan.technologies, scan.stats, scan.log = result["technologies"], result["stats"], result["log"]
        scan.findings.clear()
        for i, f in enumerate(result["findings"]):
            scan.findings.append(FindingRow(
                order=i, check_id=f["check_id"], fingerprint=f["fingerprint"], title=f["title"],
                severity=f["severity"], cvss_score=f["cvss_score"], cvss_vector=f["cvss_vector"],
                category=f["category"], cwe=f["cwe"], url=f["url"], parameter=f["parameter"],
                description=f["description"], evidence=f["evidence"], request=f.get("request"),
                confidence=f["confidence"], remediation=f.get("remediation")))
        s.commit()


def get_scan(scan_id: str) -> Scan | None:
    with session() as s:
        scan = s.scalar(select(Scan).where(Scan.id == scan_id))
        if scan is not None:
            _ = list(scan.findings)  # load before the session closes
        return scan
