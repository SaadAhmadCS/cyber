"""Remediation: offline knowledge base + optional Gemini AI enrichment."""

from __future__ import annotations

from ..models import Finding
from .gemini import GeminiRemediator
from .knowledge_base import KB, preferred_stacks, remediation_for

__all__ = ["KB", "GeminiRemediator", "attach_remediation", "preferred_stacks", "remediation_for"]


def attach_remediation(findings: list[Finding], technologies: dict[str, str]) -> None:
    """Attach the instant, offline knowledge-base remediation to every finding.
    AI remediation is requested on demand (dashboard button / CLI --ai)."""
    for f in findings:
        f.remediation = remediation_for(f.check_id, technologies)
