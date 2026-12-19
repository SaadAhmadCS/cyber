"""Core data structures shared by the engine, API, CLI and reports."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any

from .cvss import CVSS

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}


@dataclass
class Finding:
    """A single security issue found by a check module."""

    check_id: str                 # stable id, e.g. "headers.csp_missing"
    title: str
    category: str                 # OWASP Top 10:2021 category, e.g. "A05:2021 Security Misconfiguration"
    cwe: str                      # e.g. "CWE-693"
    url: str
    description: str
    evidence: str = ""
    parameter: str | None = None
    cvss_vector: str | None = None
    confidence: str = "firm"      # tentative | firm | confirmed
    request: str | None = None    # short description of the request that proved it
    remediation: dict[str, Any] | None = None
    # computed
    cvss_score: float = field(default=0.0)
    severity: str = field(default="info")

    def __post_init__(self) -> None:
        c = CVSS.from_vector(self.cvss_vector)
        self.cvss_score = c.score
        self.severity = c.severity
        self.evidence = (self.evidence or "")[:1500]

    @property
    def fingerprint(self) -> str:
        """Stable identity used to compare two scans (new / fixed / persisting).

        Built from the check id, the URL path (without query string) and the
        parameter, so the same issue matches across scans even if values differ.
        """
        from urllib.parse import urlsplit

        parts = urlsplit(self.url)
        key = f"{self.check_id}|{parts.netloc}{parts.path}|{self.parameter or ''}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d


@dataclass
class InjectionPoint:
    """A place where user input reaches the server (query param or form field)."""

    url: str                      # action URL without the query string
    method: str                   # GET or POST
    param: str                    # the parameter under test
    params: dict[str, str]        # all parameters with their default values
    source: str = "link"          # link | form | js | seed

    @property
    def key(self) -> str:
        return f"{self.method}|{self.url}|{self.param}|{','.join(sorted(self.params))}"


def risk_summary(findings: list[Finding]) -> dict[str, Any]:
    """Compute the overall security score (0-100), grade and severity counts.

    The score starts at 100 and loses points per finding, weighted by severity.
    Repeated findings of the same check lose less each time (diminishing
    returns), so one misconfiguration repeated on 30 pages does not dominate.
    The presence of any Critical/High finding caps the grade, because a single
    exploitable injection matters more than many cosmetic header issues.
    """
    weights = {"critical": 30.0, "high": 18.0, "medium": 7.0, "low": 2.5, "info": 0.0}
    counts = {s: 0 for s in SEVERITY_ORDER}
    seen_per_check: dict[str, int] = {}
    penalty = 0.0
    for f in sorted(findings, key=lambda x: -x.cvss_score):
        counts[f.severity] += 1
        n = seen_per_check.get(f.check_id, 0)
        seen_per_check[f.check_id] = n + 1
        penalty += weights[f.severity] / (1 + n)  # 1, 1/2, 1/3 ...
    score = max(0.0, 100.0 - penalty)
    if counts["critical"]:
        score = min(score, 39.0)
    elif counts["high"]:
        score = min(score, 59.0)
    score = round(score)
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    max_cvss = max((f.cvss_score for f in findings), default=0.0)
    if counts["critical"]:
        level = "Critical"
    elif counts["high"]:
        level = "High"
    elif counts["medium"]:
        level = "Medium"
    elif counts["low"]:
        level = "Low"
    else:
        level = "Minimal"
    return {
        "score": score,
        "grade": grade,
        "risk_level": level,
        "max_cvss": max_cvss,
        "counts": counts,
        "total": len(findings),
    }
