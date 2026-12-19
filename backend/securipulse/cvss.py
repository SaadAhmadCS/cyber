"""CVSS v3.1 base score calculator.

Implements the official FIRST.org CVSS v3.1 specification (section 7.1 and
Appendix A "Roundup"). Every SecuriPulse finding stores its vector string and
the base score computed here, so severities are reproducible and auditable
instead of being hard-coded guesses.

Reference: https://www.first.org/cvss/v3.1/specification-document
"""

from __future__ import annotations

import math
from dataclasses import dataclass

PREFIX = "CVSS:3.1/"

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class CVSSError(ValueError):
    """Raised for malformed CVSS vectors."""


def roundup(value: float) -> float:
    """CVSS v3.1 Roundup: smallest number, to 1 decimal place, >= input.

    Uses the integer arithmetic from Appendix A to avoid floating point
    artefacts (e.g. 4.000000001 must round to 4.0, not 4.1).
    """
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    if not vector or not vector.startswith(PREFIX):
        raise CVSSError(f"Vector must start with {PREFIX!r}: {vector!r}")
    metrics: dict[str, str] = {}
    for part in vector[len(PREFIX):].split("/"):
        if ":" not in part:
            raise CVSSError(f"Malformed metric {part!r}")
        key, val = part.split(":", 1)
        if key in metrics:
            raise CVSSError(f"Duplicate metric {key}")
        metrics[key] = val
    for key in REQUIRED:
        if key not in metrics:
            raise CVSSError(f"Missing base metric {key}")
    tables = {"AV": _AV, "AC": _AC, "PR": _PR_UNCHANGED, "UI": _UI,
              "C": _CIA, "I": _CIA, "A": _CIA}
    for key, table in tables.items():
        if metrics[key] not in table:
            raise CVSSError(f"Invalid value {metrics[key]!r} for {key}")
    if metrics["S"] not in ("U", "C"):
        raise CVSSError("Scope must be U or C")
    return metrics


def base_score(vector: str) -> float:
    """Return the CVSS v3.1 base score (0.0 - 10.0) for a vector string."""
    m = parse_vector(vector)
    changed = m["S"] == "C"
    iss = 1 - ((1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]]))
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    if changed:
        return roundup(min(1.08 * (impact + exploitability), 10))
    return roundup(min(impact + exploitability, 10))


def severity_for_score(score: float) -> str:
    """Qualitative severity rating scale (CVSS v3.1 section 5)."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score >= 0.1:
        return "low"
    return "info"


@dataclass(frozen=True)
class CVSS:
    vector: str | None
    score: float
    severity: str

    @classmethod
    def from_vector(cls, vector: str | None) -> "CVSS":
        if vector is None:
            return cls(None, 0.0, "info")
        score = base_score(vector)
        return cls(vector, score, severity_for_score(score))


# Frequently used vectors, kept in one place so they are easy to review.
V = {
    "sqli": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",            # 9.8
    "rce": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",             # 9.8
    "xss_reflected": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",   # 6.1
    "secrets_exposed": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", # 8.6
    "source_exposed": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",  # 7.5
    "cors_creds": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",      # 8.1
    "cors_reflect": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",    # 4.3
    "cors_wildcard": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",   # 3.1
    "info_low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",        # 3.7
    "info_medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",     # 5.3
    "missing_csp": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",     # 4.7
    "clickjacking": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",    # 4.3
    "no_hsts": "CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",         # 3.7 (adjacent MITM)
    "plaintext_http": "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",  # 5.9
    "nosniff": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",         # 3.1
    "referrer": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",        # 3.1
    "cookie_httponly_session": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",  # 5.3
    "cookie_flag": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",     # 3.1
    "cookie_samesite": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N", # 3.1
    "tls_expired": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",     # 6.8
    "tls_weak": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",        # 5.9
    "exposed_service": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", # 6.5
    "dir_listing": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",     # 5.3
}
