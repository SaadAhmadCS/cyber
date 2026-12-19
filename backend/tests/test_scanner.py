"""End-to-end scanner tests against the local VulnShop / SafeShop apps."""

import asyncio
from urllib.parse import urlsplit

import pytest

from securipulse.context import ScanOptions
from securipulse.engine import run_scan
from securipulse.scope import ScopeError
from tests.targets import vulnapp


def matches(finding, check_id, path, param):
    if finding.check_id != check_id:
        return False
    if path and urlsplit(finding.url).path != path:
        return False
    if param and finding.parameter != param:
        return False
    return True


@pytest.mark.parametrize("check_id,path,param", vulnapp.GROUND_TRUTH,
                         ids=[f"{c}:{p or ''}:{q or ''}" for c, p, q in vulnapp.GROUND_TRUTH])
def test_detects_planted_flaw(vuln_scan, check_id, path, param):
    assert any(matches(f, check_id, path, param) for f in vuln_scan.findings), \
        f"missed {check_id} {path} {param}"


@pytest.mark.parametrize("path,param", vulnapp.SAFE_PARAMS)
def test_safe_endpoints_not_flagged(vuln_scan, path, param):
    bad = [f for f in vuln_scan.findings
           if f.check_id in ("sqli.error_based", "xss.reflected") and urlsplit(f.url).path == path]
    assert not bad


def test_destructive_link_never_followed(vuln_scan):
    assert "/logout" not in vulnapp.VISITED


def test_injection_findings_are_critical_or_high(vuln_scan):
    for f in vuln_scan.findings:
        if f.check_id == "sqli.error_based":
            assert f.severity == "critical" and f.cvss_score == 9.8
        if f.check_id == "xss.reflected":
            assert f.cvss_score == 6.1


def test_every_finding_has_remediation_and_cvss(vuln_scan):
    for f in vuln_scan.findings:
        assert f.remediation and f.remediation["steps"], f.check_id
        assert f.cwe and f.category


def test_summary_grade_fails_vulnerable_app(vuln_scan):
    s = vuln_scan.summary
    assert s["grade"] == "F" and s["counts"]["critical"] >= 2


def test_hardened_app_is_clean(hardened_url):
    res = asyncio.run(run_scan(hardened_url, ScanOptions(port_scan=False)))
    serious = [f for f in res.findings if f.severity in ("medium", "high", "critical")]
    assert not serious, [f.check_id for f in serious]
    assert res.summary["grade"] == "A"


def test_request_budget_respected(vulnapp_url):
    from securipulse.config import Settings
    s = Settings()
    s.max_requests = 25
    res = asyncio.run(run_scan(vulnapp_url, ScanOptions(port_scan=False), settings=s))
    assert res.status == "partial"
    assert res.stats["requests"] <= 25


def test_out_of_scope_target_refused():
    with pytest.raises(ScopeError):
        asyncio.run(run_scan("http://169.254.169.254/"))
