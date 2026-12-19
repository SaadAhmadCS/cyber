"""Remediation: knowledge base coverage, snippet syntax and Gemini handling."""

import asyncio
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from securipulse.config import Settings
from securipulse.remediation.gemini import GeminiRemediator, parse_and_validate
from securipulse.remediation.knowledge_base import KB, remediation_for

ROOT = Path(__file__).resolve().parents[1]


def all_check_ids() -> set[str]:
    ids = set()
    for f in (ROOT / "securipulse" / "checks").glob("*.py"):
        ids |= set(re.findall(r'"((?:headers|cookies|cors|xss|sqli|exposure|tls|errors|ports)\.[a-z_]+)"',
                              f.read_text()))
    return ids


def test_every_check_has_a_kb_entry():
    missing = sorted(i for i in all_check_ids() if i not in KB)
    assert not missing, missing


def test_kb_entries_are_complete():
    for cid, e in KB.items():
        assert e["summary"] and e["business_impact"] and e["steps"], cid
        assert e.get("references"), cid


def test_detected_stack_comes_first():
    r = remediation_for("headers.csp_missing", {"Flask/Werkzeug": "3.1"})
    assert r["detected_stack"] == "flask"
    assert r["snippets"][0]["stack"] == "flask"


def test_kb_snippets_pass_syntax_checks():
    import sys
    sys.path.insert(0, str(ROOT))
    from benchmarks.validate_snippets import validate
    res = validate()
    assert res["totals"].get("invalid", 0) == 0, [r for r in res["rows"] if r["status"] == "invalid"]


FINDING = {"check_id": "sqli.error_based", "title": "SQL injection", "url": "http://127.0.0.1/p?id=1",
           "parameter": "id", "evidence": "near \"'\": syntax error", "cwe": "CWE-89",
           "category": "A03:2021-Injection", "severity": "critical", "cvss_score": 9.8}


def test_no_api_key_falls_back_to_kb():
    s = Settings()
    s.gemini_api_key = ""
    r = asyncio.run(GeminiRemediator(s).remediate(FINDING, {}))
    assert r["source"] == "knowledge-base" and "not configured" in r["note"]


class FakeModels:
    def __init__(self, text=None, exc=None):
        self.text, self.exc, self.calls = text, exc, []

    async def generate_content(self, **kwargs):
        self.calls.append(kwargs)
        if self.exc:
            raise self.exc
        return SimpleNamespace(text=self.text)


def fake_client(models):
    return SimpleNamespace(aio=SimpleNamespace(models=models))


GOOD = {
    "summary": "Use parameterized queries.",
    "business_impact": "Attackers could read the whole database.",
    "steps": ["Replace string concatenation with placeholders.", "Hide database errors."],
    "snippets": [
        {"stack": "flask", "language": "python",
         "code": "cur.execute('SELECT * FROM p WHERE id = ?', (pid,))"},
        {"stack": "flask", "language": "python", "code": "def broken(:\n  pass"},
        {"stack": "Node", "language": "javascript", "code": "db.query('SELECT 1 WHERE id = ?', [id]);"},
    ],
    "verification": "Re-run the scan.",
}


def test_gemini_structured_response_is_validated():
    models = FakeModels(text=json.dumps(GOOD))
    s = Settings()
    r = asyncio.run(GeminiRemediator(s, client=fake_client(models)).remediate(FINDING, {"Flask/Werkzeug": ""}))
    assert r["source"] == "gemini"
    assert r["rejected_snippets"] == 1          # the broken Python snippet was dropped
    assert {sn["stack"] for sn in r["snippets"]} == {"flask", "express"}
    cfg = models.calls[0]["config"]
    assert cfg.response_mime_type == "application/json" and cfg.temperature == 0.2


def test_prompt_does_not_leak_full_url_query_values():
    models = FakeModels(text=json.dumps(GOOD))
    f = dict(FINDING, url="http://127.0.0.1/p?id=1&token=SECRET123")
    asyncio.run(GeminiRemediator(Settings(), client=fake_client(models)).remediate(f, {}))
    assert "SECRET123" not in models.calls[0]["contents"]


@pytest.mark.parametrize("bad", ["not json", json.dumps({"summary": "x"}), json.dumps([1, 2])])
def test_invalid_ai_output_falls_back(bad):
    models = FakeModels(text=bad)
    r = asyncio.run(GeminiRemediator(Settings(), client=fake_client(models)).remediate(FINDING, {}))
    assert r["source"] == "knowledge-base" and "unavailable" in r["note"]


def test_api_error_falls_back():
    models = FakeModels(exc=TimeoutError("slow"))
    r = asyncio.run(GeminiRemediator(Settings(), client=fake_client(models)).remediate(FINDING, {}))
    assert r["source"] == "knowledge-base"


def test_parse_requires_steps():
    with pytest.raises(ValueError):
        parse_and_validate(json.dumps(dict(GOOD, steps=[])), [])
