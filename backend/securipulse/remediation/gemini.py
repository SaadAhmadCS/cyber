"""AI remediation with the Google Gemini API.

Design choices that keep the AI output trustworthy:

* **Structured output** - the model must answer with JSON that matches a fixed
  schema (``response_mime_type=application/json`` + ``response_schema``), so the
  dashboard never has to parse free text.
* **Grounding** - the prompt contains only the scanner's own evidence and the
  built-in knowledge-base entry for that check, and instructs the model not to
  invent findings, versions or endpoints.
* **Low temperature** for repeatable answers.
* **Validation + fallback** - the response is validated; Python snippets are
  compiled, and if anything is wrong (no key, quota, network, invalid JSON) the
  knowledge-base remediation is returned instead, so the demo never breaks.
* **Data minimisation** - only the finding (title, evidence excerpt, URL path,
  parameter) is sent; no cookies, auth headers or full responses.
"""

from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import urlsplit

from ..config import Settings, get_settings
from .knowledge_base import STACK_LABELS, preferred_stacks, remediation_for

log = logging.getLogger("securipulse.ai")

SYSTEM_PROMPT = """You are SecuriPulse-AI, an application security engineer who writes remediation
guidance for developers. You receive ONE vulnerability finding produced by an automated, non-destructive
scanner, plus a reference fix from a curated knowledge base.

Rules:
- Explain the issue in plain English for a junior developer (max 3 sentences).
- State the business impact for a non-technical manager (max 2 sentences).
- Give 3 to 6 concrete, ordered remediation steps.
- Provide fixes ONLY for the requested stacks, as complete, syntactically valid code or configuration.
- Base everything on the evidence given. Do not invent endpoints, versions, CVEs or extra vulnerabilities.
- Never include exploit payloads or attack instructions.
- If the evidence is insufficient, say so in "confidence_note".
"""

RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "business_impact": {"type": "string"},
        "steps": {"type": "array", "items": {"type": "string"}},
        "snippets": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "stack": {"type": "string"},
                    "language": {"type": "string"},
                    "code": {"type": "string"},
                },
                "required": ["stack", "language", "code"],
            },
        },
        "verification": {"type": "string"},
        "confidence_note": {"type": "string"},
    },
    "required": ["summary", "business_impact", "steps", "snippets", "verification"],
}


def build_prompt(finding: dict[str, Any], technologies: dict[str, str], stacks: list[str]) -> str:
    kb = remediation_for(finding.get("check_id", ""), technologies)
    path = urlsplit(finding.get("url", "")).path or "/"
    payload = {
        "finding": {
            "check_id": finding.get("check_id"),
            "title": finding.get("title"),
            "severity": finding.get("severity"),
            "cvss_vector": finding.get("cvss_vector"),
            "owasp_category": finding.get("category"),
            "cwe": finding.get("cwe"),
            "path": path,
            "parameter": finding.get("parameter"),
            "evidence_excerpt": (finding.get("evidence") or "")[:700],
            "scanner_description": finding.get("description"),
        },
        "detected_technologies": technologies,
        "requested_stacks": stacks,
        "knowledge_base_reference": {"summary": kb["summary"], "steps": kb["steps"]},
    }
    return ("Write remediation guidance for this finding. Respond with JSON only.\n\n"
            + json.dumps(payload, indent=2))


def _valid_python(code: str) -> bool:
    try:
        compile(code, "<snippet>", "exec")
        return True
    except SyntaxError:
        return False


def parse_and_validate(raw: str, stacks: list[str]) -> dict[str, Any]:
    """Parse the model output and keep only well-formed parts. Raises
    ValueError if the response is unusable."""
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("AI response is not a JSON object")
    for key in ("summary", "business_impact", "steps", "snippets"):
        if key not in data:
            raise ValueError(f"AI response missing '{key}'")
    steps = [str(s).strip() for s in data["steps"] if str(s).strip()][:8]
    if not steps:
        raise ValueError("AI response has no steps")
    snippets = []
    rejected = 0
    for sn in data["snippets"]:
        if not isinstance(sn, dict) or not sn.get("code"):
            continue
        stack = str(sn.get("stack", "")).lower().replace(".", "").replace(" ", "")
        stack = {"next": "nextjs", "node": "express", "nodejs": "express"}.get(stack, stack)
        lang = str(sn.get("language", "")).lower()
        code = str(sn["code"]).strip()
        if lang == "python" and not _valid_python(code):
            rejected += 1
            continue
        label = STACK_LABELS.get(stack, (stack.title(), lang))[0]
        snippets.append({"stack": stack, "label": label, "language": lang or "text", "code": code})
    return {
        "source": "gemini",
        "summary": str(data["summary"]).strip(),
        "business_impact": str(data["business_impact"]).strip(),
        "steps": steps,
        "snippets": snippets,
        "verification": str(data.get("verification", "")).strip(),
        "confidence_note": str(data.get("confidence_note", "")).strip(),
        "rejected_snippets": rejected,
    }


class GeminiRemediator:
    def __init__(self, settings: Settings | None = None, client: Any = None):
        self.settings = settings or get_settings()
        self._client = client

    @property
    def enabled(self) -> bool:
        return bool(self.settings.gemini_api_key) or self._client is not None

    def _get_client(self):
        if self._client is None:
            from google import genai  # imported lazily: optional dependency
            self._client = genai.Client(api_key=self.settings.gemini_api_key)
        return self._client

    async def remediate(self, finding: dict[str, Any], technologies: dict[str, str]) -> dict[str, Any]:
        """Return AI remediation, or the knowledge-base entry if AI is unavailable."""
        kb = remediation_for(finding.get("check_id", ""), technologies)
        if not self.enabled:
            kb["note"] = "Gemini API key not configured - showing built-in knowledge base guidance."
            return kb
        stacks = preferred_stacks(technologies)[:3]
        prompt = build_prompt(finding, technologies, stacks)
        try:
            client = self._get_client()
            from google.genai import types  # type: ignore

            config = types.GenerateContentConfig(
                system_instruction=SYSTEM_PROMPT,
                temperature=0.2,
                response_mime_type="application/json",
                response_schema=RESPONSE_SCHEMA,
                max_output_tokens=4096,
            )
            resp = await client.aio.models.generate_content(
                model=self.settings.gemini_model, contents=prompt, config=config)
            result = parse_and_validate(resp.text or "", stacks)
            result["model"] = self.settings.gemini_model
            result["references"] = kb["references"]
            result["detected_stack"] = kb["detected_stack"]
            if not result["snippets"]:
                result["snippets"] = kb["snippets"]
            return result
        except Exception as exc:  # noqa: BLE001 - any AI failure falls back to the KB
            log.warning("Gemini remediation failed, using knowledge base: %s", exc)
            kb["note"] = f"AI remediation unavailable ({type(exc).__name__}); showing knowledge base guidance."
            return kb
