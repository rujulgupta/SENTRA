import json
import logging
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Optional, Dict, Any

from google import genai
from google.genai import types
import config
from database import insert_ai_analysis
from engine.prioritizer import classify_finding, get_deployment_context

logger = logging.getLogger("sentra.engine.ai_analyzer")

_client = None

def get_gemini_client():
    global _client
    if _client is None and config.GEMINI_API_KEY:
        try:
            _client = genai.Client(
                api_key=config.GEMINI_API_KEY,
                http_options=types.HttpOptions(
                    timeout=20000,
                    retry_options=types.HttpRetryOptions(attempts=2),
                ),
            )
        except Exception as e:
            logger.error("Failed to initialize Google GenAI Client: %s", e)
            _client = None
    return _client

def analyze_finding_with_ai(finding: Dict[str, Any]) -> Dict[str, Any]:
    """
    Generate plain-language explanation, impact assessment, ordered remediation,
    and verification steps using Google Gemini AI grounded in actual scanner findings.
    """
    finding_id = finding.get("id", "")
    title = finding.get("title", "")
    scanner = finding.get("source_scanner", "")
    host = finding.get("host", "")
    port = finding.get("port", "")
    evidence = finding.get("evidence", "")
    severity = finding.get("original_severity", "Informational")
    priority = finding.get("sentra_priority", "Informational")
    rationale = finding.get("priority_reason", "")
    check_id = finding.get("check_id", "")
    cve_id = finding.get("cve_id", "")
    classification = finding.get("classification") or classify_finding(finding)
    deployment_context = finding.get("deployment_context") or get_deployment_context(host)
    context_label = {
        "local": "Local loopback environment (localhost / 127.0.0.1 — not automatically exposed to the public internet)",
        "private": "Private internal network address (RFC 1918 — internal reachability depends on network segmentation)",
        "external": "Public or external network target",
    }.get(deployment_context, "Authorized test target")

    client = get_gemini_client()
    if not client:
        raise RuntimeError("Gemini AI client is not configured. Set GEMINI_API_KEY in backend/.env.")

    candidate_models = [
        config.GEMINI_MODEL,
        "gemini-3.5-flash",
        "gemini-3.5-flash-lite",
        "gemini-flash-lite-latest",
        "gemini-3-flash-preview",
        "gemini-flash-latest",
    ]
    # Remove duplicates while preserving order
    models_to_try = []
    for m in candidate_models:
        if m and m not in models_to_try:
            models_to_try.append(m)

    prompt = f"""You are SENTRA AI, a defensive cybersecurity assistant helping non-expert developers and small teams understand scan results.
Analyze this finding from an authorized assessment.

CRITICAL INSTRUCTIONS:
1. Write in clear, plain English suitable for someone without cybersecurity training.
2. Ground every statement strictly in the provided scanner evidence and deployment context. Do NOT invent vulnerabilities, CVEs, exploitability, or successful validation results.
3. Do NOT describe open listening ports, technology fingerprints, or exposed API documentation (/docs, /openapi.json, /redoc, Swagger UI) as confirmed vulnerabilities unless explicit vulnerability or CVE evidence is present in the scanner output.
4. Tailor remediation to the deployment context ({deployment_context}): for localhost/127.0.0.1 targets, distinguish local development behavior from what must be hardened before production deployment (e.g., binding to 127.0.0.1, authentication, TLS).
5. Explain: (a) what was detected and what evidence supports it, (b) why it matters (security impact), (c) how urgently it should be investigated based on SENTRA Priority ({priority}) and Classification ({classification}), (d) safe, step-by-step defensive fixes, and (e) whether additional human verification is required and how to safely verify the fix.
6. Do NOT suggest offensive exploitation payloads, attack tools, or arbitrary shell exploit commands.
7. Return ONLY a valid JSON object matching the requested schema.

## FINDING EVIDENCE:
- Title: {title}
- Finding Classification: {classification}
- Deployment Context: {context_label}
- Source Scanner: {scanner}
- Scanner Check: {check_id}
- CVE: {cve_id or 'None'}
- Host: {host}
- Port: {port or 'Standard Web'}
- Original Severity: {severity}
- SENTRA Priority: {priority}
- Priority Reason: {rationale}
- Raw Evidence:
{evidence[:1200]}

## REQUIRED JSON SCHEMA:
{{
  "explanation": "Plain-English explanation of what was detected and what specific scanner evidence supports it.",
  "impact": "Why this matters: realistic potential security impact if left exposed or unmitigated.",
  "reason_for_priority": "How urgently this should be investigated and why it received SENTRA Priority {priority}.",
  "remediation": "Safe, concrete step-by-step defensive instructions for fixing or hardening the configuration.",
  "verification_guidance": "Whether additional human verification is required and safe steps to confirm the fix after applying changes.",
  "confidence": 0.85,
  "next_action": "HUMAN_VERIFICATION_REQUIRED"
}}
"""

    last_error = None
    for model_name in models_to_try:
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
            )
            raw_text = response.text or ""
            parsed = _clean_and_parse_json(raw_text)

            analysis_data = {
                "id": f"AI-{uuid.uuid4().hex[:8]}",
                "finding_id": finding_id,
                "explanation": _coerce_text(parsed.get("explanation")) or f"{title} was identified by {scanner}. Review the configuration.",
                "impact": _coerce_text(parsed.get("impact")) or "Potential network or web service exposure depending on access controls.",
                "reason_for_priority": _coerce_text(parsed.get("reason_for_priority")) or rationale or f"Evaluated as {priority} priority.",
                "remediation": _coerce_text(parsed.get("remediation")) or finding.get("remediation") or "Apply appropriate configuration hardening or package updates.",
                "verification_guidance": _coerce_text(parsed.get("verification_guidance")) or "Re-scan the target and confirm the port or endpoint no longer responds unexpectedly.",
                "confidence": _coerce_confidence(parsed.get("confidence", 0.85)),
                "next_action": _coerce_text(parsed.get("next_action")) or "REVIEW",
                "model_used": model_name,
                "created_at": datetime.now(timezone.utc).isoformat()
            }

            try:
                insert_ai_analysis(analysis_data)
            except sqlite3.IntegrityError as db_err:
                raise RuntimeError(f"Finding {finding_id} is no longer present in database: {db_err}") from db_err
            logger.info("AI analysis completed successfully for finding %s using %s", finding_id, model_name)
            return analysis_data

        except RuntimeError:
            raise
        except Exception as e:
            last_error = e
            logger.warning("AI generation attempt with %s failed for %s: %s", model_name, finding_id, e)
            continue

    raise RuntimeError(f"All Gemini models failed for finding {finding_id}: {last_error}")

def _coerce_text(value: Any) -> str:
    """Normalize string or list values from AI JSON into clean text."""
    if value is None:
        return ""
    if isinstance(value, list):
        return "\n".join(str(item).strip() for item in value if str(item).strip())
    return str(value).strip()

def _coerce_confidence(value: Any) -> float:
    """Convert numeric or qualitative confidence (e.g. 'High') into a 0.0-1.0 float."""
    if isinstance(value, (int, float)):
        return max(0.0, min(1.0, float(value)))
    if isinstance(value, str):
        label = value.strip().lower()
        mapping = {"high": 0.9, "medium": 0.7, "moderate": 0.7, "low": 0.4}
        if label in mapping:
            return mapping[label]
        try:
            return max(0.0, min(1.0, float(label)))
        except ValueError:
            pass
    return 0.85

def _clean_and_parse_json(text: str) -> dict:
    cleaned = re.sub(r"^```(?:json)?\s*", "", text.strip())
    cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        return json.loads(cleaned)
    except Exception:
        # Search for first { ... } block
        m = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if m:
            return json.loads(m.group())
        raise ValueError("No JSON object found in AI response")
