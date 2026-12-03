import json
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Optional, Dict, Any

from google import genai
import config
from database import insert_ai_analysis

logger = logging.getLogger("sentra.engine.ai_analyzer")

_client = None

def get_gemini_client():
    global _client
    if _client is None and config.GEMINI_API_KEY:
        try:
            _client = genai.Client(api_key=config.GEMINI_API_KEY)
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

    prompt = f"""You are SENTRA AI, a helpful and rigorous cybersecurity assistant.
Analyze this security finding identified on an authorized system assessment.

CRITICAL INSTRUCTIONS:
1. Explain in simple, plain language that a junior developer or small business owner can easily understand.
2. Ground your analysis strictly in the provided scanner evidence. Do not fabricate CVEs or exploitability.
3. Distinguish an open listening port / service from a confirmed vulnerability.
4. Provide concrete, ordered remediation steps.
5. Provide verification guidance explaining how the user can verify the fix.
6. Return ONLY a valid JSON object matching the requested schema.

## FINDING EVIDENCE:
- Title: {title}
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
  "explanation": "Clear plain-language explanation of what this finding means for non-experts.",
  "impact": "Realistic potential security impact if reachable and unmitigated.",
  "reason_for_priority": "Why this finding was assigned priority {priority}.",
  "remediation": "Concrete, step-by-step instructions for a developer or sysadmin to fix or mitigate.",
  "verification_guidance": "How to verify that the remediation was successful.",
  "confidence": 0.85,
  "next_action": "REVIEW"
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

            insert_ai_analysis(analysis_data)
            logger.info("AI analysis completed successfully for finding %s using %s", finding_id, model_name)
            return analysis_data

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
