import hashlib
import json
import logging
import re
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from google import genai
from google.genai import types
import config
from database import find_cached_ai_analysis, insert_ai_analysis
from engine.prioritizer import classify_finding, get_deployment_context

logger = logging.getLogger("sentra.engine.ai_analyzer")

_client = None
# In-memory cooldown map for models whose daily quota was exhausted (model_name -> monotonic expiry timestamp)
_exhausted_models_until: Dict[str, float] = {}

MAX_BATCH_FINDINGS = 8
MAX_RETRY_SLEEP_SECONDS = 15.0


class AIProviderUnavailableError(RuntimeError):
    """Raised when Gemini AI cannot fulfill a request without fabricating output."""

    def __init__(self, reason_code: str, message: str, retry_after_seconds: Optional[int] = None):
        super().__init__(message)
        self.reason_code = reason_code  # 'not_configured' | 'daily_quota_exhausted' | 'rate_limited' | 'unavailable'
        self.retry_after_seconds = retry_after_seconds


def get_gemini_client():
    global _client
    if _client is None and config.GEMINI_API_KEY:
        try:
            # Disable hidden SDK retries so our bounded backoff controls total request count
            _client = genai.Client(
                api_key=config.GEMINI_API_KEY,
                http_options=types.HttpOptions(
                    timeout=25000,
                    retry_options=types.HttpRetryOptions(attempts=1),
                ),
            )
        except Exception as e:
            logger.error("Failed to initialize Google GenAI Client: %s", e)
            _client = None
    return _client


def get_candidate_models() -> List[str]:
    """Return ordered list of Gemini models, skipping models in active daily-quota cooldown."""
    raw = [
        config.GEMINI_MODEL,
        "gemini-3.5-flash",
        "gemini-3.5-flash-lite",
        "gemini-flash-lite-latest",
        "gemini-3-flash-preview",
        "gemini-flash-latest",
    ]
    unique: List[str] = []
    for m in raw:
        if m and m not in unique:
            unique.append(m)

    now = time.monotonic()
    active = [m for m in unique if _exhausted_models_until.get(m, 0.0) <= now]
    # If all models are in cooldown, allow probing the lite/fallback list cleanly rather than returning empty
    return active or unique


def compute_finding_cache_key(finding: Dict[str, Any]) -> str:
    """Compute a deterministic fingerprint of finding, evidence, priority, and deployment context."""
    host = str(finding.get("host") or finding.get("affected_host") or "")
    context = finding.get("deployment_context") or get_deployment_context(host)
    payload = {
        "title": finding.get("title", ""),
        "source_scanner": finding.get("source_scanner", ""),
        "check_id": finding.get("check_id") or finding.get("scanner_template") or "",
        "cve_id": finding.get("cve_id") or finding.get("vulnerability_id") or "",
        "original_severity": finding.get("original_severity", ""),
        "sentra_priority": finding.get("sentra_priority", ""),
        "host": host,
        "port": str(finding.get("port") or finding.get("affected_port") or ""),
        "evidence": (finding.get("evidence") or finding.get("raw_evidence") or "")[:1200],
        "deployment_context": context,
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _parse_retry_delay_seconds(text: str) -> Optional[float]:
    """Parse Google API retry delay strings like '12.5s' or '18h44m23.12s' into seconds."""
    if not text:
        return None
    m = re.search(r"retry\s+in\s+(?:(\d+)h)?(?:(\d+)m)?(\d+(?:\.\d+)?)s", text, re.IGNORECASE)
    if m:
        hours = int(m.group(1) or 0)
        mins = int(m.group(2) or 0)
        secs = float(m.group(3) or 0)
        return hours * 3600 + mins * 60 + secs
    m2 = re.search(r"retryDelay['\"]?\s*:\s*['\"](\d+(?:\.\d+)?)s['\"]", text, re.IGNORECASE)
    if m2:
        return float(m2.group(1))
    return None


def _classify_gemini_error(exc: Exception) -> Tuple[str, Optional[float]]:
    """Classify Gemini API error into daily_quota_exhausted, rate_limited, unavailable, or fatal."""
    msg = str(exc)
    low = msg.lower()
    code = getattr(exc, "code", None)
    retry_secs = _parse_retry_delay_seconds(msg)

    if code == 429 or "429" in msg or "resource_exhausted" in low or "quota" in low:
        if (
            "per day" in low
            or "free_tier_requests" in low
            or "daily" in low
            or (retry_secs is not None and retry_secs > 120)
        ):
            return "daily_quota_exhausted", retry_secs
        return "rate_limited", retry_secs

    if code in (401, 403) or "api_key_invalid" in low or "permission_denied" in low:
        return "fatal", None

    if code in (404, 503, 504) or any(k in low for k in ("not_found", "unavailable", "deadline_exceeded", "timed out")):
        return "unavailable", retry_secs

    return "unavailable", retry_secs


def _reuse_cached_analysis(finding: Dict[str, Any], cache_key: str) -> Optional[Dict[str, Any]]:
    """Return and persist a cached AI analysis for this finding if an identical one already exists."""
    cached = find_cached_ai_analysis(cache_key)
    if not cached:
        return None

    finding_id = finding.get("id", "")
    reused = {
        "id": f"AI-{uuid.uuid4().hex[:8]}",
        "finding_id": finding_id,
        "explanation": cached["explanation"],
        "impact": cached["impact"],
        "reason_for_priority": cached.get("reason_for_priority") or finding.get("priority_reason", ""),
        "remediation": cached["remediation"],
        "verification_guidance": cached.get("verification_guidance", ""),
        "confidence": float(cached.get("confidence", 0.85)),
        "next_action": cached.get("next_action", "REVIEW"),
        "model_used": cached.get("model_used", config.GEMINI_MODEL),
        "evidence_hash": cache_key,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        insert_ai_analysis(reused)
    except sqlite3.IntegrityError as db_err:
        raise RuntimeError(f"Finding {finding_id} is no longer present in database: {db_err}") from db_err
    logger.info("Reused cached AI analysis for finding %s (model %s)", finding_id, reused["model_used"])
    return reused


def _generate_with_backoff(client: genai.Client, prompt: str) -> Tuple[str, str]:
    """
    Execute a Gemini prompt across candidate models with bounded exponential backoff,
    respecting API retryDelay for temporary rate limits and failing over immediately
    when a model's daily quota is exhausted or the model is unavailable.
    """
    models_to_try = get_candidate_models()
    last_reason = "unavailable"
    last_retry_after: Optional[int] = None
    last_error: Optional[Exception] = None

    for model_name in models_to_try:
        max_attempts = 2
        for attempt in range(max_attempts):
            try:
                response = client.models.generate_content(
                    model=model_name,
                    contents=prompt,
                )
                return (response.text or ""), model_name
            except Exception as e:
                last_error = e
                kind, retry_secs = _classify_gemini_error(e)
                logger.warning(
                    "Gemini attempt %d/%d with %s classified as %s: %s",
                    attempt + 1, max_attempts, model_name, kind, e,
                )

                if kind == "fatal":
                    raise AIProviderUnavailableError(
                        "not_configured",
                        "Gemini API rejected credentials or permissions. Check GEMINI_API_KEY in backend/.env.",
                    ) from e

                if kind == "daily_quota_exhausted":
                    last_reason = "daily_quota_exhausted"
                    last_retry_after = int(retry_secs) if retry_secs else None
                    # Put this model in local cooldown for up to 1 hour (or reported retry window) so we don't keep hitting it
                    cooldown = min(3600.0, retry_secs) if retry_secs else 3600.0
                    _exhausted_models_until[model_name] = time.monotonic() + cooldown
                    break  # Try next fallback model immediately

                if kind == "rate_limited":
                    last_reason = "rate_limited"
                    if attempt + 1 < max_attempts:
                        backoff = 2.0 * (2 ** attempt)
                        delay = retry_secs if retry_secs is not None else backoff
                        if delay <= MAX_RETRY_SLEEP_SECONDS:
                            time.sleep(max(1.0, delay))
                            continue
                    last_retry_after = int(retry_secs) if retry_secs else 30
                    break  # Try next fallback model

                # Transient unavailability (503/504) vs 404
                last_reason = "unavailable"
                if getattr(e, "code", None) == 404 or "not_found" in str(e).lower():
                    break
                if attempt + 1 < max_attempts:
                    time.sleep(1.5 * (2 ** attempt))
                    continue
                break

    if last_reason == "daily_quota_exhausted":
        raise AIProviderUnavailableError(
            "daily_quota_exhausted",
            "Gemini API daily free-tier quota is exhausted for the configured model(s). Your genuine scanner findings are preserved—retry pending AI analysis after quota reset.",
            retry_after_seconds=last_retry_after,
        ) from last_error
    if last_reason == "rate_limited":
        raise AIProviderUnavailableError(
            "rate_limited",
            "Gemini API rate limit reached (HTTP 429). Your genuine scanner findings are preserved—please retry pending AI analysis shortly.",
            retry_after_seconds=last_retry_after,
        ) from last_error
    raise AIProviderUnavailableError(
        "unavailable",
        f"Gemini AI service is temporarily unavailable: {last_error}",
    ) from last_error


def _build_finding_context_block(finding: Dict[str, Any]) -> Dict[str, str]:
    host = finding.get("host") or finding.get("affected_host") or ""
    classification = finding.get("classification") or classify_finding(finding)
    deployment_context = finding.get("deployment_context") or get_deployment_context(host)
    context_label = {
        "local": "Local loopback environment (localhost / 127.0.0.1 — not automatically exposed to the public internet)",
        "private": "Private internal network address (RFC 1918 — internal reachability depends on network segmentation)",
        "external": "Public or external network target",
    }.get(deployment_context, "Authorized test target")
    return {
        "classification": classification,
        "deployment_context": deployment_context,
        "context_label": context_label,
    }


def _persist_parsed_analysis(
    finding: Dict[str, Any],
    parsed: Dict[str, Any],
    model_name: str,
    cache_key: str,
) -> Dict[str, Any]:
    finding_id = finding.get("id", "")
    title = finding.get("title", "")
    scanner = finding.get("source_scanner", "")
    priority = finding.get("sentra_priority", "Informational")
    rationale = finding.get("priority_reason", "")

    analysis_data = {
        "id": f"AI-{uuid.uuid4().hex[:8]}",
        "finding_id": finding_id,
        "explanation": _coerce_text(parsed.get("explanation")) or f"{title} was identified by {scanner}. Review the configuration.",
        "impact": _coerce_text(parsed.get("impact")) or "Potential exposure depending on access controls and deployment scope.",
        "reason_for_priority": _coerce_text(parsed.get("reason_for_priority")) or rationale or f"Evaluated as {priority} priority.",
        "remediation": _coerce_text(parsed.get("remediation")) or finding.get("remediation") or "Apply appropriate configuration hardening or package updates.",
        "verification_guidance": _coerce_text(parsed.get("verification_guidance")) or "Confirm manually and re-run the authorized check after applying changes.",
        "confidence": _coerce_confidence(parsed.get("confidence", 0.85)),
        "next_action": _coerce_text(parsed.get("next_action")) or "HUMAN_VERIFICATION_REQUIRED",
        "model_used": model_name,
        "evidence_hash": cache_key,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        insert_ai_analysis(analysis_data)
    except sqlite3.IntegrityError as db_err:
        raise RuntimeError(f"Finding {finding_id} is no longer present in database: {db_err}") from db_err
    return analysis_data


def analyze_finding_with_ai(finding: Dict[str, Any], force_refresh: bool = False) -> Dict[str, Any]:
    """
    Generate plain-language explanation, impact assessment, ordered remediation,
    and verification steps for one finding using Google Gemini AI (or reuse cached analysis).
    """
    cache_key = compute_finding_cache_key(finding)
    if not force_refresh:
        cached = _reuse_cached_analysis(finding, cache_key)
        if cached:
            return cached

    client = get_gemini_client()
    if not client:
        raise AIProviderUnavailableError(
            "not_configured",
            "Gemini AI client is not configured. Set GEMINI_API_KEY in backend/.env.",
        )

    finding_id = finding.get("id", "")
    title = finding.get("title", "")
    scanner = finding.get("source_scanner", "")
    host = finding.get("host") or finding.get("affected_host") or ""
    port = finding.get("port") or finding.get("affected_port") or ""
    evidence = finding.get("evidence") or finding.get("raw_evidence") or ""
    severity = finding.get("original_severity", "Informational")
    priority = finding.get("sentra_priority", "Informational")
    rationale = finding.get("priority_reason", "")
    check_id = finding.get("check_id") or finding.get("scanner_template") or ""
    cve_id = finding.get("cve_id") or finding.get("vulnerability_id") or ""
    ctx = _build_finding_context_block(finding)

    prompt = f"""You are SENTRA AI, a defensive cybersecurity assistant helping non-expert developers and small teams understand scan results.
Analyze this finding from an authorized assessment.

CRITICAL INSTRUCTIONS:
1. Write in clear, plain English suitable for someone without cybersecurity training.
2. Ground every statement strictly in the provided scanner evidence and deployment context. Do NOT invent vulnerabilities, CVEs, exploitability, or successful validation results.
3. Do NOT describe open listening ports, technology fingerprints, or exposed API documentation (/docs, /openapi.json, /redoc, Swagger UI) as confirmed vulnerabilities unless explicit vulnerability or CVE evidence is present in the scanner output.
4. Tailor remediation to the deployment context ({ctx["deployment_context"]}): for localhost/127.0.0.1 targets, distinguish local development behavior from what must be hardened before production deployment (e.g., binding to 127.0.0.1, authentication, TLS).
5. Explain: (a) what was detected and what evidence supports it, (b) why it matters (security impact), (c) how urgently it should be investigated based on SENTRA Priority ({priority}) and Classification ({ctx["classification"]}), (d) safe, step-by-step defensive fixes, and (e) whether additional human verification is required and how to safely verify the fix.
6. Do NOT suggest offensive exploitation payloads, attack tools, or arbitrary shell exploit commands.
7. Return ONLY a valid JSON object matching the requested schema.

## FINDING EVIDENCE:
- Title: {title}
- Finding Classification: {ctx["classification"]}
- Deployment Context: {ctx["context_label"]}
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

    raw_text, model_name = _generate_with_backoff(client, prompt)
    parsed = _clean_and_parse_json(raw_text)
    saved = _persist_parsed_analysis(finding, parsed, model_name, cache_key)
    logger.info("AI analysis completed successfully for finding %s using %s", finding_id, model_name)
    return saved


def analyze_findings_batch_with_ai(
    findings: List[Dict[str, Any]],
    force_refresh: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """
    Analyze multiple findings in a minimal number of Gemini requests by:
      1) Reusing cached AI analyses for identical findings/evidence/context.
      2) Batching remaining findings into a single structured JSON request (up to MAX_BATCH_FINDINGS per call)
         while preserving individual finding explanations.
    """
    results: Dict[str, Dict[str, Any]] = {}
    uncached: List[Tuple[Dict[str, Any], str]] = []

    for f in findings:
        fid = f.get("id", "")
        cache_key = compute_finding_cache_key(f)
        if not force_refresh:
            cached = _reuse_cached_analysis(f, cache_key)
            if cached:
                results[fid] = cached
                continue
        uncached.append((f, cache_key))

    if not uncached:
        return results

    client = get_gemini_client()
    if not client:
        raise AIProviderUnavailableError(
            "not_configured",
            "Gemini AI client is not configured. Set GEMINI_API_KEY in backend/.env.",
        )

    for start in range(0, len(uncached), MAX_BATCH_FINDINGS):
        chunk = uncached[start:start + MAX_BATCH_FINDINGS]
        if len(chunk) == 1:
            f_single, _ = chunk[0]
            results[f_single["id"]] = analyze_finding_with_ai(f_single, force_refresh=force_refresh)
            continue

        items_payload = []
        for f, _ in chunk:
            ctx = _build_finding_context_block(f)
            items_payload.append({
                "finding_id": f.get("id", ""),
                "title": f.get("title", ""),
                "classification": ctx["classification"],
                "deployment_context": ctx["context_label"],
                "source_scanner": f.get("source_scanner", ""),
                "check_id": f.get("check_id") or f.get("scanner_template") or "",
                "cve_id": f.get("cve_id") or f.get("vulnerability_id") or "None",
                "host": f.get("host") or f.get("affected_host") or "",
                "port": str(f.get("port") or f.get("affected_port") or "Standard Web"),
                "original_severity": f.get("original_severity", "Informational"),
                "sentra_priority": f.get("sentra_priority", "Informational"),
                "priority_reason": f.get("priority_reason", ""),
                "evidence": (f.get("evidence") or f.get("raw_evidence") or "")[:700],
            })

        batch_prompt = f"""You are SENTRA AI, a defensive cybersecurity assistant helping non-expert developers and small teams understand scan results.
Analyze EACH finding in the JSON input list below and produce an individual plain-English analysis keyed by its exact "finding_id".

CRITICAL INSTRUCTIONS:
1. Write in clear, plain English suitable for someone without cybersecurity training.
2. Ground every finding's analysis strictly in its own provided scanner evidence and deployment context. Do NOT invent vulnerabilities, CVEs, exploitability, or successful validation results.
3. Do NOT describe open listening ports, technology fingerprints, or exposed API documentation (/docs, /openapi.json, /redoc, Swagger UI) as confirmed vulnerabilities unless explicit vulnerability or CVE evidence is present.
4. For localhost / 127.0.0.1 findings, distinguish local development behavior from what should be hardened before production deployment.
5. For EACH finding explain: (a) what was detected and supporting evidence, (b) why it matters, (c) urgency based on SENTRA Priority and Classification, (d) safe step-by-step defensive fixes, and (e) whether human verification is required and how to verify safely.
6. Do NOT suggest offensive exploitation payloads or attack commands.
7. Return ONLY a valid JSON object mapping each "finding_id" to an object with keys: "explanation", "impact", "reason_for_priority", "remediation", "verification_guidance", "confidence", "next_action".

## FINDINGS INPUT:
{json.dumps(items_payload, indent=2)}
"""

        raw_text, model_name = _generate_with_backoff(client, batch_prompt)
        parsed_map = _clean_and_parse_json(raw_text)

        # Support either {finding_id: {...}} or {"analyses": [{finding_id: ..., ...}]}
        if isinstance(parsed_map.get("analyses"), list):
            reindexed = {}
            for entry in parsed_map["analyses"]:
                if isinstance(entry, dict) and entry.get("finding_id"):
                    reindexed[entry["finding_id"]] = entry
            parsed_map = reindexed

        for f, cache_key in chunk:
            fid = f.get("id", "")
            entry = parsed_map.get(fid)
            if isinstance(entry, dict):
                results[fid] = _persist_parsed_analysis(f, entry, model_name, cache_key)
            else:
                logger.warning("Batch response missing entry for %s; leaving finding pending rather than fabricating.", fid)

    return results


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
        m = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if m:
            return json.loads(m.group())
        raise ValueError("No JSON object found in AI response")
