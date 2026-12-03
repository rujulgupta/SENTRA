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
from database import (
    count_reassessments,
    find_cached_ai_analysis,
    get_decision_history,
    get_related_findings_evidence,
    insert_ai_analysis,
    insert_ai_decision_history,
)
from engine.prioritizer import classify_finding, get_deployment_context

logger = logging.getLogger("sentra.engine.ai_analyzer")

_client = None
# In-memory cooldown map for models whose daily quota was exhausted (model_name -> monotonic expiry timestamp)
_exhausted_models_until: Dict[str, float] = {}

MAX_BATCH_FINDINGS = 8
MAX_RETRY_SLEEP_SECONDS = 15.0
MAX_REASSESSMENT_ITERATIONS = 3

ALLOWED_DECISIONS = (
    "RECOMMEND_REMEDIATION",
    "REVIEW_EXISTING_EVIDENCE",
    "REQUEST_HUMAN_REVIEW",
    "INSUFFICIENT_EVIDENCE",
)


class AIProviderUnavailableError(RuntimeError):
    """Raised when Gemini AI cannot fulfill a request without fabricating output."""

    def __init__(self, reason_code: str, message: str, retry_after_seconds: Optional[int] = None):
        super().__init__(message)
        self.reason_code = reason_code  # 'not_configured' | 'daily_quota_exhausted' | 'rate_limited' | 'unavailable'
        self.retry_after_seconds = retry_after_seconds


class ReassessmentLimitError(ValueError):
    """Raised when a finding reaches MAX_REASSESSMENT_ITERATIONS."""
    pass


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
    return active or unique


def compute_finding_cache_key(finding: Dict[str, Any], extra_context: str = "") -> str:
    """Compute a deterministic fingerprint of finding, evidence, priority, context, and extra info."""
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
        "evidence_status": finding.get("evidence_status", "Supported"),
        "deployment_context": context,
        "extra_context": extra_context.strip()[:1200],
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


def _coerce_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "yes", "1"):
            return True
        if v in ("false", "no", "0"):
            return False
    return default


def _normalize_decision(
    raw_decision: Any,
    evidence_sufficient: bool,
    can_resolve_existing: bool,
    human_review_needed: bool,
    remediation_ready: bool,
) -> str:
    """Ensure the decision strictly belongs to ALLOWED_DECISIONS and honors sufficiency rules."""
    cand = str(raw_decision or "").strip().upper().replace(" ", "_")
    if cand in ALLOWED_DECISIONS:
        # Guardrail: never recommend remediation if evidence is explicitly marked insufficient
        if not evidence_sufficient and cand == "RECOMMEND_REMEDIATION":
            return "REVIEW_EXISTING_EVIDENCE" if can_resolve_existing else "INSUFFICIENT_EVIDENCE"
        return cand

    if not evidence_sufficient:
        return "REVIEW_EXISTING_EVIDENCE" if can_resolve_existing else "INSUFFICIENT_EVIDENCE"
    if human_review_needed and not remediation_ready:
        return "REQUEST_HUMAN_REVIEW"
    if remediation_ready:
        return "RECOMMEND_REMEDIATION"
    return "REQUEST_HUMAN_REVIEW"


def _build_evidence_reviewed_summary(
    finding: Dict[str, Any],
    extra_context: str = "",
) -> str:
    scanner = finding.get("source_scanner", "Scanner")
    host = finding.get("host") or finding.get("affected_host") or "target"
    port = finding.get("port") or finding.get("affected_port") or ""
    ev = (finding.get("evidence") or finding.get("raw_evidence") or "").strip()
    ev_snippet = ev[:220] + ("..." if len(ev) > 220 else "")
    base = f"{scanner} evidence on {host}{f':{port}' if port else ''}: {ev_snippet or 'No raw evidence recorded.'}"
    if extra_context.strip():
        extra_snip = extra_context.strip()[:220] + ("..." if len(extra_context.strip()) > 220 else "")
        return f"{base} | Additional context: {extra_snip}"
    return base


def _record_decision_history(
    finding: Dict[str, Any],
    analysis_data: Dict[str, Any],
    decision_reason: str,
    extra_context: str = "",
    is_reassessment: bool = False,
):
    finding_id = finding.get("id", "")
    if not finding_id:
        return
    existing = get_decision_history(finding_id)
    next_iter = len(existing) + 1
    decision = analysis_data.get("decision", "REQUEST_HUMAN_REVIEW")
    missing_info = analysis_data.get("missing_information", "")
    if decision == "INSUFFICIENT_EVIDENCE":
        final_rec = missing_info or "Provide additional configuration or scan details before applying fixes."
    elif decision == "REVIEW_EXISTING_EVIDENCE":
        final_rec = "Review related assessment findings for supporting service/configuration evidence."
    else:
        final_rec = analysis_data.get("remediation") or "Review finding and apply recommended hardening."

    insert_ai_decision_history({
        "id": f"DEC-{uuid.uuid4().hex[:8]}",
        "finding_id": finding_id,
        "evidence_reviewed": _build_evidence_reviewed_summary(finding, extra_context=extra_context),
        "decision": decision,
        "decision_reason": (decision_reason or analysis_data.get("reason_for_priority") or "Evaluated against scanner evidence.")[:500],
        "additional_info_required": missing_info[:400],
        "final_recommendation": str(final_rec)[:600],
        "iteration": next_iter,
        "is_reassessment": is_reassessment,
        "model_used": analysis_data.get("model_used", ""),
        "created_at": analysis_data.get("created_at") or datetime.now(timezone.utc).isoformat(),
    })


def _reuse_cached_analysis(
    finding: Dict[str, Any],
    cache_key: str,
    extra_context: str = "",
    is_reassessment: bool = False,
) -> Optional[Dict[str, Any]]:
    """Return and persist a cached AI analysis for this finding if an identical one already exists."""
    cached = find_cached_ai_analysis(cache_key)
    if not cached:
        return None

    finding_id = finding.get("id", "")
    decision = cached.get("decision") or cached.get("next_action") or "REQUEST_HUMAN_REVIEW"
    if decision not in ALLOWED_DECISIONS:
        decision = "REQUEST_HUMAN_REVIEW"

    reused = {
        "id": f"AI-{uuid.uuid4().hex[:8]}",
        "finding_id": finding_id,
        "explanation": cached["explanation"],
        "impact": cached["impact"],
        "reason_for_priority": cached.get("reason_for_priority") or finding.get("priority_reason", ""),
        "remediation": cached["remediation"],
        "verification_guidance": cached.get("verification_guidance", ""),
        "confidence": float(cached.get("confidence", 0.85)),
        "next_action": decision,
        "decision": decision,
        "evidence_sufficient": bool(cached.get("evidence_sufficient", 1)),
        "missing_information": cached.get("missing_information", ""),
        "human_review_needed": bool(cached.get("human_review_needed", 1)),
        "can_resolve_from_existing_evidence": bool(cached.get("can_resolve_from_existing_evidence", 0)),
        "remediation_ready": bool(cached.get("remediation_ready", 1)),
        "model_used": cached.get("model_used", config.GEMINI_MODEL),
        "evidence_hash": cache_key,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        insert_ai_analysis(reused)
        _record_decision_history(
            finding,
            reused,
            decision_reason="Reused verified cached AI evaluation for identical finding and evidence.",
            extra_context=extra_context,
            is_reassessment=is_reassessment,
        )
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
                    cooldown = min(3600.0, retry_secs) if retry_secs else 3600.0
                    _exhausted_models_until[model_name] = time.monotonic() + cooldown
                    break

                if kind == "rate_limited":
                    last_reason = "rate_limited"
                    if attempt + 1 < max_attempts:
                        backoff = 2.0 * (2 ** attempt)
                        delay = retry_secs if retry_secs is not None else backoff
                        if delay <= MAX_RETRY_SLEEP_SECONDS:
                            time.sleep(max(1.0, delay))
                            continue
                    last_retry_after = int(retry_secs) if retry_secs else 30
                    break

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
        "local": "Local loopback environment (localhost / 127.0.0.1 — note: reaching a service via localhost does not prove it is inaccessible on other network interfaces)",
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
    extra_context: str = "",
    is_reassessment: bool = False,
) -> Dict[str, Any]:
    finding_id = finding.get("id", "")
    title = finding.get("title", "")
    scanner = finding.get("source_scanner", "")
    priority = finding.get("sentra_priority", "Informational")
    rationale = finding.get("priority_reason", "")
    evidence = (finding.get("evidence") or finding.get("raw_evidence") or "").strip()
    evidence_status = str(finding.get("evidence_status", "Supported"))

    # Deterministic evidence-sufficiency check so insufficient evidence is never misrepresented
    has_raw_evidence = len(evidence) >= 10 and evidence_status == "Supported"
    has_extra_context = bool(extra_context.strip())

    evidence_sufficient = _coerce_bool(parsed.get("evidence_sufficient"), default=has_raw_evidence or has_extra_context)
    if not has_raw_evidence and not has_extra_context:
        evidence_sufficient = False

    can_resolve_existing = _coerce_bool(parsed.get("can_resolve_from_existing_evidence"), default=False)
    human_review_needed = _coerce_bool(parsed.get("human_review_needed"), default=True)
    remediation_ready = _coerce_bool(parsed.get("remediation_ready"), default=evidence_sufficient)
    if not evidence_sufficient:
        remediation_ready = False

    decision = _normalize_decision(
        parsed.get("decision") or parsed.get("next_action"),
        evidence_sufficient=evidence_sufficient,
        can_resolve_existing=can_resolve_existing,
        human_review_needed=human_review_needed,
        remediation_ready=remediation_ready,
    )

    missing_information = _coerce_text(parsed.get("missing_information"))
    if not evidence_sufficient and not missing_information:
        missing_information = "Direct scanner evidence is incomplete or missing; provide configuration details or verify manually."

    decision_reason = _coerce_text(parsed.get("decision_reason")) or _coerce_text(parsed.get("reason_for_priority"))
    remediation_text = _coerce_text(parsed.get("remediation"))
    if not remediation_text:
        if decision == "INSUFFICIENT_EVIDENCE":
            remediation_text = "Gather the missing configuration or verification details above before applying changes."
        else:
            remediation_text = finding.get("remediation") or "Review service configuration and apply appropriate hardening."

    analysis_data = {
        "id": f"AI-{uuid.uuid4().hex[:8]}",
        "finding_id": finding_id,
        "explanation": _coerce_text(parsed.get("explanation")) or f"{title} was identified by {scanner}. Review the configuration.",
        "impact": _coerce_text(parsed.get("impact")) or "Potential exposure depending on access controls and deployment scope.",
        "reason_for_priority": _coerce_text(parsed.get("reason_for_priority")) or rationale or f"Evaluated as {priority} priority.",
        "remediation": remediation_text,
        "verification_guidance": _coerce_text(parsed.get("verification_guidance")) or "Confirm manually and re-run the authorized check after applying changes.",
        "confidence": _coerce_confidence(parsed.get("confidence", 0.85 if evidence_sufficient else 0.45)),
        "next_action": decision,
        "decision": decision,
        "evidence_sufficient": evidence_sufficient,
        "missing_information": missing_information,
        "human_review_needed": human_review_needed,
        "can_resolve_from_existing_evidence": can_resolve_existing,
        "remediation_ready": remediation_ready,
        "model_used": model_name,
        "evidence_hash": cache_key,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        insert_ai_analysis(analysis_data)
        _record_decision_history(
            finding,
            analysis_data,
            decision_reason=decision_reason,
            extra_context=extra_context,
            is_reassessment=is_reassessment,
        )
    except sqlite3.IntegrityError as db_err:
        raise RuntimeError(f"Finding {finding_id} is no longer present in database: {db_err}") from db_err
    return analysis_data


def format_related_evidence_context(finding: Dict[str, Any]) -> str:
    """Retrieve related stored assessment evidence for the same assessment/host without scanning."""
    finding_id = finding.get("id", "")
    assessment_id = finding.get("assessment_id", "")
    host = finding.get("host") or finding.get("affected_host") or ""
    if not assessment_id and not host:
        return ""
    related = get_related_findings_evidence(assessment_id, host, finding_id, limit=4)
    if not related:
        return ""
    lines = []
    for r in related:
        ev = (r.get("evidence") or r.get("raw_output") or "").replace("\n", " ")[:180]
        lines.append(
            f"- [{r.get('source_scanner')}] {r.get('title')} (port {r.get('port') or 'N/A'}, severity {r.get('original_severity')}): {ev}"
        )
    return "Related stored scan observations on same assessment/host:\n" + "\n".join(lines)


def _decision_prompt_rules(ctx: Dict[str, str], priority: str) -> str:
    return f"""CRITICAL INSTRUCTIONS:
1. Write in clear, plain English suitable for someone without cybersecurity training.
2. Ground every statement strictly in the provided scanner evidence, deployment context, and any additional user/stored context. Do NOT invent vulnerabilities, CVEs, exploitability, or successful validation results.
3. Do NOT describe open listening ports, technology fingerprints, or exposed API documentation (/docs, /openapi.json, /redoc, Swagger UI) as confirmed vulnerabilities unless explicit supporting vulnerability proof is present.
4. For localhost / 127.0.0.1 targets, remember: detecting a service via localhost does NOT prove it is inaccessible on other network interfaces (e.g. 0.0.0.0 or LAN IP). Recommend verifying bind-address and firewall settings.
5. Evaluate evidence sufficiency and choose EXACTLY ONE decision from:
   - "RECOMMEND_REMEDIATION": Evidence is sufficient to give safe defensive remediation steps.
   - "REVIEW_EXISTING_EVIDENCE": Uncertainty might be resolved by checking related existing scan observations on this target.
   - "REQUEST_HUMAN_REVIEW": Evidence is valid, and a human reviewer must verify configuration/business intent before closing or acting.
   - "INSUFFICIENT_EVIDENCE": Available evidence is missing or incomplete; clearly state what information is missing instead of guessing.
6. Do NOT suggest offensive exploitation payloads, attack tools, or arbitrary shell exploit commands.
7. Return ONLY a valid JSON object matching the schema. Priority={priority}, Classification={ctx["classification"]}."""


def analyze_finding_with_ai(
    finding: Dict[str, Any],
    force_refresh: bool = False,
    extra_context: str = "",
    is_reassessment: bool = False,
) -> Dict[str, Any]:
    """
    Generate plain-language explanation, evidence-sufficiency evaluation, decision,
    impact assessment, ordered remediation, and verification steps for one finding.
    """
    cache_key = compute_finding_cache_key(finding, extra_context=extra_context)
    if not force_refresh:
        cached = _reuse_cached_analysis(finding, cache_key, extra_context=extra_context, is_reassessment=is_reassessment)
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

    extra_block = f"\n## ADDITIONAL CONTEXT / STORED EVIDENCE:\n{extra_context.strip()[:1200]}\n" if extra_context.strip() else ""

    prompt = f"""You are SENTRA AI, a defensive cybersecurity assistant helping non-expert developers and small teams review scan findings.

{_decision_prompt_rules(ctx, priority)}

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
- Evidence Status: {finding.get("evidence_status", "Supported")}
- Priority Reason: {rationale}
- Raw Evidence:
{evidence[:1200] or 'None recorded.'}
{extra_block}
## REQUIRED JSON SCHEMA:
{{
  "explanation": "Plain-English explanation of what was detected and what evidence supports it.",
  "impact": "Why this matters: realistic potential security impact if exposed or unmitigated.",
  "reason_for_priority": "How urgently this should be investigated and why it received SENTRA Priority {priority}.",
  "evidence_sufficient": true,
  "missing_information": "What specific information is missing (empty string if evidence is sufficient).",
  "human_review_needed": true,
  "can_resolve_from_existing_evidence": false,
  "remediation_ready": true,
  "decision": "RECOMMEND_REMEDIATION",
  "decision_reason": "Concise 1-2 sentence explanation of why this decision was chosen based on the evidence.",
  "remediation": "Safe, step-by-step defensive instructions (or what info to gather first if INSUFFICIENT_EVIDENCE).",
  "verification_guidance": "Whether additional human verification is required and safe steps to confirm.",
  "confidence": 0.85
}}
"""

    raw_text, model_name = _generate_with_backoff(client, prompt)
    parsed = _clean_and_parse_json(raw_text)
    saved = _persist_parsed_analysis(
        finding,
        parsed,
        model_name,
        cache_key,
        extra_context=extra_context,
        is_reassessment=is_reassessment,
    )
    logger.info("AI analysis completed for finding %s (%s, decision=%s)", finding_id, model_name, saved["decision"])

    # Controlled automatic 1-step lookup if AI explicitly requested REVIEW_EXISTING_EVIDENCE on initial pass
    if (
        not is_reassessment
        and saved["decision"] == "REVIEW_EXISTING_EVIDENCE"
        and count_reassessments(finding_id) < MAX_REASSESSMENT_ITERATIONS
    ):
        related_ctx = format_related_evidence_context(finding)
        if related_ctx:
            try:
                return reassess_finding_with_ai(
                    finding,
                    additional_context="",
                    use_existing_evidence=True,
                    _prebuilt_related=related_ctx,
                )
            except Exception as exc:
                logger.warning("Automatic existing-evidence reassessment skipped for %s: %s", finding_id, exc)

    return saved


def reassess_finding_with_ai(
    finding: Dict[str, Any],
    additional_context: str = "",
    use_existing_evidence: bool = True,
    _prebuilt_related: str = "",
) -> Dict[str, Any]:
    """
    Perform a controlled, bounded reassessment using existing stored assessment evidence
    and/or user-supplied configuration/verification context.
    """
    finding_id = finding.get("id", "")
    current_reassessments = count_reassessments(finding_id)
    if current_reassessments >= MAX_REASSESSMENT_ITERATIONS:
        raise ReassessmentLimitError(
            f"Maximum reassessment limit ({MAX_REASSESSMENT_ITERATIONS}) reached for finding {finding_id}."
        )

    parts: List[str] = []
    if use_existing_evidence:
        rel = _prebuilt_related or format_related_evidence_context(finding)
        if rel:
            parts.append(rel)
    if additional_context and additional_context.strip():
        parts.append(f"User-provided verification/configuration context:\n{additional_context.strip()}")

    combined_context = "\n\n".join(parts).strip()
    if not combined_context:
        raise ValueError("Please provide additional context or ensure related scan evidence exists before reassessing.")

    return analyze_finding_with_ai(
        finding,
        force_refresh=False,
        extra_context=combined_context,
        is_reassessment=True,
    )


def analyze_findings_batch_with_ai(
    findings: List[Dict[str, Any]],
    force_refresh: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """
    Analyze multiple findings in a minimal number of Gemini requests by:
      1) Reusing cached AI analyses for identical findings/evidence/context.
      2) Batching remaining findings into a single structured JSON request (up to MAX_BATCH_FINDINGS per call)
         while preserving individual finding explanations and decision history.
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
                "evidence_status": f.get("evidence_status", "Supported"),
                "priority_reason": f.get("priority_reason", ""),
                "evidence": (f.get("evidence") or f.get("raw_evidence") or "")[:700],
            })

        batch_prompt = f"""You are SENTRA AI, a defensive cybersecurity assistant helping non-expert developers and small teams review scan findings.
Analyze EACH finding in the JSON input list below and produce an individual structured evaluation keyed by its exact "finding_id".

CRITICAL INSTRUCTIONS:
1. Write in clear, plain English suitable for someone without cybersecurity training.
2. Ground every finding's evaluation strictly in its own provided scanner evidence and deployment context. Do NOT invent vulnerabilities, CVEs, exploitability, or successful validation results.
3. Do NOT describe open listening ports, technology fingerprints, or exposed API documentation (/docs, /openapi.json, /redoc, Swagger UI) as confirmed vulnerabilities unless explicit supporting vulnerability proof is present.
4. For localhost / 127.0.0.1 findings, remember: detecting a service via localhost does NOT prove it is inaccessible on other network interfaces (e.g., 0.0.0.0 or LAN IP).
5. For EACH finding, set "decision" to EXACTLY ONE of: "RECOMMEND_REMEDIATION", "REVIEW_EXISTING_EVIDENCE", "REQUEST_HUMAN_REVIEW", "INSUFFICIENT_EVIDENCE".
6. Do NOT suggest offensive exploitation payloads or attack commands.
7. Return ONLY a valid JSON object mapping each "finding_id" to an object with keys: "explanation", "impact", "reason_for_priority", "evidence_sufficient", "missing_information", "human_review_needed", "can_resolve_from_existing_evidence", "remediation_ready", "decision", "decision_reason", "remediation", "verification_guidance", "confidence".

## FINDINGS INPUT:
{json.dumps(items_payload, indent=2)}
"""

        raw_text, model_name = _generate_with_backoff(client, batch_prompt)
        parsed_map = _clean_and_parse_json(raw_text)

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
