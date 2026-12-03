import asyncio
from datetime import datetime, timezone
import json
import logging
from typing import List, Optional
import uuid

from fastapi import FastAPI, HTTPException, Response, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse

import config
from database import (
    init_db,
    create_assessment,
    get_assessment,
    list_assessments,
    get_findings_for_assessment,
    get_all_findings,
    get_finding,
    update_assessment_status,
    update_finding_review,
    get_decision_history,
    count_reassessments,
    get_ai_metrics_summary,
    delete_assessment as db_delete_assessment,
)
from models import (
    AssessmentCreateRequest,
    AssessmentResponse,
    FindingResponse,
    ComparisonRequest,
    ReviewUpdateRequest,
    ReassessFindingRequest,
    HealthResponse,
    ScannerHealth,
)
from scanners.validator import validate_and_normalize_target, ValidationError
from scanners.nmap_scanner import check_nmap_available
from scanners.nuclei_scanner import check_nuclei_available
from engine.job_runner import start_scan_job, cancel_scan_job
from engine.ai_analyzer import (
    analyze_finding_with_ai,
    analyze_findings_batch_with_ai,
    reassess_finding_with_ai,
    get_cloud_quota_status,
    AIProviderUnavailableError,
    ReassessmentLimitError,
    MAX_REASSESSMENT_ITERATIONS,
)
from engine.ollama_client import check_ollama_available
from engine.prioritizer import classify_finding, get_deployment_context, SCORE_METHODOLOGY_SUMMARY
from engine.report_pdf import generate_assessment_pdf

# Setup logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("sentra.api")

# Initialize database schema
init_db()

app = FastAPI(
    title="SENTRA API",
    description="AI-Powered Vulnerability Intelligence & Assessment Platform Backend",
    version="1.0.0"
)

# Enable CORS for Vite frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/api/health", response_model=HealthResponse)
def get_health():
    """Report health, scanner availability, and AI engine status."""
    nmap_ok, nmap_msg = check_nmap_available()
    nuclei_ok, nuclei_msg = check_nuclei_available()
    ollama_ok, ollama_msg, _ = check_ollama_available() if config.AI_PROVIDER != "cloud_only" else (False, "Disabled in cloud_only mode", [])
    metrics = get_ai_metrics_summary()

    return HealthResponse(
        status="healthy",
        ai_configured=bool(config.GEMINI_API_KEY) or ollama_ok,
        ai_model=config.GEMINI_MODEL,
        ai_provider=config.AI_PROVIDER,
        ai_routing_strategy=config.AI_ROUTING_STRATEGY,
        local_ai_available=ollama_ok,
        local_ai_model=config.OLLAMA_MODEL,
        local_ai_status=ollama_msg,
        cloud_ai_status=get_cloud_quota_status(),
        pending_ai_analyses=metrics["pending_analyses"],
        scanners=[
            ScannerHealth(
                name="Nmap",
                available=nmap_ok,
                version_or_error=nmap_msg,
                executable_path=config.NMAP_PATH
            ),
            ScannerHealth(
                name="Nuclei",
                available=nuclei_ok,
                version_or_error=nuclei_msg,
                executable_path=config.NUCLEI_PATH
            )
        ]
    )

@app.get("/api/ai/metrics")
def get_ai_resource_metrics():
    """Return actual SQLite-recorded AI resource utilization and provider status."""
    ollama_ok, ollama_msg, ollama_models = check_ollama_available() if config.AI_PROVIDER != "cloud_only" else (False, "Disabled in cloud_only mode", [])
    return {
        "engine": {
            "mode": config.AI_PROVIDER,
            "routing_strategy": config.AI_ROUTING_STRATEGY,
            "local_ai_available": ollama_ok,
            "local_model": config.OLLAMA_MODEL,
            "local_status": ollama_msg,
            "installed_local_models": ollama_models,
            "cloud_configured": bool(config.GEMINI_API_KEY),
            "cloud_model": config.GEMINI_MODEL,
            "cloud_status": get_cloud_quota_status(),
        },
        "metrics": get_ai_metrics_summary(),
    }

@app.get("/api/health/scanners")
def get_scanner_health():
    return get_health().scanners

def format_finding_dict(f: dict, include_history: bool = False) -> dict:
    if not f:
        return f
    d = dict(f)
    evidence_status = d.get("confidence_status") or d.get("evidence_status") or "Supported"
    d["confidence_status"] = evidence_status
    d["evidence_status"] = evidence_status

    host = d.get("affected_host") or d.get("host") or ""
    d["affected_host"] = host
    d["host"] = host

    port = d.get("affected_port") or d.get("port") or ""
    d["affected_port"] = port
    d["port"] = port

    check_id = d.get("scanner_template") or d.get("check_id") or ""
    d["scanner_template"] = check_id
    d["check_id"] = check_id

    cve_id = d.get("vulnerability_id") or d.get("cve_id") or ""
    d["vulnerability_id"] = cve_id
    d["cve_id"] = cve_id

    priority_reason = d.get("priority_rationale") or d.get("priority_reason") or ""
    d["priority_rationale"] = priority_reason
    d["priority_reason"] = priority_reason

    evidence = d.get("raw_evidence") or d.get("evidence") or ""
    d["raw_evidence"] = evidence
    d["evidence"] = evidence

    remediation = d.get("remediation_guidance") or d.get("remediation") or ""
    d["remediation_guidance"] = remediation
    d["remediation"] = remediation

    d["classification"] = d.get("classification") or classify_finding(d)
    d["deployment_context"] = d.get("deployment_context") or get_deployment_context(host)

    # Preserve nested ai_analysis as-is (already shaped by database._nest_ai_analysis)
    if "ai_analysis" not in d:
        d["ai_analysis"] = None
    if "ai_analysis_status" not in d:
        if d["ai_analysis"] and d["ai_analysis"].get("processing_status") == "PENDING_CLOUD_REVIEW":
            d["ai_analysis_status"] = "pending_cloud"
        else:
            d["ai_analysis_status"] = "completed" if d["ai_analysis"] else "pending"
    if include_history and d.get("id"):
        d["decision_history"] = get_decision_history(d["id"])
        d["reassessment_count"] = count_reassessments(d["id"])
    else:
        d.setdefault("decision_history", [])
        d.setdefault("reassessment_count", 0)
    d["max_reassessments"] = MAX_REASSESSMENT_ITERATIONS

    return d

@app.get("/api/stats/overview")
def get_dashboard_stats():
    """Aggregate real database statistics for the main dashboard."""
    assessments = list_assessments()
    findings = get_all_findings()
    
    severity_counts = {
        "Critical": sum(1 for f in findings if (f.get("sentra_priority") or f.get("original_severity")) == "Critical"),
        "High": sum(1 for f in findings if (f.get("sentra_priority") or f.get("original_severity")) == "High"),
        "Medium": sum(1 for f in findings if (f.get("sentra_priority") or f.get("original_severity")) == "Medium"),
        "Low": sum(1 for f in findings if (f.get("sentra_priority") or f.get("original_severity")) == "Low"),
        "Informational": sum(1 for f in findings if (f.get("sentra_priority") or f.get("original_severity")) == "Informational"),
    }
    
    # Unique targets assessed
    targets = list({a["target"] for a in assessments})
    
    # Recent high-priority findings requiring attention
    attention_findings = [
        format_finding_dict(f)
        for f in findings
        if (f.get("sentra_priority") or f.get("original_severity")) in ("Critical", "High")
    ][:5]
    
    return {
        "total_assessments": len(assessments),
        "total_findings": len(findings),
        "severity_distribution": severity_counts,
        "unique_targets_count": len(targets),
        "recent_assessments": assessments[:5],
        "attention_findings": attention_findings,
        "score_methodology": SCORE_METHODOLOGY_SUMMARY,
    }

@app.post("/api/assessments", response_model=AssessmentResponse)
async def create_new_assessment(req: AssessmentCreateRequest):
    """
    Validate target and authorization, create an assessment record, and launch
    background Nmap / Nuclei scan.
    """
    if not req.authorized:
        raise HTTPException(
            status_code=400,
            detail="Authorization confirmation is required. You must own or have explicit permission to assess this target."
        )

    # Server-side target normalization and SSRF validation
    try:
        target_type, norm_host, norm_url, display_target = validate_and_normalize_target(
            req.target,
            allow_local=req.allow_local
        )
    except ValidationError as e:
        raise HTTPException(status_code=400, detail=str(e))

    # Validate profile
    valid_profiles = ("network", "web", "comprehensive")
    profile = req.scan_profile.lower()
    if profile not in valid_profiles:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid scan profile '{profile}'. Allowed profiles: {', '.join(valid_profiles)}."
        )

    # Generate assessment ID
    timestamp_id = datetime.now(timezone.utc).strftime("%y%m%d%H%M")
    short_rnd = uuid.uuid4().hex[:4].upper()
    assessment_id = f"SNT-A-{timestamp_id[-4:]}{short_rnd}"

    now = datetime.now(timezone.utc).isoformat()
    name = req.name.strip() if req.name else f"Assessment — {display_target}"

    assessment_data = {
        "id": assessment_id,
        "name": name,
        "target": display_target,
        "normalized_host": norm_host,
        "normalized_url": norm_url,
        "target_type": target_type,
        "scan_profile": profile,
        "status": "queued",
        "stage_message": "Assessment initialized and queued",
        "progress": 5,
        "created_at": now,
        "started_at": now
    }

    create_assessment(assessment_data)

    # Launch background job asynchronously
    start_scan_job(assessment_id)

    return get_assessment(assessment_id)

@app.get("/api/assessments", response_model=List[AssessmentResponse])
def get_assessments(
    target: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    limit: Optional[int] = Query(None, ge=1, le=500),
):
    """List assessments ordered by creation date with optional filtering."""
    assessments = list_assessments()
    if target:
        t = target.lower()
        assessments = [a for a in assessments if t in a["target"].lower()]
    if status and status != "all":
        assessments = [a for a in assessments if a["status"] == status]
    if limit is not None:
        assessments = assessments[:limit]
    return assessments

@app.get("/api/assessments/{assessment_id}", response_model=AssessmentResponse)
def get_assessment_details(assessment_id: str):
    """Retrieve status and summary of a specific assessment."""
    a = get_assessment(assessment_id)
    if not a:
        raise HTTPException(status_code=404, detail=f"Assessment '{assessment_id}' not found.")
    return a

@app.get("/api/assessments/{assessment_id}/findings", response_model=List[FindingResponse])
def get_findings_for_scan(assessment_id: str):
    """Retrieve normalized findings for an assessment."""
    a = get_assessment(assessment_id)
    if not a:
        raise HTTPException(status_code=404, detail=f"Assessment '{assessment_id}' not found.")
    findings = get_findings_for_assessment(assessment_id)
    return [format_finding_dict(f) for f in findings]

@app.get("/api/findings", response_model=List[FindingResponse])
def get_findings_registry(
    assessment_id: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    priority: Optional[str] = Query(None),
    scanner: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    limit: Optional[int] = Query(None, ge=1, le=500),
):
    """List findings with optional assessment and attribute filtering."""
    findings = get_findings_for_assessment(assessment_id) if assessment_id else get_all_findings()
    if severity and severity != "All":
        findings = [f for f in findings if f["original_severity"] == severity]
    if priority and priority != "All":
        findings = [f for f in findings if f["sentra_priority"] == priority]
    if scanner and scanner != "All":
        findings = [f for f in findings if f["source_scanner"].lower() == scanner.lower()]
    if search:
        s = search.lower()
        findings = [
            f for f in findings
            if s in f["title"].lower()
            or s in f["host"].lower()
            or s in f["id"].lower()
            or s in (f.get("cve_id") or "").lower()
        ]
    if limit is not None:
        findings = findings[:limit]
    return [format_finding_dict(f) for f in findings]

@app.get("/api/findings/{finding_id}", response_model=FindingResponse)
def get_single_finding(finding_id: str):
    """Get single finding details including AI explanation and decision history."""
    f = get_finding(finding_id)
    if not f:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")
    return format_finding_dict(f, include_history=True)

@app.get("/api/findings/{finding_id}/decisions")
def get_finding_decisions(finding_id: str):
    """Retrieve chronological AI decision history for a finding."""
    f = get_finding(finding_id)
    if not f:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")
    return {
        "finding_id": finding_id,
        "reassessment_count": count_reassessments(finding_id),
        "max_reassessments": MAX_REASSESSMENT_ITERATIONS,
        "decisions": get_decision_history(finding_id),
    }

def _serialize_analysis_payload(finding_id: str, analysis: dict) -> dict:
    decision = analysis.get("decision") or analysis.get("next_action") or "REQUEST_HUMAN_REVIEW"
    return {
        "id": analysis.get("id", ""),
        "finding_id": finding_id,
        "explanation": analysis.get("explanation", ""),
        "impact": analysis.get("impact", ""),
        "reason_for_priority": analysis.get("reason_for_priority", ""),
        "remediation": analysis.get("remediation", ""),
        "verification_guidance": analysis.get("verification_guidance", ""),
        "confidence": float(analysis.get("confidence", 0.8)),
        "next_action": analysis.get("next_action", decision),
        "decision": decision,
        "evidence_sufficient": bool(analysis.get("evidence_sufficient", True)),
        "evidence_sufficient_for_remediation": bool(
            analysis.get("evidence_sufficient_for_remediation", analysis.get("evidence_sufficient", True))
        ),
        "evidence_sufficient_for_confirmation": bool(
            analysis.get("evidence_sufficient_for_confirmation", False)
        ),
        "missing_information": analysis.get("missing_information", ""),
        "human_review_needed": bool(analysis.get("human_review_needed", True)),
        "can_resolve_from_existing_evidence": bool(analysis.get("can_resolve_from_existing_evidence", False)),
        "remediation_ready": bool(analysis.get("remediation_ready", True)),
        "processing_status": analysis.get("processing_status", "CLOUD_GENERATED"),
        "provider_used": analysis.get("provider_used", ""),
        "section_metadata": analysis.get("section_metadata", {}),
        "prompt_version": analysis.get("prompt_version", config.PROMPT_VERSION),
        "validation_policy_version": analysis.get("validation_policy_version", config.VALIDATION_POLICY_VERSION),
        "cloud_corrected": bool(analysis.get("cloud_corrected", False)),
        "pending_cloud_sections": analysis.get("pending_cloud_sections", []),
        "model_used": analysis.get("model_used", ""),
        "created_at": analysis.get("created_at", ""),
    }

@app.post("/api/findings/{finding_id}/analyze")
async def trigger_ai_analysis(finding_id: str, force: bool = Query(False)):
    """Trigger on-demand AI analysis for a finding via the intelligent hybrid cascade."""
    f = get_finding(finding_id)
    if not f:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")

    if config.AI_PROVIDER == "cloud_only" and not config.GEMINI_API_KEY:
        raise HTTPException(
            status_code=503,
            detail="Gemini AI is not configured. Set GEMINI_API_KEY in backend/.env for cloud_only mode."
        )

    loop = asyncio.get_running_loop()
    try:
        analysis = await loop.run_in_executor(None, analyze_finding_with_ai, format_finding_dict(f), force)
    except AIProviderUnavailableError as exc:
        logger.warning("AI analysis unavailable for finding %s (%s): %s", finding_id, exc.reason_code, exc)
        status_code = 429 if exc.reason_code in ("daily_quota_exhausted", "rate_limited") else 503
        headers = {"Retry-After": str(exc.retry_after_seconds)} if exc.retry_after_seconds else None
        raise HTTPException(status_code=status_code, detail=str(exc), headers=headers)
    except Exception as exc:
        logger.error("AI analysis failed for finding %s: %s", finding_id, exc)
        raise HTTPException(
            status_code=503,
            detail=f"AI analysis provider failed to generate a response: {exc}"
        )

    if not analysis:
        raise HTTPException(status_code=500, detail="AI analysis provider returned an empty response.")

    return {
        "finding_id": finding_id,
        "status": "completed",
        "analysis": _serialize_analysis_payload(finding_id, analysis),
        "decision_history": get_decision_history(finding_id),
        "reassessment_count": count_reassessments(finding_id),
        "max_reassessments": MAX_REASSESSMENT_ITERATIONS,
    }

@app.post("/api/findings/{finding_id}/reassess")
async def reassess_finding(finding_id: str, req: ReassessFindingRequest):
    """
    Perform a bounded controlled AI reassessment using existing stored evidence
    and/or user-supplied configuration/verification context.
    """
    f = get_finding(finding_id)
    if not f:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")

    if not config.GEMINI_API_KEY and config.AI_PROVIDER == "cloud_only":
        raise HTTPException(
            status_code=503,
            detail="Gemini AI is not configured. Set GEMINI_API_KEY in backend/.env to enable reassessment."
        )

    loop = asyncio.get_running_loop()
    try:
        analysis = await loop.run_in_executor(
            None,
            reassess_finding_with_ai,
            format_finding_dict(f),
            req.additional_context,
            req.use_existing_evidence,
        )
    except ReassessmentLimitError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except AIProviderUnavailableError as exc:
        logger.warning("AI reassessment unavailable for finding %s (%s): %s", finding_id, exc.reason_code, exc)
        status_code = 429 if exc.reason_code in ("daily_quota_exhausted", "rate_limited") else 503
        headers = {"Retry-After": str(exc.retry_after_seconds)} if exc.retry_after_seconds else None
        raise HTTPException(status_code=status_code, detail=str(exc), headers=headers)
    except Exception as exc:
        logger.error("AI reassessment failed for finding %s: %s", finding_id, exc)
        raise HTTPException(status_code=503, detail=f"AI reassessment failed: {exc}")

    return {
        "finding_id": finding_id,
        "status": "completed",
        "analysis": _serialize_analysis_payload(finding_id, analysis),
        "decision_history": get_decision_history(finding_id),
        "reassessment_count": count_reassessments(finding_id),
        "max_reassessments": MAX_REASSESSMENT_ITERATIONS,
    }

@app.post("/api/assessments/{assessment_id}/analyze-pending")
async def retry_pending_ai_analysis(assessment_id: str):
    """Retry AI analysis only for pending or pending-cloud findings without re-running scanners."""
    a = get_assessment(assessment_id)
    if not a:
        raise HTTPException(status_code=404, detail=f"Assessment '{assessment_id}' not found.")

    findings = [format_finding_dict(f) for f in get_findings_for_assessment(assessment_id)]
    pending = [
        f for f in findings
        if not f.get("ai_analysis")
        or (f.get("ai_analysis") or {}).get("processing_status") in ("PENDING_CLOUD_REVIEW", "UNAVAILABLE")
    ]
    if not pending:
        return {
            "assessment_id": assessment_id,
            "status": "completed",
            "analyzed_count": 0,
            "pending_count": 0,
            "message": "All findings for this assessment already have validated explanations.",
        }

    ordered_pending = sorted(
        pending,
        key=lambda item: (
            0 if (item.get("classification") != "Informational Observation" or item.get("sentra_priority") != "Informational") else 1,
            -int(item.get("priority_score", 0)),
        ),
    )

    has_pending_cloud = any((f.get("ai_analysis") or {}).get("processing_status") == "PENDING_CLOUD_REVIEW" for f in ordered_pending)
    loop = asyncio.get_running_loop()
    try:
        analyzed_map = await loop.run_in_executor(
            None,
            analyze_findings_batch_with_ai,
            ordered_pending,
            has_pending_cloud,
        )
    except AIProviderUnavailableError as exc:
        logger.warning("Pending AI retry unavailable for %s (%s): %s", assessment_id, exc.reason_code, exc)
        status_code = 429 if exc.reason_code in ("daily_quota_exhausted", "rate_limited") else 503
        headers = {"Retry-After": str(exc.retry_after_seconds)} if exc.retry_after_seconds else None
        raise HTTPException(status_code=status_code, detail=str(exc), headers=headers)
    except Exception as exc:
        logger.error("Pending AI retry failed for %s: %s", assessment_id, exc)
        raise HTTPException(status_code=503, detail=f"AI analysis failed: {exc}")

    remaining_pending = [
        f for f in get_findings_for_assessment(assessment_id)
        if not f.get("ai_analysis") or (f.get("ai_analysis") or {}).get("processing_status") in ("PENDING_CLOUD_REVIEW", "UNAVAILABLE")
    ]
    analyzed_now = sum(1 for item in analyzed_map.values() if item.get("processing_status") != "PENDING_CLOUD_REVIEW")
    total_count = len(findings)
    done_count = total_count - len(remaining_pending)

    if a.get("status") in ("completed", "partial"):
        msg = f"Assessment complete. {total_count} findings evaluated (Score: {a.get('security_score', 100)}/100). (Explanations completed for {done_count}/{total_count} findings.)"
        update_assessment_status(
            assessment_id,
            status=a["status"],
            progress=100,
            stage_message=msg,
            error_message=a.get("error_message", ""),
        )

    return {
        "assessment_id": assessment_id,
        "status": "completed",
        "analyzed_count": analyzed_now,
        "pending_count": len(remaining_pending),
        "message": f"Completed analysis for {analyzed_now} pending finding(s)." if analyzed_now else "Some sections remain pending cloud review.",
    }

ALLOWED_REVIEW_STATUSES = {"Open", "In Progress", "Awaiting Verification", "Fixed", "Accepted Risk", "False Positive"}

@app.patch("/api/findings/{finding_id}/review")
def update_review_status(finding_id: str, req: ReviewUpdateRequest):
    """Update human review status (Open, In Progress, Fixed, Accepted Risk, False Positive)."""
    f = get_finding(finding_id)
    if not f:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")
    if req.review_status not in ALLOWED_REVIEW_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid review_status '{req.review_status}'. Allowed: {', '.join(sorted(ALLOWED_REVIEW_STATUSES))}."
        )
    update_finding_review(finding_id, req.review_status)
    return {"status": "success", "finding_id": finding_id, "review_status": req.review_status}

@app.post("/api/assessments/compare")
def compare_assessments(req: ComparisonRequest):
    """Compare two assessments for the same target and calculate change tracking."""
    id_a = req.assessment_id_a or req.assessment_1_id
    id_b = req.assessment_id_b or req.assessment_2_id
    if not id_a or not id_b:
        raise HTTPException(status_code=400, detail="Both assessment IDs must be provided.")
    a = get_assessment(id_a)
    b = get_assessment(id_b)
    if not a or not b:
        raise HTTPException(status_code=404, detail="One or both assessment IDs not found.")

    findings_a = get_findings_for_assessment(id_a)
    findings_b = get_findings_for_assessment(id_b)

    # Sort older vs newer by date
    if a["created_at"] > b["created_at"]:
        prev_a, curr_b = b, a
        prev_f, curr_f = findings_b, findings_a
    else:
        prev_a, curr_b = a, b
        prev_f, curr_f = findings_a, findings_b

    # Map by title+port for comparison
    def finding_key(f):
        return f"{f['title'].lower()}:{f.get('port', '')}"

    prev_map = {finding_key(f): f for f in prev_f}
    curr_map = {finding_key(f): f for f in curr_f}

    all_keys = set(prev_map.keys()).union(set(curr_map.keys()))
    comparison_rows = []

    for k in all_keys:
        in_prev = k in prev_map
        in_curr = k in curr_map
        f_ref = curr_map.get(k) or prev_map.get(k)

        if not in_prev and in_curr:
            change = "New"
            note = "First observed in newer assessment."
        elif in_prev and not in_curr:
            if curr_b["status"] == "completed" and prev_a["scan_profile"] == curr_b["scan_profile"]:
                change = "No longer observed"
                note = "Finding was not detected in subsequent scan; manual verification still recommended."
            else:
                change = "Needs Verification"
                note = "Absent, but scan coverage or profile differed."
        else:
            change = "Still observed"
            note = "Condition persists across both assessments."

        comparison_rows.append({
            "id": k,
            "key": k,
            "title": f_ref["title"],
            "affected_asset": f"{f_ref['host']}{(':' + f_ref['port']) if f_ref.get('port') else ''}",
            "scanner": f_ref.get("source_scanner", "Scanner"),
            "host": f_ref["host"],
            "port": f_ref.get("port", ""),
            "previous_severity": prev_map[k]["sentra_priority"] if in_prev else "Not detected",
            "current_severity": curr_map[k]["sentra_priority"] if in_curr else "Not detected",
            "change": change,
            "note": note,
            "status_reason": note,
        })

    still_obs = [r for r in comparison_rows if r["change"] == "Still observed"]
    new_obs = [r for r in comparison_rows if r["change"] == "New"]
    no_longer_obs = [r for r in comparison_rows if r["change"] in ("No longer observed", "Needs Verification")]

    return {
        "target": prev_a.get("target") or curr_b.get("target"),
        "assessment_1": {
            "id": prev_a["id"],
            "name": prev_a["name"],
            "date": prev_a["created_at"],
            "profile": prev_a["scan_profile"],
            "findings_count": prev_a["findings_count"],
            "security_score": prev_a["security_score"],
        },
        "assessment_2": {
            "id": curr_b["id"],
            "name": curr_b["name"],
            "date": curr_b["created_at"],
            "profile": curr_b["scan_profile"],
            "findings_count": curr_b["findings_count"],
            "security_score": curr_b["security_score"],
        },
        "assessment_previous": prev_a,
        "assessment_current": curr_b,
        "comparison_rows": comparison_rows,
        "still_observed": still_obs,
        "newly_observed": new_obs,
        "no_longer_observed": no_longer_obs,
        "counts": {
            "new": len(new_obs),
            "still_observed": len(still_obs),
            "no_longer_observed": len(no_longer_obs),
            "needs_verification": sum(1 for r in comparison_rows if r["change"] == "Needs Verification"),
        },
        "summary": {
            "still_observed_count": len(still_obs),
            "newly_observed_count": len(new_obs),
            "no_longer_observed_count": len(no_longer_obs),
            "remediation_verifiable": len(still_obs),
            "verification_required": len(no_longer_obs),
        }
    }

@app.get("/api/assessments/{assessment_id}/report")
def download_pdf_report(assessment_id: str):
    """Generate and download a real PDF assessment report."""
    a = get_assessment(assessment_id)
    if not a:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    findings = [format_finding_dict(f) for f in get_findings_for_assessment(assessment_id)]

    pdf_bytes = generate_assessment_pdf(a, findings)
    filename = f"SENTRA_Report_{assessment_id}_{a['target'].replace(':', '_')}.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )

@app.post("/api/assessments/{assessment_id}/cancel", response_model=AssessmentResponse)
def cancel_assessment(assessment_id: str):
    """Cancel an active assessment before completion."""
    a = get_assessment(assessment_id)
    if not a:
        raise HTTPException(status_code=404, detail=f"Assessment '{assessment_id}' not found.")
    if a["status"] in ("completed", "failed", "partial", "cancelled"):
        raise HTTPException(status_code=400, detail=f"Assessment '{assessment_id}' is already {a['status']}.")
    cancel_scan_job(assessment_id)
    update_assessment_status(
        assessment_id,
        status="cancelled",
        progress=100,
        stage_message="Assessment cancelled by user.",
        error_message="Cancelled before completion."
    )
    return get_assessment(assessment_id)

@app.delete("/api/assessments/{assessment_id}")
def remove_assessment(assessment_id: str):
    """Delete an assessment and its associated findings."""
    cancel_scan_job(assessment_id)
    deleted = db_delete_assessment(assessment_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    return {"status": "success", "deleted_id": assessment_id}
