import asyncio
import inspect
import logging
from typing import Any, Dict, List, Optional, Set, Tuple
import config
from database import (
    update_assessment_status,
    insert_findings,
    update_assessment_summary,
    get_assessment,
)
from scanners.validator import extract_target_scope_ports
from scanners.nmap_scanner import run_nmap_scan, ScannerExecutionError, ScannerNotAvailableError
from scanners.nuclei_scanner import run_nuclei_scan, NucleiExecutionError, NucleiNotAvailableError
from engine.prioritizer import prioritize_finding, calculate_assessment_summary
from engine.ai_analyzer import (
    analyze_findings_batch_with_ai,
    compute_finding_cache_key,
    AIProviderUnavailableError,
    MAX_BATCH_FINDINGS,
)
from engine.deterministic_analyzer import should_use_deterministic
from engine.ollama_client import check_ollama_available
from database import find_cached_ai_analysis

logger = logging.getLogger(__name__)

_running_tasks: Dict[str, asyncio.Task] = {}
_cancelled_jobs: Set[str] = set()

def start_scan_job(assessment_id: str) -> asyncio.Task:
    """Create and track a background scan job task."""
    _cancelled_jobs.discard(assessment_id)
    task = asyncio.create_task(execute_scan_job(assessment_id))
    _running_tasks[assessment_id] = task
    task.add_done_callback(lambda _t: _running_tasks.pop(assessment_id, None))
    return task

def cancel_scan_job(assessment_id: str) -> bool:
    """Request cancellation of a running scan job and mark it cancelled."""
    _cancelled_jobs.add(assessment_id)
    task = _running_tasks.get(assessment_id)
    if task and not task.done():
        task.cancel()
        return True
    return False

def _is_cancelled(assessment_id: str) -> bool:
    if assessment_id in _cancelled_jobs:
        return True
    current = get_assessment(assessment_id)
    return bool(current and current.get("status") == "cancelled")

def _invoke_nmap(assessment_id: str, host: str, scoped_ports: Optional[str]) -> List[Dict[str, Any]]:
    params = inspect.signature(run_nmap_scan).parameters
    if "ports" in params:
        return run_nmap_scan(assessment_id, host, ports=scoped_ports)
    return run_nmap_scan(assessment_id, host)


def _invoke_nuclei(assessment_id: str, url: str, scan_profile: str) -> List[Dict[str, Any]]:
    params = inspect.signature(run_nuclei_scan).parameters
    if "scan_profile" in params:
        return run_nuclei_scan(assessment_id, url, scan_profile=scan_profile)
    return run_nuclei_scan(assessment_id, url)


def filter_findings_by_target_scope(
    findings: List[Dict[str, Any]],
    scoped_ports: Optional[str],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Separate application-scoped findings from unrelated host-level Nmap observations
    when the target explicitly specifies an application URL/port scope.
    Returns (in_scope_findings, excluded_host_findings).
    """
    if not scoped_ports:
        return findings, []
    allowed = {p.strip() for p in scoped_ports.split(",") if p.strip()}
    in_scope: List[Dict[str, Any]] = []
    excluded_host: List[Dict[str, Any]] = []
    for f in findings:
        f_port = str(f.get("port") or "").strip()
        if str(f.get("source_scanner", "")).lower() == "nmap" and f_port and f_port not in allowed:
            excluded_host.append(f)
        else:
            in_scope.append(f)
    return in_scope, excluded_host


async def execute_scan_job(assessment_id: str):
    """
    Background worker function that executes Nmap and/or Nuclei,
    parses output, runs risk prioritization, triggers automatic AI analysis,
    and updates assessment status in SQLite.
    """
    assessment = get_assessment(assessment_id)
    if not assessment:
        logger.error("Job runner: assessment %s not found.", assessment_id)
        return

    host = assessment["normalized_host"]
    url = assessment.get("normalized_url")
    profile = assessment["scan_profile"]  # 'network' | 'web' | 'comprehensive'
    scoped_ports = extract_target_scope_ports(
        assessment.get("target", ""),
        url,
        assessment.get("target_type", "domain"),
        scan_profile=profile,
    )

    findings: List[Dict[str, Any]] = []
    scanner_metadata: Dict[str, Any] = {}
    errors: List[str] = []

    try:
        if _is_cancelled(assessment_id):
            raise asyncio.CancelledError()

        # Stage 1: Target Validation & Setup
        update_assessment_status(
            assessment_id,
            status="validating",
            progress=15,
            stage_message="Validating authorized target scope and reachability"
        )
        await asyncio.sleep(0.3)

        # Stage 2: Network Checks (Nmap)
        if profile in ("network", "comprehensive"):
            if _is_cancelled(assessment_id):
                raise asyncio.CancelledError()
            update_assessment_status(
                assessment_id,
                status="scanning_network",
                progress=35,
                stage_message=f"Discovering open ports and services on {host}"
            )
            try:
                loop = asyncio.get_running_loop()
                nmap_findings = await loop.run_in_executor(None, _invoke_nmap, assessment_id, host, scoped_ports)
                findings.extend(nmap_findings)
                scanner_metadata["nmap"] = {
                    "status": "success",
                    "findings": len(nmap_findings),
                    "scoped_ports": scoped_ports or "default",
                }
                logger.info("Nmap discovered %d open services for %s (ports=%s)", len(nmap_findings), host, scoped_ports or "default")
            except (ScannerNotAvailableError, ScannerExecutionError) as e:
                err_str = f"Port discovery failed: {e}"
                logger.warning(err_str)
                errors.append(err_str)
                scanner_metadata["nmap"] = {"status": "error", "error": str(e)}

        # Stage 3: Website Security Checks (Nuclei)
        if profile in ("web", "comprehensive") and url:
            if _is_cancelled(assessment_id):
                raise asyncio.CancelledError()
            update_assessment_status(
                assessment_id,
                status="scanning_web",
                progress=65,
                stage_message=f"Running non-intrusive website security checks on {url}"
            )
            try:
                loop = asyncio.get_running_loop()
                nuclei_findings = await loop.run_in_executor(None, _invoke_nuclei, assessment_id, url, profile)
                findings.extend(nuclei_findings)
                scanner_metadata["nuclei"] = {"status": "success", "findings": len(nuclei_findings), "profile": profile}
                logger.info("Nuclei identified %d findings for %s (%s profile)", len(nuclei_findings), url, profile)
            except (NucleiNotAvailableError, NucleiExecutionError) as e:
                err_str = f"Website check failed: {e}"
                logger.warning(err_str)
                errors.append(err_str)
                scanner_metadata["nuclei"] = {"status": "error", "error": str(e)}

        if _is_cancelled(assessment_id):
            raise asyncio.CancelledError()

        # Stage 4: Result Processing & Risk Prioritization
        update_assessment_status(
            assessment_id,
            status="processing",
            progress=80,
            stage_message="Normalizing findings and calculating risk priority scores"
        )
        await asyncio.sleep(0.2)

        in_scope_findings, excluded_host = filter_findings_by_target_scope(findings, scoped_ports)
        if excluded_host:
            scanner_metadata["scope_filter"] = {
                "scoped_ports": scoped_ports,
                "excluded_unrelated_host_services": len(excluded_host),
            }
            findings = in_scope_findings

        # Apply deterministic risk prioritizer and sort highest priority first
        prioritized_findings = sorted(
            [prioritize_finding(f) for f in findings],
            key=lambda item: item.get("priority_score", 0),
            reverse=True,
        )
        insert_findings(prioritized_findings)

        counts, score = calculate_assessment_summary(prioritized_findings)
        update_assessment_summary(assessment_id, counts, score)

        # Stage 5: Automatic Hybrid AI Explanation & Remediation (deterministic + cache + Ollama + selective Gemini)
        ai_completed_count = 0
        pending_cloud_count = 0
        ai_unavailable_msg = ""
        total_findings = len(prioritized_findings)
        if prioritized_findings:
            ordered_for_ai = sorted(
                prioritized_findings,
                key=lambda item: (
                    0 if (item.get("classification") != "Informational Observation" or item.get("sentra_priority") != "Informational") else 1,
                    -int(item.get("priority_score", 0)),
                ),
            )
            update_assessment_status(
                assessment_id,
                status="analyzing",
                progress=90,
                stage_message=f"Generating plain-English explanations for {len(ordered_for_ai)} finding(s)..."
            )
            loop = asyncio.get_running_loop()
            try:
                analyzed_map = await loop.run_in_executor(None, analyze_findings_batch_with_ai, ordered_for_ai)
                for item in analyzed_map.values():
                    if item.get("processing_status") == "PENDING_CLOUD_REVIEW":
                        pending_cloud_count += 1
                    else:
                        ai_completed_count += 1
            except AIProviderUnavailableError as ai_exc:
                logger.warning("Auto-AI analysis paused for %s (%s): %s", assessment_id, ai_exc.reason_code, ai_exc)
                ai_unavailable_msg = "AI explanation service was temporarily unavailable."
                # Ensure deterministic/cached findings are still processed even if cloud/local failed for others
                fallback_subset = [
                    f for f in ordered_for_ai
                    if should_use_deterministic(f) or find_cached_ai_analysis(
                        compute_finding_cache_key(f),
                        prompt_version=config.PROMPT_VERSION,
                        validation_policy_version=config.VALIDATION_POLICY_VERSION,
                    )
                ]
                if fallback_subset:
                    try:
                        partial_map = await loop.run_in_executor(None, analyze_findings_batch_with_ai, fallback_subset)
                        ai_completed_count = len(partial_map)
                    except Exception:
                        pass
            except Exception as ai_exc:
                logger.warning("Auto-AI analysis error for %s: %s", assessment_id, ai_exc)
                ai_unavailable_msg = "AI explanation service was temporarily unavailable."

        # Final Status determination
        pending_count = max(0, total_findings - ai_completed_count)
        ai_note = ""
        if prioritized_findings:
            if ai_unavailable_msg and ai_completed_count == 0:
                ai_note = " (Scanner findings preserved; AI explanations pending—you can retry without re-scanning.)"
            elif pending_cloud_count > 0:
                ai_note = f" ({ai_completed_count}/{total_findings} completed; {pending_cloud_count} awaiting cloud review—scanner findings preserved.)"
            elif pending_count > 0:
                ai_note = f" ({ai_completed_count}/{total_findings} analyzed; {pending_count} pending—retry AI without re-scanning.)"
            else:
                ai_note = f" (Explanations generated for {ai_completed_count}/{total_findings} findings.)"

        if not findings and errors:
            final_status = "failed"
            final_msg = f"Assessment failed: {'; '.join(errors)}"
        elif errors:
            final_status = "partial"
            final_msg = f"Completed with partial coverage: {len(findings)} findings ({'; '.join(errors)}){ai_note}"
        else:
            final_status = "completed"
            final_msg = f"Assessment complete. {len(findings)} findings evaluated (Score: {score}/100).{ai_note}"

        update_assessment_status(
            assessment_id,
            status=final_status,
            progress=100,
            stage_message=final_msg,
            error_message="; ".join(errors) if errors else "",
            scanner_info=scanner_metadata
        )
        logger.info("Assessment %s finished with status %s", assessment_id, final_status)

    except asyncio.CancelledError:
        logger.info("Assessment %s cancelled.", assessment_id)
        if get_assessment(assessment_id):
            update_assessment_status(
                assessment_id,
                status="cancelled",
                progress=100,
                stage_message="Assessment cancelled by user.",
                error_message="Cancelled before completion."
            )
    except Exception as exc:
        logger.exception("Unexpected error in scan job runner for %s: %s", assessment_id, exc)
        update_assessment_status(
            assessment_id,
            status="failed",
            progress=100,
            stage_message=f"Assessment interrupted: {exc}",
            error_message=str(exc)
        )
    finally:
        _cancelled_jobs.discard(assessment_id)
