import asyncio
import logging
from typing import Any, Dict, List, Set
import config
from database import (
    update_assessment_status,
    insert_findings,
    update_assessment_summary,
    get_assessment,
)
from scanners.nmap_scanner import run_nmap_scan, ScannerExecutionError, ScannerNotAvailableError
from scanners.nuclei_scanner import run_nuclei_scan, NucleiExecutionError, NucleiNotAvailableError
from engine.prioritizer import prioritize_finding, calculate_assessment_summary
from engine.ai_analyzer import analyze_finding_with_ai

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
                nmap_findings = await loop.run_in_executor(None, run_nmap_scan, assessment_id, host)
                findings.extend(nmap_findings)
                scanner_metadata["nmap"] = {"status": "success", "findings": len(nmap_findings)}
                logger.info("Nmap discovered %d open services for %s", len(nmap_findings), host)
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
                nuclei_findings = await loop.run_in_executor(None, run_nuclei_scan, assessment_id, url)
                findings.extend(nuclei_findings)
                scanner_metadata["nuclei"] = {"status": "success", "findings": len(nuclei_findings)}
                logger.info("Nuclei identified %d findings for %s", len(nuclei_findings), url)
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

        # Apply deterministic risk prioritizer and sort highest priority first
        prioritized_findings = sorted(
            [prioritize_finding(f) for f in findings],
            key=lambda item: item.get("priority_score", 0),
            reverse=True,
        )
        insert_findings(prioritized_findings)

        counts, score = calculate_assessment_summary(prioritized_findings)
        update_assessment_summary(assessment_id, counts, score)

        # Stage 5: Automatic AI Explanation & Remediation (if findings exist)
        ai_failed_count = 0
        ai_completed_count = 0
        total_findings = len(prioritized_findings)
        if prioritized_findings:
            if config.GEMINI_API_KEY:
                update_assessment_status(
                    assessment_id,
                    status="analyzing",
                    progress=85,
                    stage_message=f"Analyzing findings with AI (0/{total_findings} completed)..."
                )
                loop = asyncio.get_running_loop()
                for idx, finding in enumerate(prioritized_findings, start=1):
                    if _is_cancelled(assessment_id):
                        raise asyncio.CancelledError()
                    try:
                        await loop.run_in_executor(None, analyze_finding_with_ai, finding)
                        ai_completed_count += 1
                    except Exception as ai_exc:
                        ai_failed_count += 1
                        logger.warning("Skipping auto-AI analysis for %s: %s", finding.get("id"), ai_exc)
                    step_progress = 85 + int((idx / total_findings) * 13)
                    update_assessment_status(
                        assessment_id,
                        status="analyzing",
                        progress=min(98, step_progress),
                        stage_message=f"Analyzing findings with AI ({ai_completed_count}/{total_findings} completed)..."
                    )
            else:
                logger.info("GEMINI_API_KEY not configured; retaining scanner findings without AI analysis.")

        # Final Status determination
        ai_note = ""
        if prioritized_findings and not config.GEMINI_API_KEY:
            ai_note = " (AI analysis skipped: Gemini API key not configured; scanner findings preserved.)"
        elif ai_failed_count:
            ai_note = f" ({ai_completed_count}/{total_findings} AI-analyzed; {ai_failed_count} genuine scanner finding(s) preserved without AI because the AI service was unavailable.)"
        elif prioritized_findings:
            ai_note = f" (AI analyzed {ai_completed_count}/{total_findings} findings.)"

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
