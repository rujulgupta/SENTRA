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
from engine.prioritizer import prioritize_finding, calculate_assessment_summary, classify_finding
from engine.ai_analyzer import (
    analyze_findings_batch_with_ai,
    compute_finding_cache_key,
    AIProviderUnavailableError,
    MAX_BATCH_FINDINGS,
)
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

        # Stage 5: Automatic AI Explanation & Remediation (cached + batched, significant findings prioritized)
        ai_completed_count = 0
        ai_unavailable_msg = ""
        total_findings = len(prioritized_findings)
        if prioritized_findings:
            # Put actionable/significant findings before pure Informational Observations
            ordered_for_ai = sorted(
                prioritized_findings,
                key=lambda item: (
                    0 if (item.get("classification") != "Informational Observation" or item.get("sentra_priority") != "Informational") else 1,
                    -int(item.get("priority_score", 0)),
                ),
            )
            significant = [
                f for f in ordered_for_ai
                if f.get("classification") != "Informational Observation" or f.get("sentra_priority") != "Informational"
            ]
            informational = [f for f in ordered_for_ai if f not in significant]

            # Count how many are already cached (free, 0 API requests)
            uncached_sig = [f for f in significant if not find_cached_ai_analysis(compute_finding_cache_key(f))]
            uncached_info = [f for f in informational if not find_cached_ai_analysis(compute_finding_cache_key(f))]

            # Include informational observations in the batch only if they fit alongside uncached significant findings in 1 request
            if len(uncached_sig) + len(uncached_info) <= MAX_BATCH_FINDINGS:
                to_analyze = ordered_for_ai
            else:
                # Reuse cached informational analyses + batch-analyze uncached significant findings first
                cached_info = [f for f in informational if f not in uncached_info]
                to_analyze = significant + cached_info

            if config.GEMINI_API_KEY or any(find_cached_ai_analysis(compute_finding_cache_key(f)) for f in ordered_for_ai):
                update_assessment_status(
                    assessment_id,
                    status="analyzing",
                    progress=90,
                    stage_message=f"Analyzing {len(to_analyze)} prioritized finding(s) with AI (reusing cached explanations where unchanged)..."
                )
                loop = asyncio.get_running_loop()
                try:
                    analyzed_map = await loop.run_in_executor(None, analyze_findings_batch_with_ai, to_analyze)
                    ai_completed_count = len(analyzed_map)
                except AIProviderUnavailableError as ai_exc:
                    logger.warning("Auto-AI analysis paused for %s (%s): %s", assessment_id, ai_exc.reason_code, ai_exc)
                    ai_unavailable_msg = str(ai_exc)
                except Exception as ai_exc:
                    logger.warning("Auto-AI analysis error for %s: %s", assessment_id, ai_exc)
                    ai_unavailable_msg = "AI explanation service was temporarily unavailable."
            else:
                logger.info("GEMINI_API_KEY not configured; retaining scanner findings without AI analysis.")
                ai_unavailable_msg = "Gemini API key not configured."

        # Final Status determination
        pending_count = max(0, total_findings - ai_completed_count)
        ai_note = ""
        if prioritized_findings:
            if ai_unavailable_msg and ai_completed_count == 0:
                ai_note = f" (Scanner findings preserved; AI analysis pending: {ai_unavailable_msg})"
            elif pending_count > 0:
                ai_note = f" ({ai_completed_count}/{total_findings} AI-analyzed; {pending_count} pending—use 'Retry Pending AI' without re-scanning.)"
            else:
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
