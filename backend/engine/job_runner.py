import asyncio
import logging
from typing import Any, Dict, List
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

async def execute_scan_job(assessment_id: str):
    """
    Background worker function that executes Nmap and/or Nuclei,
    parses output, runs risk prioritization, triggers AI analysis,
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
        # Stage 1: Target Validation & Setup
        update_assessment_status(
            assessment_id,
            status="validating",
            progress=15,
            stage_message="Validating target scope and reachability"
        )
        await asyncio.sleep(0.5)

        # Stage 2: Network Checks (Nmap)
        if profile in ("network", "comprehensive"):
            update_assessment_status(
                assessment_id,
                status="scanning_network",
                progress=35,
                stage_message=f"Running Nmap service & port discovery on {host}"
            )
            try:
                # Run Nmap in threadpool to avoid blocking event loop
                loop = asyncio.get_running_loop()
                nmap_findings = await loop.run_in_executor(None, run_nmap_scan, assessment_id, host)
                findings.extend(nmap_findings)
                scanner_metadata["nmap"] = {"status": "success", "findings": len(nmap_findings)}
                logger.info("Nmap discovered %d open services for %s", len(nmap_findings), host)
            except (ScannerNotAvailableError, ScannerExecutionError) as e:
                err_str = f"Nmap check failed: {e}"
                logger.warning(err_str)
                errors.append(err_str)
                scanner_metadata["nmap"] = {"status": "error", "error": str(e)}

        # Stage 3: Website Security Checks (Nuclei)
        if profile in ("web", "comprehensive") and url:
            update_assessment_status(
                assessment_id,
                status="scanning_web",
                progress=65,
                stage_message=f"Running Nuclei non-intrusive web checks on {url}"
            )
            try:
                loop = asyncio.get_running_loop()
                nuclei_findings = await loop.run_in_executor(None, run_nuclei_scan, assessment_id, url)
                findings.extend(nuclei_findings)
                scanner_metadata["nuclei"] = {"status": "success", "findings": len(nuclei_findings)}
                logger.info("Nuclei identified %d findings for %s", len(nuclei_findings), url)
            except (NucleiNotAvailableError, NucleiExecutionError) as e:
                err_str = f"Nuclei check failed: {e}"
                logger.warning(err_str)
                errors.append(err_str)
                scanner_metadata["nuclei"] = {"status": "error", "error": str(e)}

        # Stage 4: Result Processing & Risk Prioritization
        update_assessment_status(
            assessment_id,
            status="processing",
            progress=80,
            stage_message="Normalizing observations and running SENTRA risk prioritization"
        )
        await asyncio.sleep(0.3)

        # Apply deterministic risk prioritizer
        prioritized_findings = [prioritize_finding(f) for f in findings]
        insert_findings(prioritized_findings)

        counts, score = calculate_assessment_summary(prioritized_findings)
        update_assessment_summary(assessment_id, counts, score)

        # Stage 5: AI Explanation & Intelligence (if findings exist)
        if prioritized_findings:
            update_assessment_status(
                assessment_id,
                status="analyzing",
                progress=90,
                stage_message="Generating evidence-grounded AI explanations and remediation checklists"
            )
            # Analyze top findings with AI (non-fatal if AI provider is temporarily unavailable)
            loop = asyncio.get_running_loop()
            for finding in prioritized_findings[:5]:
                try:
                    await loop.run_in_executor(None, analyze_finding_with_ai, finding)
                except Exception as ai_exc:
                    logger.warning("Skipping auto-AI analysis for %s: %s", finding.get("id"), ai_exc)

        # Final Status determination
        if not findings and errors:
            final_status = "failed"
            final_msg = f"Assessment failed: {'; '.join(errors)}"
        elif errors:
            final_status = "partial"
            final_msg = f"Completed with partial coverage: {len(findings)} findings ({'; '.join(errors)})"
        else:
            final_status = "completed"
            final_msg = f"Assessment complete. {len(findings)} findings evaluated (Score: {score}/100)."

        update_assessment_status(
            assessment_id,
            status=final_status,
            progress=100,
            stage_message=final_msg,
            error_message="; ".join(errors) if errors else "",
            scanner_info=scanner_metadata
        )
        logger.info("Assessment %s finished with status %s", assessment_id, final_status)

    except Exception as exc:
        logger.exception("Unexpected error in scan job runner for %s: %s", assessment_id, exc)
        update_assessment_status(
            assessment_id,
            status="failed",
            progress=100,
            stage_message=f"Assessment interrupted: {exc}",
            error_message=str(exc)
        )
