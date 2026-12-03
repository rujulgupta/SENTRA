import json
import logging
import os
from pathlib import Path
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
import config

logger = logging.getLogger(__name__)

class NucleiNotAvailableError(Exception):
    pass

class NucleiExecutionError(Exception):
    pass

def check_nuclei_available() -> Tuple[bool, str]:
    """Check if Nuclei executable exists and runs."""
    if not config.NUCLEI_PATH:
        return False, "Nuclei is not installed or not found. Install from https://github.com/projectdiscovery/nuclei"
    try:
        proc = subprocess.run([config.NUCLEI_PATH, "-version"], capture_output=True, text=True, timeout=10)
        if proc.returncode == 0:
            output = (proc.stdout or "") + "\n" + (proc.stderr or "")
            lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
            version_line = next((ln for ln in lines if "version" in ln.lower()), lines[0] if lines else "Nuclei available")
            return True, version_line
        return False, f"Nuclei exited with code {proc.returncode}: {proc.stderr}"
    except Exception as e:
        return False, f"Failed to execute Nuclei: {e}"

def run_nuclei_scan(assessment_id: str, target_url: str) -> List[Dict[str, Any]]:
    """
    Execute Nuclei non-intrusive web security checks against an authorized URL.
    
    Uses curated non-destructive flags:
      -u : Target URL
      -j : Output structured JSONL (one JSON object per finding)
      -silent : Suppress banner & console noise
      -tags : Selected safe categories (misconfiguration, exposure, ssl, tech)
      -exclude-tags : Explicitly forbid dos, fuzz, intrusive, destructive
      -rate-limit 30 : Polite concurrency to avoid target impact
      -timeout 5 : Strict 5s per request
    """
    is_avail, msg = check_nuclei_available()
    if not is_avail:
        raise NucleiNotAvailableError(msg)

    args = [
        config.NUCLEI_PATH,
        "-u", target_url,
        "-j",
        "-silent",
        "-duc",
        "-exclude-tags", "dos,fuzz,intrusive,destructive,bruteforce",
        "-rate-limit", "30",
        "-timeout", "5",
        "-retries", "1",
        "-max-host-error", "10",
    ]

    templates_root = Path(os.path.expanduser("~")) / "nuclei-templates"
    safe_subdirs = ["ssl", "http/misconfiguration", "http/exposures", "http/technologies"]
    selected_dirs = [str(templates_root / sub) for sub in safe_subdirs if (templates_root / sub).is_dir()]
    if selected_dirs:
        for d in selected_dirs:
            args.extend(["-t", d])
    args.extend(["-tags", "misconfig,exposure,tech,ssl,token"])

    logger.info("Starting Nuclei scan: %s", " ".join(args))

    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=config.NUCLEI_TIMEOUT_SECONDS
        )
    except subprocess.TimeoutExpired:
        raise NucleiExecutionError(f"Nuclei scan timed out after {config.NUCLEI_TIMEOUT_SECONDS} seconds.")
    except Exception as e:
        raise NucleiExecutionError(f"Failed to start Nuclei process: {e}")

    # Nuclei returns code 0 even if no findings; non-zero usually means error
    if proc.returncode != 0 and not proc.stdout:
        err = proc.stderr.strip() or f"Process exited with code {proc.returncode}"
        logger.warning("Nuclei non-zero exit: %s", err)
        # If exit code was due to invalid SSL on target or unreachable host, handle gracefully
        if "no targets" in err.lower() or "connection refused" in err.lower():
            raise NucleiExecutionError(f"Target connection failed: {err}")

    return parse_nuclei_jsonl(proc.stdout, assessment_id, target_url)

def parse_nuclei_jsonl(output_content: str, assessment_id: str, target_url: str) -> List[Dict[str, Any]]:
    """Parse Nuclei JSONL output and normalize into SENTRA findings."""
    if not output_content or not output_content.strip():
        logger.info("No Nuclei findings reported for %s", target_url)
        return []

    findings = []
    now = datetime.now(timezone.utc).isoformat()
    clean_id = assessment_id.replace("SNT-A-", "").replace("A-", "")[-4:]

    severity_map = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Informational",
        "unknown": "Low"
    }

    seen_templates = set()

    for idx, line in enumerate(output_content.splitlines(), start=1):
        line = line.strip()
        if not line or not line.startswith("{"):
            continue

        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue

        template_id = item.get("template-id", "unknown-check")
        matched_at = item.get("matched-at", target_url)

        # De-duplicate identical template hits on same endpoint
        dedup_key = f"{template_id}:{matched_at}"
        if dedup_key in seen_templates:
            continue
        seen_templates.add(dedup_key)

        info = item.get("info", {})
        title = info.get("name") or template_id.replace("-", " ").title()
        raw_sev = str(info.get("severity", "info")).lower()
        severity = severity_map.get(raw_sev, "Informational")
        description = info.get("description", "") or f"Nuclei template {template_id} triggered at {matched_at}."
        remediation = info.get("remediation", "")

        # Extract CVE or Classification
        cve_id = ""
        classification = info.get("classification", {})
        if classification:
            cve_list = classification.get("cve-id", [])
            if isinstance(cve_list, list) and cve_list:
                cve_id = cve_list[0]
            elif isinstance(cve_list, str):
                cve_id = cve_list

        # Extract evidence
        evidence_parts = [f"Matched endpoint: {matched_at}"]
        if item.get("extracted-results"):
            evidence_parts.append(f"Observed values: {', '.join(str(r) for r in item['extracted-results'])}")
        if item.get("curl-command"):
            evidence_parts.append(f"Reproducible check: {item['curl-command']}")

        evidence = "\n".join(evidence_parts)

        # Extract host and port
        host = target_url.split("//")[-1].split("/")[0].split(":")[0]
        port = "443" if target_url.startswith("https") else "80"
        if ":" in target_url.split("//")[-1].split("/")[0]:
            port = target_url.split("//")[-1].split("/")[0].split(":")[1]

        finding_id = f"SNT-NUC-{clean_id}-{idx:02d}"

        findings.append({
            "id": finding_id,
            "assessment_id": assessment_id,
            "title": title,
            "description": description,
            "source_scanner": "Nuclei",
            "check_id": template_id,
            "cve_id": cve_id,
            "original_severity": severity,
            "sentra_priority": severity,  # Will be adjusted by prioritizer
            "host": host,
            "port": port,
            "protocol": "tcp",
            "service": "http" if port == "80" else "https",
            "evidence": evidence,
            "raw_output": line[:1000],  # truncated raw JSON line
            "remediation": remediation or "Review server configuration and apply recommended security headers or patch updates.",
            "confidence": 0.95,
            "evidence_status": "Supported",
            "review_status": "Open",
            "created_at": now
        })

    return findings
