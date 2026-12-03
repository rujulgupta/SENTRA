"""
SENTRA Deterministic Risk-Prioritization Engine
==============================================
Calculates practical risk priority, exposure context, finding classification,
scoring, and documented rationale. Guarantees consistent, testable,
evidence-based prioritization without fabricating vulnerabilities.
"""

import ipaddress
from typing import Any, Dict, List, Tuple

# Base numeric severity mapping
SEVERITY_WEIGHTS = {
    "Critical": 90,
    "High": 70,
    "Medium": 45,
    "Low": 20,
    "Informational": 5,
}

# Score deduction penalties for overall system security score (out of 100)
SCORE_PENALTIES = {
    "Critical": 20,
    "High": 10,
    "Medium": 5,
    "Low": 2,
    "Informational": 0,
}

SCORE_METHODOLOGY_SUMMARY = (
    "Starts at 100 and deducts points per finding by SENTRA Priority "
    "(Critical: -20, High: -10, Medium: -5, Low: -2, Informational: 0; floor 0). "
    "Reflects observed exposure within the executed checks only and does not guarantee the absence of other risks."
)


def get_deployment_context(host: str) -> str:
    """Classify host deployment context as 'local', 'private', or 'external'."""
    h = (host or "").strip().lower()
    if h in ("localhost", "127.0.0.1", "::1"):
        return "local"
    try:
        ip_obj = ipaddress.ip_address(h)
        if ip_obj.is_loopback:
            return "local"
        if ip_obj.is_private:
            return "private"
    except ValueError:
        if h.endswith(".local"):
            return "local"
    return "external"


def classify_finding(finding: Dict[str, Any]) -> str:
    """
    Distinguish:
      - 'Verified Vulnerability': only when sufficient, direct supporting evidence establishes
        presence of the vulnerability on the assessed target (a CVE ID alone is NOT enough).
      - 'Potential Vulnerability': security misconfiguration, CVE without concrete target proof,
        incomplete evidence, or exposed sensitive service requiring confirmation.
      - 'Informational Observation': open port, service banner, tech fingerprint, or API docs discovery.
    """
    title = str(finding.get("title", "")).lower()
    check_id = str(finding.get("check_id") or finding.get("scanner_template") or "").lower()
    cve_id = str(finding.get("cve_id") or finding.get("vulnerability_id") or "").strip()
    orig_sev = str(finding.get("original_severity", "Informational"))
    scanner = str(finding.get("source_scanner", "")).lower()
    evidence = str(finding.get("evidence") or finding.get("raw_evidence") or "").strip()
    evidence_low = evidence.lower()
    evidence_status = str(finding.get("evidence_status", "Supported"))
    confidence = float(finding.get("confidence", 1.0) or 0.0)

    # Informational surface/documentation/tech detections are observations, not vulnerabilities
    info_markers = ("swagger", "openapi", "redoc", "tech-detect", "wappalyzer")
    if orig_sev == "Informational" or any(m in title or m in check_id for m in info_markers):
        if not cve_id and orig_sev in ("Informational", "Low"):
            return "Informational Observation"

    if scanner == "nmap" and orig_sev in ("Informational", "Low") and not cve_id:
        return "Informational Observation"

    # Sufficient supporting evidence requires Supported status, high confidence, and concrete target proof
    has_sufficient_evidence = (
        evidence_status == "Supported"
        and confidence >= 0.75
        and len(evidence) >= 15
    )

    # Direct proof markers (extracted values, reproducible probe, or explicit target match beyond a bare banner)
    has_direct_vuln_proof = any(
        marker in evidence_low
        for marker in ("observed values:", "reproducible check:", "matched endpoint:", "extracted-results")
    )
    is_passive_banner_only = (
        scanner == "nmap"
        and "nmap observed open port" in evidence_low
        and not has_direct_vuln_proof
    )

    verified_keywords = (
        "rce", "remote code", "sql injection", "sqli", "auth bypass",
        "git configuration", ".git/config", "directory traversal", "ssrf",
    )

    # A CVE identifier alone must NOT classify a finding as Verified without direct supporting proof
    if has_sufficient_evidence and not is_passive_banner_only:
        if cve_id and has_direct_vuln_proof and orig_sev in ("Critical", "High", "Medium"):
            return "Verified Vulnerability"
        if orig_sev in ("Critical", "High") and has_direct_vuln_proof and any(k in title for k in verified_keywords):
            return "Verified Vulnerability"

    return "Potential Vulnerability"


def prioritize_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """
    Evaluate finding evidence, deployment context, and CVE indicators to compute
    SENTRA's suggested priority, classification, and documented rationale.
    """
    orig_sev = finding.get("original_severity", "Low")
    base_score = SEVERITY_WEIGHTS.get(orig_sev, 20)

    host = str(finding.get("host", "")).strip()
    port = str(finding.get("port", ""))
    title = str(finding.get("title", "")).lower()
    check_id = str(finding.get("check_id", "")).lower()
    cve_id = str(finding.get("cve_id", "")).strip()
    evidence_status = finding.get("evidence_status", "Supported")
    context = get_deployment_context(host)
    classification = classify_finding(finding)

    reasons = [f"Base scanner severity was rated {orig_sev}."]
    score_mod = 0

    # 1. Evidence confidence factor
    if evidence_status in ("Incomplete", "Needs Verification"):
        score_mod -= 15
        reasons.append("Evidence is incomplete or requires manual confirmation.")
    else:
        score_mod += 5
        reasons.append("Observation is supported by direct scanner evidence.")

    # 2. Known CVE indicator
    if cve_id:
        score_mod += 10
        reasons.append(f"Associated with documented vulnerability {cve_id}.")

    # 3. Deployment Context & Sensitive Service Exposure
    sensitive_db_remote = {"21", "23", "3389", "3306", "5432", "27017"}
    admin_web = {"8080", "8443", "9090", "10000"}

    if port in sensitive_db_remote:
        if context == "local":
            score_mod += 5
            reasons.append(
                "Service was observed via localhost (loopback). Detecting a service through localhost "
                "does not prove it is inaccessible through other network interfaces (e.g., 0.0.0.0 or LAN IP); "
                "verify its bind-address and firewall rules."
            )
        elif context == "private":
            score_mod += 10
            reasons.append(
                "Database or administrative protocol is reachable on a private network interface; "
                "verify internal firewall and access controls."
            )
        else:
            score_mod += 15
            reasons.append("Exposes database or administrative protocol to reachable network interface.")
    elif port in admin_web or "admin" in title or "dashboard" in title:
        if context == "local":
            score_mod += 5
            reasons.append("Local web/admin service detected; confirm authentication before any external exposure.")
        else:
            score_mod += 10
            reasons.append("Potential administrative interface exposure detected.")

    # 4. Critical impact vs informational surface indicators
    if any(k in title for k in ["rce", "remote code", "sql injection", "sqli", "auth bypass", "unauthenticated"]):
        score_mod += 20
        reasons.append("Indicates potential unauthorized code execution or authentication bypass.")
    elif any(k in title for k in ["directory traversal", "lfi", "rfi", "ssrf"]):
        score_mod += 15
        reasons.append("Indicates file access or server-side request manipulation exposure.")
    elif "header" in title and "missing" in title:
        if orig_sev in ("High", "Critical"):
            score_mod -= 20
        reasons.append("Missing HTTP header is a defensive configuration gap rather than an active exploit.")
    elif any(k in title or k in check_id for k in ("swagger", "openapi", "redoc", "tech-detect", "wappalyzer")):
        reasons.append("API documentation or technology fingerprint is an informational observation, not a confirmed vulnerability.")

    # Compute final priority score (clamped between 5 and 100)
    final_score = max(5, min(100, base_score + score_mod))

    # Determine priority category
    if evidence_status == "Needs Verification" and final_score >= 60:
        suggested_priority = "Needs Verification"
    elif final_score >= 85:
        suggested_priority = "Critical"
    elif final_score >= 65:
        suggested_priority = "High"
    elif final_score >= 40:
        suggested_priority = "Medium"
    elif final_score >= 20:
        suggested_priority = "Low"
    else:
        suggested_priority = "Informational"

    finding["sentra_priority"] = suggested_priority
    finding["priority_score"] = final_score
    finding["priority_reason"] = " ".join(reasons)
    finding["classification"] = classification
    finding["deployment_context"] = context

    return finding


def calculate_assessment_summary(findings: List[Dict[str, Any]]) -> Tuple[Dict[str, int], int]:
    """
    Calculate deterministic summary counts and system security score (0-100).

    Formula:
      score = 100 - sum(SCORE_PENALTIES[priority])
      score = max(0, score)
    """
    counts = {
        "total": len(findings),
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }

    deductions = 0
    for f in findings:
        sev = f.get("sentra_priority") or f.get("original_severity", "Informational")
        if sev == "Needs Verification":
            sev = f.get("original_severity", "Medium")
        if sev not in counts:
            sev = "Informational"
        counts[sev] += 1
        deductions += SCORE_PENALTIES.get(sev, 0)

    final_score = max(0, 100 - deductions)
    return counts, final_score
