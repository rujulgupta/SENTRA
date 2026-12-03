"""
SENTRA Deterministic Risk-Prioritization Engine
==============================================
Calculates practical risk priority, exposure context, finding classification,
scoring, and documented rationale. Guarantees consistent, testable,
evidence-based prioritization without fabricating vulnerabilities.
"""

import ipaddress
import re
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


def _strip_negated_clauses(text: str) -> str:
    """Remove explicitly negated or uncertain clauses so caveated statements are not misread as affirmative proof."""
    cleaned = re.sub(
        r"(?:does\s+not|cannot|doesn't|do\s+not|not|unable\s+to|unknown\s+whether|fails?\s+to)\s+(?:prove|mean|show|confirm|establish|indicate)[^.;!\n]*",
        "",
        text or "",
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(
        r"\b(?:whether|if|unless)\s+[^.;!\n]*(?:unknown|unverified|not\s+confirmed|not\s+tested)[^.;!\n]*",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    return cleaned


def analyze_manual_verification_context(finding: Dict[str, Any], extra_context: str = "") -> Dict[str, Any]:
    """
    Separate user-supplied manual verification evidence from background related observations,
    and extract factual observations vs unverified conditions.
    """
    raw_extra = (extra_context or "").strip()
    manual_parts: List[str] = []
    related_parts: List[str] = []

    if raw_extra:
        current_bucket = "manual"
        for line in raw_extra.splitlines():
            low_line = line.strip().lower()
            if low_line.startswith(("relevant stored observations", "related observations")):
                current_bucket = "related"
                related_parts.append(line)
                continue
            if low_line.startswith(("manually verified", "user-provided context", "manual verification")):
                current_bucket = "manual"
                manual_parts.append(line)
                continue
            if current_bucket == "related":
                related_parts.append(line)
            else:
                manual_parts.append(line)

    manual_context = "\n".join(manual_parts).strip()
    related_observations = "\n".join(related_parts).strip()

    ev_text = str(finding.get("evidence") or finding.get("raw_evidence") or "")
    sanitized_manual = _strip_negated_clauses(manual_context)
    sanitized_ev = _strip_negated_clauses(ev_text)

    has_wildcard_bind = bool(
        re.search(r"\b(?:localaddress|bind[-_]?address)\s*[:=]\s*(?:0\.0\.0\.0|::|\*)\b", sanitized_manual, re.IGNORECASE)
        or re.search(r"\b(?:listening|bound)\s+(?:on|to)\s+(?:0\.0\.0\.0|::|all\s+interfaces)\b", sanitized_manual, re.IGNORECASE)
    )
    has_ext_reachability = bool(
        re.search(
            r"\b(?:external(?:ly)?\s+(?:accessible|reachable|exposed)|public(?:ly)?\s+(?:accessible|reachable|exposed)|accessible\s+from\s+(?:the\s+)?(?:internet|external|outside|remote|wan))\b",
            sanitized_manual,
            re.IGNORECASE,
        )
    )
    has_manual_external_exposure = has_wildcard_bind or has_ext_reachability

    has_loopback_listener = bool(
        (
            re.search(r"\b(?:localaddress|bind[-_]?address)\s*[:=]\s*(?:127\.0\.0\.1|::1|localhost)\b", sanitized_manual, re.IGNORECASE)
            or re.search(r"\b127\.0\.0\.1\s*:\s*\d+\b", sanitized_manual, re.IGNORECASE)
            or re.search(r"\b(?:listening|bound)\s+(?:on|to)\s+(?:127\.0\.0\.1|::1|localhost)\b", sanitized_manual, re.IGNORECASE)
            or re.search(r"\blocalhost[- ]only\s+(?:binding|listener)\b", sanitized_manual, re.IGNORECASE)
        )
        and (
            bool(re.search(r"\b(?:state\s*[:=]?\s*listen|listening|bind[-_]?address|localport|tcp|get-nettcpconnection|netstat|ss\b)\b", sanitized_manual, re.IGNORECASE))
            or bool(re.search(r"\b(?:127\.0\.0\.1|localhost)\b", sanitized_manual, re.IGNORECASE))
        )
    )
    has_manual_localhost_listener = has_loopback_listener and not has_manual_external_exposure

    has_manual_auth_missing = bool(
        re.search(
            r"\b(?:unauthenticated\s+(?:access|endpoint|response|metrics)|no\s+authentication\s+(?:required|configured|enabled)|authentication\s+(?:is\s+)?disabled|200\s+ok\s+without\s+auth)\b",
            f"{sanitized_manual}\n{sanitized_ev}",
            re.IGNORECASE,
        )
    )
    has_manual_auth_enforced = bool(
        re.search(
            r"\b(?:authentication\s+(?:is\s+)?(?:enabled|enforced|required)|requires?\s+authentication|401\s+unauthorized|403\s+forbidden|mtls\s+(?:is\s+)?enabled)\b",
            sanitized_manual,
            re.IGNORECASE,
        )
    ) and not has_manual_auth_missing

    has_sensitive_data_proof = bool(
        re.search(
            r"\b(?:db_password|api[_-]?key|secret[_-]?key|access[_-]?token|private[_-]?key|credentials?\s+(?:exposed|leaked|returned)|password=)\b",
            f"{sanitized_manual}\n{sanitized_ev}",
            re.IGNORECASE,
        )
    )

    return {
        "manual_context": manual_context,
        "related_observations": related_observations,
        "has_manual_localhost_listener": has_manual_localhost_listener,
        "has_manual_external_exposure": has_manual_external_exposure,
        "has_manual_auth_missing": has_manual_auth_missing,
        "has_manual_auth_enforced": has_manual_auth_enforced,
        "has_sensitive_data_proof": has_sensitive_data_proof,
    }


def classify_finding(finding: Dict[str, Any], extra_context: str = "") -> str:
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
    manual = analyze_manual_verification_context(finding, extra_context)

    # Informational surface/documentation/tech detections are observations, not vulnerabilities
    info_markers = ("swagger", "openapi", "redoc", "tech-detect", "wappalyzer", "robots-txt", "robots.txt")
    if orig_sev == "Informational" or any(m in title or m in check_id for m in info_markers):
        if not cve_id and orig_sev in ("Informational", "Low") and not manual["has_sensitive_data_proof"]:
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
    has_extracted_proof = "observed values:" in evidence_low or "extracted-results" in evidence_low
    is_passive_banner_only = (
        scanner == "nmap"
        and "nmap observed open port" in evidence_low
        and not has_direct_vuln_proof
    )

    verified_keywords = (
        "rce", "remote code", "sql injection", "sqli", "auth bypass",
        "git configuration", ".git/config", "directory traversal", "ssrf",
    )
    is_missing_header_gap = "header" in title and "missing" in title

    # A CVE identifier alone must NOT classify a finding as Verified without direct supporting proof
    if has_sufficient_evidence and not is_passive_banner_only and not is_missing_header_gap:
        if cve_id and has_direct_vuln_proof and orig_sev in ("Critical", "High", "Medium"):
            return "Verified Vulnerability"
        if orig_sev in ("Critical", "High") and has_direct_vuln_proof and any(k in title for k in verified_keywords):
            return "Verified Vulnerability"
        if orig_sev in ("Critical", "High") and has_extracted_proof and "matched endpoint:" in evidence_low:
            return "Verified Vulnerability"

    # Explicit confirmation from manual + scanner evidence of unauthenticated external or sensitive data disclosure
    if (
        has_direct_vuln_proof
        and manual["has_manual_external_exposure"]
        and (manual["has_manual_auth_missing"] or manual["has_sensitive_data_proof"])
    ):
        return "Verified Vulnerability"

    return "Potential Vulnerability"


def compute_evidence_confidence(finding: Dict[str, Any], classification: str, extra_context: str = "") -> float:
    """Compute realistic confidence (0.0-1.0) anchored to actual evidence completeness and specificity."""
    raw_conf = float(finding.get("confidence", 1.0) or 0.0)
    evidence_status = str(finding.get("evidence_status", "Supported"))
    evidence = str(finding.get("evidence") or finding.get("raw_evidence") or "").strip()
    ev_low = evidence.lower()
    scanner = str(finding.get("source_scanner", "")).lower()

    if evidence_status == "Incomplete" or len(evidence) < 10:
        return round(min(raw_conf, 0.45), 2)
    if evidence_status == "Needs Verification":
        return round(min(raw_conf, 0.55), 2)
    if scanner == "nmap" and "version not detected" in ev_low:
        # Port state is confirmed open, but service identity/vulnerability is unconfirmed
        return round(min(raw_conf, 0.65), 2)
    if classification == "Verified Vulnerability":
        return round(max(0.85, min(1.0, raw_conf)), 2)
    if scanner == "nmap":
        return round(min(raw_conf, 0.85), 2)
    base = max(0.5, min(0.95, raw_conf))
    if extra_context.strip():
        manual = analyze_manual_verification_context(finding, extra_context)
        if manual["has_manual_localhost_listener"] or manual["has_manual_external_exposure"]:
            base = min(0.92, max(base, 0.8))
    return round(base, 2)


def prioritize_finding(finding: Dict[str, Any], extra_context: str = "") -> Dict[str, Any]:
    """
    Evaluate finding evidence, deployment context, manual verification context, and CVE indicators
    to compute SENTRA's suggested priority, classification, and documented rationale.
    """
    orig_sev = finding.get("original_severity", "Low")
    base_score = SEVERITY_WEIGHTS.get(orig_sev, 20)

    host = str(finding.get("host", "")).strip()
    port = str(finding.get("port", ""))
    title = str(finding.get("title", "")).lower()
    check_id = str(finding.get("check_id", "")).lower()
    cve_id = str(finding.get("cve_id", "")).strip()
    evidence_status = finding.get("evidence_status", "Supported")
    base_context = get_deployment_context(host)
    manual = analyze_manual_verification_context(finding, extra_context)
    context = base_context
    if manual["has_manual_external_exposure"]:
        context = "external"
    elif manual["has_manual_localhost_listener"] and base_context == "external":
        context = "local"
    classification = classify_finding(finding, extra_context=extra_context)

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
                "external accessibility and authentication requirements are unknown without verifying bind-address and firewall rules."
            )
        elif context == "private":
            score_mod += 10
            reasons.append(
                "Database or administrative protocol is reachable on a private RFC 1918 network interface; "
                "external internet accessibility and authentication configuration remain unknown from port discovery alone."
            )
        else:
            score_mod += 15
            reasons.append(
                "Exposes database or administrative protocol to reachable network interface; "
                "authentication requirements and access controls require confirmation."
            )
    elif port in admin_web or "admin" in title or "dashboard" in title:
        if context == "local":
            score_mod += 5
            reasons.append("Local web/admin service detected; confirm bind-address and authentication before any external exposure.")
        elif context == "private":
            score_mod += 8
            reasons.append("Internal web/admin service detected on private network; verify authentication and network segmentation.")
        else:
            score_mod += 10
            reasons.append("Potential administrative interface exposure detected on reachable network interface.")

    # 3B. Manual verification adjustments (evaluate actual evidence; neither auto-retain nor auto-downgrade)
    if manual["manual_context"]:
        if manual["has_manual_external_exposure"]:
            if port not in sensitive_db_remote and port not in admin_web and "admin" not in title and "dashboard" not in title:
                score_mod += 15
            reasons.append("Manual verification indicates non-loopback or externally reachable binding.")
        elif manual["has_manual_localhost_listener"]:
            reasons.append(
                "Manually verified listener output shows localhost-only binding (127.0.0.1) for the observed socket at inspection time; "
                "reverse-proxy forwarding, authentication enforcement, and sensitive payload controls remain unverified."
            )

        if manual["has_manual_auth_missing"]:
            score_mod += 10
            reasons.append("Evidence indicates unauthenticated access to the observed endpoint.")
        elif manual["has_manual_auth_enforced"]:
            score_mod -= 10
            reasons.append("Manual verification indicates authentication controls are enforced.")

        if manual["has_sensitive_data_proof"]:
            score_mod += 15
            reasons.append("Evidence demonstrates sensitive credential or secret exposure.")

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
    elif "prometheus" in title or "prometheus" in check_id or "/metrics" in str(finding.get("evidence", "")).lower():
        reasons.append(
            "Metrics endpoint exposure requires verifying listener binding, reverse-proxy rules, authentication, and payload sensitivity."
        )
    elif any(k in title or k in check_id for k in ("swagger", "openapi", "redoc", "tech-detect", "wappalyzer", "robots-txt")):
        reasons.append("API documentation, robots.txt, or technology fingerprint is an informational observation, not a confirmed vulnerability.")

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
    finding["confidence"] = compute_evidence_confidence(finding, classification, extra_context=extra_context)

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
