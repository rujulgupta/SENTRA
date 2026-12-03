"""
SENTRA Deterministic Risk-Prioritization Engine
==============================================
Calculates practical risk priority, scoring, and documented rationale.
Guarantees consistent, testable, evidence-based prioritization.
"""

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

def prioritize_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """
    Evaluate finding evidence, exposure context, and CVE indicators to compute
    SENTRA's suggested priority and documented rationale.
    
    Returns finding dict updated with:
      - sentra_priority: 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational' | 'Needs Verification'
      - priority_score: integer 0–100
      - priority_reason: clear explanation of factors considered
    """
    orig_sev = finding.get("original_severity", "Low")
    base_score = SEVERITY_WEIGHTS.get(orig_sev, 20)
    
    port = str(finding.get("port", ""))
    service = str(finding.get("service", "")).lower()
    title = str(finding.get("title", "")).lower()
    cve_id = str(finding.get("cve_id", "")).strip()
    evidence_status = finding.get("evidence_status", "Supported")
    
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

    # 3. Public Exposure & Sensitive Service Context
    sensitive_db_remote = {"21", "23", "3389", "3306", "5432", "27017"}
    admin_web = {"8080", "8443", "9090", "10000"}

    if port in sensitive_db_remote:
        score_mod += 15
        reasons.append("Exposes database or administrative protocol to reachable network interface.")
    elif port in admin_web or "admin" in title or "dashboard" in title:
        score_mod += 10
        reasons.append("Potential administrative interface exposure detected.")

    # 4. Critical impact keywords
    if any(k in title for k in ["rce", "remote code", "sql injection", "sqli", "auth bypass", "unauthenticated"]):
        score_mod += 20
        reasons.append("Indicates potential unauthorized code execution or authentication bypass.")
    elif any(k in title for k in ["directory traversal", "lfi", "rfi", "ssrf"]):
        score_mod += 15
        reasons.append("Indicates file access or server-side request manipulation exposure.")
    elif "header" in title and "missing" in title:
        # Missing defensive header is hygiene, not remote exploit
        if orig_sev in ("High", "Critical"):
            score_mod -= 20
            reasons.append("Missing HTTP header is a defensive configuration gap rather than an active exploit.")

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
    
    return finding

def calculate_assessment_summary(findings: List[Dict[str, Any]]) -> Tuple[Dict[str, int], int]:
    """
    Calculate deterministic summary counts and system security score (0–100).
    
    Formula:
      score = 100 - sum(SCORE_PENALTIES[severity])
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
