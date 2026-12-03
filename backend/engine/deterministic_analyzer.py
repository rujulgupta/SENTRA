"""
SENTRA Route A — Deterministic Explanation Engine
==================================================
Provides trusted, evidence-grounded explanations and defensive guidance for
straightforward observations without consuming local or cloud LLM tokens.
"""

import re
from typing import Any, Dict, Optional
from engine.prioritizer import classify_finding, get_deployment_context


def should_use_deterministic(finding: Dict[str, Any], extra_context: str = "") -> bool:
    """
    Return True when deterministic rules are sufficient and no LLM call is needed:
      - Straightforward Informational Observations (open web/SSH ports without CVE,
        Swagger/OpenAPI/ReDoc docs, Wappalyzer/tech detection) when no user reassessment context exists.
      - Basic HTTP Missing Security Headers with Informational/Low severity and no CVE.
      - Empty/missing evidence findings when no extra context is provided (immediately INSUFFICIENT_EVIDENCE).
    """
    if extra_context and extra_context.strip():
        return False

    evidence = (finding.get("evidence") or finding.get("raw_evidence") or "").strip()
    evidence_status = str(finding.get("evidence_status", "Supported"))
    if len(evidence) < 10 or evidence_status in ("Incomplete", "Needs Verification"):
        return True

    cve_id = str(finding.get("cve_id") or finding.get("vulnerability_id") or "").strip()
    if cve_id:
        return False

    classification = finding.get("classification") or classify_finding(finding)
    orig_sev = str(finding.get("original_severity", "Informational"))
    check_id = str(finding.get("check_id") or finding.get("scanner_template") or "").lower()
    title = str(finding.get("title", "")).lower()

    if classification == "Informational Observation" and orig_sev in ("Informational", "Low"):
        return True

    if "http-missing-security-headers" in check_id or ("missing" in title and "header" in title):
        if orig_sev in ("Informational", "Low"):
            return True

    return False


def build_deterministic_analysis(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Build a complete, section-attributed deterministic evaluation for straightforward findings."""
    host = str(finding.get("host") or finding.get("affected_host") or "target")
    port = str(finding.get("port") or finding.get("affected_port") or "")
    scanner = str(finding.get("source_scanner", "Scanner"))
    title = str(finding.get("title", "Observed finding"))
    check_id = str(finding.get("check_id") or finding.get("scanner_template") or "").lower()
    priority = str(finding.get("sentra_priority", "Informational"))
    rationale = str(finding.get("priority_reason", "")).strip()
    evidence = (finding.get("evidence") or finding.get("raw_evidence") or "").strip()
    evidence_status = str(finding.get("evidence_status", "Supported"))
    context = finding.get("deployment_context") or get_deployment_context(host)
    classification = finding.get("classification") or classify_finding(finding)

    # Case 1: Empty or incomplete evidence -> deterministic INSUFFICIENT_EVIDENCE
    if len(evidence) < 10 or evidence_status in ("Incomplete", "Needs Verification"):
        return {
            "explanation": (
                f"{scanner} flagged '{title}' on {host}{f':{port}' if port else ''}, "
                "but the recorded scanner evidence is empty or incomplete."
            ),
            "impact": "Security impact cannot be reliably determined until direct supporting evidence is gathered.",
            "reason_for_priority": rationale or f"Assigned {priority} pending manual confirmation of missing evidence.",
            "remediation": (
                "1. Review the target service configuration directly.\n"
                "2. Provide configuration details or verification notes in Reassessment to refine this guidance."
            ),
            "verification_guidance": "Human review is required because automated evidence is incomplete.",
            "evidence_sufficient": False,
            "missing_information": "Direct scanner payload, service version, or host configuration details.",
            "human_review_needed": True,
            "can_resolve_from_existing_evidence": True,
            "remediation_ready": False,
            "decision": "INSUFFICIENT_EVIDENCE",
            "decision_reason": "Scanner evidence is missing or marked incomplete; deterministic rules cannot confirm impact.",
            "confidence": 0.45,
        }

    # Case 2: API Documentation detections (Swagger / OpenAPI / ReDoc)
    if any(k in check_id or k in title.lower() for k in ("swagger", "openapi", "redoc")):
        context_note = (
            "Since the target was reached via localhost (127.0.0.1), interactive API documentation is common during local development, "
            "but external accessibility on other interfaces or in production is unknown."
            if context == "local"
            else "Interactive API documentation is reachable at the observed endpoint."
        )
        return {
            "explanation": (
                f"{scanner} observed interactive API documentation ('{title}') on {host}{f':{port}' if port else ''}. "
                f"This is an informational surface observation, not a confirmed vulnerability. {context_note}"
            ),
            "impact": (
                "Publicly exposing API schemas can help external callers discover endpoint paths and parameters if deployed "
                "without authentication or access controls in production."
            ),
            "reason_for_priority": rationale or f"Assigned {priority} as an informational documentation observation.",
            "remediation": (
                "1. Confirm whether interactive API documentation (Swagger/OpenAPI/ReDoc) needs to be enabled in this environment.\n"
                "2. Disable public documentation endpoints or restrict them behind authentication before production deployment.\n"
                "3. Restrict access to authorized networks or internal developer environments.\n"
                "4. Verify that every documented API route enforces authentication and access control.\n"
                "5. Re-check the endpoint after applying changes to confirm docs are restricted as intended."
            ),
            "verification_guidance": "Human review recommended before deploying to production to confirm whether docs should remain accessible.",
            "evidence_sufficient": True,
            "missing_information": (
                "Whether the documentation endpoint is reachable on non-loopback interfaces or intended for production."
                if context == "local"
                else "Whether intentional authentication/IP restrictions are expected for this endpoint."
            ),
            "human_review_needed": True,
            "can_resolve_from_existing_evidence": False,
            "remediation_ready": True,
            "decision": "REQUEST_HUMAN_REVIEW",
            "decision_reason": "API documentation detection is an informational observation; team intent determines whether to disable it in production.",
            "confidence": 0.9,
        }

    # Case 3: Missing HTTP Security Headers (names specific headers observed in evidence)
    if "http-missing-security-headers" in check_id or ("missing" in title.lower() and "header" in title.lower()):
        matcher_match = re.search(r"(?:Observed matchers|Observed values):\s*([^\n]+)", evidence, re.IGNORECASE)
        detected_headers = matcher_match.group(1).strip() if matcher_match else ""
        header_detail = f" Specifically, Nuclei flagged: {detected_headers}." if detected_headers else ""
        return {
            "explanation": (
                f"{scanner} observed that the web service on {host}{f':{port}' if port else ''} omitted one or more "
                f"defensive HTTP response headers.{header_detail} This is a defensive configuration observation rather than a confirmed exploit."
            ),
            "impact": (
                "Without defensive headers, browsers have fewer built-in guardrails against clickjacking, MIME-type sniffing, "
                "or cross-origin data leaks if another application flaw exists."
            ),
            "reason_for_priority": rationale or f"Assigned {priority} as a defensive HTTP hardening gap.",
            "remediation": (
                f"1. Review the HTTP response header configuration for your web server or reverse proxy{f' (detected gaps: {detected_headers})' if detected_headers else ''}.\n"
                "2. Configure Content-Security-Policy, X-Content-Type-Options: nosniff, X-Frame-Options, and Referrer-Policy.\n"
                "3. Enable Strict-Transport-Security (HSTS) when serving traffic over HTTPS.\n"
                "4. Test response headers after updating configuration to confirm headers are present without breaking app functionality."
            ),
            "verification_guidance": "Inspect live HTTP response headers with curl -I or browser developer tools after updating middleware to confirm the expected headers appear.",
            "evidence_sufficient": True,
            "missing_information": "Whether upstream reverse proxies add headers in production or whether legacy clients require specific header exceptions.",
            "human_review_needed": True,
            "can_resolve_from_existing_evidence": False,
            "remediation_ready": True,
            "decision": "RECOMMEND_REMEDIATION",
            "decision_reason": "Direct HTTP response evidence confirms missing defensive headers; standard hardening steps apply.",
            "confidence": 0.9,
        }

    # Case 4A: Technology fingerprinting (Wappalyzer / FingerprintHub / framework detection)
    if any(k in check_id or k in title.lower() for k in ("tech-detect", "wappalyzer", "fingerprinthub", "owasp-juice-shop")):
        matcher_match = re.search(r"(?:Observed matchers|Observed values):\s*([^\n]+)", evidence, re.IGNORECASE)
        tech_detail = f" Identified fingerprint(s): {matcher_match.group(1).strip()}." if matcher_match else ""
        return {
            "explanation": (
                f"{scanner} recorded a technology fingerprint observation ('{title}') on {host}{f':{port}' if port else ''}.{tech_detail} "
                "Identifying software or framework signatures is an informational surface observation, not a confirmed vulnerability."
            ),
            "impact": (
                "Exposing exact software names or version headers helps attackers quickly look up known flaws if an underlying component is outdated."
            ),
            "reason_for_priority": rationale or f"Assigned {priority} ({classification}) as passive technology discovery.",
            "remediation": (
                "1. Confirm the detected framework or library versions are intentional and currently supported.\n"
                "2. Review Server, X-Powered-By, and generator headers and suppress unnecessary version banners where practical.\n"
                "3. Keep detected frameworks and dependencies updated with vendor security patches.\n"
                "4. Re-check HTTP response headers after changes to verify unnecessary banner details are removed."
            ),
            "verification_guidance": "Inspect HTTP response headers and verify running package versions against vendor advisories.",
            "evidence_sufficient": True,
            "missing_information": "Exact dependency patch levels and internal server build state cannot be determined from passive HTTP headers alone.",
            "human_review_needed": True,
            "can_resolve_from_existing_evidence": False,
            "remediation_ready": True,
            "decision": "REQUEST_HUMAN_REVIEW",
            "decision_reason": "Passive technology fingerprint is informational; confirm component versions are maintained and minimize banner disclosure.",
            "confidence": 0.9,
        }

    # Case 4B: SSH Service Observation (Port 22)
    if port == "22" or "ssh" in check_id or "ssh" in title.lower():
        local_note = (
            " Detection through 127.0.0.1 proves local-machine reachability only; accessibility on LAN or external interfaces is unknown."
            if context == "local"
            else " External firewall rules and allowed source IPs determine actual exposure."
        )
        return {
            "explanation": (
                f"{scanner} observed an open SSH administrative service ('{title}') on {host}:22. "
                f"An open SSH port is a normal remote-administration observation and not a confirmed vulnerability.{local_note}"
            ),
            "impact": (
                "If reachable from untrusted networks with weak passwords or outdated SSH software, attackers could attempt automated login brute-forcing."
            ),
            "reason_for_priority": rationale or f"Assigned {priority} ({classification}) for standard SSH administrative port.",
            "remediation": (
                "1. Confirm whether SSH access is required on this host.\n"
                "2. Restrict SSH port 22 to trusted IP ranges or VPN access via host firewall rules.\n"
                "3. Disable root login and password authentication in sshd_config in favor of SSH key pairs.\n"
                "4. Keep OpenSSH updated and verify access controls from an untrusted network after changes."
            ),
            "verification_guidance": "Review /etc/ssh/sshd_config (PasswordAuthentication, PermitRootLogin) and firewall rules permitting TCP port 22.",
            "evidence_sufficient": True,
            "missing_information": "SSH authentication policy (key-only vs password), allowed source IP rules, and sshd_config settings are not visible to port discovery.",
            "human_review_needed": True,
            "can_resolve_from_existing_evidence": False,
            "remediation_ready": True,
            "decision": "REQUEST_HUMAN_REVIEW",
            "decision_reason": "SSH detection requires confirming firewall allowlists and key-based authentication policy.",
            "confidence": 0.85,
        }

    # Case 4C: General Informational Observation (open web/service ports)
    local_caveat = (
        " Detecting a service through 127.0.0.1 (localhost) establishes local-machine reachability only; "
        "it does not prove accessibility from other LAN/external devices, absence of external accessibility, or insecure configuration."
        if context == "local"
        else ""
    )
    return {
        "explanation": (
            f"{scanner} recorded an informational observation ('{title}') on {host}{f':{port}' if port else ''}. "
            f"An open listening port or service banner is not a confirmed vulnerability on its own.{local_caveat}"
        ),
        "impact": (
            "Exposed ports and software banners widen the visible attack surface if the service is unintended, exposed beyond authorized networks, or lacks access controls."
        ),
        "reason_for_priority": rationale or f"Assigned {priority} ({classification}) based on direct scanner observation.",
        "remediation": (
            f"1. Confirm whether this detected service on port {port or 'N/A'} is required for your environment.\n"
            "2. Review its listening network configuration (for example, localhost-only 127.0.0.1 vs all interfaces 0.0.0.0).\n"
            "3. Restrict access to authorized networks or local loopback using host binding or firewall rules.\n"
            "4. Verify authentication and account permissions if the service accepts logins.\n"
            "5. Review applicable software updates and verify the configuration after changes."
        ),
        "verification_guidance": "Confirm whether the service should remain reachable and verify listening bind-address, authentication, and firewall settings.",
        "evidence_sufficient": True,
        "missing_information": (
            "Whether the service also listens on non-loopback interfaces, firewall rules, and authentication configuration remain unknown."
            if context == "local"
            else "Authentication requirements and firewall/access-control configuration remain unknown."
        ),
        "human_review_needed": True,
        "can_resolve_from_existing_evidence": False,
        "remediation_ready": True,
        "decision": "REQUEST_HUMAN_REVIEW",
        "decision_reason": "Observation is supported by scanner output; human confirmation ensures only intended services remain exposed.",
        "confidence": float(finding.get("confidence", 0.85) or 0.85),
    }


def build_section_metadata(
    provider: str,
    model: str,
    status: str,
    cached: bool = False,
    cloud_corrected: bool = False,
    rejection_reason: str = "",
    human_review_required: bool = True,
) -> Dict[str, Dict[str, Any]]:
    """Build uniform per-section provenance metadata across all 7 analysis sections."""
    sections = [
        "explanation",
        "impact",
        "remediation",
        "missing_evidence",
        "evidence_sufficiency",
        "human_verification",
        "decision",
    ]
    return {
        sec: {
            "status": status,
            "provider": provider,
            "model": model,
            "cached": cached,
            "cloud_corrected": cloud_corrected,
            "rejection_reason": rejection_reason,
            "human_review_required": human_review_required,
        }
        for sec in sections
    }
