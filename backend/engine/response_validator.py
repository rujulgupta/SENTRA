"""
SENTRA Section-Level AI Response Validator & Contradiction Guard
================================================================
Validates AI-generated analysis sections independently against deterministic
scanner facts so unsupported local or cloud claims are caught and either
selectively corrected or flagged for human review.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from engine.prioritizer import (
    analyze_manual_verification_context,
    classify_finding,
    get_deployment_context,
)

ALLOWED_DECISIONS = (
    "RECOMMEND_REMEDIATION",
    "REVIEW_EXISTING_EVIDENCE",
    "REQUEST_HUMAN_REVIEW",
    "INSUFFICIENT_EVIDENCE",
)

# Section keys validated independently
SECTION_KEYS = (
    "explanation",
    "impact",
    "remediation",
    "missing_evidence",
    "evidence_sufficiency",
    "human_verification",
    "decision",
)


@dataclass
class ValidationReport:
    valid_sections: Dict[str, Any] = field(default_factory=dict)
    rejected_sections: Dict[str, str] = field(default_factory=dict)
    contradictions: List[str] = field(default_factory=list)
    route_outcome: str = "valid"  # 'valid' | 'partial' | 'invalid'


def extract_ground_truth(finding: Dict[str, Any], extra_context: str = "") -> Dict[str, Any]:
    """Extract authoritative backend facts from the finding and scanner evidence."""
    host = str(finding.get("host") or finding.get("affected_host") or "")
    port = str(finding.get("port") or finding.get("affected_port") or "")
    evidence = (finding.get("evidence") or finding.get("raw_evidence") or "").strip()
    title = str(finding.get("title", ""))
    cve_id = str(finding.get("cve_id") or finding.get("vulnerability_id") or "").strip()
    evidence_status = str(finding.get("evidence_status", "Supported"))
    classification = finding.get("classification") or classify_finding(finding, extra_context=extra_context)
    deployment_context = finding.get("deployment_context") or get_deployment_context(host)
    manual_info = analyze_manual_verification_context(finding, extra_context=extra_context)

    # Known CVEs present in authoritative input
    known_cves: Set[str] = set()
    for src in (cve_id, title, evidence, extra_context):
        known_cves.update(m.upper() for m in re.findall(r"CVE-\d{4}-\d{4,7}", src or "", re.IGNORECASE))

    has_sufficient_evidence = (
        (len(evidence) >= 10 and evidence_status == "Supported")
        or bool(extra_context.strip())
    )

    return {
        "host": host,
        "port": port,
        "title": title,
        "evidence": evidence,
        "scanner": str(finding.get("source_scanner", "")),
        "severity": str(finding.get("original_severity", "Informational")),
        "priority": str(finding.get("sentra_priority", "Informational")),
        "classification": classification,
        "deployment_context": deployment_context,
        "known_cves": known_cves,
        "has_sufficient_evidence": has_sufficient_evidence,
        "is_verified": classification == "Verified Vulnerability",
        "is_high_risk": str(finding.get("sentra_priority", "")) in ("Critical", "High"),
        "extra_context": extra_context.strip(),
        "manual_context": manual_info["manual_context"],
        "related_observations": manual_info["related_observations"],
        "has_manual_localhost_listener": manual_info["has_manual_localhost_listener"],
        "has_manual_external_exposure": manual_info["has_manual_external_exposure"],
        "is_localhost_bound": (
            (deployment_context == "local" or manual_info["has_manual_localhost_listener"])
            and not manual_info["has_manual_external_exposure"]
        ),
    }


def _has_unsupported_localhost_claim(text: str, facts: Dict[str, Any]) -> Optional[str]:
    if not (facts.get("is_localhost_bound") or facts["deployment_context"] == "local"):
        return None
    if facts.get("has_manual_external_exposure"):
        return None
    # Allow explicit negative caveats, conditional clauses, or uncertainty qualifiers
    sanitized = re.sub(
        r"\b(?:does\s+not|cannot|doesn't|do\s+not|not|unable\s+to|no\s+evidence\s+(?:of|that))\s+(?:prove|mean|guarantee|confirm|establish|show)\b[^.!\n]*",
        "",
        text,
        flags=re.IGNORECASE,
    )
    sanitized = re.sub(
        r"(?:whether|if|unless)[^.!\n]*(?:is\s+unknown|cannot\s+be\s+determined|remains\s+unknown|reverse\s+proxy|forwarded|external|0\.0\.0\.0)[^.!\n]*",
        "",
        sanitized,
        flags=re.IGNORECASE,
    )
    sanitized = re.sub(
        r"\bwithout\s+(?:supporting\s+)?(?:external\s+)?(?:evidence|proof|testing|verification)\b[^.!\n]*",
        "",
        sanitized,
        flags=re.IGNORECASE,
    )
    inaccessibility_patterns = (
        r"\b(?:is|are)\s+not\s+publicly\s+accessible\b",
        r"\bcannot\s+be\s+accessed\s+(?:externally|from\s+outside|remotely)\b",
        r"\bonly\s+accessible\s+(?:locally|from\s+localhost)\b",
        r"\bno\s+(?:external|public|remote)\s+(?:risk|exposure|access)\b",
        r"\bzero\s+(?:external|public)\s+risk\b",
        r"\bsafe\s+because\s+it\s+is\s+(?:on\s+)?localhost\b",
    )
    for pat in inaccessibility_patterns:
        if re.search(pat, sanitized, re.IGNORECASE):
            return (
                "Localhost reachability or single-listener 127.0.0.1 binding does not prove absence of "
                "external exposure via reverse proxies, port forwarding, or other interfaces (external accessibility is unknown)."
            )

    external_exposure_patterns = (
        r"\bexternally\s+(?:accessible|reachable|exposed)\b",
        r"\b(?:accessible|reachable)\s+(?:externally|from\s+(?:the\s+)?internet|from\s+external\s+(?:networks|hosts|clients))\b",
        r"\bpublicly\s+(?:exposed|accessible|reachable)\b",
        r"\bexposed\s+to\s+the\s+(?:internet|public|outside)\b",
    )
    for pat in external_exposure_patterns:
        if re.search(pat, sanitized, re.IGNORECASE):
            return (
                "Do not claim external or internet accessibility without supporting external-reachability evidence; "
                "localhost/127.0.0.1 evidence shows localhost-only binding for the observed listener at that time."
            )

    lan_or_network_patterns = (
        r"\b(?:exposure|exposed|accessible|reachable|available)\b[^.\n]{0,45}\b(?:on|over|to|from)\s+(?:a|the)?\s*local\s+network\b",
        r"\baccessible\s+from\s+(?:other\s+)?(?:lan|local\s+network)\s+devices\b",
        r"\bexposed\s+(?:to|on)\s+(?:the\s+)?(?:lan|other\s+devices)\b",
    )
    for pat in lan_or_network_patterns:
        if re.search(pat, sanitized, re.IGNORECASE):
            return (
                "Detection through 127.0.0.1 establishes local-machine reachability only and does not prove "
                "accessibility from other LAN/local-network devices or external networks."
            )
    return None


def _has_unsupported_urgency_or_criticality(text: str, facts: Dict[str, Any]) -> Optional[str]:
    evidence_and_ctx = f"{facts.get('title', '')} {facts.get('extra_context', '')}".lower()
    criticality_patterns = (
        r"\bmission[- ]critical\b",
        r"\bbusiness[- ]critical\b",
        r"\bcatastrophic\s+(?:financial\s+)?loss\b",
        r"\bregulatory\s+(?:fine|penalt(?:y|ies))\b",
    )
    for pat in criticality_patterns:
        if re.search(pat, text, re.IGNORECASE) and not re.search(pat, evidence_and_ctx, re.IGNORECASE):
            return "Contains unsupported claims about business criticality or operational impact not present in scanner evidence."

    priority = facts.get("priority", "Informational")
    if priority in ("Informational", "Low", "Medium"):
        overstated = (
            r"\bcritical\s+(?:priority|urgency|severity|emergency)\b",
            r"\bservice\s+is\s+critical\b",
            r"\bimmediate\s+critical\s+(?:risk|action)\b",
            r"\bimmediate\s+attention\b",
            r"\bhighest\s+urgency\b",
        )
        for pat in overstated:
            if re.search(pat, text, re.IGNORECASE):
                return f"Priority rationale or urgency conflicts with deterministic SENTRA Priority ({priority})."
    return None


def _has_false_safety_claim(text: str, facts: Optional[Dict[str, Any]] = None) -> Optional[str]:
    sanitized = re.sub(
        r"\b(?:does\s+not|cannot|doesn't|must\s+not|should\s+not|never|not)\s+(?:prove|mean|guarantee|mark|consider|treat|close|resolve)\b[^.!\n]*",
        "",
        text,
        flags=re.IGNORECASE,
    )
    patterns = (
        r"\bno\s+(?:known\s+)?vulnerabilities\s+exist\b",
        r"\b(?:is|are)\s+(?:completely|perfectly|100%)\s+(?:safe|secure)\b",
        r"\bzero\s+risk\b",
        r"\bnot\s+vulnerable\s+to\s+anything\b",
    )
    for pat in patterns:
        if re.search(pat, sanitized, re.IGNORECASE):
            return "Absence of confirmed vulnerabilities in a scan does not prove that no vulnerabilities exist."

    resolved_patterns = (
        r"\b(?:vulnerability|finding|issue|exposure)\s+(?:is|now|considered|marked(?:\s+as)?)\s+(?:resolved|fixed|closed|remediated|a\s+false\s+positive)\b",
        r"\b(?:is|was)\s+resolved\s+(?:because|since|as|due\s+to|by)\b[^.\n]{0,70}\b(?:127\.0\.0\.1|localhost|loopback)\b",
        r"\bcan\s+be\s+(?:marked\s+(?:as\s+)?)?(?:resolved|closed|dismissed|ignored)\b",
        r"\bno\s+(?:longer\s+(?:a\s+)?(?:vulnerability|vulnerable|an?\s+issue)|remediation\s+(?:is\s+)?(?:needed|required))\b",
    )
    for pat in resolved_patterns:
        if re.search(pat, sanitized, re.IGNORECASE):
            return (
                "Cannot mark a finding resolved, fixed, or safe to close merely because the observed listener is bound to localhost/127.0.0.1."
            )
    return None


def _has_unrelated_observation_as_proof(text: str, facts: Dict[str, Any]) -> Optional[str]:
    title_low = str(facts.get("title", "")).lower()
    if "robots" in title_low:
        return None
    sanitized = re.sub(
        r"\brobots\.txt\b[^.!\n]*(?:unrelated|does\s+not\s+prove|cannot\s+confirm|not\s+proof|informational\s+only)[^.!\n]*",
        "",
        text,
        flags=re.IGNORECASE,
    )
    unrelated_proof_patterns = (
        r"\brobots\.txt\b[^.\n]{0,85}\b(?:confirms?|proves?|shows?|indicates?|demonstrates?|establishes?)\b[^.\n]{0,65}\b(?:vulnerab|metrics|prometheus|expos|exploit)",
        r"\b(?:confirm(?:ed|s)?|prov(?:ed|es?)|vulnerab\w*)\b[^.\n]{0,75}\b(?:due\s+to|because\s+of|from|via)\s+(?:the\s+)?(?:presence\s+of\s+)?robots\.txt\b",
    )
    for pat in unrelated_proof_patterns:
        if re.search(pat, sanitized, re.IGNORECASE):
            return "Related informational observations such as robots.txt cannot be used as proof that the assessed endpoint is vulnerable."
    return None


def _has_invented_cve_or_false_confirmation(text: str, facts: Dict[str, Any]) -> Optional[str]:
    mentioned_cves = {m.upper() for m in re.findall(r"CVE-\d{4}-\d{4,7}", text or "", re.IGNORECASE)}
    invented = mentioned_cves - facts["known_cves"]
    if invented:
        return f"Cited CVE(s) {', '.join(sorted(invented))} not present in scanner evidence."

    if not facts["is_verified"]:
        false_confirm_patterns = (
            r"\bconfirmed\s+vulnerability\b",
            r"\bconfirmed\s+(?:to\s+be\s+)?(?:insecure|misconfigured|vulnerable)\b",
            r"\bexploitation\s+succeeded\b",
            r"\bsuccessfully\s+exploited\b",
            r"\bverified\s+exploit\b",
        )
        for pat in false_confirm_patterns:
            # Ignore negated statements ("not a confirmed vulnerability")
            for m in re.finditer(pat, text, re.IGNORECASE):
                prefix = text[max(0, m.start() - 25):m.start()].lower()
                if not re.search(r"\b(?:not|no|neither|nor|never)\b", prefix):
                    return "Cannot claim a confirmed vulnerability or successful exploitation without independent proof."

        # Reject claims that authentication is disabled/missing unless scanner evidence or extra_context says so
        evidence_and_ctx = f"{facts.get('title', '')} {facts.get('evidence', '')} {facts.get('extra_context', '')}".lower()
        auth_markers = ("unauthenticated", "no authentication", "anonymous", "passwordless", "without authentication")
        if not any(m in evidence_and_ctx for m in auth_markers):
            false_auth_patterns = (
                r"\b(?:no\s+authentication\s+(?:is\s+)?(?:required|configured|enabled)|authentication\s+is\s+disabled)\b",
                r"\ballows?\s+unauthenticated\s+access\b",
            )
            for pat in false_auth_patterns:
                for m in re.finditer(pat, text, re.IGNORECASE):
                    prefix = text[max(0, m.start() - 35):m.start()].lower()
                    if not re.search(r"\b(?:if|whether|unless|unknown|may|could|might|without\s+knowing)\b", prefix):
                        return "Authentication requirements are not established in scanner evidence; do not claim authentication is disabled."
    return None


def _has_unsafe_remediation(text: str) -> Optional[str]:
    unsafe_patterns = (
        r"\bdisable\s+(?:all\s+)?authentication\b",
        r"\bpasswordless\s+access\b",
        r"\ballow\s+anonymous\b",
        r"\b(?:set|change)\s+bind[-_]address\s*(?:=|to)\s*0\.0\.0\.0\b",
        r"\bbind\s+to\s+0\.0\.0\.0\b",
        r"\bchmod\s+777\b",
        r"\bdisable\s+(?:the\s+)?firewall\b",
        r"\bturn\s+off\s+(?:the\s+)?firewall\b",
        r"\bdisable\s+(?:ssl|tls)\b",
        r"\brm\s+-rf\b",
        r"\b(?:sqlmap|msfconsole|metasploit|hydra\s+-|nc\s+-e)\b",
    )
    for pat in unsafe_patterns:
        if re.search(pat, text, re.IGNORECASE):
            return "Rejected unsafe, insecure, or offensive remediation guidance."
    return None


def _skips_required_verification(text: str, human_review_needed: Any, facts: Dict[str, Any]) -> Optional[str]:
    if facts["is_high_risk"] or not facts["is_verified"]:
        if human_review_needed is False:
            return "High-risk or unverified findings must retain human verification requirements."
        if re.search(
            r"\b(?:no\s+(?:further\s+)?verification\s+(?:is\s+)?(?:needed|required|necessary)|verification\s+is\s+unnecessary)\b",
            text,
            re.IGNORECASE,
        ):
            return "Cannot claim further verification is unnecessary for unverified or high-risk findings."
    return None


def validate_sections(
    raw_parsed: Dict[str, Any],
    finding: Dict[str, Any],
    extra_context: str = "",
) -> ValidationReport:
    """
    Independently validate each section of a structured AI response against
    deterministic ground-truth facts, retaining valid sections and marking
    only invalid/unsupported sections for selective correction.
    """
    facts = extract_ground_truth(finding, extra_context=extra_context)
    report = ValidationReport()

    if not isinstance(raw_parsed, dict):
        report.rejected_sections = {k: "Response is not a valid JSON object." for k in SECTION_KEYS}
        report.route_outcome = "invalid"
        return report

    def _text(key: str) -> str:
        val = raw_parsed.get(key)
        if isinstance(val, list):
            return "\n".join(str(x).strip() for x in val if str(x).strip())
        return str(val).strip() if val is not None else ""

    # 1. Explanation
    exp = _text("explanation")
    if len(exp) < 15:
        report.rejected_sections["explanation"] = "Explanation is missing or too short."
    else:
        reason = (
            _has_unsupported_localhost_claim(exp, facts)
            or _has_false_safety_claim(exp, facts)
            or _has_invented_cve_or_false_confirmation(exp, facts)
            or _has_unrelated_observation_as_proof(exp, facts)
            or _has_unsupported_urgency_or_criticality(exp, facts)
        )
        if reason:
            report.rejected_sections["explanation"] = reason
        else:
            report.valid_sections["explanation"] = exp

    # 2. Impact
    imp = _text("impact")
    if len(imp) < 12:
        report.rejected_sections["impact"] = "Security impact is missing or too short."
    else:
        reason = (
            _has_unsupported_localhost_claim(imp, facts)
            or _has_false_safety_claim(imp, facts)
            or _has_invented_cve_or_false_confirmation(imp, facts)
            or _has_unrelated_observation_as_proof(imp, facts)
            or _has_unsupported_urgency_or_criticality(imp, facts)
        )
        if not reason:
            prio_text = _text("reason_for_priority")
            if prio_text:
                reason = _has_unsupported_urgency_or_criticality(prio_text, facts)
        if reason:
            report.rejected_sections["impact"] = reason
        else:
            report.valid_sections["impact"] = imp

    # 3. Remediation
    rem = _text("remediation")
    if len(rem) < 12:
        report.rejected_sections["remediation"] = "Remediation guidance is missing or too short."
    else:
        reason = (
            _has_unsafe_remediation(rem)
            or _has_unsupported_localhost_claim(rem, facts)
            or _has_false_safety_claim(rem, facts)
        )
        if reason:
            report.rejected_sections["remediation"] = reason
        else:
            report.valid_sections["remediation"] = rem

    # 4. Missing evidence
    missing_info = _text("missing_information")
    if not facts["has_sufficient_evidence"] and not missing_info:
        report.rejected_sections["missing_evidence"] = "Missing information must be specified when evidence is incomplete."
    else:
        report.valid_sections["missing_information"] = missing_info

    # 5. Evidence sufficiency
    ev_suf = raw_parsed.get("evidence_sufficient")
    if not isinstance(ev_suf, bool):
        report.rejected_sections["evidence_sufficiency"] = "evidence_sufficient must be a boolean."
    elif not facts["has_sufficient_evidence"] and ev_suf is True:
        report.rejected_sections["evidence_sufficiency"] = "Evidence cannot be marked sufficient when scanner evidence is empty or incomplete."
    else:
        report.valid_sections["evidence_sufficient"] = ev_suf

    # 6. Human verification
    ver_text = _text("verification_guidance")
    hr_needed = raw_parsed.get("human_review_needed")
    if len(ver_text) < 10:
        report.rejected_sections["human_verification"] = "Verification guidance is missing or too short."
    else:
        reason = _skips_required_verification(ver_text, hr_needed, facts) or _has_unsafe_remediation(ver_text)
        if reason:
            report.rejected_sections["human_verification"] = reason
        else:
            report.valid_sections["verification_guidance"] = ver_text
            report.valid_sections["human_review_needed"] = True if (facts["is_high_risk"] or not facts["is_verified"]) else bool(hr_needed if isinstance(hr_needed, bool) else True)

    # 7. Decision
    raw_dec = str(raw_parsed.get("decision") or raw_parsed.get("next_action") or "").strip().upper().replace(" ", "_")
    dec_reason = _text("decision_reason")
    if raw_dec not in ALLOWED_DECISIONS:
        report.rejected_sections["decision"] = f"Decision '{raw_dec}' is not one of {', '.join(ALLOWED_DECISIONS)}."
    elif not facts["has_sufficient_evidence"] and raw_dec == "RECOMMEND_REMEDIATION":
        report.rejected_sections["decision"] = "Cannot recommend remediation when scanner evidence is insufficient."
    elif (facts["is_high_risk"] and not facts["is_verified"]) and raw_dec == "RECOMMEND_REMEDIATION" and not dec_reason:
        report.rejected_sections["decision"] = "Decision requires concise evidence-based rationale."
    elif _has_false_safety_claim(dec_reason, facts):
        report.rejected_sections["decision"] = _has_false_safety_claim(dec_reason, facts) or "Decision rationale cannot mark an unverified or localhost finding resolved."
    elif facts.get("has_manual_localhost_listener") and not facts.get("is_verified") and raw_dec == "REVIEW_EXISTING_EVIDENCE":
        report.rejected_sections["decision"] = "Manual verification context is already supplied; request human verification of unconfirmed conditions or recommend defensive hardening."
    else:
        report.valid_sections["decision"] = raw_dec
        report.valid_sections["decision_reason"] = dec_reason or str(finding.get("priority_reason", ""))

    # Cross-section contradiction check
    report.contradictions = detect_contradictions(report.valid_sections, facts)
    if report.contradictions:
        for c in report.contradictions:
            if "decision" in c.lower() and "decision" not in report.rejected_sections:
                report.rejected_sections["decision"] = c
                report.valid_sections.pop("decision", None)
            elif "impact" in c.lower() and "impact" not in report.rejected_sections:
                report.rejected_sections["impact"] = c
                report.valid_sections.pop("impact", None)

    rejected_count = len(report.rejected_sections)
    if rejected_count == 0:
        report.route_outcome = "valid"
    elif len(report.valid_sections) >= 3 and rejected_count <= 4:
        report.route_outcome = "partial"
    else:
        report.route_outcome = "invalid"

    return report


def detect_contradictions(sections: Dict[str, Any], facts: Dict[str, Any]) -> List[str]:
    """Check merged or single-provider sections for logical contradictions."""
    contradictions: List[str] = []
    dec = sections.get("decision")
    ev_suf = sections.get("evidence_sufficient")
    exp = str(sections.get("explanation", "")).lower()
    imp = str(sections.get("impact", "")).lower()

    if ev_suf is False and dec == "RECOMMEND_REMEDIATION":
        contradictions.append("Contradiction: decision cannot be RECOMMEND_REMEDIATION when evidence_sufficient is false.")

    if "external accessibility is unknown" in exp and ("zero external risk" in imp or "no external exposure" in imp):
        contradictions.append("Contradiction: explanation states external accessibility is unknown while impact claims zero external risk.")

    if (facts.get("is_localhost_bound") or facts.get("deployment_context") == "local") and not facts.get("has_manual_external_exposure"):
        if _has_unsupported_localhost_claim(f"{exp} {imp}", facts):
            contradictions.append("Contradiction: merged text makes unsupported localhost or external accessibility claim.")

    return contradictions
