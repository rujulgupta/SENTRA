import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine.prioritizer import prioritize_finding, calculate_assessment_summary, classify_finding

def test_prioritize_db_exposure():
    finding = {
        "title": "Open Service Detected on Port 3306",
        "original_severity": "Medium",
        "port": "3306",
        "service": "mysql",
        "evidence_status": "Supported"
    }
    prioritized = prioritize_finding(finding)
    assert prioritized["priority_score"] >= 65
    assert prioritized["sentra_priority"] in ("High", "Critical")
    assert "database or administrative protocol" in prioritized["priority_reason"]

def test_prioritize_localhost_db_not_treated_as_public():
    finding = {
        "title": "Potentially Sensitive Service Exposed (MySQL on Port 3306)",
        "original_severity": "Medium",
        "host": "127.0.0.1",
        "port": "3306",
        "service": "mysql",
        "evidence_status": "Supported"
    }
    prioritized = prioritize_finding(finding)
    assert prioritized["deployment_context"] == "local"
    assert prioritized["sentra_priority"] == "Medium"
    assert prioritized["priority_score"] < 65
    assert "localhost" in prioritized["priority_reason"]
    assert "other network interfaces" in prioritized["priority_reason"]

def test_classify_finding_categories():
    swagger = {
        "title": "Public Swagger API - Detect",
        "check_id": "swagger-api",
        "source_scanner": "Nuclei",
        "original_severity": "Informational",
    }
    headers = {
        "title": "HTTP Missing Security Headers",
        "check_id": "http-missing-security-headers",
        "source_scanner": "Nuclei",
        "original_severity": "Low",
        "evidence": "Matched endpoint: https://example.com/",
        "evidence_status": "Supported",
    }
    cve_banner_only = {
        "title": "OpenSSH Service Banner",
        "cve_id": "CVE-2024-0001",
        "source_scanner": "Nmap",
        "original_severity": "High",
        "evidence": "Nmap observed open port 22/tcp.\nService: ssh\nFingerprint: OpenSSH 8.9",
        "evidence_status": "Supported",
        "confidence": 1.0,
    }
    cve_incomplete = {
        "title": "Possible CVE Exposure",
        "cve_id": "CVE-2024-0001",
        "source_scanner": "Nuclei",
        "original_severity": "High",
        "evidence": "Matched endpoint: https://example.com/",
        "evidence_status": "Incomplete",
        "confidence": 0.5,
    }
    cve_verified = {
        "title": "Known CVE Vulnerability",
        "cve_id": "CVE-2024-0001",
        "source_scanner": "Nuclei",
        "original_severity": "High",
        "evidence": "Matched endpoint: https://example.com/vuln\nObserved values: vulnerable-token-leak",
        "evidence_status": "Supported",
        "confidence": 0.95,
    }
    assert classify_finding(swagger) == "Informational Observation"
    assert classify_finding(headers) == "Potential Vulnerability"
    assert classify_finding(cve_banner_only) == "Potential Vulnerability"
    assert classify_finding(cve_incomplete) == "Potential Vulnerability"
    assert classify_finding(cve_verified) == "Verified Vulnerability"

def test_prioritize_missing_header_downgrade():
    finding = {
        "title": "Missing Content-Security-Policy Header",
        "original_severity": "High",
        "port": "443",
        "service": "https",
        "evidence_status": "Supported"
    }
    prioritized = prioritize_finding(finding)
    # Missing header is defensive gap, not active RCE, so score is moderated
    assert prioritized["priority_score"] < 70
    assert "defensive configuration gap" in prioritized["priority_reason"]

def test_security_score_calculation():
    findings = [
        {"sentra_priority": "Critical"},
        {"sentra_priority": "High"},
        {"sentra_priority": "Medium"},
    ]
    counts, score = calculate_assessment_summary(findings)
    # Deductions: 100 - (20 + 10 + 5) = 65
    assert score == 65
    assert counts["Critical"] == 1
    assert counts["High"] == 1
    assert counts["Medium"] == 1
    assert counts["total"] == 3
