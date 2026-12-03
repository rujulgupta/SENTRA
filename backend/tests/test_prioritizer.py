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


def test_public_vs_private_vs_localhost_service_rationale():
    local_mysql = prioritize_finding({
        "title": "Exposed Port 3306 (mysql)",
        "category": "Open Port / Service",
        "original_severity": "Medium",
        "host": "127.0.0.1",
        "port": 3306,
        "service": "mysql",
        "evidence": "3306/tcp open mysql MySQL 8.0.35",
        "evidence_status": "Supported",
    })
    private_mysql = prioritize_finding({
        "title": "Exposed Port 3306 (mysql)",
        "category": "Open Port / Service",
        "original_severity": "Medium",
        "host": "192.168.1.50",
        "port": 3306,
        "service": "mysql",
        "evidence": "3306/tcp open mysql MySQL 8.0.35",
        "evidence_status": "Supported",
    })
    public_mysql = prioritize_finding({
        "title": "Exposed Port 3306 (mysql)",
        "category": "Open Port / Service",
        "original_severity": "Medium",
        "host": "db.example.com",
        "port": 3306,
        "service": "mysql",
        "evidence": "3306/tcp open mysql MySQL 8.0.35",
        "evidence_status": "Supported",
    })

    assert local_mysql["sentra_priority"] in ("Medium", "Low")
    assert public_mysql["priority_score"] > private_mysql["priority_score"] >= local_mysql["priority_score"]
    assert "authentication" in local_mysql["priority_reason"].lower()
    assert "private" in private_mysql["priority_reason"].lower() or "rfc 1918" in private_mysql["priority_reason"].lower()
    assert "reachable network interface" in public_mysql["priority_reason"].lower() or "access controls" in public_mysql["priority_reason"].lower()


def test_evidence_confidence_and_direct_non_cve_verification():
    # Direct non-CVE High disclosure with matched endpoint + extracted values -> Verified Vulnerability
    direct_disclosure = prioritize_finding({
        "title": "Exposed .env Configuration File",
        "category": "Information Disclosure",
        "original_severity": "High",
        "host": "127.0.0.1",
        "source_scanner": "Nuclei",
        "evidence": "Matched endpoint: http://127.0.0.1:3000/.env\nObserved values: DB_PASSWORD=demo_secret",
        "evidence_status": "Supported",
    })
    assert direct_disclosure["classification"] == "Verified Vulnerability"
    assert direct_disclosure["confidence"] >= 0.85

    # Nmap open port without version banner should cap confidence conservatively
    bannerless_port = prioritize_finding({
        "title": "Exposed Port 8080 (http-proxy)",
        "category": "Open Port / Service",
        "source_scanner": "Nmap",
        "original_severity": "Low",
        "host": "127.0.0.1",
        "port": 8080,
        "service": "http-proxy",
        "evidence": "Port 8080/tcp is open. Service: http-proxy (Version not detected)",
        "evidence_status": "Supported",
    })
    assert bannerless_port["classification"] == "Informational Observation"
    assert bannerless_port["confidence"] <= 0.65

    # Incomplete scanner evidence should lower confidence below 0.5
    incomplete = prioritize_finding({
        "title": "Potential Issue",
        "category": "Vulnerability",
        "original_severity": "Medium",
        "target": "http://127.0.0.1:3000",
        "evidence": "short",
        "evidence_status": "Incomplete",
    })
    assert incomplete["confidence"] <= 0.45


def test_prometheus_metrics_manual_evidence_reprioritization_and_unrelated_robots():
    ps_localhost = (
        "LocalAddress: 127.0.0.1\n"
        "LocalPort: 3000\n"
        "State: Listen"
    )
    related_robots = (
        "Relevant stored observations on same target/port (adjacent context ONLY — NOT proof of this vulnerability):\n"
        "- [Nuclei] Robots.txt Endpoint Detect (port 3000, severity Informational) [Informational surface observation only — NOT proof of vulnerability]: Matched /robots.txt"
    )

    # 1. External-assumed High Prometheus finding reassesses downward when listener is verified 127.0.0.1-only
    prom_assumed_ext = {
        "title": "Prometheus Metrics Exposure",
        "source_scanner": "Nuclei",
        "check_id": "prometheus-metrics",
        "original_severity": "High",
        "host": "app.example.com",
        "port": "3000",
        "evidence": "Matched endpoint: http://app.example.com:3000/metrics",
        "evidence_status": "Supported",
    }
    ext_prioritized = prioritize_finding(dict(prom_assumed_ext))
    local_reassessed = prioritize_finding(dict(prom_assumed_ext), extra_context=ps_localhost)
    assert ext_prioritized["deployment_context"] == "external"
    assert local_reassessed["deployment_context"] == "local"
    assert local_reassessed["classification"] == "Potential Vulnerability"
    assert "localhost-only binding" in local_reassessed["priority_reason"].lower()

    # 2. Local Medium finding + external 0.0.0.0 + unauthenticated secret leakage upgrades severity/priority (not auto-downgraded)
    prom_local = {
        "title": "Prometheus Metrics Exposure",
        "source_scanner": "Nuclei",
        "check_id": "prometheus-metrics",
        "original_severity": "Medium",
        "host": "127.0.0.1",
        "port": "3000",
        "evidence": "Matched endpoint: http://127.0.0.1:3000/metrics",
        "evidence_status": "Supported",
    }
    escalated = prioritize_finding(
        dict(prom_local),
        extra_context="LocalAddress: 0.0.0.0\nLocalPort: 3000\nState: Listen\nUnauthenticated access returns api_key=secret_token",
    )
    assert escalated["classification"] == "Verified Vulnerability"
    assert escalated["sentra_priority"] in ("High", "Critical")
    assert escalated["priority_score"] > prioritize_finding(dict(prom_local))["priority_score"]

    # 3. Unrelated robots.txt observation must NOT confirm Prometheus vulnerability or inflate priority
    baseline = prioritize_finding(dict(prom_local))
    with_robots = prioritize_finding(dict(prom_local), extra_context=related_robots)
    assert with_robots["classification"] == "Potential Vulnerability"
    assert with_robots["priority_score"] == baseline["priority_score"]
