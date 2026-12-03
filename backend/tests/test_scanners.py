import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanners.nmap_scanner import parse_nmap_xml
from scanners.nuclei_scanner import parse_nuclei_jsonl

MOCK_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.99">
  <host>
    <status state="up" reason="user-set"/>
    <address addr="192.0.2.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9p1" method="probed"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.18.0" method="probed"/>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="open" reason="syn-ack"/>
        <service name="mysql" product="MySQL" version="8.0" method="probed"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

MOCK_NUCLEI_JSONL = """{"template-id":"http-missing-security-headers","info":{"name":"Missing Security Headers","author":["geeknik"],"severity":"low","description":"Web server is missing Content-Security-Policy header."},"matched-at":"https://example.com/","curl-command":"curl -i https://example.com/"}
{"template-id":"git-config-disclosure","info":{"name":"Exposed Git Configuration File","author":["0x_akbarsait"],"severity":"high","description":".git/config is publicly accessible."},"matched-at":"https://example.com/.git/config","extracted-results":["[core]","repositoryformatversion = 0"]}
"""

def test_parse_nmap_xml():
    findings = parse_nmap_xml(MOCK_NMAP_XML, "SNT-A-TEST", "192.0.2.1")
    assert len(findings) == 3
    ports = {f["port"] for f in findings}
    assert ports == {"22", "80", "3306"}
    
    # 3306 should be flagged as Medium severity due to sensitive database service exposure
    mysql_finding = next(f for f in findings if f["port"] == "3306")
    assert mysql_finding["original_severity"] == "Medium"
    assert "MySQL" in mysql_finding["evidence"]

def test_parse_nuclei_jsonl():
    findings = parse_nuclei_jsonl(MOCK_NUCLEI_JSONL, "SNT-A-TEST", "https://example.com")
    assert len(findings) == 2
    titles = [f["title"] for f in findings]
    assert "Missing Security Headers" in titles
    assert "Exposed Git Configuration File" in titles
    
    git_finding = next(f for f in findings if "Git" in f["title"])
    assert git_finding["original_severity"] == "High"
    assert "[core]" in git_finding["evidence"]


def test_safe_template_metadata_policy_and_exclusions():
    from scanners.nuclei_scanner import evaluate_template_safety

    safe_cors = """id: cors-misconfig
info:
  name: CORS Misconfiguration
  severity: low
  tags: cors,generic,misconfig,vuln
http:
  - method: GET
    path:
      - "{{BaseURL}}"
"""
    ok, _reason, reqs = evaluate_template_safety(safe_cors, "http/vulnerabilities/generic/cors-misconfig.yaml")
    assert ok is True
    assert reqs == 1

    unsafe_oast = """id: ssrf-oast
info:
  name: Blind SSRF
  severity: high
  tags: ssrf,oast
http:
  - method: GET
    path:
      - "{{BaseURL}}/?url=http://{{interactsh-url}}"
"""
    assert evaluate_template_safety(unsafe_oast, "http/vulnerabilities/ssrf.yaml")[0] is False

    unsafe_post = """id: mutating-check
info:
  name: State Changing Check
  severity: medium
  tags: misconfig,generic
http:
  - method: POST
    path:
      - "{{BaseURL}}/api/reset"
"""
    assert evaluate_template_safety(unsafe_post, "http/misconfiguration/reset.yaml")[0] is False

    unsafe_attack = """id: creds-check
info:
  name: Brute Force Check
  severity: high
  tags: misconfig
http:
  - raw:
      - "GET /login HTTP/1.1"
    attack: batteringram
    payloads:
      pass:
        - admin
"""
    assert evaluate_template_safety(unsafe_attack, "http/misconfiguration/creds.yaml")[0] is False
    assert evaluate_template_safety(safe_cors, "dast/xss.yaml")[0] is False


def test_select_safe_templates_web_vs_comprehensive(tmp_path):
    from scanners.nuclei_scanner import build_nuclei_args, select_safe_templates

    files = {
        "ssl/tls-check.yaml": "id: tls\ninfo:\n  tags: ssl\nssl:\n  - address: '{{Host}}:{{Port}}'\n",
        "http/misconfiguration/headers.yaml": "id: hdr\ninfo:\n  tags: misconfig\nhttp:\n  - method: GET\n",
        "http/vulnerabilities/generic/cors-misconfig.yaml": "id: cors\ninfo:\n  tags: cors,misconfig,vuln\nhttp:\n  - method: GET\n",
        "http/vulnerabilities/app-xss.yaml": "id: app-xss\ninfo:\n  tags: xss,vuln\nhttp:\n  - method: GET\n",
        "http/exposed-panels/admin-panel.yaml": "id: pnl\ninfo:\n  tags: panel\nhttp:\n  - method: GET\n",
        "http/miscellaneous/robots-txt.yaml": "id: rob\ninfo:\n  tags: misc\nhttp:\n  - method: GET\n",
        "http/cves/2024/CVE-2024-0001.yaml": "id: cve1\ninfo:\n  tags: cve,cve2024,misconfig\nhttp:\n  - method: GET\n",
        "http/cves/2024/CVE-2024-OAST.yaml": "id: cve-oast\ninfo:\n  tags: cve,oast\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}?u={{interactsh-url}}'\n",
        "dast/active-fuzz.yaml": "id: fuzz\ninfo:\n  tags: fuzz\nhttp:\n  - method: GET\n",
    }
    for rel, content in files.items():
        fpath = tmp_path / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content, encoding="utf-8")

    web_list = [Path(p).relative_to(tmp_path).as_posix() for p in select_safe_templates(tmp_path, "web")]
    comp_list = [Path(p).relative_to(tmp_path).as_posix() for p in select_safe_templates(tmp_path, "comprehensive")]

    assert "http/vulnerabilities/generic/cors-misconfig.yaml" in web_list
    assert "http/miscellaneous/robots-txt.yaml" in web_list
    assert "http/cves/2024/CVE-2024-0001.yaml" not in web_list
    assert "http/exposed-panels/admin-panel.yaml" not in web_list

    assert len(comp_list) > len(web_list)
    assert "http/vulnerabilities/app-xss.yaml" in comp_list
    assert "http/exposed-panels/admin-panel.yaml" in comp_list
    assert "http/cves/2024/CVE-2024-0001.yaml" in comp_list
    assert "http/cves/2024/CVE-2024-OAST.yaml" not in comp_list
    assert "dast/active-fuzz.yaml" not in comp_list

    args = build_nuclei_args("http://127.0.0.1:3000", "comprehensive", template_list_file="safe.txt")
    assert "-ni" in args
    assert "-rate-limit" in args
    assert "30" in args


def test_parse_nuclei_jsonl_multi_matcher_aggregation_and_scheme():
    jsonl = "\n".join([
        '{"template-id":"http-missing-security-headers","matcher-name":"cross-origin-resource-policy","info":{"name":"HTTP Missing Security Headers","severity":"info","tags":["misconfig"]},"matched-at":"http://127.0.0.1:3000","curl-command":"curl http://127.0.0.1:3000"}',
        '{"template-id":"http-missing-security-headers","matcher-name":"content-security-policy","info":{"name":"HTTP Missing Security Headers","severity":"info","tags":["misconfig"]},"matched-at":"http://127.0.0.1:3000"}',
        '{"template-id":"http-missing-security-headers","matcher-name":"strict-transport-security","info":{"name":"HTTP Missing Security Headers","severity":"info","tags":["misconfig"]},"matched-at":"http://127.0.0.1:3000"}',
        '{"template-id":"http-missing-security-headers","matcher-name":"strict-transport-security","info":{"name":"HTTP Missing Security Headers","severity":"info","tags":["misconfig"]},"matched-at":"http://127.0.0.1:3000"}',
    ])
    findings = parse_nuclei_jsonl(jsonl, "SNT-A-DEDUP1", "http://127.0.0.1:3000")
    assert len(findings) == 1
    f = findings[0]
    assert f["port"] == "3000"
    assert f["service"] == "http"
    assert f["confidence"] == 0.95
    assert f["evidence_status"] == "Supported"
    assert "cross-origin-resource-policy" in f["evidence"]
    assert "content-security-policy" in f["evidence"]
    assert "strict-transport-security" in f["evidence"]
    assert f["raw_output"].count("strict-transport-security") == 1  # genuine exact duplicate skipped
    assert "content-security-policy" in f["raw_output"]

    https_findings = parse_nuclei_jsonl(
        '{"template-id":"cors-misconfig","matcher-name":"wildcard","info":{"name":"CORS Misconfiguration","severity":"low"},"matched-at":"https://example.com"}',
        "SNT-A-HTTPS1",
        "https://example.com",
    )
    assert https_findings[0]["port"] == "443"
    assert https_findings[0]["service"] == "https"


def test_application_port_scope_separation_and_cross_assessment_isolation(monkeypatch):
    import asyncio
    from datetime import datetime, timezone
    import config
    import database
    from engine import ai_analyzer, job_runner

    now = datetime.now(timezone.utc).isoformat()
    aid_backend = "SNT-A-SCOPE8000"
    aid_app = "SNT-A-SCOPE3000"

    database.create_assessment({
        "id": aid_backend,
        "name": "Backend Assessment 8000",
        "target": "http://127.0.0.1:8000",
        "normalized_host": "127.0.0.1",
        "normalized_url": "http://127.0.0.1:8000",
        "target_type": "url",
        "scan_profile": "comprehensive",
        "status": "completed",
        "stage_message": "Done",
        "progress": 100,
        "created_at": now,
        "started_at": now,
    })
    database.insert_findings([{
        "id": "SNT-SC-8000",
        "assessment_id": aid_backend,
        "title": "Open Service Detected on Port 8000 (http)",
        "source_scanner": "Nmap",
        "check_id": "nmap:service/http",
        "cve_id": "",
        "original_severity": "Low",
        "sentra_priority": "Low",
        "host": "127.0.0.1",
        "port": "8000",
        "service": "http",
        "evidence": "8000/tcp open http Uvicorn",
        "created_at": now,
    }])

    database.create_assessment({
        "id": aid_app,
        "name": "Juice Shop Scope Test",
        "target": "http://127.0.0.1:3000",
        "normalized_host": "127.0.0.1",
        "normalized_url": "http://127.0.0.1:3000",
        "target_type": "url",
        "scan_profile": "comprehensive",
        "status": "queued",
        "stage_message": "Queued",
        "progress": 5,
        "created_at": now,
        "started_at": now,
    })

    seen_nmap_ports = []
    seen_nuclei_profiles = []

    def fake_nmap(assessment_id, host, ports=None):
        seen_nmap_ports.append(ports)
        # Simulate mixed host output even before filter to test defense-in-depth separation
        return [
            {
                "id": "SNT-SC-3000",
                "assessment_id": assessment_id,
                "title": "Open Service Detected on Port 3000 (http)",
                "source_scanner": "Nmap",
                "check_id": "nmap:service/http",
                "cve_id": "",
                "original_severity": "Low",
                "sentra_priority": "Low",
                "host": host,
                "port": "3000",
                "service": "http",
                "evidence": "Nmap observed open port 3000/tcp",
                "confidence": 1.0,
                "evidence_status": "Supported",
                "review_status": "Open",
                "created_at": now,
            },
            {
                "id": "SNT-SC-3306",
                "assessment_id": assessment_id,
                "title": "Potentially Sensitive Service Exposed (MySQL on Port 3306)",
                "source_scanner": "Nmap",
                "check_id": "nmap:service/mysql",
                "cve_id": "",
                "original_severity": "Medium",
                "sentra_priority": "Medium",
                "host": host,
                "port": "3306",
                "service": "mysql",
                "evidence": "Nmap observed open port 3306/tcp",
                "confidence": 1.0,
                "evidence_status": "Supported",
                "review_status": "Open",
                "created_at": now,
            },
        ]

    def fake_nuclei(assessment_id, url, scan_profile="web"):
        seen_nuclei_profiles.append(scan_profile)
        return [{
            "id": "SNT-SC-NUC1",
            "assessment_id": assessment_id,
            "title": "Public Swagger API - Detect",
            "source_scanner": "Nuclei",
            "check_id": "swagger-api",
            "cve_id": "",
            "original_severity": "Informational",
            "sentra_priority": "Informational",
            "host": "127.0.0.1",
            "port": "3000",
            "service": "http",
            "evidence": "Matched endpoint: http://127.0.0.1:3000/api-docs/swagger.yaml",
            "confidence": 0.95,
            "evidence_status": "Supported",
            "review_status": "Open",
            "created_at": now,
        }]

    monkeypatch.setattr(job_runner, "run_nmap_scan", fake_nmap)
    monkeypatch.setattr(job_runner, "run_nuclei_scan", fake_nuclei)
    monkeypatch.setattr(config, "AI_PROVIDER", "local_only")

    try:
        asyncio.run(job_runner.execute_scan_job(aid_app))
        assert seen_nmap_ports == ["3000"]
        assert seen_nuclei_profiles == ["comprehensive"]

        app_findings = database.get_findings_for_assessment(aid_app)
        ports_kept = {f["port"] for f in app_findings}
        assert ports_kept == {"3000"}
        assert all(f["port"] not in ("3306", "8000") for f in app_findings)

        # Security score reflects only port 3000 Low (-2) + Informational (0) = 98, not MySQL (-5)
        app_assess = database.get_assessment(aid_app)
        assert app_assess["security_score"] == 98

        # Cross-assessment evidence lookup on port 3000 must NOT pull port 8000 from aid_backend
        rel_ctx = ai_analyzer.format_related_evidence_context(app_findings[0])
        assert "8000" not in rel_ctx
    finally:
        database.delete_assessment(aid_backend)
        database.delete_assessment(aid_app)
