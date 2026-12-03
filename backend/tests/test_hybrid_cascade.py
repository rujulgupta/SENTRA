import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config
import database
from engine import ai_analyzer, job_runner
from engine.ollama_client import OllamaUnavailableError
from engine.prioritizer import prioritize_finding
from engine.report_pdf import generate_assessment_pdf
from engine.response_validator import detect_contradictions, extract_ground_truth, validate_sections
from fastapi.testclient import TestClient
from app import app, format_finding_dict

client = TestClient(app)


def _make_assessment(aid: str, profile: str = "comprehensive") -> str:
    now = datetime.now(timezone.utc).isoformat()
    database.create_assessment({
        "id": aid,
        "name": f"Hybrid Test {aid}",
        "target": "http://127.0.0.1:8000",
        "normalized_host": "127.0.0.1",
        "normalized_url": "http://127.0.0.1:8000",
        "target_type": "url",
        "scan_profile": profile,
        "status": "completed",
        "stage_message": "Done",
        "progress": 100,
        "created_at": now,
        "started_at": now,
    })
    return aid


def _mysql_local_finding(aid: str, fid: str = "SNT-HYB-3306", suffix: str = "test1") -> dict:
    now = datetime.now(timezone.utc).isoformat()
    f = {
        "id": fid,
        "assessment_id": aid,
        "title": "Potentially Sensitive Service Exposed (MySQL on Port 3306)",
        "description": "MySQL detected on port 3306.",
        "source_scanner": "Nmap",
        "check_id": "nmap:service/mysql",
        "cve_id": "",
        "original_severity": "Medium",
        "host": "127.0.0.1",
        "port": "3306",
        "protocol": "tcp",
        "service": "mysql",
        "evidence": f"Nmap observed open port 3306/tcp. Service: mysql Fingerprint: MySQL 8.0 ({suffix})",
        "raw_output": "3306/tcp open mysql",
        "remediation": "Verify bind-address",
        "confidence": 1.0,
        "evidence_status": "Supported",
        "review_status": "Open",
        "created_at": now,
    }
    return prioritize_finding(f)


def _info_swagger_finding(aid: str, fid: str = "SNT-HYB-DOCS") -> dict:
    now = datetime.now(timezone.utc).isoformat()
    f = {
        "id": fid,
        "assessment_id": aid,
        "title": "Public Swagger API - Detect",
        "description": "Swagger UI detected.",
        "source_scanner": "Nuclei",
        "check_id": "swagger-api",
        "cve_id": "",
        "original_severity": "Informational",
        "host": "127.0.0.1",
        "port": "8000",
        "protocol": "tcp",
        "service": "http",
        "evidence": "Matched endpoint: http://127.0.0.1:8000/docs (unique-swagger-test)",
        "raw_output": "{}",
        "remediation": "Disable docs in production",
        "confidence": 0.95,
        "evidence_status": "Supported",
        "review_status": "Open",
        "created_at": now,
    }
    return prioritize_finding(f)


# 1. Deterministic processing without AI requests
def test_deterministic_processing_without_ai_requests(monkeypatch):
    aid = _make_assessment("SNT-A-DET01")
    f = _info_swagger_finding(aid, "SNT-DET-F1")
    database.insert_findings([f])
    monkeypatch.setattr(config, "AI_PROVIDER", "hybrid")
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: pytest.fail("Should not call Gemini"))
    monkeypatch.setattr(ai_analyzer, "generate_local_analysis", lambda *a, **kw: pytest.fail("Should not call Ollama"))
    try:
        res = ai_analyzer.analyze_finding_with_ai(f, force_refresh=True)
        assert res["processing_status"] == "DETERMINISTIC"
        assert res["provider_used"] == "deterministic"
        assert res["section_metadata"]["explanation"]["status"] == "DETERMINISTIC"
    finally:
        database.delete_assessment(aid)


# 2. Valid Ollama response accepted without Gemini
def test_valid_ollama_accepted_without_gemini(monkeypatch):
    aid = _make_assessment("SNT-A-LOC01")
    f = _mysql_local_finding(aid, "SNT-LOC-F1", suffix="valid-local")
    database.insert_findings([f])
    monkeypatch.setattr(config, "AI_PROVIDER", "hybrid")
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: pytest.fail("Gemini should not be called when local is valid"))
    monkeypatch.setattr(
        ai_analyzer,
        "generate_local_analysis",
        lambda prompt: {
            "text": json.dumps({
                "explanation": "MySQL was detected through the local loopback address on port 3306; external accessibility is unknown.",
                "impact": "If also bound to external interfaces, unauthorized users could attempt database connections.",
                "reason_for_priority": "Medium priority pending bind-address verification.",
                "evidence_sufficient": True,
                "missing_information": "",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "REQUEST_HUMAN_REVIEW",
                "decision_reason": "Bind-address configuration must be verified.",
                "remediation": "1. Verify bind-address = 127.0.0.1 in my.cnf.\n2. Enforce strong authentication.",
                "verification_guidance": "Verify listening interfaces and confirm human review.",
                "confidence": 0.85,
            }),
            "model": "qwen3:1.7b",
            "prompt_tokens": 180,
            "eval_tokens": 110,
            "response_time_ms": 950,
        },
    )
    try:
        res = ai_analyzer.analyze_finding_with_ai(f, force_refresh=True)
        assert res["processing_status"] == "LOCAL_ACCEPTED"
        assert res["provider_used"] == "ollama"
        assert res["model_used"] == "qwen3:1.7b"
        assert res["section_metadata"]["explanation"]["status"] == "LOCAL_ACCEPTED"
    finally:
        database.delete_assessment(aid)


# 3 & 4. Partially valid Ollama response with selective Gemini correction + retention of acceptable local sections
def test_partial_ollama_with_selective_gemini_correction_and_retention(monkeypatch):
    aid = _make_assessment("SNT-A-CORR01")
    f = _mysql_local_finding(aid, "SNT-CORR-F1", suffix="partial-corr")
    database.insert_findings([f])
    monkeypatch.setattr(config, "AI_PROVIDER", "hybrid")
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: object())

    monkeypatch.setattr(
        ai_analyzer,
        "generate_local_analysis",
        lambda prompt: {
            "text": json.dumps({
                "explanation": "MySQL was detected on port 3306 and is not publicly accessible.",
                "impact": "Zero external risk because it is on localhost.",
                "reason_for_priority": "Medium priority.",
                "evidence_sufficient": True,
                "missing_information": "",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "REQUEST_HUMAN_REVIEW",
                "decision_reason": "Verify MySQL bind-address.",
                "remediation": "1. Check bind-address = 127.0.0.1.\n2. Require strong database passwords.",
                "verification_guidance": "Check listening sockets with netstat or ss.",
                "confidence": 0.8,
            }),
            "model": "qwen3:1.7b",
            "prompt_tokens": 190,
            "eval_tokens": 120,
            "response_time_ms": 1100,
        },
    )

    prompts_sent = []

    def fake_gemini(client_obj, prompt):
        prompts_sent.append(prompt)
        return {
            "text": json.dumps({
                "explanation": "MySQL was detected via localhost (127.0.0.1) on port 3306; external accessibility is unknown.",
                "impact": "If MySQL is also bound to 0.0.0.0 or a LAN interface, remote callers could attempt connections.",
            }),
            "model": "gemini-3.5-flash-lite",
            "input_tokens": 95,
            "output_tokens": 45,
            "response_time_ms": 400,
        }

    monkeypatch.setattr(ai_analyzer, "_generate_with_backoff", fake_gemini)

    try:
        res = ai_analyzer.analyze_finding_with_ai(f, force_refresh=True)
        assert res["processing_status"] == "CLOUD_CORRECTED"
        assert res["provider_used"] == "hybrid"
        assert res["cloud_corrected"] is True
        # Retained valid local remediation without regenerating it
        assert "bind-address = 127.0.0.1" in res["remediation"]
        assert res["section_metadata"]["remediation"]["status"] == "LOCAL_ACCEPTED"
        assert res["section_metadata"]["remediation"]["provider"] == "ollama"
        # Selectively corrected explanation & impact
        assert res["section_metadata"]["explanation"]["status"] == "CLOUD_CORRECTED"
        assert res["section_metadata"]["explanation"]["provider"] == "gemini"
        assert "REJECTED_SECTIONS_AND_REASONS" in prompts_sent[0]
    finally:
        database.delete_assessment(aid)


# 5. Complete local validation failure escalates to Gemini
def test_complete_local_failure_escalates_to_cloud(monkeypatch):
    aid = _make_assessment("SNT-A-ESC01")
    f = _mysql_local_finding(aid, "SNT-ESC-F1", suffix="full-fail")
    database.insert_findings([f])
    monkeypatch.setattr(config, "AI_PROVIDER", "hybrid")
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: object())
    monkeypatch.setattr(
        ai_analyzer,
        "generate_local_analysis",
        lambda prompt: {"text": "NOT VALID JSON AT ALL", "model": "qwen3:1.7b", "prompt_tokens": 50, "eval_tokens": 10, "response_time_ms": 200},
    )
    monkeypatch.setattr(
        ai_analyzer,
        "_generate_with_backoff",
        lambda c, p: {
            "text": json.dumps({
                "explanation": "MySQL detected via localhost on port 3306; external accessibility is unknown.",
                "impact": "Database may be reachable on other interfaces if bound to 0.0.0.0.",
                "reason_for_priority": "Medium priority.",
                "evidence_sufficient": True,
                "missing_information": "",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "REQUEST_HUMAN_REVIEW",
                "decision_reason": "Verify bind-address.",
                "remediation": "Set bind-address = 127.0.0.1.",
                "verification_guidance": "Verify listening socket.",
            }),
            "model": "gemini-3.5-flash-lite",
            "input_tokens": 200,
            "output_tokens": 90,
            "response_time_ms": 500,
        },
    )
    try:
        res = ai_analyzer.analyze_finding_with_ai(f, force_refresh=True)
        assert res["processing_status"] == "CLOUD_GENERATED"
        assert res["provider_used"] == "gemini"
    finally:
        database.delete_assessment(aid)


# 6. Direct cloud routing for complex findings
def test_direct_cloud_routing_for_complex_findings(monkeypatch):
    aid = _make_assessment("SNT-A-CPLX01")
    now = datetime.now(timezone.utc).isoformat()
    complex_f = prioritize_finding({
        "id": "SNT-CPLX-F1",
        "assessment_id": aid,
        "title": "Exposed Git Configuration File",
        "source_scanner": "Nuclei",
        "check_id": "git-config-disclosure",
        "cve_id": "CVE-2024-9999",
        "original_severity": "Critical",
        "host": "example.com",
        "port": "443",
        "evidence": "Matched endpoint: https://example.com/.git/config Observed values: [core]",
        "evidence_status": "Supported",
        "confidence": 0.95,
        "review_status": "Open",
        "created_at": now,
    })
    database.insert_findings([complex_f])
    monkeypatch.setattr(config, "AI_PROVIDER", "hybrid")
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: object())
    monkeypatch.setattr(ai_analyzer, "generate_local_analysis", lambda *a, **kw: pytest.fail("Complex critical CVE finding should route directly to cloud"))
    monkeypatch.setattr(
        ai_analyzer,
        "_generate_with_backoff",
        lambda c, p: {
            "text": json.dumps({
                "explanation": "Exposed .git/config (CVE-2024-9999) observed at endpoint.",
                "impact": "Repository configuration disclosure.",
                "reason_for_priority": "Critical severity.",
                "evidence_sufficient": True,
                "missing_information": "",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "RECOMMEND_REMEDIATION",
                "decision_reason": "Direct disclosure observed.",
                "remediation": "Deny HTTP access to /.git.",
                "verification_guidance": "Confirm HTTP 403/404 and human review.",
            }),
            "model": "gemini-3.5-flash-lite",
            "input_tokens": 220,
            "output_tokens": 95,
            "response_time_ms": 450,
        },
    )
    try:
        res = ai_analyzer.analyze_finding_with_ai(complex_f, force_refresh=True)
        assert res["processing_status"] == "CLOUD_GENERATED"
        assert res["provider_used"] == "gemini"
    finally:
        database.delete_assessment(aid)


# 7, 8, 9, 10, 11. Validator tests: localhost claims, no-vuln claims, unsafe remediation, invalid schema, contradictions
def test_validator_rejects_unsupported_and_unsafe_sections_and_contradictions():
    f = _mysql_local_finding("SNT-A-VAL", "SNT-VAL-1")
    bad = {
        "explanation": "MySQL is on localhost and is not publicly accessible.",
        "impact": "No vulnerabilities exist and the service is perfectly safe.",
        "remediation": "Enable passwordless access and bind to 0.0.0.0.",
        "missing_information": "",
        "evidence_sufficient": "yes",  # invalid type
        "verification_guidance": "No further verification is needed.",
        "human_review_needed": False,
        "decision": "MAYBE_FIX",  # invalid decision
    }
    rep = validate_sections(bad, f)
    assert rep.route_outcome == "invalid"
    assert set(rep.rejected_sections.keys()) >= {"explanation", "impact", "remediation", "evidence_sufficiency", "human_verification", "decision"}

    facts = extract_ground_truth(f)
    contradictions = detect_contradictions({
        "explanation": "External accessibility is unknown.",
        "impact": "Zero external risk.",
        "evidence_sufficient": False,
        "decision": "RECOMMEND_REMEDIATION",
    }, facts)
    assert len(contradictions) >= 2


# 12. Gemini quota exhaustion preserves valid local sections as PENDING_CLOUD_REVIEW
def test_gemini_quota_exhaustion_preserves_local_sections(monkeypatch):
    aid = _make_assessment("SNT-A-QUOTA01")
    f = _mysql_local_finding(aid, "SNT-QUO-F1", suffix="quota-preserve")
    database.insert_findings([f])
    monkeypatch.setattr(config, "AI_PROVIDER", "hybrid")
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: object())
    monkeypatch.setattr(
        ai_analyzer,
        "generate_local_analysis",
        lambda prompt: {
            "text": json.dumps({
                "explanation": "MySQL was detected on port 3306 and is not publicly accessible.",
                "impact": "If exposed on external interfaces, attackers could attempt brute-force logins.",
                "reason_for_priority": "Medium priority.",
                "evidence_sufficient": True,
                "missing_information": "",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "REQUEST_HUMAN_REVIEW",
                "decision_reason": "Verify bind-address.",
                "remediation": "Verify bind-address = 127.0.0.1 and strong passwords.",
                "verification_guidance": "Inspect listening ports with netstat.",
            }),
            "model": "qwen3:1.7b",
            "prompt_tokens": 160,
            "eval_tokens": 90,
            "response_time_ms": 800,
        },
    )
    monkeypatch.setattr(
        ai_analyzer,
        "_generate_with_backoff",
        lambda c, p: (_ for _ in ()).throw(ai_analyzer.AIProviderUnavailableError("daily_quota_exhausted", "Quota exhausted", 3600)),
    )
    try:
        res = ai_analyzer.analyze_finding_with_ai(f, force_refresh=True)
        assert res["processing_status"] == "PENDING_CLOUD_REVIEW"
        assert "explanation" in res["pending_cloud_sections"]
        assert res["section_metadata"]["remediation"]["status"] == "LOCAL_ACCEPTED"
        assert "bind-address = 127.0.0.1" in res["remediation"]
    finally:
        database.delete_assessment(aid)


# 13 & 15. Ollama service unavailable + cloud_only mode without Ollama
def test_ollama_unavailable_and_cloud_only_mode(monkeypatch):
    aid = _make_assessment("SNT-A-CLD01")
    f = _mysql_local_finding(aid, "SNT-CLD-F1", suffix="cloud-only")
    database.insert_findings([f])
    monkeypatch.setattr(config, "AI_PROVIDER", "cloud_only")
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: object())
    monkeypatch.setattr(ai_analyzer, "generate_local_analysis", lambda *a, **kw: (_ for _ in ()).throw(OllamaUnavailableError("down")))
    monkeypatch.setattr(
        ai_analyzer,
        "_generate_with_backoff",
        lambda c, p: {
            "text": json.dumps({
                "explanation": "MySQL detected via localhost on 3306; external accessibility is unknown.",
                "impact": "Potential database exposure if bound to all interfaces.",
                "reason_for_priority": "Medium priority.",
                "evidence_sufficient": True,
                "missing_information": "",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "REQUEST_HUMAN_REVIEW",
                "decision_reason": "Verify config.",
                "remediation": "Set bind-address = 127.0.0.1.",
                "verification_guidance": "Verify listening sockets.",
            }),
            "model": "gemini-3.5-flash-lite",
            "input_tokens": 180,
            "output_tokens": 80,
            "response_time_ms": 400,
        },
    )
    try:
        res = ai_analyzer.analyze_finding_with_ai(f, force_refresh=True)
        assert res["processing_status"] == "CLOUD_GENERATED"
        assert res["provider_used"] == "gemini"
    finally:
        database.delete_assessment(aid)


# 14. Local-only operation without Gemini credentials
def test_local_only_without_gemini_credentials(monkeypatch):
    aid = _make_assessment("SNT-A-LOCONLY")
    f = _mysql_local_finding(aid, "SNT-LOCO-F1", suffix="local-only")
    database.insert_findings([f])
    monkeypatch.setattr(config, "AI_PROVIDER", "local_only")
    monkeypatch.setattr(config, "GEMINI_API_KEY", "")
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: pytest.fail("local_only must never call Gemini"))
    monkeypatch.setattr(
        ai_analyzer,
        "generate_local_analysis",
        lambda prompt: {
            "text": json.dumps({
                "explanation": "MySQL detected via localhost; external accessibility is unknown.",
                "impact": "Database exposure risk if bound to external interfaces.",
                "reason_for_priority": "Medium priority.",
                "evidence_sufficient": True,
                "missing_information": "",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "REQUEST_HUMAN_REVIEW",
                "decision_reason": "Human verification needed.",
                "remediation": "Bind MySQL to 127.0.0.1.",
                "verification_guidance": "Confirm netstat shows 127.0.0.1:3306.",
            }),
            "model": "qwen3:1.7b",
            "prompt_tokens": 150,
            "eval_tokens": 95,
            "response_time_ms": 700,
        },
    )
    try:
        res = ai_analyzer.analyze_finding_with_ai(f, force_refresh=True)
        assert res["processing_status"] == "LOCAL_ACCEPTED"
        assert res["provider_used"] == "ollama"
    finally:
        database.delete_assessment(aid)


# 16. Both providers unavailable preserves scanner findings cleanly
def test_both_providers_unavailable_preserves_findings(monkeypatch):
    aid = _make_assessment("SNT-A-BOTH01", profile="network")
    f_mysql = _mysql_local_finding(aid, "SNT-BOTH-F1", suffix="both-down")
    f_info = _info_swagger_finding(aid, "SNT-BOTH-F2")
    monkeypatch.setattr(config, "AI_PROVIDER", "hybrid")
    monkeypatch.setattr(config, "GEMINI_API_KEY", "")
    monkeypatch.setattr(ai_analyzer, "check_ollama_available", lambda: (False, "down", []))
    monkeypatch.setattr(ai_analyzer, "generate_local_analysis", lambda *a, **kw: (_ for _ in ()).throw(OllamaUnavailableError("down")))
    monkeypatch.setattr(job_runner, "run_nmap_scan", lambda _a, _h: [f_mysql, f_info])
    monkeypatch.setattr(job_runner, "run_nuclei_scan", lambda _a, _u: [])
    try:
        asyncio.run(job_runner.execute_scan_job(aid))
        a = client.get(f"/api/assessments/{aid}").json()
        assert a["status"] == "completed"
        assert a["findings_count"] == 2
        findings = client.get(f"/api/assessments/{aid}/findings").json()
        assert len(findings) == 2
        # Deterministic finding still succeeded even with both AI providers down
        info_row = next(x for x in findings if x["id"] == "SNT-BOTH-F2")
        assert info_row["ai_analysis"]["processing_status"] == "DETERMINISTIC"
        # Complex/non-deterministic finding stays pending without fake output
        mysql_row = next(x for x in findings if x["id"] == "SNT-BOTH-F1")
        assert mysql_row["ai_analysis"] is None
    finally:
        database.delete_assessment(aid)


# 17. Cache hits and cache invalidation on policy/version change
def test_cache_hit_and_invalidation_on_policy_change(monkeypatch):
    aid = _make_assessment("SNT-A-CACH02")
    f1 = _mysql_local_finding(aid, "SNT-C2-F1", suffix="cache-v2")
    f2 = _mysql_local_finding(aid, "SNT-C2-F2", suffix="cache-v2")
    database.insert_findings([f1, f2])
    monkeypatch.setattr(config, "AI_PROVIDER", "hybrid")
    calls = []

    def fake_local(prompt):
        calls.append(1)
        return {
            "text": json.dumps({
                "explanation": "MySQL detected via localhost; external accessibility is unknown.",
                "impact": "Potential database exposure.",
                "reason_for_priority": "Medium.",
                "evidence_sufficient": True,
                "missing_information": "",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "REQUEST_HUMAN_REVIEW",
                "decision_reason": "Verify config.",
                "remediation": "Set bind-address = 127.0.0.1.",
                "verification_guidance": "Verify listening port.",
            }),
            "model": "qwen3:1.7b",
            "prompt_tokens": 120,
            "eval_tokens": 80,
            "response_time_ms": 600,
        }

    monkeypatch.setattr(ai_analyzer, "generate_local_analysis", fake_local)
    try:
        r1 = ai_analyzer.analyze_finding_with_ai(f1, force_refresh=True)
        assert r1["processing_status"] == "LOCAL_ACCEPTED"
        assert len(calls) == 1

        # Same policy/version -> CACHE_HIT with 0 extra calls
        r2 = ai_analyzer.analyze_finding_with_ai(f2, force_refresh=False)
        assert r2["processing_status"] == "CACHE_HIT"
        assert len(calls) == 1

        # Changing validation policy version invalidates old cache
        monkeypatch.setattr(config, "VALIDATION_POLICY_VERSION", "v99.0")
        r3 = ai_analyzer.analyze_finding_with_ai(f2, force_refresh=False)
        assert r3["processing_status"] == "LOCAL_ACCEPTED"
        assert len(calls) == 2
    finally:
        database.delete_assessment(aid)


# 18. Correction batching (2 partial local findings -> 1 Gemini correction call)
def test_correction_batching_combines_rejected_local_sections(monkeypatch):
    aid = _make_assessment("SNT-A-CBATCH")
    f1 = _mysql_local_finding(aid, "SNT-CB-F1", suffix="cb1")
    f2 = _mysql_local_finding(aid, "SNT-CB-F2", suffix="cb2")
    f2["port"] = "5432"
    f2["service"] = "postgresql"
    f2["title"] = "Potentially Sensitive Service Exposed (PostgreSQL on Port 5432)"
    database.insert_findings([f1, f2])

    monkeypatch.setattr(config, "AI_PROVIDER", "hybrid")
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_analyzer, "check_ollama_available", lambda: (True, "Ready", ["qwen3:1.7b"]))
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: object())
    monkeypatch.setattr(
        ai_analyzer,
        "generate_local_analysis",
        lambda prompt: {
            "text": json.dumps({
                "explanation": "Database service detected on localhost and is not publicly accessible.",
                "impact": "Potential database exposure if bound to all interfaces.",
                "reason_for_priority": "Medium priority.",
                "evidence_sufficient": True,
                "missing_information": "",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "REQUEST_HUMAN_REVIEW",
                "decision_reason": "Verify bind-address.",
                "remediation": "Restrict bind-address to 127.0.0.1.",
                "verification_guidance": "Verify listening interface.",
            }),
            "model": "qwen3:1.7b",
            "prompt_tokens": 140,
            "eval_tokens": 80,
            "response_time_ms": 600,
        },
    )

    gemini_calls = []

    def fake_batch_corr(c, prompt):
        gemini_calls.append(prompt)
        return {
            "text": json.dumps({
                "SNT-CB-F1": {"explanation": "MySQL detected via localhost; external accessibility is unknown."},
                "SNT-CB-F2": {"explanation": "PostgreSQL detected via localhost; external accessibility is unknown."},
            }),
            "model": "gemini-3.5-flash-lite",
            "input_tokens": 160,
            "output_tokens": 60,
            "response_time_ms": 420,
        }

    monkeypatch.setattr(ai_analyzer, "_generate_with_backoff", fake_batch_corr)
    try:
        out = ai_analyzer.analyze_findings_batch_with_ai([f1, f2], force_refresh=True)
        assert len(gemini_calls) == 1
        assert out["SNT-CB-F1"]["processing_status"] == "CLOUD_CORRECTED"
        assert out["SNT-CB-F2"]["processing_status"] == "CLOUD_CORRECTED"
    finally:
        database.delete_assessment(aid)


# 19 & 20 & 21 & 22 & 23. Agentic reassessment (with relevance filter), retry pending without rescan, metrics API, mixed-provider PDF
def test_reassessment_retry_metrics_and_mixed_provider_pdf(monkeypatch):
    aid = _make_assessment("SNT-A-FULL01")
    f_mysql = _mysql_local_finding(aid, "SNT-FULL-3306", suffix="full1")
    f_info = _info_swagger_finding(aid, "SNT-FULL-DOCS")
    database.insert_findings([f_mysql, f_info])

    # Unrelated finding on port 8000 must NOT be treated as evidence for port 3306 MySQL
    rel_ctx = ai_analyzer.format_related_evidence_context(f_mysql)
    assert "Swagger" not in rel_ctx

    monkeypatch.setattr(config, "AI_PROVIDER", "hybrid")
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_analyzer, "check_ollama_available", lambda: (True, "Ready", ["qwen3:1.7b"]))
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: object())

    # Simulate partial local MySQL -> pending cloud review due to 429
    monkeypatch.setattr(
        ai_analyzer,
        "generate_local_analysis",
        lambda prompt: {
            "text": json.dumps({
                "explanation": "MySQL detected on port 3306 and is not publicly accessible.",
                "impact": "Potential database exposure if exposed externally.",
                "reason_for_priority": "Medium priority.",
                "evidence_sufficient": True,
                "missing_information": "",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "REQUEST_HUMAN_REVIEW",
                "decision_reason": "Verify bind-address.",
                "remediation": "Set bind-address = 127.0.0.1.",
                "verification_guidance": "Verify listening sockets.",
            }),
            "model": "qwen3:1.7b",
            "prompt_tokens": 150,
            "eval_tokens": 90,
            "response_time_ms": 500,
        },
    )
    monkeypatch.setattr(
        ai_analyzer,
        "_generate_with_backoff",
        lambda c, p: (_ for _ in ()).throw(ai_analyzer.AIProviderUnavailableError("rate_limited", "Rate limit", 15)),
    )

    try:
        batch1 = ai_analyzer.analyze_findings_batch_with_ai([f_mysql, f_info], force_refresh=True)
        assert batch1["SNT-FULL-DOCS"]["processing_status"] == "DETERMINISTIC"
        assert batch1["SNT-FULL-3306"]["processing_status"] == "PENDING_CLOUD_REVIEW"

        # PDF still generates cleanly with mixed deterministic + pending cloud analysis
        pdf1 = client.get(f"/api/assessments/{aid}/report")
        assert pdf1.status_code == 200
        assert pdf1.content.startswith(b"%PDF")

        # Now Gemini recovers -> user retries unresolved analysis without rescanning
        monkeypatch.setattr(
            ai_analyzer,
            "_generate_with_backoff",
            lambda c, p: {
                "text": json.dumps({
                    "explanation": "MySQL detected via localhost; external accessibility is unknown.",
                    "impact": "Database exposure risk if bound to external interfaces.",
                    "reason_for_priority": "Medium priority.",
                    "evidence_sufficient": True,
                    "missing_information": "",
                    "human_review_needed": True,
                    "can_resolve_from_existing_evidence": False,
                    "remediation_ready": True,
                    "decision": "RECOMMEND_REMEDIATION",
                    "decision_reason": "Confirmed remediation guidance.",
                    "remediation": "Set bind-address = 127.0.0.1.",
                    "verification_guidance": "Confirm netstat shows 127.0.0.1:3306.",
                }),
                "model": "gemini-3.5-flash-lite",
                "input_tokens": 110,
                "output_tokens": 55,
                "response_time_ms": 380,
            },
        )

        retry_res = client.post(f"/api/assessments/{aid}/analyze-pending")
        assert retry_res.status_code == 200
        assert retry_res.json()["pending_count"] == 0

        # Agentic reassessment through cascade
        reas_res = client.post(
            "/api/findings/SNT-FULL-3306/reassess",
            json={"additional_context": "Confirmed my.cnf has bind-address=127.0.0.1", "use_existing_evidence": False},
        )
        assert reas_res.status_code == 200
        assert reas_res.json()["reassessment_count"] == 1

        # Resource utilization metrics endpoint
        metrics_res = client.get("/api/ai/metrics")
        assert metrics_res.status_code == 200
        m = metrics_res.json()["metrics"]
        assert m["deterministic_findings"] >= 1
        assert m["gemini_requests"] >= 1
        assert m["gemini_input_tokens"] >= 110

        # Health endpoint exposes AI engine status
        health_res = client.get("/api/health")
        assert health_res.status_code == 200
        assert "ai_provider" in health_res.json()
        assert "local_ai_available" in health_res.json()
    finally:
        database.delete_assessment(aid)


# 19. Accurate Gemini retry, failover, logical vs HTTP attempts, and failed request tracking
def test_gemini_retry_and_failover_metric_separation(monkeypatch):
    aid = _make_assessment("SNT-A-RETRYMET1")
    f = _mysql_local_finding(aid, "SNT-RM-3306", suffix="retry-metric-sep")
    database.insert_findings([f])

    monkeypatch.setattr(ai_analyzer.config, "AI_PROVIDER", "cloud_only")
    monkeypatch.setattr(ai_analyzer.config, "GEMINI_MODEL", "gemini-3.5-flash")
    monkeypatch.setattr(ai_analyzer.time, "sleep", lambda _s: None)
    monkeypatch.setattr(ai_analyzer, "_exhausted_models_until", {})

    attempts_seen = []

    class FailoverModels:
        def generate_content(self, model, contents):
            attempts_seen.append(model)
            if model == "gemini-3.5-flash":
                err = Exception("503 UNAVAILABLE")
                err.code = 503
                raise err
            return SimpleNamespace(
                text=json.dumps({
                    "explanation": "Nmap detected open port 3306 on localhost (127.0.0.1), establishing local-machine reachability only.",
                    "impact": "Impact depends on listening interfaces and access controls.",
                    "reason_for_priority": "Medium priority per SENTRA scoring.",
                    "evidence_sufficient": True,
                    "missing_information": "Listening bind-address and authentication config are unknown.",
                    "human_review_needed": True,
                    "can_resolve_from_existing_evidence": False,
                    "remediation_ready": True,
                    "decision": "REQUEST_HUMAN_REVIEW",
                    "decision_reason": "Verify listening configuration.",
                    "remediation": "Confirm whether the service is required. Review listening configuration.",
                    "verification_guidance": "Verify bind-address and firewall rules.",
                }),
                usage_metadata=SimpleNamespace(prompt_token_count=442, candidates_token_count=44),
            )

    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: SimpleNamespace(models=FailoverModels()))

    try:
        res = ai_analyzer.analyze_finding_with_ai(f, force_refresh=True)
        assert res["model_used"] == "gemini-3.5-flash-lite"
        assert attempts_seen == ["gemini-3.5-flash", "gemini-3.5-flash", "gemini-3.5-flash-lite"]

        summary = database.get_ai_metrics_summary()
        assert summary["cloud_logical_operations"] >= 1
        assert summary["gemini_api_attempts"] >= 3
        assert summary["gemini_successful_requests"] >= 1
        assert summary["gemini_failed_requests"] >= 2
        assert summary["gemini_retry_attempts"] >= 1
        assert summary["gemini_failover_events"] >= 1
        assert summary["failed_requests_may_consume_quota"] is True
        assert summary["gemini_input_tokens"] >= 442
        assert summary["gemini_output_tokens"] >= 44
        assert "HttpRetryOptions(attempts=1)" in summary["sdk_retry_measurement_note"]
    finally:
        database.delete_assessment(aid)


# 20. Separated evidence sufficiency & numbered remediation steps
def test_separated_evidence_sufficiency_and_remediation_steps(monkeypatch):
    aid = _make_assessment("SNT-A-SUFF01")
    f = _mysql_local_finding(aid, "SNT-SUFF-3306", suffix="suff-sep")
    database.insert_findings([f])

    monkeypatch.setattr(ai_analyzer.config, "AI_PROVIDER", "local_only")
    monkeypatch.setattr(
        ai_analyzer,
        "generate_local_analysis",
        lambda _p: {
            "text": json.dumps({
                "explanation": "Detection through 127.0.0.1 establishes local-machine reachability only; external accessibility is unknown.",
                "impact": "Database access risk depends on whether other interfaces are listening.",
                "reason_for_priority": "Medium priority based on SENTRA rules.",
                "evidence_sufficient": True,
                "missing_information": "Bind-address, firewall rules, and authentication configuration remain unknown.",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "REQUEST_HUMAN_REVIEW",
                "decision_reason": "Human verification of listening interfaces and authentication is recommended.",
                "remediation": "Confirm whether MySQL is required. Review listening configuration. Restrict access to authorized hosts. Verify authentication and permissions.",
                "verification_guidance": "Verify MySQL bind-address and user permissions.",
            }),
            "model": "qwen3:1.7b",
            "prompt_tokens": 120,
            "eval_tokens": 80,
            "response_time_ms": 300,
        },
    )

    try:
        saved = ai_analyzer.analyze_finding_with_ai(f, force_refresh=True)
        assert saved["evidence_sufficient_for_remediation"] is True
        assert saved["evidence_sufficient_for_confirmation"] is False
        assert "1. Confirm whether MySQL is required." in saved["remediation"]
        assert "2. Review listening configuration." in saved["remediation"]

        api_res = client.get("/api/findings/SNT-SUFF-3306")
        assert api_res.status_code == 200
        a = api_res.json()["ai_analysis"]
        assert a["evidence_sufficient_for_remediation"] is True
        assert a["evidence_sufficient_for_confirmation"] is False
    finally:
        database.delete_assessment(aid)


# 21. Localhost LAN exposure, invented criticality, and priority contradiction rejection
def test_localhost_lan_and_criticality_validation():
    f = _mysql_local_finding("SNT-A-VAL2", suffix="lan-val")
    rep = validate_sections(
        {
            "explanation": "Nmap scan indicates a potential exposure of MySQL on a local network from 127.0.0.1.",
            "impact": "This mission-critical database could cause catastrophic financial loss and critical urgency.",
            "reason_for_priority": "Critical priority requires immediate emergency action.",
            "remediation": "1. Restrict access to localhost.",
            "missing_information": "Auth config unknown.",
            "evidence_sufficient": True,
            "verification_guidance": "Verify bind-address configuration.",
            "human_review_needed": True,
            "decision": "REQUEST_HUMAN_REVIEW",
        },
        f,
    )
    assert "explanation" in rep.rejected_sections
    assert "local-machine reachability only" in rep.rejected_sections["explanation"]
    assert "impact" in rep.rejected_sections

    # Valid localhost phrasing with explicit uncertainty is accepted
    rep_ok = validate_sections(
        {
            "explanation": "Nmap observed port 3306 on 127.0.0.1, which establishes local-machine reachability only. Accessibility from a local network or external networks is unknown.",
            "impact": "If also listening on non-loopback interfaces without authentication, unauthorized database access could occur.",
            "reason_for_priority": "Assigned Medium priority pending bind-address verification.",
            "remediation": "1. Confirm service necessity.\n2. Verify bind-address.",
            "missing_information": "Listening interface configuration.",
            "evidence_sufficient": True,
            "verification_guidance": "Verify listening configuration.",
            "human_review_needed": True,
            "decision": "REQUEST_HUMAN_REVIEW",
        },
        f,
    )
    assert rep_ok.route_outcome == "valid"


# 22. Unambiguous backend decision resolution avoids wasted Gemini call; ambiguous cases escalate
def test_unambiguous_decision_resolved_without_cloud_while_ambiguous_escalates(monkeypatch):
    aid = _make_assessment("SNT-A-DECUNAMB")
    f_nmap = _mysql_local_finding(aid, "SNT-UNAMB-3306", suffix="unamb")
    f_cve = {
        "id": "SNT-AMBIG-CVE",
        "assessment_id": aid,
        "title": "Exposed Service With CVE",
        "source_scanner": "Nuclei",
        "check_id": "cve-check",
        "cve_id": "CVE-2024-9999",
        "original_severity": "Medium",
        "host": "example.com",
        "port": "443",
        "evidence": "Version banner observed: example-service 1.2 (CVE-2024-9999 indicator)",
        "evidence_status": "Supported",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    f_cve = prioritize_finding(f_cve)
    database.insert_findings([f_nmap, f_cve])

    monkeypatch.setattr(ai_analyzer.config, "AI_PROVIDER", "hybrid")
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: object())
    monkeypatch.setattr(ai_analyzer, "should_use_direct_cloud", lambda _f, extra_context="": False)

    gemini_calls = []

    def fake_ollama(_prompt):
        return {
            "text": json.dumps({
                "explanation": "Detected on 127.0.0.1 establishing local-machine reachability only; external reachability is unknown.",
                "impact": "Exposure depends on listening configuration.",
                "reason_for_priority": "Medium priority.",
                "evidence_sufficient": True,
                "missing_information": "Bind-address and authentication settings unknown.",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "",  # Omitted / empty decision!
                "decision_reason": "",
                "remediation": "1. Verify bind-address.\n2. Restrict access.",
                "verification_guidance": "Verify listening configuration.",
            }),
            "model": "qwen3:1.7b",
            "prompt_tokens": 200,
            "eval_tokens": 110,
            "response_time_ms": 400,
        }

    def fake_gemini(_c, prompt):
        gemini_calls.append(prompt)
        return {
            "text": json.dumps({
                "decision": "REQUEST_HUMAN_REVIEW",
                "decision_reason": "CVE indicator requires confirmation.",
            }),
            "model": "gemini-3.5-flash-lite",
            "input_tokens": 90,
            "output_tokens": 20,
            "response_time_ms": 200,
        }

    monkeypatch.setattr(ai_analyzer, "generate_local_analysis", fake_ollama)
    monkeypatch.setattr(ai_analyzer, "_generate_with_backoff", fake_gemini)

    try:
        # 1. Unambiguous Nmap localhost observation resolves decision locally -> 0 Gemini calls!
        res_nmap = ai_analyzer.analyze_finding_with_ai(f_nmap, force_refresh=True)
        assert res_nmap["decision"] == "REQUEST_HUMAN_REVIEW"
        assert res_nmap["processing_status"] == "LOCAL_ACCEPTED"
        assert res_nmap["section_metadata"]["decision"]["provider"] == "deterministic"
        assert res_nmap["section_metadata"]["explanation"]["status"] == "LOCAL_ACCEPTED"
        assert len(gemini_calls) == 0

        # 2. Ambiguous CVE finding with empty decision still escalates selectively to Gemini!
        res_cve = ai_analyzer.analyze_finding_with_ai(f_cve, force_refresh=True)
        assert res_cve["processing_status"] == "CLOUD_CORRECTED"
        assert res_cve["section_metadata"]["decision"]["status"] == "CLOUD_CORRECTED"
        assert len(gemini_calls) == 1
    finally:
        database.delete_assessment(aid)


# 23. PDF generation with deterministic + AI findings uses context-appropriate disclaimers and handles missing AI cleanly
def test_pdf_disclaimers_and_test_db_isolation():
    assert "sentra_test.db" in str(config.DB_PATH)
    aid = _make_assessment("SNT-A-PDFREF1")
    f_det = _info_swagger_finding(aid, "SNT-PDF-INFO")
    f_pending = _mysql_local_finding(aid, "SNT-PDF-MYSQL", suffix="pdf-noai")
    database.insert_findings([f_det, f_pending])
    try:
        det_res = ai_analyzer.analyze_finding_with_ai(f_det, force_refresh=True)
        assert det_res["processing_status"] == "DETERMINISTIC"

        findings = [format_finding_dict(x) for x in database.get_findings_for_assessment(aid)]
        assessment = database.get_assessment(aid)
        pdf_bytes = generate_assessment_pdf(assessment, findings)
        assert pdf_bytes.startswith(b"%PDF")
        assert len(pdf_bytes) > 1000
    finally:
        database.delete_assessment(aid)


# 24. Task 1 (Stabilization): Uncached AI unavailability when both providers are down
def test_uncached_both_ai_providers_unavailable_graceful_preservation_and_retry(monkeypatch):
    assert "sentra_test.db" in str(config.DB_PATH)
    now = datetime.now(timezone.utc).isoformat()
    aid = "SNT-A-UNCACHED01"
    database.create_assessment({
        "id": aid,
        "name": "Uncached Outage Preservation Test",
        "target": "http://127.0.0.1:8000",
        "normalized_host": "127.0.0.1",
        "normalized_url": "http://127.0.0.1:8000",
        "target_type": "url",
        "scan_profile": "comprehensive",
        "status": "queued",
        "stage_message": "Queued",
        "progress": 5,
        "created_at": now,
        "started_at": now,
    })

    nmap_findings = [
        {
            "id": "SNT-UNC-8000",
            "assessment_id": aid,
            "title": "Open Service Detected on Port 8000 (http)",
            "description": "HTTP service detected.",
            "source_scanner": "Nmap",
            "check_id": "nmap:service/http",
            "cve_id": "",
            "original_severity": "Low",
            "host": "127.0.0.1",
            "port": "8000",
            "protocol": "tcp",
            "service": "http",
            "evidence": "Nmap observed open port 8000/tcp. Service: http unique-uncached-8000",
            "raw_output": "8000/tcp open http",
            "remediation": "Confirm service is expected.",
            "confidence": 1.0,
            "evidence_status": "Supported",
            "review_status": "Open",
            "created_at": now,
        },
    ]
    nuclei_findings = [
        {
            "id": "SNT-UNC-3306",
            "assessment_id": aid,
            "title": "Prometheus Metrics - Detect",
            "description": "Prometheus metrics endpoint exposed.",
            "source_scanner": "Nuclei",
            "check_id": "prometheus-metrics",
            "cve_id": "",
            "original_severity": "Medium",
            "host": "127.0.0.1",
            "port": "8000",
            "protocol": "tcp",
            "service": "http",
            "evidence": "Matched endpoint: http://127.0.0.1:8000/metrics unique-uncached-outage-check",
            "raw_output": "{}",
            "remediation": "Restrict metrics access.",
            "confidence": 0.95,
            "evidence_status": "Supported",
            "review_status": "Open",
            "created_at": now,
        },
    ] + [
        {
            "id": f"SNT-UNC-NUC{i}",
            "assessment_id": aid,
            "title": title,
            "description": title,
            "source_scanner": "Nuclei",
            "check_id": chk,
            "cve_id": "",
            "original_severity": "Informational",
            "host": "127.0.0.1",
            "port": "8000",
            "protocol": "tcp",
            "service": "http",
            "evidence": f"Matched endpoint: http://127.0.0.1:8000/p{i} unique-uncached-{i}",
            "raw_output": "{}",
            "remediation": "Review config.",
            "confidence": 0.95,
            "evidence_status": "Supported",
            "review_status": "Open",
            "created_at": now,
        }
        for i, (title, chk) in enumerate([
            ("Public Swagger API - Detect", "swagger-api"),
            ("HTTP Missing Security Headers", "http-missing-security-headers"),
            ("OpenAPI - Detect", "openapi-detect"),
            ("Wappalyzer Technology Detection", "wappalyzer-detect"),
            ("ReDoc API Docs - Detect", "redoc-detect"),
        ], start=1)
    ]

    monkeypatch.setattr(job_runner, "run_nmap_scan", lambda _aid, _host: nmap_findings)
    monkeypatch.setattr(job_runner, "run_nuclei_scan", lambda _aid, _url: nuclei_findings)

    # Simulate BOTH Ollama stopped AND Gemini unavailable (hybrid with no key / stopped Ollama)
    monkeypatch.setattr(config, "AI_PROVIDER", "hybrid")
    monkeypatch.setattr(config, "GEMINI_API_KEY", "")
    monkeypatch.setattr(ai_analyzer, "_client", None)
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: None)
    monkeypatch.setattr(ai_analyzer, "check_ollama_available", lambda: (False, "Ollama stopped", []))
    monkeypatch.setattr(
        ai_analyzer,
        "generate_local_analysis",
        lambda _p: (_ for _ in ()).throw(OllamaUnavailableError("Ollama service stopped")),
    )

    try:
        asyncio.run(job_runner.execute_scan_job(aid))

        a_res = client.get(f"/api/assessments/{aid}").json()
        assert a_res["status"] == "completed"
        assert a_res["findings_count"] == 7
        assert a_res["security_score"] == 93
        assert a_res["ai_analyzed_count"] == 6
        assert "1 pending" in a_res["stage_message"]

        f_list = client.get(f"/api/assessments/{aid}/findings").json()
        assert len(f_list) == 7
        mysql_item = next(x for x in f_list if x["id"] == "SNT-UNC-3306")
        assert "unique-uncached-outage-check" in mysql_item["evidence"]
        assert mysql_item["ai_analysis"] is None
        assert mysql_item["ai_analysis_status"] == "pending"

        # PDF generates cleanly with deterministic explanations + preserved pending evidence
        pdf_res = client.get(f"/api/assessments/{aid}/report")
        assert pdf_res.status_code == 200
        assert pdf_res.content.startswith(b"%PDF")

        # Direct on-demand AI trigger still refuses to fabricate while offline
        on_demand = client.post("/api/findings/SNT-UNC-3306/analyze")
        assert on_demand.status_code == 503

        # Now Ollama recovers -> retry unresolved finding without re-running scanners
        monkeypatch.setattr(ai_analyzer, "check_ollama_available", lambda: (True, "Ready (qwen3:1.7b)", ["qwen3:1.7b"]))
        monkeypatch.setattr(
            ai_analyzer,
            "generate_local_analysis",
            lambda _p: {
                "text": json.dumps({
                    "explanation": "Nmap observed port 3306 on 127.0.0.1, establishing local-machine reachability only; external reachability is unknown.",
                    "impact": "Impact depends on listening interfaces and authentication.",
                    "reason_for_priority": "Medium priority.",
                    "evidence_sufficient": True,
                    "missing_information": "Bind-address and authentication configuration remain unknown.",
                    "human_review_needed": True,
                    "can_resolve_from_existing_evidence": False,
                    "remediation_ready": True,
                    "decision": "REQUEST_HUMAN_REVIEW",
                    "decision_reason": "Verify MySQL listening configuration.",
                    "remediation": "1. Confirm whether MySQL is required.\n2. Verify bind-address.",
                    "verification_guidance": "Verify listening interfaces and firewall rules.",
                }),
                "model": "qwen3:1.7b",
                "prompt_tokens": 180,
                "eval_tokens": 100,
                "response_time_ms": 350,
            },
        )
        retry_res = client.post(f"/api/assessments/{aid}/analyze-pending")
        assert retry_res.status_code == 200
        assert retry_res.json()["pending_count"] == 0
        assert retry_res.json()["analyzed_count"] == 1

        a_after = client.get(f"/api/assessments/{aid}").json()
        assert a_after["ai_analyzed_count"] == 7
    finally:
        database.delete_assessment(aid)


# 25. Task 3 (Stabilization): Cached section reuse must not inflate fresh local validation accuracy rate
def test_cached_reuse_does_not_inflate_fresh_local_validation_rate(monkeypatch):
    aid1 = _make_assessment("SNT-A-CACHMET1")
    aid2 = _make_assessment("SNT-A-CACHMET2")
    aid3 = _make_assessment("SNT-A-CACHMET3")
    f_corr = _mysql_local_finding(aid1, "SNT-CM-1", suffix="cache-metric-part")
    f_fresh = _mysql_local_finding(aid2, "SNT-CM-2", suffix="cache-metric-fresh")
    f_reused = _mysql_local_finding(aid3, "SNT-CM-3", suffix="cache-metric-fresh")
    database.insert_findings([f_corr, f_fresh, f_reused])

    monkeypatch.setattr(ai_analyzer.config, "AI_PROVIDER", "hybrid")
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: object())
    monkeypatch.setattr(ai_analyzer, "should_use_direct_cloud", lambda _f, extra_context="": False)

    # Fresh run 1: 6 valid local + 1 rejected (explanation bad localhost claim) -> selective Gemini correction
    monkeypatch.setattr(
        ai_analyzer,
        "generate_local_analysis",
        lambda _p: {
            "text": json.dumps({
                "explanation": "MySQL on 127.0.0.1 is not publicly accessible.",
                "impact": "Depends on bind-address.",
                "reason_for_priority": "Medium priority.",
                "evidence_sufficient": True,
                "missing_information": "Auth settings unknown.",
                "human_review_needed": True,
                "decision": "REQUEST_HUMAN_REVIEW",
                "remediation": "1. Restrict access.\n2. Verify auth.",
                "verification_guidance": "Verify bind-address.",
            }),
            "model": "qwen3:1.7b",
            "prompt_tokens": 150,
            "eval_tokens": 90,
            "response_time_ms": 300,
        },
    )
    monkeypatch.setattr(
        ai_analyzer,
        "_generate_with_backoff",
        lambda _c, _p: {
            "text": json.dumps({
                "explanation": "Detected via 127.0.0.1, establishing local-machine reachability only; external reachability is unknown.",
            }),
            "model": "gemini-3.5-flash-lite",
            "input_tokens": 80,
            "output_tokens": 25,
            "response_time_ms": 200,
        },
    )

    try:
        r1 = ai_analyzer.analyze_finding_with_ai(f_corr, force_refresh=True)
        assert r1["processing_status"] == "CLOUD_CORRECTED"

        # Fresh run 2: all 7 local sections accepted cleanly
        monkeypatch.setattr(
            ai_analyzer,
            "generate_local_analysis",
            lambda _p: {
                "text": json.dumps({
                    "explanation": "Detected via 127.0.0.1, establishing local-machine reachability only; external reachability is unknown.",
                    "impact": "Depends on bind-address and auth.",
                    "reason_for_priority": "Medium priority.",
                    "evidence_sufficient": True,
                    "missing_information": "Listening interface and auth unknown.",
                    "human_review_needed": True,
                    "decision": "REQUEST_HUMAN_REVIEW",
                    "decision_reason": "Verify config.",
                    "remediation": "1. Restrict access.\n2. Verify auth.",
                    "verification_guidance": "Verify bind-address.",
                }),
                "model": "qwen3:1.7b",
                "prompt_tokens": 160,
                "eval_tokens": 95,
                "response_time_ms": 320,
            },
        )
        r2 = ai_analyzer.analyze_finding_with_ai(f_fresh, force_refresh=True)
        assert r2["processing_status"] == "LOCAL_ACCEPTED"

        before_cache = database.get_ai_metrics_summary()
        rate_before = before_cache["local_section_acceptance_rate"]
        fresh_before = before_cache["fresh_local_accepted_sections"]

        # Outage cache hit reuses r2's 7 local sections with no new inference
        r3 = ai_analyzer.analyze_finding_with_ai(f_reused, force_refresh=False)
        assert r3["processing_status"] == "CACHE_HIT"

        after_cache = database.get_ai_metrics_summary()
        assert after_cache["cached_reused_sections"] >= 7
        assert after_cache["fresh_local_accepted_sections"] == fresh_before
        assert after_cache["local_section_acceptance_rate"] == rate_before
    finally:
        database.delete_assessment(aid1)
        database.delete_assessment(aid2)
        database.delete_assessment(aid3)


def test_validator_rejects_unverified_auth_disabled_and_urgency_inflation():
    finding = _mysql_local_finding("SNT-A-VAL-AUTH1", "SNT-VAL-3306")
    raw_bad = {
        "explanation": "MySQL 8.0.35 detected on 127.0.0.1:3306 and authentication is disabled on this port.",
        "impact": "This service is critical because it runs unauthenticated.",
        "reason_for_priority": "Requires immediate attention due to missing authentication.",
        "evidence_sufficient": True,
        "missing_information": "Listening interface unknown.",
        "human_review_needed": True,
        "decision": "REQUEST_HUMAN_REVIEW",
        "decision_reason": "Verify MySQL configuration.",
        "remediation": "1. Bind MySQL to 127.0.0.1.\n2. Enable authentication.",
        "verification_guidance": "Run SHOW VARIABLES LIKE 'bind_address'.",
    }
    report = validate_sections(raw_bad, finding)
    assert report.route_outcome != "valid"
    assert "explanation" in report.rejected_sections
    assert "impact" in report.rejected_sections
    assert "authentication" in report.rejected_sections["explanation"].lower()


def test_incorrect_local_ai_selective_correction_vs_local_only(monkeypatch):
    aid = _make_assessment("SNT-A-LOC-HYB1")
    try:
        finding = _mysql_local_finding(aid, "SNT-LOC-3306", suffix="hybrid-check")
        database.insert_findings([finding])

        bad_local_payload = json.dumps({
            "explanation": "MySQL on 127.0.0.1:3306 has no authentication required and is publicly exposed to the internet.",
            "impact": "Service is critical and attackers on the internet can dump all databases immediately.",
            "reason_for_priority": "Medium priority because MySQL is open on localhost.",
            "evidence_sufficient": True,
            "missing_information": "Bind address and user privileges need verification.",
            "human_review_needed": True,
            "can_resolve_from_existing_evidence": False,
            "remediation_ready": True,
            "decision": "REQUEST_HUMAN_REVIEW",
            "decision_reason": "Review MySQL bind-address and auth rules.",
            "remediation": "1. Ensure bind-address is set to 127.0.0.1.\n2. Enforce strong MySQL authentication.",
            "verification_guidance": "Inspect my.cnf and mysql.user grants.",
            "confidence": 0.8,
        })

        monkeypatch.setattr(
            ai_analyzer,
            "generate_local_analysis",
            lambda _p: {
                "text": bad_local_payload,
                "model": "qwen3:1.7b",
                "prompt_tokens": 120,
                "eval_tokens": 80,
                "response_time_ms": 210,
            },
        )
        monkeypatch.setattr(config, "AI_PROVIDER", "hybrid")
        monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key-present")
        monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: object())

        gemini_calls = []

        def fake_gemini(client_obj, prompt):
            gemini_calls.append(prompt)
            return {
                "text": json.dumps({
                    "explanation": "Nmap detected MySQL 8.0.35 on 127.0.0.1:3306; this proves local reachability only, while external bind scope and authentication status are not established by the passive banner.",
                    "impact": "If MySQL binds beyond loopback or uses weak credentials, local or adjacent processes could access database contents.",
                }),
                "model": "gemini-3.5-flash-lite",
                "input_tokens": 90,
                "output_tokens": 42,
                "response_time_ms": 350,
            }

        monkeypatch.setattr(ai_analyzer, "_generate_with_backoff", fake_gemini)

        hybrid_res = ai_analyzer.analyze_finding_with_ai(finding, force_refresh=True)
        assert len(gemini_calls) == 1
        assert hybrid_res["processing_status"] == "CLOUD_CORRECTED"
        assert hybrid_res["provider_used"] == "hybrid"
        assert "authentication" in hybrid_res["explanation"].lower()
        assert "publicly exposed" not in hybrid_res["explanation"].lower()

        # In local_only mode, zero Gemini calls should be made even if local sections fail validation
        gemini_calls.clear()
        monkeypatch.setattr(config, "AI_PROVIDER", "local_only")
        local_only_res = ai_analyzer.analyze_finding_with_ai(finding, force_refresh=True)
        assert len(gemini_calls) == 0
        assert local_only_res["provider_used"] in ("deterministic", "hybrid", "local", "ollama")
        assert "publicly exposed" not in local_only_res["explanation"].lower()
    finally:
        database.delete_assessment(aid)


def test_deterministic_specific_guidance_and_unverified_missing_info(monkeypatch):
    from engine.deterministic_analyzer import build_deterministic_analysis

    missing_hdr = prioritize_finding({
        "id": "SNT-HDR-DET1",
        "title": "HTTP Missing Security Headers",
        "category": "Security Misconfiguration",
        "original_severity": "Low",
        "host": "127.0.0.1",
        "evidence": "Matched endpoint: http://127.0.0.1:3000/\nObserved matchers: content-security-policy, permissions-policy",
        "evidence_status": "Supported",
    })
    hdr_analysis = build_deterministic_analysis(missing_hdr)
    assert "content-security-policy" in hdr_analysis["explanation"].lower()
    assert "permissions-policy" in hdr_analysis["remediation"].lower()

    tech = prioritize_finding({
        "id": "SNT-TECH-DET1",
        "title": "Technology Detection (tech-detect:wappalyzer)",
        "category": "Technology Fingerprint",
        "check_id": "tech-detect",
        "original_severity": "Informational",
        "host": "127.0.0.1",
        "evidence": "Detected technologies: Express, Angular via tech-detect",
        "evidence_status": "Supported",
    })
    tech_analysis = build_deterministic_analysis(tech)
    assert "fingerprint" in tech_analysis["explanation"].lower() or "version" in tech_analysis["remediation"].lower()

    ssh = prioritize_finding({
        "id": "SNT-SSH-DET1",
        "title": "Exposed Port 22 (ssh)",
        "category": "Open Port / Service",
        "original_severity": "Informational",
        "host": "127.0.0.1",
        "port": "22",
        "service": "ssh",
        "evidence": "22/tcp open ssh OpenSSH 9.6",
        "evidence_status": "Supported",
    })
    ssh_analysis = build_deterministic_analysis(ssh)
    assert "sshd" in ssh_analysis["remediation"].lower() or "passwordauthentication" in ssh_analysis["remediation"].lower()

    # analyze_finding_with_ai / _save_final_analysis must populate missing_information when an unverified Potential Vulnerability omits it
    aid = _make_assessment("SNT-A-SAVE-MISSING1")
    try:
        cve_finding = prioritize_finding({
            "id": "SNT-CVE-UNVER1",
            "assessment_id": aid,
            "title": "Possible Apache httpd CVE-2023-25690",
            "category": "Web Vulnerability",
            "source_scanner": "Nuclei",
            "check_id": "apache-banner",
            "cve_id": "CVE-2023-25690",
            "original_severity": "High",
            "host": "127.0.0.1",
            "port": "8080",
            "protocol": "tcp",
            "service": "http",
            "evidence": "Server banner: Apache/2.4.55 detected on http://127.0.0.1:8080 (unique-missing-info-test)",
            "raw_output": "{}",
            "remediation": "Verify patch status.",
            "confidence": 0.7,
            "evidence_status": "Supported",
            "review_status": "Open",
            "created_at": datetime.now(timezone.utc).isoformat(),
        })
        database.insert_findings([cve_finding])
        monkeypatch.setattr(config, "AI_PROVIDER", "local_only")
        monkeypatch.setattr(
            ai_analyzer,
            "generate_local_analysis",
            lambda _p: {
                "text": json.dumps({
                    "explanation": "Banner matches Apache/2.4.55 on port 8080; exploitation of CVE-2023-25690 was not demonstrated.",
                    "impact": "Potential proxy-related issue if vulnerable rewrite rules exist.",
                    "reason_for_priority": "Ranked by server version banner pending exploit proof.",
                    "evidence_sufficient": True,
                    "missing_information": "",
                    "human_review_needed": True,
                    "can_resolve_from_existing_evidence": False,
                    "remediation_ready": True,
                    "decision": "REQUEST_HUMAN_REVIEW",
                    "decision_reason": "Verify patch level and configuration.",
                    "remediation": "1. Check httpd -v and distro package changelog.\n2. Patch Apache if unpatched.",
                    "verification_guidance": "Verify installed Apache package version.",
                    "confidence": 0.7,
                }),
                "model": "qwen3:1.7b",
                "prompt_tokens": 140,
                "eval_tokens": 90,
                "response_time_ms": 220,
            },
        )
        saved = ai_analyzer.analyze_finding_with_ai(cve_finding, force_refresh=True)
        assert saved["missing_information"].strip() != ""
        assert "not proven" in saved["missing_information"].lower() or "verification" in saved["missing_information"].lower()
    finally:
        database.delete_assessment(aid)


def test_prometheus_manual_evidence_localhost_binding_and_robots_rejection():
    ps_manual = (
        "Manually verified / user-provided evidence:\n"
        "LocalAddress: 127.0.0.1\nLocalPort: 3000\nState: Listen\n\n"
        "Relevant stored observations on same target/port (adjacent context ONLY — NOT proof of this vulnerability):\n"
        "- [Nuclei] Robots.txt Detect (port 3000, severity Informational) [Informational surface observation only — NOT proof of vulnerability]: /robots.txt"
    )
    prom = prioritize_finding({
        "id": "SNT-PROM-VAL1",
        "title": "Prometheus Metrics Exposure",
        "source_scanner": "Nuclei",
        "check_id": "prometheus-metrics",
        "original_severity": "Medium",
        "host": "127.0.0.1",
        "port": "3000",
        "protocol": "tcp",
        "service": "http",
        "evidence": "Matched endpoint: http://127.0.0.1:3000/metrics",
        "evidence_status": "Supported",
    }, extra_context=ps_manual)

    # 1. Accurate localhost-only listener description (without claiming external reachability or resolution) is ACCEPTED
    valid_payload = {
        "explanation": (
            "Confirmed scanner observation: Nuclei matched http://127.0.0.1:3000/metrics. "
            "Manual verification shows LocalAddress: 127.0.0.1 and State: Listen, which is evidence of localhost-only binding "
            "for that observed listener at that time. Related robots.txt observation is informational only and does not prove /metrics is vulnerable."
        ),
        "impact": (
            "Unknown or unverified conditions include authentication controls and whether a reverse proxy forwards external traffic; "
            "without external reachability proof, exposure is bounded to local telemetry unless proxied."
        ),
        "reason_for_priority": "Medium priority (Potential Vulnerability): loopback binding observed, human verification required for auth and proxy exposure.",
        "evidence_sufficient": True,
        "missing_information": "Reverse-proxy configuration, authentication enforcement on /metrics, and whether sensitive telemetry is returned remain unverified.",
        "human_review_needed": True,
        "can_resolve_from_existing_evidence": False,
        "remediation_ready": True,
        "decision": "REQUEST_HUMAN_REVIEW",
        "decision_reason": "Localhost-only listener confirmed at inspection time; verify reverse-proxy forwarding and require authentication on /metrics.",
        "remediation": (
            "1. Confirm whether /metrics is required in this environment.\n"
            "2. Restrict /metrics access at the application or reverse-proxy layer with authentication.\n"
            "3. Verify firewall and reverse-proxy rules do not forward external requests to 127.0.0.1:3000/metrics.\n"
            "4. Inspect the /metrics output to confirm no credentials or sensitive business telemetry are exposed."
        ),
        "verification_guidance": "Verify reverse-proxy upstream routes and HTTP 401/403 enforcement on /metrics from external test clients.",
    }
    ok_report = validate_sections(valid_payload, prom, extra_context=ps_manual)
    assert ok_report.route_outcome == "valid", f"Unexpected rejection: {ok_report.rejected_sections}"

    # 2. Unsupported external accessibility claim MUST be rejected
    ext_claim = dict(valid_payload, explanation="Prometheus metrics on 127.0.0.1:3000 is externally accessible and exposed to the internet.")
    ext_report = validate_sections(ext_claim, prom, extra_context=ps_manual)
    assert "explanation" in ext_report.rejected_sections

    # 3. Marking finding resolved merely due to localhost binding MUST be rejected
    resolved_claim = dict(valid_payload, explanation="The vulnerability is resolved because the service is bound to 127.0.0.1 on localhost.")
    res_report = validate_sections(resolved_claim, prom, extra_context=ps_manual)
    assert "explanation" in res_report.rejected_sections

    # 4. Treating robots.txt as proof of Prometheus vulnerability MUST be rejected
    robots_claim = dict(valid_payload, impact="The presence of robots.txt confirms Prometheus metrics is vulnerable and exposed.")
    rob_report = validate_sections(robots_claim, prom, extra_context=ps_manual)
    assert "impact" in rob_report.rejected_sections


def test_prometheus_reassessment_decision_history_priority_and_hybrid_fallback(monkeypatch):
    aid = _make_assessment("SNT-A-PROM-REAS1")
    now = datetime.now(timezone.utc).isoformat()
    f_prom = {
        "id": "SNT-PROM-F1",
        "assessment_id": aid,
        "title": "Prometheus Metrics Exposure",
        "description": "Prometheus telemetry endpoint detected.",
        "source_scanner": "Nuclei",
        "check_id": "prometheus-metrics",
        "cve_id": "",
        "original_severity": "Medium",
        "sentra_priority": "High",
        "priority_score": 70,
        "priority_reason": "Initial priority prior to listener verification.",
        "host": "127.0.0.1",
        "port": "3000",
        "protocol": "tcp",
        "service": "http",
        "evidence": "Matched endpoint: http://127.0.0.1:3000/metrics (prometheus-unique-test)",
        "raw_output": "{}",
        "remediation": "Restrict /metrics endpoint.",
        "confidence": 0.9,
        "evidence_status": "Supported",
        "review_status": "Open",
        "created_at": now,
    }
    f_robots = {
        "id": "SNT-ROB-F2",
        "assessment_id": aid,
        "title": "Robots.txt Endpoint Detect",
        "description": "robots.txt file observed.",
        "source_scanner": "Nuclei",
        "check_id": "robots-txt",
        "cve_id": "",
        "original_severity": "Informational",
        "sentra_priority": "Informational",
        "priority_score": 10,
        "priority_reason": "Informational surface observation.",
        "host": "127.0.0.1",
        "port": "3000",
        "protocol": "tcp",
        "service": "http",
        "evidence": "Matched endpoint: http://127.0.0.1:3000/robots.txt",
        "raw_output": "{}",
        "remediation": "Informational only.",
        "confidence": 0.9,
        "evidence_status": "Supported",
        "review_status": "Open",
        "created_at": now,
    }
    database.insert_findings([f_prom, f_robots])

    ps_output = "LocalAddress: 127.0.0.1\nLocalPort: 3000\nState: Listen"
    prompts_local = []
    prompts_cloud = []

    monkeypatch.setattr(config, "AI_PROVIDER", "hybrid")
    monkeypatch.setattr(config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: object())

    # Local Ollama gets full manual PowerShell evidence BEFORE robots.txt, and suppose it falsely marks resolved in explanation
    def fake_local(prompt):
        prompts_local.append(prompt)
        return {
            "text": json.dumps({
                "explanation": "This vulnerability is resolved because the listener is on localhost.",
                "impact": "Potential telemetry leakage if exposed behind a reverse proxy or accessed locally; auth controls remain unverified.",
                "reason_for_priority": "Medium priority (Potential Vulnerability) pending reverse-proxy and auth verification.",
                "evidence_sufficient": True,
                "missing_information": "Reverse-proxy exposure and authentication enforcement on /metrics remain unknown.",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "REQUEST_HUMAN_REVIEW",
                "decision_reason": "Listener verified on 127.0.0.1:3000; verify reverse proxy and authentication.",
                "remediation": (
                    "1. Verify reverse-proxy configuration does not forward /metrics externally.\n"
                    "2. Require authentication for Prometheus telemetry.\n"
                    "3. Restrict access by network policy.\n"
                    "4. Confirm sensitive data is excluded from metrics."
                ),
                "verification_guidance": "Inspect proxy routes and curl /metrics without credentials.",
                "confidence": 0.85,
            }),
            "model": "qwen3:1.7b",
            "prompt_tokens": 180,
            "eval_tokens": 110,
            "response_time_ms": 240,
        }

    def fake_cloud(client_obj, prompt):
        prompts_cloud.append(prompt)
        return {
            "text": json.dumps({
                "explanation": (
                    "Confirmed scanner observation: Nuclei detected /metrics on 127.0.0.1:3000. "
                    "Manually verified PowerShell listener output shows LocalAddress: 127.0.0.1, LocalPort: 3000, State: Listen, "
                    "which is evidence of localhost-only binding for that observed listener at that time. "
                    "Related robots.txt finding is informational only and does not prove /metrics is vulnerable; external exposure and authentication remain unverified."
                ),
            }),
            "model": "gemini-3.5-flash-lite",
            "input_tokens": 110,
            "output_tokens": 55,
            "response_time_ms": 300,
        }

    monkeypatch.setattr(ai_analyzer, "generate_local_analysis", fake_local)
    monkeypatch.setattr(ai_analyzer, "_generate_with_backoff", fake_cloud)

    try:
        res = client.post(
            "/api/findings/SNT-PROM-F1/reassess",
            json={"additional_context": ps_output, "use_existing_evidence": True},
        )
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["reassessment_count"] == 1
        assert body["analysis"]["processing_status"] == "CLOUD_CORRECTED"
        assert "localhost-only binding" in body["analysis"]["explanation"].lower()

        # Verify manual evidence appeared BEFORE robots.txt in local prompt and robots.txt is tagged as non-proof
        assert prompts_local[0].index("LocalAddress: 127.0.0.1") < prompts_local[0].index("Robots.txt Endpoint Detect")
        assert "NOT proof of vulnerability" in prompts_local[0]

        # Verify Decision History preserves full manual PowerShell details, decision, reasoning, and recommendation
        hist = body["decision_history"]
        assert len(hist) == 1
        entry = hist[0]
        assert "[Manual Verification]" in entry["evidence_reviewed"]
        assert "LocalAddress: 127.0.0.1" in entry["evidence_reviewed"]
        assert "LocalPort: 3000" in entry["evidence_reviewed"]
        assert "State: Listen" in entry["evidence_reviewed"]
        assert entry["decision"] == "REQUEST_HUMAN_REVIEW"
        assert "Potential Vulnerability" in entry["decision_reason"]
        assert "Medium" in entry["decision_reason"]
        assert "authentication" in entry["additional_info_required"].lower() or "reverse-proxy" in entry["additional_info_required"].lower()
        assert "authentication" in entry["final_recommendation"].lower()

        # Verify finding priority was reassessed dynamically in DB (from inflated High -> Medium based on actual evidence)
        updated_finding = client.get("/api/findings/SNT-PROM-F1").json()
        assert updated_finding["sentra_priority"] == "Medium"

        # 2. Verify OllamaUnavailableError in hybrid mode cleanly falls back to Gemini during reassessment
        monkeypatch.setattr(
            ai_analyzer,
            "generate_local_analysis",
            lambda _p: (_ for _ in ()).throw(OllamaUnavailableError("down")),
        )
        monkeypatch.setattr(
            ai_analyzer,
            "_generate_with_backoff",
            lambda c, p: {
                "text": json.dumps({
                    "explanation": (
                        "Nuclei detected /metrics on 127.0.0.1:3000 and manual output shows LocalAddress: 127.0.0.1, LocalPort: 3000, State: Listen, "
                        "demonstrating localhost-only binding for that observed listener at that time; external exposure is unproven."
                    ),
                    "impact": "Local telemetry exposure unless reverse proxy forwards external traffic.",
                    "reason_for_priority": "Medium priority (Potential Vulnerability) awaiting proxy and auth verification.",
                    "evidence_sufficient": True,
                    "missing_information": "Reverse proxy forwarding and /metrics authentication remain unknown.",
                    "human_review_needed": True,
                    "can_resolve_from_existing_evidence": False,
                    "remediation_ready": True,
                    "decision": "REQUEST_HUMAN_REVIEW",
                    "decision_reason": "Verify proxy forwarding and /metrics authentication (Cloud fallback).",
                    "remediation": "1. Restrict /metrics behind authentication.\n2. Confirm proxy rules do not expose /metrics.",
                    "verification_guidance": "Test external HTTP access and check proxy configuration.",
                    "confidence": 0.85,
                }),
                "model": "gemini-3.5-flash",
                "input_tokens": 130,
                "output_tokens": 70,
                "response_time_ms": 340,
            },
        )
        res2 = client.post(
            "/api/findings/SNT-PROM-F1/reassess",
            json={"additional_context": "Re-checking with updated proxy note", "use_existing_evidence": False},
        )
        assert res2.status_code == 200, res2.text
        assert res2.json()["analysis"]["processing_status"] == "CLOUD_GENERATED"
        assert res2.json()["reassessment_count"] == 2
    finally:
        database.delete_assessment(aid)
