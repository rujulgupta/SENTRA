import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_health_endpoint():
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "healthy"
    assert "scanners" in data
    scanner_names = [s["name"] for s in data["scanners"]]
    assert "Nmap" in scanner_names
    assert "Nuclei" in scanner_names

def test_dashboard_stats_endpoint():
    res = client.get("/api/stats/overview")
    assert res.status_code == 200
    data = res.json()
    assert "total_assessments" in data
    assert "total_findings" in data
    assert "severity_distribution" in data

def test_unauthorized_assessment_rejected():
    res = client.post("/api/assessments", json={
        "target": "example.com",
        "authorized": False,
        "scan_profile": "network"
    })
    assert res.status_code == 400
    assert "Authorization confirmation is required" in res.json()["detail"]

def test_dangerous_target_rejected():
    res = client.post("/api/assessments", json={
        "target": "169.254.169.254",
        "authorized": True,
        "scan_profile": "network"
    })
    assert res.status_code == 400
    assert "prohibited network" in res.json()["detail"]

def test_create_and_get_assessment():
    res = client.post("/api/assessments", json={
        "target": "example.com",
        "name": "API Test Assessment",
        "authorized": True,
        "scan_profile": "network"
    })
    assert res.status_code == 200
    data = res.json()
    assert data["target"] == "example.com"
    assert data["status"] in ("queued", "validating", "scanning_network", "completed")
    assessment_id = data["id"]

    # Fetch assessment details and verify activity_logs
    get_res = client.get(f"/api/assessments/{assessment_id}")
    assert get_res.status_code == 200
    body = get_res.json()
    assert body["id"] == assessment_id
    assert isinstance(body["activity_logs"], list)
    assert len(body["activity_logs"]) >= 1

    # Cancel active assessment cleanly (if still active)
    if body["status"] not in ("completed", "failed", "partial", "cancelled"):
        cancel_res = client.post(f"/api/assessments/{assessment_id}/cancel")
        assert cancel_res.status_code == 200
        assert cancel_res.json()["status"] == "cancelled"

    # Clean up test assessment so sentra.db stays clean
    del_res = client.delete(f"/api/assessments/{assessment_id}")
    assert del_res.status_code == 200

def test_assessments_and_findings_filters():
    import database
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    aid = "SNT-A-FILT01"
    database.create_assessment({
        "id": aid,
        "name": "Filter Test",
        "target": "http://127.0.0.1:8000",
        "normalized_host": "127.0.0.1",
        "normalized_url": "http://127.0.0.1:8000",
        "target_type": "url",
        "scan_profile": "network",
        "status": "completed",
        "stage_message": "Done",
        "progress": 100,
        "created_at": now,
        "started_at": now,
    })
    database.insert_findings([{
        "id": "SNT-FILT-F1",
        "assessment_id": aid,
        "title": "Open Service Detected on Port 8000",
        "source_scanner": "Nmap",
        "check_id": "nmap:service/http",
        "cve_id": "",
        "original_severity": "Low",
        "sentra_priority": "Low",
        "priority_score": 25,
        "priority_reason": "Local port",
        "host": "127.0.0.1",
        "port": "8000",
        "evidence": "8000/tcp open http",
        "created_at": now,
    }])

    try:
        res = client.get("/api/assessments?status=completed&limit=2")
        assert res.status_code == 200
        items = res.json()
        assert len(items) <= 2
        assert all(a["status"] == "completed" for a in items)

        f_res = client.get(f"/api/findings?assessment_id={aid}")
        assert f_res.status_code == 200
        assert all(f["assessment_id"] == aid for f in f_res.json())

        pdf_res = client.get(f"/api/assessments/{aid}/report")
        assert pdf_res.status_code == 200
        assert pdf_res.headers["content-type"] == "application/pdf"
        assert pdf_res.content.startswith(b"%PDF")
    finally:
        database.delete_assessment(aid)

def test_review_status_update_and_validation():
    import database
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    aid = "SNT-A-REV01"
    database.create_assessment({
        "id": aid,
        "name": "Review Test",
        "target": "http://127.0.0.1:8000",
        "normalized_host": "127.0.0.1",
        "normalized_url": "http://127.0.0.1:8000",
        "target_type": "url",
        "scan_profile": "network",
        "status": "completed",
        "stage_message": "Done",
        "progress": 100,
        "created_at": now,
        "started_at": now,
    })
    database.insert_findings([{
        "id": "SNT-REV-F1",
        "assessment_id": aid,
        "title": "Potentially Sensitive Service Exposed (MySQL on Port 3306)",
        "source_scanner": "Nmap",
        "check_id": "nmap:service/mysql",
        "cve_id": "",
        "original_severity": "Medium",
        "sentra_priority": "Medium",
        "priority_score": 55,
        "priority_reason": "Local MySQL",
        "host": "127.0.0.1",
        "port": "3306",
        "evidence": "3306/tcp open mysql MySQL 8.0",
        "created_at": now,
    }])

    try:
        bad_res = client.patch("/api/findings/SNT-REV-F1/review", json={"review_status": "InvalidStatus"})
        assert bad_res.status_code == 400

        ok_res = client.patch("/api/findings/SNT-REV-F1/review", json={"review_status": "In Progress"})
        assert ok_res.status_code == 200
        assert ok_res.json()["review_status"] == "In Progress"
    finally:
        database.delete_assessment(aid)

def test_scan_preserves_findings_when_ai_unavailable(monkeypatch):
    import asyncio
    from datetime import datetime, timezone
    import database
    from engine import job_runner

    aid = "SNT-A-TESTAI01"
    now = datetime.now(timezone.utc).isoformat()
    database.create_assessment({
        "id": aid,
        "name": "AI Offline Preservation Test",
        "target": "http://127.0.0.1:8000",
        "normalized_host": "127.0.0.1",
        "normalized_url": "http://127.0.0.1:8000",
        "target_type": "url",
        "scan_profile": "network",
        "status": "queued",
        "stage_message": "Queued",
        "progress": 5,
        "created_at": now,
        "started_at": now,
    })
    try:
        mock_finding = {
            "id": "SNT-NMAP-TEST-3306",
            "assessment_id": aid,
            "title": "Potentially Sensitive Service Exposed (MySQL on Port 3306)",
            "description": "Local MySQL server",
            "source_scanner": "Nmap",
            "check_id": "nmap:service/mysql",
            "cve_id": "",
            "original_severity": "Medium",
            "sentra_priority": "Medium",
            "host": "127.0.0.1",
            "port": "3306",
            "protocol": "tcp",
            "service": "mysql",
            "evidence": "3306/tcp open mysql MySQL 8.0",
            "raw_output": "3306/tcp open mysql",
            "remediation": "Verify binding",
            "confidence": 1.0,
            "evidence_status": "Supported",
            "review_status": "Open",
            "created_at": now,
        }
        monkeypatch.setattr(job_runner, "run_nmap_scan", lambda _aid, _host: [mock_finding])
        monkeypatch.setattr(job_runner.config, "AI_PROVIDER", "cloud_only")
        monkeypatch.setattr(job_runner.config, "GEMINI_API_KEY", "")

        asyncio.run(job_runner.execute_scan_job(aid))

        a = client.get(f"/api/assessments/{aid}").json()
        assert a["status"] == "completed"
        assert a["findings_count"] == 1
        assert a["ai_analyzed_count"] == 0

        f = client.get(f"/api/assessments/{aid}/findings").json()
        assert len(f) == 1
        assert f[0]["id"] == "SNT-NMAP-TEST-3306"
        assert f[0]["ai_analysis"] is None
    finally:
        database.delete_assessment(aid)

def test_partial_assessment_and_retry_pending_ai(monkeypatch):
    import asyncio
    from datetime import datetime, timezone
    import database
    from engine import job_runner, ai_analyzer
    from scanners.nuclei_scanner import NucleiExecutionError

    aid = "SNT-A-PARTIAL1"
    now = datetime.now(timezone.utc).isoformat()
    database.create_assessment({
        "id": aid,
        "name": "Partial & Retry Pending Test",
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
    try:
        mock_finding = {
            "id": "SNT-NMAP-PART-8000",
            "assessment_id": aid,
            "title": "Open Service Detected on Port 8000 (http)",
            "description": "Local HTTP server",
            "source_scanner": "Nmap",
            "check_id": "nmap:service/http",
            "cve_id": "",
            "original_severity": "Low",
            "sentra_priority": "Low",
            "host": "127.0.0.1",
            "port": "8000",
            "protocol": "tcp",
            "service": "http",
            "evidence": "8000/tcp open http-unique-partial-test",
            "raw_output": "8000/tcp open http",
            "remediation": "Verify binding",
            "confidence": 1.0,
            "evidence_status": "Supported",
            "review_status": "Open",
            "created_at": now,
        }
        monkeypatch.setattr(job_runner, "run_nmap_scan", lambda _aid, _host: [mock_finding])
        def fail_nuclei(_aid, _url):
            raise NucleiExecutionError("Simulated web timeout")
        monkeypatch.setattr(job_runner, "run_nuclei_scan", fail_nuclei)
        monkeypatch.setattr(job_runner.config, "GEMINI_API_KEY", "test-key")

        def raise_rate_limit(findings, force_refresh=False):
            raise ai_analyzer.AIProviderUnavailableError("rate_limited", "Gemini API rate limit reached", retry_after_seconds=30)

        monkeypatch.setattr(job_runner, "analyze_findings_batch_with_ai", raise_rate_limit)

        asyncio.run(job_runner.execute_scan_job(aid))

        a = client.get(f"/api/assessments/{aid}").json()
        assert a["status"] == "partial"
        assert a["findings_count"] == 1
        assert a["ai_analyzed_count"] == 0

        # Retry pending while still rate-limited -> returns HTTP 429 without fabricating AI
        import app as sentra_app
        monkeypatch.setattr(sentra_app, "analyze_findings_batch_with_ai", raise_rate_limit)
        r429 = client.post(f"/api/assessments/{aid}/analyze-pending")
        assert r429.status_code == 429
        assert r429.headers.get("Retry-After") == "30"

        # Now retry pending when Gemini recovers -> completes without re-running scanners
        def succeed_batch(findings, force_refresh=False):
            out = {}
            for item in findings:
                rec = {
                    "id": "AI-RETRY1",
                    "finding_id": item["id"],
                    "explanation": "Verified local HTTP service.",
                    "impact": "Local only unless exposed externally.",
                    "reason_for_priority": "Low local priority.",
                    "remediation": "Bind to 127.0.0.1.",
                    "verification_guidance": "Confirm local binding.",
                    "confidence": 0.9,
                    "next_action": "HUMAN_VERIFICATION_REQUIRED",
                    "model_used": "gemini-3.5-flash-lite",
                    "evidence_hash": "hash-partial-test",
                    "created_at": now,
                }
                database.insert_ai_analysis(rec)
                out[item["id"]] = rec
            return out

        monkeypatch.setattr(sentra_app, "analyze_findings_batch_with_ai", succeed_batch)
        r200 = client.post(f"/api/assessments/{aid}/analyze-pending")
        assert r200.status_code == 200
        assert r200.json()["analyzed_count"] == 1
        assert r200.json()["pending_count"] == 0

        a_after = client.get(f"/api/assessments/{aid}").json()
        assert a_after["ai_analyzed_count"] == 1
    finally:
        database.delete_assessment(aid)

def test_controlled_reassessment_limits_history_and_provider_failure(monkeypatch):
    import json
    from datetime import datetime, timezone
    import database
    import app as sentra_app
    from engine import ai_analyzer

    aid = "SNT-A-REASSESS1"
    now = datetime.now(timezone.utc).isoformat()
    database.create_assessment({
        "id": aid,
        "name": "Controlled Reassessment Test",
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

    f1 = {
        "id": "SNT-REAS-F1",
        "assessment_id": aid,
        "title": "Potentially Sensitive Service Exposed (MySQL on Port 3306)",
        "description": "Local MySQL listening",
        "source_scanner": "Nmap",
        "check_id": "nmap:service/mysql",
        "cve_id": "",
        "original_severity": "Medium",
        "sentra_priority": "Medium",
        "priority_score": 55,
        "priority_reason": "Observed on localhost",
        "host": "127.0.0.1",
        "port": "3306",
        "protocol": "tcp",
        "service": "mysql",
        "evidence": "Nmap observed open port 3306/tcp. Service: mysql unique-reassess-test",
        "raw_output": "3306/tcp open mysql",
        "remediation": "Check bind-address",
        "confidence": 1.0,
        "evidence_status": "Supported",
        "review_status": "Open",
        "created_at": now,
    }
    f2 = dict(
        f1,
        id="SNT-REAS-F2",
        title="MySQL Service Banner Observed on Port 3306",
        port="3306",
        service="mysql",
        original_severity="Medium",
        sentra_priority="Medium",
        evidence="Nuclei observed MySQL banner on 127.0.0.1:3306",
    )
    database.insert_findings([f1, f2])

    monkeypatch.setattr(ai_analyzer.config, "AI_PROVIDER", "cloud_only")
    monkeypatch.setattr(ai_analyzer.config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: object())

    prompts_seen = []

    def fake_gen(client_obj, prompt):
        prompts_seen.append(prompt)
        step = len(prompts_seen)
        return {
            "text": json.dumps({
                "explanation": f"Updated analysis step {step} via localhost; external accessibility is unknown.",
                "impact": "Local-only unless bound to 0.0.0.0.",
                "reason_for_priority": "Medium priority pending bind-address check.",
                "evidence_sufficient": True,
                "missing_information": "",
                "human_review_needed": True,
                "can_resolve_from_existing_evidence": False,
                "remediation_ready": True,
                "decision": "RECOMMEND_REMEDIATION",
                "decision_reason": f"Reviewed context in iteration {step}.",
                "remediation": "Set bind-address = 127.0.0.1.",
                "verification_guidance": "Confirm netstat/ss shows 127.0.0.1:3306.",
                "confidence": 0.9,
            }),
            "model": "gemini-3.5-flash-lite",
            "input_tokens": 120,
            "output_tokens": 65,
            "response_time_ms": 250,
        }

    monkeypatch.setattr(ai_analyzer, "_generate_with_backoff", fake_gen)

    try:
        # 1. Perform up to MAX_REASSESSMENT_ITERATIONS (3) reassessments
        for i in range(1, ai_analyzer.MAX_REASSESSMENT_ITERATIONS + 1):
            r = client.post(
                "/api/findings/SNT-REAS-F1/reassess",
                json={"additional_context": f"Confirmed config detail #{i}", "use_existing_evidence": True},
            )
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["reassessment_count"] == i
            assert body["analysis"]["decision"] == "RECOMMEND_REMEDIATION"
            assert len(body["decision_history"]) == i

        # Ensure relevant related stored evidence on port 3306 was included in the prompt
        assert "MySQL Service Banner Observed on Port 3306" in prompts_seen[0]

        # 2. 4th reassessment must be rejected (maximum iteration limit enforced)
        r_limit = client.post(
            "/api/findings/SNT-REAS-F1/reassess",
            json={"additional_context": "One too many", "use_existing_evidence": False},
        )
        assert r_limit.status_code == 400
        assert "Maximum reassessment limit" in r_limit.json()["detail"]

        # 3. Verify decision history persisted and exposed via GET endpoints
        detail = client.get("/api/findings/SNT-REAS-F1").json()
        assert detail["reassessment_count"] == 3
        assert len(detail["decision_history"]) == 3
        decisions_res = client.get("/api/findings/SNT-REAS-F1/decisions").json()
        assert len(decisions_res["decisions"]) == 3
        assert decisions_res["decisions"][0]["decision"] == "RECOMMEND_REMEDIATION"

        # 4. Verify AI provider failure on reassessment returns 429 cleanly without fabricating history
        def fail_429(client_obj, prompt):
            raise ai_analyzer.AIProviderUnavailableError("rate_limited", "Gemini API rate limit reached", retry_after_seconds=25)

        monkeypatch.setattr(ai_analyzer, "_generate_with_backoff", fail_429)
        r_err = client.post(
            "/api/findings/SNT-REAS-F2/reassess",
            json={"additional_context": "User note for F2", "use_existing_evidence": False},
        )
        assert r_err.status_code == 429
        assert r_err.headers.get("Retry-After") == "25"
        assert client.get("/api/findings/SNT-REAS-F2/decisions").json()["decisions"] == []
    finally:
        database.delete_assessment(aid)
