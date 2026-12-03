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
    res = client.get("/api/assessments?status=completed&limit=2")
    assert res.status_code == 200
    items = res.json()
    assert len(items) <= 2
    assert all(a["status"] == "completed" for a in items)

    if items:
        aid = items[0]["id"]
        f_res = client.get(f"/api/findings?assessment_id={aid}")
        assert f_res.status_code == 200
        assert all(f["assessment_id"] == aid for f in f_res.json())

        pdf_res = client.get(f"/api/assessments/{aid}/report")
        assert pdf_res.status_code == 200
        assert pdf_res.headers["content-type"] == "application/pdf"
        assert pdf_res.content.startswith(b"%PDF")

def test_review_status_update_and_validation():
    findings_res = client.get("/api/findings?limit=1")
    assert findings_res.status_code == 200
    items = findings_res.json()
    if not items:
        return
    fid = items[0]["id"]
    orig_status = items[0].get("review_status", "Open")

    bad_res = client.patch(f"/api/findings/{fid}/review", json={"review_status": "InvalidStatus"})
    assert bad_res.status_code == 400

    ok_res = client.patch(f"/api/findings/{fid}/review", json={"review_status": "In Progress"})
    assert ok_res.status_code == 200
    assert ok_res.json()["review_status"] == "In Progress"

    # Restore original review status
    restore_res = client.patch(f"/api/findings/{fid}/review", json={"review_status": orig_status})
    assert restore_res.status_code == 200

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
            "id": "SNT-NMAP-TEST-8000",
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
            "evidence": "8000/tcp open http",
            "raw_output": "8000/tcp open http",
            "remediation": "Verify binding",
            "confidence": 1.0,
            "evidence_status": "Supported",
            "review_status": "Open",
            "created_at": now,
        }
        monkeypatch.setattr(job_runner, "run_nmap_scan", lambda _aid, _host: [mock_finding])
        monkeypatch.setattr(job_runner.config, "GEMINI_API_KEY", "")

        asyncio.run(job_runner.execute_scan_job(aid))

        a = client.get(f"/api/assessments/{aid}").json()
        assert a["status"] == "completed"
        assert a["findings_count"] == 1
        assert a["ai_analyzed_count"] == 0

        f = client.get(f"/api/assessments/{aid}/findings").json()
        assert len(f) == 1
        assert f[0]["id"] == "SNT-NMAP-TEST-8000"
        assert f[0]["ai_analysis"] is None
    finally:
        database.delete_assessment(aid)
