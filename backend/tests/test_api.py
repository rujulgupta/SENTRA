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

    # Fetch assessment details
    get_res = client.get(f"/api/assessments/{assessment_id}")
    assert get_res.status_code == 200
    assert get_res.json()["id"] == assessment_id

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
