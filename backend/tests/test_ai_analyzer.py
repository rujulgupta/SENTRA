import json
import sys
from pathlib import Path
from types import SimpleNamespace
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine import ai_analyzer


def test_clean_and_parse_json_with_fences():
    raw = '```json\n{"explanation": "Port 22 is open", "confidence": 0.9}\n```'
    parsed = ai_analyzer._clean_and_parse_json(raw)
    assert parsed["explanation"] == "Port 22 is open"
    assert parsed["confidence"] == 0.9


def test_coerce_confidence_handles_labels_and_numbers():
    assert ai_analyzer._coerce_confidence(0.85) == 0.85
    assert ai_analyzer._coerce_confidence("High") == 0.9
    assert ai_analyzer._coerce_confidence("medium") == 0.7
    assert ai_analyzer._coerce_confidence("0.65") == 0.65
    assert ai_analyzer._coerce_confidence(2.0) == 1.0


def test_coerce_text_handles_lists():
    assert ai_analyzer._coerce_text(["Step 1", "Step 2"]) == "Step 1\nStep 2"
    assert ai_analyzer._coerce_text("  Single step  ") == "Single step"


def test_analyze_finding_raises_when_unconfigured(monkeypatch):
    monkeypatch.setattr(ai_analyzer.config, "AI_PROVIDER", "cloud_only")
    monkeypatch.setattr(ai_analyzer.config, "GEMINI_API_KEY", "")
    monkeypatch.setattr(ai_analyzer, "_client", None)
    finding = {
        "id": "TEST-1",
        "title": "Potentially Sensitive Service Exposed (MySQL on Port 3306)",
        "source_scanner": "Nmap",
        "host": "example.com",
        "port": "3306",
        "evidence": "3306/tcp open mysql MySQL 8.0",
        "original_severity": "Medium",
        "sentra_priority": "High",
        "priority_reason": "Database exposure",
    }
    with pytest.raises(ai_analyzer.AIProviderUnavailableError, match="not configured"):
        ai_analyzer.analyze_finding_with_ai(finding)


def test_parse_retry_delay_and_error_classification():
    daily_err = Exception(
        "429 RESOURCE_EXHAUSTED. Quota exceeded for metric: generate_content_free_tier_requests, "
        "limit: 20. Please retry in 18h44m23.12s."
    )
    kind, delay = ai_analyzer._classify_gemini_error(daily_err)
    assert kind == "daily_quota_exhausted"
    assert delay is not None and delay > 18 * 3600

    rpm_err = Exception("429 RESOURCE_EXHAUSTED. Rate limit exceeded. Please retry in 4.5s.")
    kind2, delay2 = ai_analyzer._classify_gemini_error(rpm_err)
    assert kind2 == "rate_limited"
    assert delay2 == pytest.approx(4.5)


def test_rate_limit_backoff_and_daily_quota_failover(monkeypatch):
    sleeps = []
    calls = []
    monkeypatch.setattr(ai_analyzer.time, "sleep", lambda s: sleeps.append(s))
    monkeypatch.setattr(ai_analyzer, "_exhausted_models_until", {})
    monkeypatch.setattr(ai_analyzer.config, "GEMINI_MODEL", "gemini-3.5-flash")

    class FakeModels:
        def generate_content(self, model, contents):
            calls.append(model)
            if model == "gemini-3.5-flash":
                raise Exception("429 RESOURCE_EXHAUSTED free_tier_requests Please retry in 18h0m0s.")
            if model == "gemini-3.5-flash-lite" and calls.count("gemini-3.5-flash-lite") == 1:
                raise Exception("429 RESOURCE_EXHAUSTED Please retry in 2.0s.")
            return SimpleNamespace(text='{"explanation": "OK", "impact": "Low", "remediation": "Fix"}')

    fake_client = SimpleNamespace(models=FakeModels())
    res = ai_analyzer._generate_with_backoff(fake_client, "test prompt")
    assert res["model"] == "gemini-3.5-flash-lite"
    assert '"explanation": "OK"' in res["text"]
    # Daily quota failover happened immediately without sleeping 18h; temporary 429 slept 2.0s
    assert sleeps == [2.0]
    assert "gemini-3.5-flash" in ai_analyzer._exhausted_models_until


def test_batch_analysis_and_caching(monkeypatch):
    import database
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    aid = "SNT-A-CACHE01"
    database.create_assessment({
        "id": aid,
        "name": "Cache Test",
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

    f1 = {
        "id": "SNT-CACHE-F1",
        "assessment_id": aid,
        "title": "Unique Cacheable Finding",
        "source_scanner": "Nmap",
        "check_id": "nmap:service/test",
        "cve_id": "",
        "original_severity": "Medium",
        "sentra_priority": "Medium",
        "priority_score": 50,
        "priority_reason": "Local test service",
        "host": "127.0.0.1",
        "port": "9999",
        "evidence": "9999/tcp open unique-cache-test-banner",
        "created_at": now,
    }
    f2 = dict(f1, id="SNT-CACHE-F2")
    f3 = dict(f1, id="SNT-CACHE-F3", port="9998", evidence="9998/tcp open another-test-banner")
    database.insert_findings([f1, f2, f3])

    api_calls = []
    monkeypatch.setattr(ai_analyzer.config, "AI_PROVIDER", "cloud_only")
    monkeypatch.setattr(ai_analyzer.config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_analyzer, "_exhausted_models_until", {})

    def fake_generate(client, prompt):
        api_calls.append(prompt)
        return {
            "text": json.dumps({
                "SNT-CACHE-F1": {
                    "explanation": "Cached explanation for MySQL port 9999.",
                    "impact": "Local-only service unless bound externally.",
                    "reason_for_priority": "Medium local priority.",
                    "evidence_sufficient": True,
                    "missing_information": "",
                    "human_review_needed": True,
                    "can_resolve_from_existing_evidence": False,
                    "remediation_ready": True,
                    "decision": "REQUEST_HUMAN_REVIEW",
                    "decision_reason": "Verify bind-address.",
                    "remediation": "Bind service to 127.0.0.1.",
                    "verification_guidance": "Verify port binding.",
                    "confidence": 0.9,
                },
                "SNT-CACHE-F3": {
                    "explanation": "Batch item 2 explanation for port 9998.",
                    "impact": "Local-only service unless bound externally.",
                    "reason_for_priority": "Medium local priority.",
                    "evidence_sufficient": True,
                    "missing_information": "",
                    "human_review_needed": True,
                    "can_resolve_from_existing_evidence": False,
                    "remediation_ready": True,
                    "decision": "REQUEST_HUMAN_REVIEW",
                    "decision_reason": "Verify bind-address.",
                    "remediation": "Restrict port 9998 access.",
                    "verification_guidance": "Verify port 9998.",
                    "confidence": 0.85,
                }
            }),
            "model": "gemini-3.5-flash-lite",
            "input_tokens": 180,
            "output_tokens": 110,
            "response_time_ms": 350,
        }

    monkeypatch.setattr(ai_analyzer, "get_gemini_client", lambda: object())
    monkeypatch.setattr(ai_analyzer, "_generate_with_backoff", fake_generate)

    try:
        # First call batches f1 and f3 into ONE Gemini API request
        res1 = ai_analyzer.analyze_findings_batch_with_ai([f1, f3])
        assert res1["SNT-CACHE-F1"]["explanation"] == "Cached explanation for MySQL port 9999."
        assert res1["SNT-CACHE-F3"]["explanation"] == "Batch item 2 explanation for port 9998."
        assert len(api_calls) == 1

        # Second call for identical finding f2 reuses cache with ZERO extra Gemini API calls
        res2 = ai_analyzer.analyze_findings_batch_with_ai([f2])
        assert res2["SNT-CACHE-F2"]["explanation"] == "Cached explanation for MySQL port 9999."
        assert len(api_calls) == 1
    finally:
        database.delete_assessment(aid)


def test_insufficient_evidence_guardrail_and_decision_history(monkeypatch):
    import database
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    aid = "SNT-A-INSUFF1"
    database.create_assessment({
        "id": aid,
        "name": "Insufficient Evidence Test",
        "target": "http://127.0.0.1:8000",
        "normalized_host": "127.0.0.1",
        "normalized_url": "http://127.0.0.1:8000",
        "target_type": "url",
        "scan_profile": "web",
        "status": "completed",
        "stage_message": "Done",
        "progress": 100,
        "created_at": now,
        "started_at": now,
    })

    weak_finding = {
        "id": "SNT-INSUFF-F1",
        "assessment_id": aid,
        "title": "Unconfirmed Config Flag",
        "source_scanner": "Nuclei",
        "check_id": "custom-check",
        "cve_id": "",
        "original_severity": "Medium",
        "sentra_priority": "Medium",
        "priority_score": 40,
        "priority_reason": "Evidence incomplete.",
        "host": "127.0.0.1",
        "port": "8000",
        "evidence": "",
        "evidence_status": "Incomplete",
        "created_at": now,
    }
    database.insert_findings([weak_finding])

    try:
        res = ai_analyzer.analyze_finding_with_ai(weak_finding, force_refresh=True)
        # Deterministic Route A catches missing/incomplete evidence -> INSUFFICIENT_EVIDENCE with 0 LLM tokens
        assert res["evidence_sufficient"] is False
        assert res["remediation_ready"] is False
        assert res["decision"] == "INSUFFICIENT_EVIDENCE"
        assert res["processing_status"] == "DETERMINISTIC"
        assert res["missing_information"] != ""

        history = database.get_decision_history("SNT-INSUFF-F1")
        assert len(history) == 1
        assert history[0]["decision"] == "INSUFFICIENT_EVIDENCE"
        assert history[0]["additional_info_required"] != ""
    finally:
        database.delete_assessment(aid)
