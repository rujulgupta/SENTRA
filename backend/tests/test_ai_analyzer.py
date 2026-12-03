import sys
from pathlib import Path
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
    monkeypatch.setattr(ai_analyzer.config, "GEMINI_API_KEY", "")
    monkeypatch.setattr(ai_analyzer, "_client", None)
    finding = {
        "id": "TEST-1",
        "title": "Open Port 80",
        "source_scanner": "Nmap",
        "host": "example.com",
        "port": "80",
        "evidence": "80/tcp open http",
        "original_severity": "Informational",
        "sentra_priority": "Informational",
        "priority_reason": "Standard web port",
    }
    with pytest.raises(RuntimeError, match="not configured"):
        ai_analyzer.analyze_finding_with_ai(finding)
