import pytest
import sys
from pathlib import Path

# Add backend directory to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanners.validator import validate_and_normalize_target, ValidationError

def test_valid_domain():
    ttype, host, url, disp = validate_and_normalize_target("example.com")
    assert ttype == "domain"
    assert host == "example.com"
    assert url == "https://example.com"
    assert disp == "example.com"

def test_valid_url():
    ttype, host, url, disp = validate_and_normalize_target("https://test.example.com:8443/app")
    assert ttype == "url"
    assert host == "test.example.com"
    assert url == "https://test.example.com:8443/app"
    assert "8443" in disp

def test_valid_ip():
    ttype, host, url, disp = validate_and_normalize_target("192.0.2.10")
    assert ttype == "ip"
    assert host == "192.0.2.10"
    assert url == "http://192.0.2.10"

def test_local_lab():
    ttype, host, url, disp = validate_and_normalize_target("localhost", allow_local=True)
    assert ttype == "local"
    assert host == "localhost"

def test_disallowed_local():
    with pytest.raises(ValidationError):
        validate_and_normalize_target("127.0.0.1", allow_local=False)

def test_blocked_cloud_metadata():
    with pytest.raises(ValidationError) as exc:
        validate_and_normalize_target("169.254.169.254")
    assert "prohibited network" in str(exc.value)

def test_command_injection_attempt():
    with pytest.raises(ValidationError) as exc:
        validate_and_normalize_target("example.com; id")
    assert "invalid or potentially dangerous characters" in str(exc.value)

def test_empty_target():
    with pytest.raises(ValidationError):
        validate_and_normalize_target("")
