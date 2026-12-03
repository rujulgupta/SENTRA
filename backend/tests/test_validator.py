import pytest
import sys
from pathlib import Path

# Add backend directory to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanners.validator import (
    validate_and_normalize_target,
    extract_target_scope_ports,
    ValidationError,
)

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


def test_extract_target_scope_ports():
    assert extract_target_scope_ports("http://127.0.0.1:3000", "http://127.0.0.1:3000", "url", "comprehensive") == "3000"
    assert extract_target_scope_ports("https://example.com", "https://example.com", "url", "comprehensive") == "80,443"
    assert extract_target_scope_ports("127.0.0.1:8080", "http://127.0.0.1:8080", "ip", "network") == "8080"
    assert extract_target_scope_ports("127.0.0.1", "http://127.0.0.1", "ip", "network") is None
    assert extract_target_scope_ports("localhost", "http://localhost", "local", "comprehensive") is None
