"""Basic tests for WebSec Scanner."""

import pytest
from websec_scanner.models import ScanConfig, Target, Finding, VulnerabilityType, Severity
from websec_scanner.utils.signatures import get_sql_payloads, get_xss_payloads


def test_scan_config_creation():
    """Test ScanConfig creation."""
    config = ScanConfig(
        base_url="https://example.com",
        max_depth=3,
        max_pages=100,
        rate_limit=5
    )
    
    assert str(config.base_url) == "https://example.com"
    assert config.max_depth == 3
    assert config.max_pages == 100
    assert config.rate_limit == 5


def test_target_creation():
    """Test Target creation."""
    target = Target(
        url="https://example.com/test",
        method="GET",
        parameters={"id": "123"},
        depth=1
    )
    
    assert str(target.url) == "https://example.com/test"
    assert target.method == "GET"
    assert target.parameters == {"id": "123"}
    assert target.depth == 1


def test_finding_creation():
    """Test Finding creation."""
    target = Target(url="https://example.com/test", method="GET")
    
    finding = Finding(
        id="test_001",
        type=VulnerabilityType.SQL_INJECTION,
        url=target.url,
        evidence="SQL error detected",
        severity=Severity.HIGH,
        description="Test description",
        recommendation="Test recommendation"
    )
    
    assert finding.id == "test_001"
    assert finding.type == VulnerabilityType.SQL_INJECTION
    assert finding.severity == Severity.HIGH
    assert finding.evidence == "SQL error detected"


def test_signatures():
    """Test vulnerability signatures."""
    sql_payloads = get_sql_payloads()
    xss_payloads = get_xss_payloads()
    
    assert len(sql_payloads) > 0
    assert len(xss_payloads) > 0
    assert isinstance(sql_payloads[0], str)
    assert isinstance(xss_payloads[0], str)


def test_vulnerability_types():
    """Test vulnerability type enums."""
    assert VulnerabilityType.SQL_INJECTION.value == "SQL Injection"
    assert VulnerabilityType.XSS.value == "Cross-Site Scripting (XSS)"
    assert VulnerabilityType.CSRF.value == "Cross-Site Request Forgery"
    assert VulnerabilityType.SSL_TLS.value == "SSL/TLS Issues"


def test_severity_levels():
    """Test severity level enums."""
    assert Severity.CRITICAL.value == "Critical"
    assert Severity.HIGH.value == "High"
    assert Severity.MEDIUM.value == "Medium"
    assert Severity.LOW.value == "Low"
    assert Severity.INFO.value == "Info"


if __name__ == "__main__":
    pytest.main([__file__])
