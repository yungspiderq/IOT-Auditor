"""Unit tests for security analyzer and risk scoring."""

import pytest
from iot_auditor.analyzer import SecurityAnalyzer
from iot_auditor.models import RiskLevel, Vulnerability, PortScanResult


def test_analyze_ports_matching(mock_open_ports):
    analyzer = SecurityAnalyzer()
    vulns = analyzer.analyze_ports(mock_open_ports)

    vuln_ids = [v.id for v in vulns]
    # Check port based detections
    assert "IOT-PORT-23" in vuln_ids
    assert "IOT-PORT-21" in vuln_ids
    assert "IOT-PORT-1883" in vuln_ids

    # Check banner signature detection (GoAhead in mock_open_ports)
    assert any("GOAHEAD" in v.id for v in vulns)

    # Check severity
    telnet_vuln = next(v for v in vulns if v.id == "IOT-PORT-23")
    assert telnet_vuln.severity == RiskLevel.CRITICAL


def test_calculate_risk_score(mock_vulnerabilities):
    analyzer = SecurityAnalyzer()
    score, level = analyzer.calculate_risk_score(mock_vulnerabilities)

    # Critical vulnerability is present -> overall level must be CRITICAL
    assert level == RiskLevel.CRITICAL
    assert score > 0.0
    assert score <= 100.0


def test_calculate_risk_score_empty():
    analyzer = SecurityAnalyzer()
    score, level = analyzer.calculate_risk_score([])
    assert score == 0.0
    assert level == RiskLevel.INFO


@pytest.mark.parametrize(("product", "version", "expected"), [
    ("OpenSSH", "8.4p1", False),
    ("OpenSSH", "8.5p1", True),
    ("OpenSSH", "9.7p1", True),
    ("OpenSSH", "9.8p1", False),
    ("OpenSSH", "", False),
    ("Custom OpenSSH wrapper", "9.7p1", False),
    ("nginx", "1.4.0", True),
    ("nginx", "1.4.1", False),
])
def test_local_advisory_matches_product_and_version(product, version, expected):
    port = PortScanResult(port=22, product=product, version=version)
    findings = SecurityAnalyzer().analyze_ports([port])
    assert any(finding.source == "local_advisory" for finding in findings) is expected


def test_udp_exposure_requires_an_open_udp_port():
    analyzer = SecurityAnalyzer()
    candidates = [
        PortScanResult(port=1900, protocol="tcp"),
        PortScanResult(port=1900, protocol="udp", state="open|filtered"),
    ]
    assert not analyzer.analyze_ports(candidates)
    findings = analyzer.analyze_ports([PortScanResult(port=1900, protocol="udp")])
    assert [finding.id for finding in findings] == ["IOT-PORT-udp/1900"]


@pytest.mark.asyncio
async def test_inspect_http_headers_mock(respx_mock=None):
    """Test HTTP header evaluator logic."""
    analyzer = SecurityAnalyzer()
    
    # We can test the helper directly or verify header vulnerability generation
    open_port = PortScanResult(
        port=80,
        protocol="tcp",
        state="open",
        service_name="http",
    )
    vulns = analyzer.analyze_ports([open_port])
    assert any(v.affected_port == 80 for v in vulns)
