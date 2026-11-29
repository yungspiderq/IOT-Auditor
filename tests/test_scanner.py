"""Unit tests for port scanner (AsyncIO fallback & banner grabbing)."""

import asyncio
import pytest
from unittest.mock import MagicMock
from iot_auditor.scanner import SMART_HOME_PORTS, PortScanner
from iot_auditor.validator import SecurityScopeViolationError


@pytest.mark.asyncio
async def test_asyncio_scanner_with_mock_server():
    """Test that the async fallback scanner connects and extracts banners."""
    scanner = PortScanner()

    # Create a mock TCP server simulating an embedded device FTP/Telnet service
    banner_text = "220 Test Embedded FTP Server v1.0\r\n"
    server_port = 0

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        writer.write(banner_text.encode("ascii"))
        await writer.drain()
        await asyncio.sleep(0.1)
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    server_port = server.sockets[0].getsockname()[1]

    try:
        results = await scanner.scan_asyncio("127.0.0.1", [server_port, 65530], timeout=1.0)
        
        # Only the active server port should be reported
        assert len(results) == 1
        res = results[0]
        assert res.port == server_port
        assert res.state == "open"
        assert "220 Test Embedded FTP" in res.banner
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_scanner_rejects_public_ip():
    scanner = PortScanner()
    with pytest.raises(SecurityScopeViolationError):
        await scanner.scan("8.8.8.8", custom_ports=[80])


def test_nmap_parser_mock(monkeypatch):
    """Test parsing logic of python-nmap outputs without requiring nmap binary."""
    scanner = PortScanner()

    class MockHostData(dict):
        def all_protocols(self):
            return ["tcp"]

    mock_nmap = MagicMock()
    mock_instance = MagicMock()
    mock_nmap.PortScanner.return_value = mock_instance

    mock_instance.all_hosts.return_value = ["192.168.1.1"]
    host_payload = MockHostData({
        "tcp": {
            80: {
                "state": "open",
                "name": "http",
                "product": "lighttpd",
                "version": "1.4.55",
                "extrainfo": "embedded",
            },
            23: {
                "state": "open",
                "name": "telnet",
                "product": "BusyBox",
                "version": "1.31.0",
                "extrainfo": "",
            },
        }
    })
    mock_instance.__getitem__.return_value = host_payload

    monkeypatch.setattr("nmap.PortScanner", mock_nmap.PortScanner)
    
    results = scanner.scan_with_nmap("192.168.1.1", [23, 80])
    assert len(results) == 2
    ports_found = {r.port: r for r in results}
    assert 23 in ports_found
    assert 80 in ports_found
    assert ports_found[80].product == "lighttpd"
    assert ports_found[23].product == "BusyBox"


def test_nmap_udp_profile_and_open_state(monkeypatch):
    assert {445, 6053, 8123, 8581, 37777} <= set(SMART_HOME_PORTS)
    assert 1900 not in SMART_HOME_PORTS

    instance = MagicMock()
    instance.all_hosts.return_value = ["127.0.0.1"]
    instance.__getitem__.return_value = {"udp": {
        161: {"state": "open|filtered", "name": "snmp"},
        1900: {"state": "open", "name": ""},
    }}
    monkeypatch.setattr("nmap.PortScanner", lambda: instance)
    results = PortScanner().scan_with_nmap("127.0.0.1", [80], udp=True)

    options = instance.scan.call_args.kwargs
    assert "-sU" in options["arguments"]
    assert "1900" in options["ports"].split(",")
    assert "80" not in options["ports"].split(",")
    assert [(p.port, p.protocol, p.service_name) for p in results] == [(1900, "udp", "ssdp")]
