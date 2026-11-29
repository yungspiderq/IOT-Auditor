"""Cross-platform tests for system ARP table parsers."""

import asyncio
import ipaddress
from io import StringIO

from rich.console import Console

from iot_auditor.discovery import (
    DeviceDiscoverer,
    _scapy_fallback_message,
    advertised_vendor,
    parse_ip_neigh,
    parse_proc_net_arp,
    parse_windows_arp,
)


WINDOWS_EN = """
Interface: 192.168.1.10 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           00-11-22-33-44-55     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  10.0.0.5              AA-BB-CC-DD-EE-FF     static
  8.8.8.8               00-11-22-33-44-66     dynamic
"""

WINDOWS_RU = """
Интерфейс: 192.168.1.10 --- 0x5
  Интернет-адрес        Физический адрес      Тип
  192.168.1.1           00-11-22-33-44-55     динамический
  192.168.1.20          24-0A-C4-11-22-33     статический
"""

PROC_NET_ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         00:11:22:33:44:55     *        eth0
192.168.1.2      0x1         0x0         00:00:00:00:00:00     *        eth0
10.0.0.5         0x1         0x2         AA:BB:CC:DD:EE:FF     *        wlan0
"""

IP_NEIGH = """192.168.1.1 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE
192.168.1.2 dev eth0  FAILED
10.0.0.5 dev wlan0 lladdr AA:BB:CC:DD:EE:FF STALE
"""


def test_parse_windows_arp_english():
    entries = parse_windows_arp(WINDOWS_EN)
    assert ("192.168.1.1", "00:11:22:33:44:55") in entries
    assert ("10.0.0.5", "AA:BB:CC:DD:EE:FF") in entries
    # Public, broadcast and multicast addresses must be ignored.
    assert all(ip != "8.8.8.8" for ip, _ in entries)
    assert all(mac != "FF:FF:FF:FF:FF:FF" for _, mac in entries)
    assert all(not mac.startswith("01:") for _, mac in entries)


def test_parse_windows_arp_russian_locale():
    entries = parse_windows_arp(WINDOWS_RU)
    assert ("192.168.1.1", "00:11:22:33:44:55") in entries
    assert ("192.168.1.20", "24:0A:C4:11:22:33") in entries


def test_parse_proc_net_arp():
    entries = parse_proc_net_arp(PROC_NET_ARP)
    assert ("192.168.1.1", "00:11:22:33:44:55") in entries
    assert ("10.0.0.5", "AA:BB:CC:DD:EE:FF") in entries
    assert all(mac != "00:00:00:00:00:00" for _, mac in entries)


def test_parse_ip_neigh():
    entries = parse_ip_neigh(IP_NEIGH)
    assert ("192.168.1.1", "00:11:22:33:44:55") in entries
    assert ("10.0.0.5", "AA:BB:CC:DD:EE:FF") in entries
    assert all(ip != "192.168.1.2" for ip, _ in entries)


def test_system_arp_table_filters_by_requested_network(monkeypatch):
    discoverer = DeviceDiscoverer()
    monkeypatch.setattr("iot_auditor.discovery.platform.system", lambda: "Windows")
    monkeypatch.setattr(
        "iot_auditor.discovery.subprocess.check_output",
        lambda *args, **kwargs: WINDOWS_EN,
    )
    monkeypatch.setattr(discoverer, "_resolve_hostname", lambda ip: "")

    devices = discoverer.scan_system_arp_table(ipaddress.ip_network("192.168.1.0/24"))

    assert [device.ip for device in devices] == ["192.168.1.1"]


def test_scapy_fallback_message_suggests_npcap_on_windows(monkeypatch):
    monkeypatch.setattr("iot_auditor.discovery.platform.system", lambda: "Windows")
    error = RuntimeError(
        "Sniffing and sending packets is not available at layer 2: "
        "winpcap is not installed."
    )

    message = _scapy_fallback_message(error)

    assert "Npcap" in message
    assert "npcap.com" in message
    assert "WinPcap API-compatible Mode" in message


def test_scapy_fallback_message_suggests_cap_net_raw_on_linux(monkeypatch):
    monkeypatch.setattr("iot_auditor.discovery.platform.system", lambda: "Linux")

    message = _scapy_fallback_message(PermissionError("Operation not permitted"))

    assert "CAP_NET_RAW" in message
    assert "sudo" in message


def test_scapy_warning_is_shown_only_once(monkeypatch):
    monkeypatch.setattr(DeviceDiscoverer, "_scapy_warning_shown", False)
    output = StringIO()
    discoverer = DeviceDiscoverer(console=Console(file=output, force_terminal=False))

    def fail_arp(*args, **kwargs):
        raise RuntimeError("winpcap is not installed")

    async def no_mdns(timeout):
        return {}

    monkeypatch.setattr(discoverer, "scan_arp_scapy", fail_arp)
    monkeypatch.setattr(discoverer, "scan_system_arp_table", lambda network: [])
    monkeypatch.setattr(discoverer, "discover_mdns_services", no_mdns)
    monkeypatch.setattr("iot_auditor.discovery.platform.system", lambda: "Windows")

    asyncio.run(discoverer.discover("192.168.1.0/24", timeout=0.01))
    asyncio.run(discoverer.discover("192.168.1.0/24", timeout=0.01))

    assert output.getvalue().count("npcap.com") == 1


def test_curated_mac_vendor_and_mdns_hint():
    discoverer = DeviceDiscoverer()
    assert discoverer._lookup_vendor_offline("ec-71-db-00-00-01") == "Reolink"
    assert discoverer._lookup_vendor_offline("8400.ec00.0001") == "Shelly"
    assert discoverer._lookup_vendor_offline("86:00:EC:00:00:01") is None
    assert advertised_vendor("", ["_shelly (living-room)"]) == "Shelly"
    assert advertised_vendor("", ["_hap (Accessory)"]) is None
