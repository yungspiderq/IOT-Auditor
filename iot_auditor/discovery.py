"""Device discovery module (ARP scanning, mDNS / Zeroconf, and MAC vendor resolution).

Supports graceful degradation:
1. Scapy ARP Ping -> fallback to system ARP table (arp -a / /proc/net/arp).
2. mDNS IoT service discovery.
3. Offline & online MAC vendor resolution.
"""

import asyncio
import ipaddress
import logging
import platform
import re
import socket
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from rich.console import Console

from iot_auditor.models import Device
from iot_auditor.resources import load_catalog, runtime_data_dir
from iot_auditor.validator import is_allowed_ip, validate_target_network

VENDOR_CATALOG = load_catalog("device_vendors.json")
OFFLINE_MAC_VENDORS = {
    prefix: vendor
    for vendor, prefixes in VENDOR_CATALOG["vendors"].items()
    for prefix in prefixes
}
MDNS_SERVICES = {
    f"{service}._{metadata.get('transport', 'tcp')}.local.": metadata.get("vendor")
    for service, metadata in VENDOR_CATALOG["mdns_services"].items()
}


def advertised_vendor(hostname: str, services: List[str]) -> Optional[str]:
    """Identify a likely device vendor from published discovery records."""
    host_label = hostname.split(".", 1)[0].casefold()
    for prefix, vendor in VENDOR_CATALOG["hostname_prefixes"].items():
        if host_label.startswith(prefix) and "-" in host_label:
            return vendor
    service_vendors = {
        vendor
        for service in services
        for service_type, vendor in MDNS_SERVICES.items()
        if vendor and service.split(" ", 1)[0] == service_type.split(".", 1)[0]
    }
    if len(service_vendors) == 1:
        return service_vendors.pop()
    return None


def _is_usable_mac(mac: str) -> bool:
    """Reject empty, broadcast and multicast MAC addresses from ARP tables."""
    try:
        normalized = mac.upper().replace("-", ":")
        if normalized in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
            return False
        first_octet = int(normalized.split(":")[0], 16)
        # Bit 0 of the first octet marks multicast/broadcast addresses.
        return not (first_octet & 1)
    except (ValueError, IndexError):
        return False


def _scapy_fallback_message(error: Exception) -> str:
    """Build an actionable Rich message for a failed Scapy ARP scan."""
    details = str(error).lower()

    if platform.system() == "Windows" and (
        "winpcap" in details or "npcap" in details
    ):
        return (
            "[yellow]⚠️ Scapy ARP недоступен: не установлен Npcap. "
            "Активное ARP-сканирование отключено — использую системную "
            "ARP-таблицу и mDNS. Установите Npcap: https://npcap.com/#download "
            "(при установке оставьте включённым «WinPcap API-compatible Mode»).[/yellow]"
        )

    if platform.system() == "Linux" and any(
        marker in details
        for marker in ("permission", "operation not permitted", "errno 1", "errno 13")
    ):
        return (
            "[yellow]⚠️ Scapy ARP недоступен: нет прав на raw-сокет. "
            "Использую системную ARP-таблицу и mDNS. Для активного "
            "ARP-сканирования запустите с sudo или выдайте CAP_NET_RAW.[/yellow]"
        )

    return (
        f"[yellow]⚠️ Scapy ARP недоступен ({type(error).__name__}). "
        "Переключение на чтение системной таблицы ARP и mDNS...[/yellow]"
    )


def parse_windows_arp(output: str) -> List[Tuple[str, str]]:
    """Parse ``arp -a`` output from Windows (English or Russian locale).

    Windows prints the address type in the system language (``dynamic``,
    ``static``, ``динамический``, ``статический``), so the type column is
    deliberately ignored.  Broadcast and multicast entries are filtered out.
    """
    entries: List[Tuple[str, str]] = []
    pattern = re.compile(
        r"^[ \t]*(\d{1,3}(?:\.\d{1,3}){3})[ \t]+"
        r"([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})"
        r"(?:[ \t]+\S+)?[ \t]*$",
        re.MULTILINE,
    )
    for match in pattern.finditer(output):
        ip = match.group(1)
        mac = match.group(2).replace("-", ":").upper()
        if is_allowed_ip(ip) and _is_usable_mac(mac):
            entries.append((ip, mac))
    return entries


def parse_proc_net_arp(output: str) -> List[Tuple[str, str]]:
    """Parse Linux ``/proc/net/arp`` contents."""
    entries: List[Tuple[str, str]] = []
    for line in output.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip, flags, mac = parts[0], parts[2], parts[3].replace("-", ":").upper()
        if flags == "0x0":
            continue
        if is_allowed_ip(ip) and _is_usable_mac(mac):
            entries.append((ip, mac))
    return entries


def parse_ip_neigh(output: str) -> List[Tuple[str, str]]:
    """Parse Linux ``ip neigh`` / ``ip neighbour`` output."""
    entries: List[Tuple[str, str]] = []
    for line in output.splitlines():
        parts = line.split()
        if "lladdr" not in parts:
            continue
        index = parts.index("lladdr")
        if index + 1 >= len(parts):
            continue
        ip = parts[0]
        mac = parts[index + 1].replace("-", ":").upper()
        if is_allowed_ip(ip) and _is_usable_mac(mac):
            entries.append((ip, mac))
    return entries


class DeviceDiscoverer:
    """Discovers active IoT devices on a local subnet using multi-layered discovery."""

    _scapy_warning_shown = False

    def __init__(self, console: Optional[Console] = None):
        self.console = console or Console()
        self._mac_lookup = None

    def _lookup_vendor_offline(self, mac: str) -> Optional[str]:
        """Lookup vendor using built-in offline OUI dictionary."""
        clean_mac = re.sub(r"[:.\-]", "", mac).upper()
        if not re.fullmatch(r"[0-9A-F]{12}", clean_mac):
            return None
        if int(clean_mac[:2], 16) & 3:
            return None  # Locally administered and multicast MACs have no IEEE OUI.
        prefix = ":".join(clean_mac[i:i + 2] for i in (0, 2, 4))
        return OFFLINE_MAC_VENDORS.get(prefix)

    async def get_vendor(self, mac: str) -> str:
        """Resolve device vendor name using offline table with online library fallback."""
        normalized = re.sub(r"[:.\-]", "", mac)
        if not re.fullmatch(r"[0-9a-fA-F]{12}", normalized) or int(normalized, 16) == 0:
            return "Unknown"
        if int(normalized[:2], 16) & 3:
            return "Unknown"

        # 1. Fast local cache lookup
        offline = self._lookup_vendor_offline(mac)
        if offline:
            return offline

        # 2. mac-vendor-lookup library
        try:
            from mac_vendor_lookup import AsyncMacLookup, BaseMacLookup
            if self._mac_lookup is None:
                cache_dir = runtime_data_dir() / "cache"
                cache_dir.mkdir(parents=True, exist_ok=True)
                cache_file = (cache_dir / "mac-vendors.txt").as_posix()
                BaseMacLookup.cache_path = AsyncMacLookup.cache_path = cache_file
                self._mac_lookup = AsyncMacLookup()
            vendor = await self._mac_lookup.lookup(mac)
            return vendor
        except Exception:
            return "Unknown (OUI Not Found)"

    def _resolve_hostname(self, ip: str) -> str:
        """Attempt reverse DNS / NetBIOS hostname resolution."""
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return host
        except Exception:
            return ""

    def scan_arp_scapy(self, network_cidr: str, timeout: float = 2.0) -> List[Device]:
        """Perform ARP ping scan via Scapy.
        
        Raises Exception if raw sockets / Npcap are not available.
        """
        # Scapy logs a cryptic "No libpcap provider available" warning when
        # Npcap is missing; our fallback message below is more actionable.
        logging.getLogger("scapy.loading").setLevel(logging.ERROR)
        from scapy.all import Ether, ARP, srp, conf  # type: ignore

        # Silence Scapy verbosity
        conf.verb = 0

        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network_cidr)
        ans, _ = srp(packet, timeout=timeout, retry=1, verbose=False)

        devices = []
        for _, received in ans:
            ip = received.psrc
            mac = received.hwsrc.upper()
            if is_allowed_ip(ip):
                devices.append(Device(
                    ip=ip,
                    mac=mac,
                    hostname=self._resolve_hostname(ip),
                    vendor=self._lookup_vendor_offline(mac) or "Resolving...",
                ))
        return devices

    def scan_system_arp_table(
        self, network: Optional[ipaddress.IPv4Network] = None
    ) -> List[Device]:
        """Read operating system ARP cache as a zero-dependency fallback.

        Windows uses ``arp -a``; Linux reads ``/proc/net/arp`` and falls back
        to ``ip neigh``.  Both localized Windows output (including Russian)
        and Linux output are supported.  When ``network`` is given, entries
        outside that subnet are ignored.
        """
        entries: List[Tuple[str, str]] = []

        try:
            if platform.system() == "Windows":
                output = subprocess.check_output(
                    ["arp", "-a"],
                    text=True,
                    errors="replace",
                    stderr=subprocess.DEVNULL,
                )
                entries = parse_windows_arp(output)
            else:
                proc_arp = Path("/proc/net/arp")
                if proc_arp.exists():
                    entries = parse_proc_net_arp(
                        proc_arp.read_text(encoding="utf-8", errors="replace")
                    )

                if not entries:
                    output = subprocess.check_output(
                        ["ip", "neigh"],
                        text=True,
                        errors="replace",
                        stderr=subprocess.DEVNULL,
                    )
                    entries = parse_ip_neigh(output)
        except Exception as e:
            self.console.print(f"[dim yellow]Предупреждение при чтении системной ARP таблицы: {e}[/dim yellow]")

        devices: List[Device] = []
        seen: set[str] = set()
        for ip, mac in entries:
            if ip in seen:
                continue
            if network is not None and ipaddress.ip_address(ip) not in network:
                continue
            seen.add(ip)
            devices.append(
                Device(
                    ip=ip,
                    mac=mac,
                    hostname=self._resolve_hostname(ip),
                    vendor=self._lookup_vendor_offline(mac) or "Resolving...",
                )
            )

        return devices

    async def discover_mdns_services(self, timeout: float = 3.0) -> Dict[str, List[str]]:
        """Discover IoT devices publishing mDNS/ZeroConf services."""
        from zeroconf import Zeroconf, ServiceBrowser, ServiceStateChange

        services_by_ip: Dict[str, List[str]] = {}

        def on_service_state_change(zeroconf: Zeroconf, service_type: str, name: str, state_change: ServiceStateChange) -> None:
            if state_change is ServiceStateChange.Added:
                info = zeroconf.get_service_info(service_type, name)
                if info and info.parsed_scoped_addresses():
                    instance = name.removesuffix(f".{service_type}")
                    label = f"{service_type.split('.', 1)[0]} ({instance})"
                    for addr in info.parsed_scoped_addresses():
                        if is_allowed_ip(addr):
                            entries = services_by_ip.setdefault(addr, [])
                            if label not in entries:
                                entries.append(label)

        zc = Zeroconf()
        try:
            _ = ServiceBrowser(zc, list(MDNS_SERVICES), handlers=[on_service_state_change])
            await asyncio.sleep(timeout)
        finally:
            zc.close()

        return services_by_ip

    async def discover(self, network_cidr: str, timeout: float = 3.0) -> List[Device]:
        """Perform full multi-layered discovery for the given subnet.
        
        Tries Scapy ARP -> Fallback to System ARP -> Enriches with mDNS & Vendor names.
        """
        network = validate_target_network(network_cidr)
        devices_map: Dict[str, Device] = {}

        # 1. ARP Scan
        scapy_succeeded = False
        try:
            scapy_devs = await asyncio.to_thread(self.scan_arp_scapy, network_cidr, timeout)
            for d in scapy_devs:
                devices_map[d.ip] = d
            scapy_succeeded = True
        except Exception as e:
            if not self._scapy_warning_shown:
                type(self)._scapy_warning_shown = True
                self.console.print(_scapy_fallback_message(e))

        if not scapy_succeeded or len(devices_map) == 0:
            system_devs = await asyncio.to_thread(self.scan_system_arp_table, network)
            for d in system_devs:
                devices_map[d.ip] = d

        # 2. mDNS Discovery in parallel
        try:
            mdns_info = await self.discover_mdns_services(timeout=timeout)
            for ip, services in mdns_info.items():
                if ipaddress.ip_address(ip) not in network:
                    continue
                if ip in devices_map:
                    devices_map[ip].mdns_services.extend(services)
                else:
                    # New device discovered strictly via mDNS
                    devices_map[ip] = Device(
                        ip=ip,
                        hostname=self._resolve_hostname(ip),
                        mdns_services=services,
                    )
        except Exception as e:
            self.console.print(f"[dim yellow]mDNS сканирование завершилось с предупреждением: {e}[/dim yellow]")

        # 3. Vendor resolution
        results: List[Device] = list(devices_map.values())
        for dev in results:
            hint = advertised_vendor(dev.hostname, dev.mdns_services)
            if hint:
                dev.vendor = f"{hint} (mDNS/имя узла)"
            elif dev.mac and dev.vendor in ("Unknown", "Resolving..."):
                dev.vendor = await self.get_vendor(dev.mac)

        # Sort devices by IP address
        results.sort(key=lambda d: [int(p) for p in d.ip.split(".") if p.isdigit()])
        return results
