"""Port and service scanning module for smart home / IoT devices.

Features dual-engine architecture:
1. Primary: Nmap (python-nmap) for comprehensive banner & service version discovery.
2. Secondary (Fallback): Pure Python AsyncIO TCP connect & banner grabber with concurrency controls.
"""

import asyncio
import re
from typing import List, Optional, Tuple
from rich.console import Console

from iot_auditor.models import PortScanResult
from iot_auditor.resources import load_catalog
from iot_auditor.validator import validate_target_ip

PORT_CATALOG = load_catalog("ports.json")
TCP_PORTS = {int(port): entry for port, entry in PORT_CATALOG["tcp"].items()}
UDP_PORTS = {int(port): entry for port, entry in PORT_CATALOG["udp"].items()}
SMART_HOME_PORTS = sorted(TCP_PORTS)
PORT_SERVICE_HINTS = {port: entry["service"] for port, entry in TCP_PORTS.items()}


def service_checks(result: PortScanResult) -> tuple[bool, bool]:
    """Return whether to inspect TLS and HTTP for a detected TCP service."""
    if result.protocol != "tcp" or result.state != "open":
        return False, False
    probe = TCP_PORTS.get(result.port, {}).get("probe")
    service = result.service_name.lower()
    return (
        probe in ("tls", "https") or service.startswith(("https", "ssl")),
        probe in ("http", "https") or service.startswith(("http", "ssl/http")),
    )


class PortScanner:
    """Orchestrates port scanning using Nmap or the built-in AsyncIO fallback scanner."""

    def __init__(self, console: Optional[Console] = None):
        self.console = console or Console()

    def _is_nmap_available(self) -> bool:
        """Check if nmap binary is available in PATH and importable."""
        try:
            import nmap  # type: ignore
            nmap.PortScanner()
            return True
        except Exception:
            return False

    def scan_with_nmap(
        self, target_ip: str, ports: List[int], *, udp: bool = False
    ) -> List[PortScanResult]:
        """Check TCP reachability and optionally the curated UDP profile."""
        import nmap  # type: ignore

        validate_target_ip(target_ip)
        nm = nmap.PortScanner()
        port_arg = ",".join(str(p) for p in ports)
        args = "-sT -sV --version-light -T4"
        if udp:
            port_arg = ",".join(str(p) for p in sorted(UDP_PORTS))
            args = "-sU -n --max-retries 1 --host-timeout 30s"

        nm.scan(hosts=target_ip, ports=port_arg, arguments=args)
        results: List[PortScanResult] = []

        if target_ip not in nm.all_hosts():
            return results

        host_data = nm[target_ip]
        protocols = host_data.all_protocols() if hasattr(host_data, "all_protocols") else list(host_data.keys())
        for proto in protocols:
            if proto not in host_data:
                continue
            proto_ports = host_data[proto].keys()
            for port in sorted(proto_ports):
                port_info = host_data[proto][port]
                state = port_info.get("state", "closed")
                if state == "open":
                    name = port_info.get("name", "")
                    profile = UDP_PORTS if proto == "udp" else TCP_PORTS
                    if not name or name == "unknown":
                        name = profile.get(port, {}).get("service", "unknown")
                    if port_info.get("tunnel") == "ssl" and not name.startswith(("ssl/", "https")):
                        name = f"ssl/{name}"
                    product = port_info.get("product", "")
                    version = port_info.get("version", "")
                    extrainfo = port_info.get("extrainfo", "")
                    banner = f"{product} {version} {extrainfo}".strip()

                    results.append(
                        PortScanResult(
                            port=port,
                            protocol=proto,
                            state=state,
                            service_name=name,
                            product=product,
                            version=version,
                            banner=banner,
                            extra_info=extrainfo,
                        )
                    )

        return results

    async def _grab_banner(self, ip: str, port: int, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> Tuple[str, str, str]:
        """Safely and non-intrusively grab service banner."""
        banner = ""
        product = ""
        version = ""

        # 1. Passive greeting read for any service sending banners upon connect
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=0.8)
            if data:
                raw_banner = data.decode("utf-8", errors="replace").strip()
                banner = raw_banner
                if "dropbear" in raw_banner.lower():
                    product = "Dropbear SSH"
                    match = re.search(r"dropbear[_\s]([\d\.]+)", raw_banner, re.IGNORECASE)
                    if match:
                        version = match.group(1)
                elif "openssh" in raw_banner.lower():
                    product = "OpenSSH"
                    match = re.search(r"OpenSSH[_\s]([\d\.\w]+)", raw_banner)
                    if match:
                        version = match.group(1)
                elif "vsftpd" in raw_banner.lower():
                    product = "vsftpd"
                return banner, product, version
        except (asyncio.TimeoutError, OSError):
            pass

        probe_kind = TCP_PORTS.get(port, {}).get("probe")
        if probe_kind == "http":
            probe = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n"
        elif probe_kind == "rtsp":
            probe = f"OPTIONS rtsp://{ip}:{port} RTSP/1.0\r\nCSeq: 1\r\n\r\n"
        else:
            return banner, product, version

        try:
            writer.write(probe.encode("ascii"))
            await writer.drain()
            data = await asyncio.wait_for(reader.read(2048), timeout=1.5)
            response = data.decode("utf-8", errors="replace")
            expected = "HTTP/" if probe_kind == "http" else "RTSP/"
            if not response.startswith(expected):
                return banner, product, version
            for line in response.split("\r\n\r\n", 1)[0].splitlines():
                if line.lower().startswith("server:"):
                    banner = line.split(":", 1)[1].strip()
                    product = banner
                    match = re.fullmatch(r"([\w-]+)/([\w.+~-]+)(?:\s.*)?", banner)
                    if match:
                        product, version = match.groups()
                    break
        except (asyncio.TimeoutError, OSError):
            pass

        return banner, product, version

    async def _scan_single_port_async(
        self, ip: str, port: int, timeout: float, sem: asyncio.Semaphore
    ) -> Optional[PortScanResult]:
        """Probe an individual port with timeout and resource throttling."""
        async with sem:
            try:
                conn_task = asyncio.open_connection(ip, port)
                reader, writer = await asyncio.wait_for(conn_task, timeout=timeout)
                
                service_name = PORT_SERVICE_HINTS.get(port, "unknown")
                banner, product, version = await self._grab_banner(ip, port, reader, writer)

                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

                return PortScanResult(
                    port=port,
                    protocol="tcp",
                    state="open",
                    service_name=service_name,
                    product=product,
                    version=version,
                    banner=banner,
                )
            except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                return None
            except Exception:
                return None

    async def scan_asyncio(self, target_ip: str, ports: List[int], timeout: float = 2.0) -> List[PortScanResult]:
        """Perform high-performance concurrent scan using Python asyncio."""
        sem = asyncio.Semaphore(40)
        tasks = [
            self._scan_single_port_async(target_ip, port, timeout, sem)
            for port in ports
        ]
        completed = await asyncio.gather(*tasks)
        open_ports = [res for res in completed if res is not None]
        open_ports.sort(key=lambda x: x.port)
        return open_ports

    async def scan(
        self,
        target_ip: str,
        custom_ports: Optional[List[int]] = None,
        timeout: float = 2.0,
        force_async: bool = False,
        include_udp: bool = False,
    ) -> Tuple[str, List[PortScanResult]]:
        """Run port scan using Nmap or Fallback engine."""
        validate_target_ip(target_ip)
        ports = custom_ports if custom_ports else SMART_HOME_PORTS
        if any(not 1 <= port <= 65535 for port in ports):
            raise ValueError("Порты должны быть в диапазоне 1–65535.")

        if not force_async and self._is_nmap_available():
            try:
                self.console.print("[dim cyan]Использование сканирующего движка Nmap (-sT -sV)...[/dim cyan]")
                results = await asyncio.to_thread(self.scan_with_nmap, target_ip, ports)
            except Exception as e:
                self.console.print(f"[yellow]⚠️ Nmap завершился с ошибкой ({e}). Переключение на встроенный AsyncIO-сканер...[/yellow]")
            else:
                if include_udp:
                    try:
                        udp_results = await asyncio.to_thread(self.scan_with_nmap, target_ip, ports, udp=True)
                        return "Nmap (TCP + UDP)", results + udp_results
                    except Exception:
                        self.console.print("[yellow]UDP-проверка недоступна. Проверьте права запуска Nmap.[/yellow]")
                        return "Nmap (TCP, UDP недоступен)", results
                return "Nmap (sT/sV)", results

        self.console.print("[dim cyan]Использование встроенного асинхронного TCP-сканера (AsyncIO + Socket)...[/dim cyan]")
        results = await self.scan_asyncio(target_ip, ports, timeout=timeout)
        engine = "AsyncIO (TCP, UDP недоступен)" if include_udp else "AsyncIO Fallback Engine"
        return engine, results
