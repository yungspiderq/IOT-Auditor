"""CLI entry point for the localauditor security tool."""

import asyncio
import datetime
import os
import subprocess
import sys
from typing import List, Optional

import typer
from rich.progress import Progress, SpinnerColumn, TextColumn

from iot_auditor import __app_name__, __version__
from iot_auditor.analyzer import SecurityAnalyzer
from iot_auditor.discovery import DeviceDiscoverer, advertised_vendor
from iot_auditor.models import AuditReport, Device
from iot_auditor.remediation import get_remediations_for_vulnerabilities
from iot_auditor.reporter import ReportGenerator, setup_console
from iot_auditor.scanner import SMART_HOME_PORTS, PortScanner
from iot_auditor.validator import (
    SecurityScopeViolationError,
    print_legal_disclaimer,
    validate_target_ip,
    validate_target_network,
)

app = typer.Typer(
    name=__app_name__,
    help="🛡️ Оборонительный аудитор безопасности устройств умного дома в локальной сети.",
    add_completion=False,
)
console = setup_console()
reporter = ReportGenerator(console=console)


def version_callback(value: bool):
    if value:
        console.print(f"[bold cyan]{__app_name__}[/bold cyan] версия [bold green]{__version__}[/bold green]")
        raise typer.Exit()


def _launch_web(host: str, port: int, headless: bool) -> None:
    """Start the bundled Streamlit dashboard in a child process.

    The dashboard is launched with the Python interpreter of the current
    environment, which is the pipx virtualenv after a global installation.
    This works on Windows and Linux without relying on a ``streamlit`` script
    being present on PATH.
    """
    try:
        import streamlit  # noqa: F401
    except ImportError:
        console.print(
            "[bold red]Ошибка:[/bold red] Streamlit не установлен. "
            "Переустановите пакет командой [bold]pipx reinstall localauditor[/bold]."
        )
        raise typer.Exit(code=1)

    if not (1 <= port <= 65535):
        console.print("[bold red]Ошибка:[/bold red] Порт должен быть в диапазоне 1–65535.")
        raise typer.Exit(code=1)

    from iot_auditor.resources import resource_path

    app_path = resource_path("web_app.py")
    if not app_path.is_file():
        console.print(f"[bold red]Ошибка:[/bold red] Файл веб-интерфейса не найден: {app_path}")
        raise typer.Exit(code=1)

    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(app_path),
        "--server.address",
        host,
        "--server.port",
        str(port),
        "--server.headless",
        "true" if headless else "false",
    ]
    env = os.environ.copy()
    env["STREAMLIT_BROWSER_GATHER_USAGE_STATS"] = "false"

    display_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    console.print(f"[bold green]Запуск веб-интерфейса:[/bold green] http://{display_host}:{port}")
    if host in ("0.0.0.0", "::"):
        console.print(
            "[bold yellow]Внимание:[/bold yellow] дашборд доступен из локальной сети. "
            "В нём нет аутентификации — используйте только в доверенной сети."
        )
    console.print("[dim]Для остановки нажмите Ctrl+C.[/dim]")

    try:
        subprocess.run(cmd, env=env, check=False)
    except KeyboardInterrupt:
        console.print("\n[dim]Веб-интерфейс остановлен.[/dim]")


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: Optional[bool] = typer.Option(
        None, "--version", "-v", help="Показать версию программы.", callback=version_callback, is_eager=True
    ),
    web: bool = typer.Option(
        False,
        "--web",
        help="Запустить графический веб-интерфейс (Streamlit).",
    ),
    web_host: str = typer.Option(
        "127.0.0.1",
        "--web-host",
        help="Адрес прослушивания веб-интерфейса (по умолчанию только localhost).",
    ),
    web_port: int = typer.Option(
        8501,
        "--web-port",
        help="Порт веб-интерфейса (по умолчанию 8501).",
    ),
    web_headless: bool = typer.Option(
        False,
        "--web-headless",
        help="Не открывать браузер автоматически (удобно для сервера/Kali без графики).",
    ),
):
    """Оборонительный инструмент аудита безопасности локальной сети IoT."""
    if web:
        _launch_web(web_host, web_port, web_headless)
        raise typer.Exit()

    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        raise typer.Exit()


@app.command("discover")
def discover_cmd(
    network: str = typer.Option(
        "192.168.1.0/24",
        "--network",
        "-n",
        help="Подсеть для поиска устройств в формате CIDR (только RFC 1918, например 192.168.1.0/24).",
    ),
    timeout: float = typer.Option(
        3.0,
        "--timeout",
        "-t",
        help="Таймаут ожидания ответов mDNS и ARP в секундах.",
    ),
):
    """🔎 Поиск активных IoT-устройств в локальной сети (ARP + mDNS + OUI вендоры)."""
    print_legal_disclaimer(console)

    try:
        network = str(validate_target_network(network))
    except SecurityScopeViolationError as e:
        console.print(f"[bold red]ОШИБКА ОБЛАСТИ БЕЗОПАСНОСТИ:[/bold red] {e}")
        raise typer.Exit(code=1)

    discoverer = DeviceDiscoverer(console=console)

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}[/bold cyan]"),
        console=console,
    ) as progress:
        task = progress.add_task(f"Обнаружение устройств в подсети {network}...", total=None)
        devices = asyncio.run(discoverer.discover(network, timeout=timeout))
        progress.update(task, completed=True)

    reporter.print_device_discovery(devices, network)
    try:
        path = reporter.save_discovery(devices, network)
    except OSError as exc:
        console.print(f"[red]Не удалось сохранить результаты поиска: {exc}[/red]")
        raise typer.Exit(code=1)
    console.print(f"[green]Результаты поиска сохранены в {path}[/green]")


@app.command("audit")
def audit_cmd(
    ip: str = typer.Argument(
        ...,
        help="IP-адрес целевого устройства (только RFC 1918 приватные адреса или Loopback).",
    ),
    ports: Optional[str] = typer.Option(
        None,
        "--ports",
        "-p",
        help="Список портов через запятую (по умолчанию стандартный профиль умного дома).",
    ),
    force_async: bool = typer.Option(
        False,
        "--force-async",
        help="Принудительно использовать встроенный AsyncIO-сканер вместо Nmap.",
    ),
    udp: bool = typer.Option(
        False, "--udp", help="Также проверить фиксированный профиль UDP через Nmap.",
    ),
    cve: bool = typer.Option(
        False,
        "--cve",
        help="Выполнять онлайн-поиск публичных CVE в базе NIST NVD (требует доступ в интернет).",
    ),
    nvd_key: Optional[str] = typer.Option(
        None,
        "--nvd-key",
        help="API-ключ для NIST NVD (увеличивает rate limit).",
    ),
    html: Optional[str] = typer.Option(
        None,
        "--html",
        help="Путь для экспорта итогового отчета в формате HTML (например, report.html).",
    ),
    json_path: Optional[str] = typer.Option(
        None,
        "--json",
        help="Путь для экспорта итогового отчета в формате JSON (например, report.json).",
    ),
    timeout: float = typer.Option(
        2.0,
        "--timeout",
        "-t",
        help="Таймаут подключения к каждому порту в секундах.",
    ),
):
    """🎯 Неинтрузивный аудит безопасности конкретного IoT-устройства."""
    print_legal_disclaimer(console)

    # 1. Scope validation
    try:
        validate_target_ip(ip)
    except SecurityScopeViolationError as e:
        console.print(f"[bold red]ОШИБКА ОБЛАСТИ БЕЗОПАСНОСТИ:[/bold red] {e}")
        raise typer.Exit(code=1)

    # Parse port list
    port_list: List[int] = SMART_HOME_PORTS
    if ports:
        try:
            port_list = list(dict.fromkeys(int(p.strip()) for p in ports.split(",")))
            if not all(1 <= port <= 65535 for port in port_list):
                raise ValueError
        except ValueError:
            console.print("[bold red]Ошибка:[/bold red] Укажите порты от 1 до 65535 через запятую.")
            raise typer.Exit(code=1)

    scanner = PortScanner(console=console)
    analyzer = SecurityAnalyzer(console=console, nvd_api_key=nvd_key)
    discoverer = DeviceDiscoverer(console=console)

    console.print(f"\n[bold green]Начало аудита безопасности для узла {ip}...[/bold green]\n")

    # 2. Port Scanning
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}[/bold cyan]"),
        console=console,
    ) as progress:
        task1 = progress.add_task(f"Сканирование портов умного дома на {ip}...", total=None)
        engine_name, open_ports = asyncio.run(
            scanner.scan(ip, custom_ports=port_list, timeout=timeout, force_async=force_async, include_udp=udp)
        )
        progress.update(task1, completed=True)

    all_vulns, tls_results, http_results = asyncio.run(
        analyzer.analyze_services(ip, open_ports, check_cve=cve)
    )
    if udp and "UDP недоступен" in engine_name:
        console.print("[yellow]UDP-проверка недоступна. Для неё нужен Nmap с правами на UDP-сканирование.[/yellow]")

    # 4. Resolve Device Meta (Vendor, Hostname)
    dev_hostname = discoverer._resolve_hostname(ip)
    device_info = Device(
        ip=ip,
        hostname=dev_hostname,
        vendor=advertised_vendor(dev_hostname, []) or (
            "Local Host / Gateway" if ip.startswith("127.") else "Local IoT Device"
        ),
    )

    # 5. Risk Calculation & Remediations
    risk_score, overall_risk = analyzer.calculate_risk_score(all_vulns)
    remediations = get_remediations_for_vulnerabilities(all_vulns)

    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    report = AuditReport(
        target_ip=ip,
        device=device_info,
        timestamp=now_str,
        scanner_engine=engine_name,
        ports=open_ports,
        tls_checks=tls_results,
        http_checks=http_results,
        vulnerabilities=all_vulns,
        remediations=remediations,
        risk_score=risk_score,
        overall_risk=overall_risk,
    )

    # 6. Render outputs
    reporter.print_audit_summary(report)

    try:
        reporter.save_audit(report)
        if json_path:
            reporter.export_json(report, json_path)
        if html:
            reporter.export_html(report, html)
    except OSError as exc:
        console.print(f"[red]Не удалось сохранить отчёт: {exc}[/red]")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
