"""Reporting module for displaying terminal results and exporting JSON/HTML reports."""

import json
import os
import sys
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from uuid import uuid4

from jinja2 import Environment, FileSystemLoader
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from iot_auditor.models import AuditReport, Device, RiskLevel
from iot_auditor.resources import runtime_data_dir
from iot_auditor.resources import template_dir as bundled_template_dir


def setup_console() -> Console:
    """Create a Rich Console instance with Windows UTF-8 safety."""
    if sys.platform == "win32":
        try:
            if hasattr(sys.stdout, "reconfigure"):
                sys.stdout.reconfigure(encoding="utf-8")
            if hasattr(sys.stderr, "reconfigure"):
                sys.stderr.reconfigure(encoding="utf-8")
        except Exception:
            pass
    return Console(highlight=False)


class ReportGenerator:
    """Handles terminal formatting, JSON persistence, and Jinja2 HTML rendering."""

    def __init__(self, console: Optional[Console] = None):
        self.console = console or setup_console()

    def print_device_discovery(self, devices: list[Device], network: str) -> None:
        """Display discovered devices in a clean Rich table."""
        table = Table(
            title=f"🔎 Обнаруженные активные устройства в подсети {network} ({len(devices)})",
            border_style="cyan",
            show_header=True,
            header_style="bold magenta",
        )
        table.add_column("IP-адрес", style="bold green", no_wrap=True)
        table.add_column("MAC-адрес", style="yellow")
        table.add_column("Производитель (Вендор)", style="white")
        table.add_column("Hostname / Имя", style="dim cyan")
        table.add_column("mDNS / Сервисы IoT", style="cyan")

        for d in devices:
            mdns_str = ", ".join(d.mdns_services[:3]) if d.mdns_services else "-"
            table.add_row(
                d.ip,
                d.mac or "-",
                d.vendor or "Unknown",
                d.hostname or "-",
                mdns_str,
            )

        self.console.print(table)

    def print_audit_summary(self, report: AuditReport) -> None:
        """Display comprehensive terminal audit results."""
        risk_color = report.overall_risk.color

        summary_text = (
            f"[bold]Целевой узел:[/bold] {report.target_ip}\n"
            f"[bold]Производитель:[/bold] {report.device.vendor or 'Не определен'}\n"
            f"[bold]MAC-адрес:[/bold] {report.device.mac or '-'}\n"
            f"[bold]Hostname:[/bold] {report.device.hostname or '-'}\n"
            f"[bold]Движок сканирования:[/bold] {report.scanner_engine}\n"
            f"[bold]Дата аудита:[/bold] {report.timestamp}\n"
            f"[bold]Индекс риска:[/bold] [{risk_color}]{report.risk_score} / 100 ({report.overall_risk.value})[/{risk_color}]"
        )
        self.console.print(Panel(summary_text, title="🎯 РЕЗУЛЬТАТЫ АУДИТА БЕЗОПАСНОСТИ", border_style="cyan"))

        # 1. Ports Table
        ports_table = Table(
            title=f"🔌 Открытые порты и сервисы ({len(report.ports)})",
            border_style="blue",
            show_header=True,
            header_style="bold blue",
        )
        ports_table.add_column("Порт", style="bold green")
        ports_table.add_column("Протокол", style="dim")
        ports_table.add_column("Служба", style="yellow")
        ports_table.add_column("Версия / ПО", style="cyan")
        ports_table.add_column("Баннер", style="dim white")

        for p in report.ports:
            product_ver = f"{p.product} {p.version}".strip() or "-"
            banner_preview = p.banner[:50] + "..." if len(p.banner) > 50 else (p.banner or "-")
            ports_table.add_row(str(p.port), p.protocol, p.service_name, product_ver, banner_preview)

        self.console.print(ports_table)

        # 2. Vulnerabilities Table
        if report.vulnerabilities:
            vuln_table = Table(
                title=f"⚠️ Обнаруженные проблемы и риски ({len(report.vulnerabilities)})",
                border_style="red",
                show_header=True,
                header_style="bold red",
            )
            vuln_table.add_column("ID", style="dim", no_wrap=True)
            vuln_table.add_column("Уровень", no_wrap=True)
            vuln_table.add_column("CVSS", justify="right")
            vuln_table.add_column("Порт", justify="center")
            vuln_table.add_column("Название проблемы")

            for v in report.vulnerabilities:
                sev_styled = f"[{v.severity.color}]{v.severity.value}[/{v.severity.color}]"
                vuln_table.add_row(
                    v.id,
                    sev_styled,
                    f"{v.cvss_score:.1f}" if v.cvss_score else "—",
                    str(v.affected_port or "-"),
                    v.title,
                )
            self.console.print(vuln_table)
        else:
            self.console.print("[green]✔ В проверенных сервисах совпадений с базой и замечаний не найдено.[/green]")

        # 3. Remediation Highlights
        if report.remediations:
            self.console.print("\n[bold yellow]🛠️ Рекомендации по устранению рисков:[/bold yellow]")
            for r in report.remediations[:4]:
                self.console.print(f"• [bold {r.severity.color}][{r.category}][/bold {r.severity.color}] {r.title}")
                for step in r.action_steps[:2]:
                    self.console.print(f"    [dim]{step}[/dim]")

    def save_discovery(self, devices: list[Device], network: str) -> Path:
        """Save a complete discovery result, including an empty device list."""
        now = datetime.now(timezone.utc)
        path = runtime_data_dir() / "reports" / "discovery" / (
            f"{now:%Y%m%dT%H%M%SZ}_{network.replace('/', '-')}_{uuid4().hex[:12]}.json"
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "network": network,
            "timestamp": now.isoformat(),
            "devices": [device.model_dump(mode="json") for device in devices],
        }
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return path

    def save_audit(self, report: AuditReport) -> tuple[Path, Path]:
        """Save JSON and HTML copies of an audit in the application data directory."""
        now = datetime.now(timezone.utc)
        destination = runtime_data_dir() / "reports" / "audit" / (
            f"{now:%Y%m%dT%H%M%SZ}_{report.target_ip.replace(':', '-')}_{uuid4().hex[:12]}"
        )
        json_path = destination.with_name(destination.name + ".json")
        html_path = destination.with_name(destination.name + ".html")
        self.export_json(report, str(json_path))
        self.export_html(report, str(html_path))
        return json_path, html_path

    def export_json(self, report: AuditReport, output_path: str) -> None:
        """Export report data to JSON."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(report.model_dump_json(indent=2))
        self.console.print(f"[bold green]✔ JSON отчет успешно сохранен:[/bold green] {path.resolve()}")

    def export_html(self, report: AuditReport, output_path: str) -> None:
        """Render and export report using Jinja2 HTML template."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        template_dirs = [
            bundled_template_dir(),
            Path.cwd() / "templates",
        ]
        template_dir = next((d for d in template_dirs if d.exists()), None)
        if not template_dir:
            raise FileNotFoundError("Каталог templates/ с шаблоном report_template.html не найден.")

        env = Environment(loader=FileSystemLoader(str(template_dir)), autoescape=True)
        template = env.get_template("report_template.html")
        rendered = template.render(report=report)

        with open(path, "w", encoding="utf-8") as f:
            f.write(rendered)

        self.console.print(f"[bold green]✔ Графический HTML отчет успешно сохранен:[/bold green] {path.resolve()}")
