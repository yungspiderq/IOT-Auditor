"""Tests for the Typer CLI, including the global --web flag."""

import json
import sys
import types

import pytest
import typer
from typer.testing import CliRunner

import iot_auditor.cli as cli
from iot_auditor.models import Device

runner = CliRunner()


def test_help_lists_web_flag():
    result = runner.invoke(cli.app, ["--help"])
    assert result.exit_code == 0
    assert "--web" in result.output
    assert "--web-port" in result.output
    assert "--web-headless" in result.output


def test_version_flag():
    result = runner.invoke(cli.app, ["--version"])
    assert result.exit_code == 0
    assert "localauditor" in result.output


def test_web_flag_invokes_launcher(monkeypatch):
    captured = {}

    def fake_launch(host, port, headless):
        captured.update(host=host, port=port, headless=headless)

    monkeypatch.setattr(cli, "_launch_web", fake_launch)

    result = runner.invoke(
        cli.app,
        ["--web", "--web-port", "8599", "--web-headless"],
    )

    assert result.exit_code == 0
    assert captured == {"host": "127.0.0.1", "port": 8599, "headless": True}


def test_launch_web_rejects_invalid_port(monkeypatch):
    monkeypatch.setitem(sys.modules, "streamlit", types.ModuleType("streamlit"))

    with pytest.raises(typer.Exit) as exc_info:
        cli._launch_web("127.0.0.1", 0, True)

    assert exc_info.value.exit_code == 1


def test_launch_web_builds_streamlit_command(monkeypatch):
    # Avoid importing the real Streamlit when this test runs in a minimal env.
    monkeypatch.setitem(sys.modules, "streamlit", types.ModuleType("streamlit"))

    captured = {}

    def fake_run(cmd, env=None, check=False):
        captured["cmd"] = cmd
        captured["env"] = env
        return 0

    monkeypatch.setattr(cli.subprocess, "run", fake_run)

    cli._launch_web("127.0.0.1", 8599, True)

    cmd = captured["cmd"]
    assert cmd[:4] == [sys.executable, "-m", "streamlit", "run"]
    assert cmd[4].endswith("web_app.py")
    assert "--server.address" in cmd
    assert "127.0.0.1" in cmd
    assert "--server.port" in cmd
    assert "8599" in cmd
    assert "true" in cmd
    assert captured["env"]["STREAMLIT_BROWSER_GATHER_USAGE_STATS"] == "false"


def test_audit_saves_both_formats_by_default(monkeypatch, tmp_path):
    async def mock_scan(self, ip, **kwargs):
        return "test engine", []

    monkeypatch.setenv("IOT_AUDITOR_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(cli.PortScanner, "scan", mock_scan)
    monkeypatch.setattr(cli.DeviceDiscoverer, "_resolve_hostname", lambda self, ip: "")

    result = runner.invoke(cli.app, ["audit", "127.0.0.1"])

    assert result.exit_code == 0, result.output
    directory = tmp_path / "reports" / "audit"
    json_path, = directory.glob("*.json")
    assert json.loads(json_path.read_text(encoding="utf-8"))["target_ip"] == "127.0.0.1"
    assert json_path.with_suffix(".html").is_file()


def test_discover_saves_a_device_inventory(monkeypatch, tmp_path):
    async def mock_discover(self, network, timeout):
        return [Device(ip="127.0.0.1", vendor="Shelly")]

    monkeypatch.setenv("IOT_AUDITOR_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(cli.DeviceDiscoverer, "discover", mock_discover)

    result = runner.invoke(cli.app, ["discover", "--network", "127.0.0.0/24"])

    assert result.exit_code == 0, result.output
    json_path, = (tmp_path / "reports" / "discovery").glob("*.json")
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["network"] == "127.0.0.0/24"
    assert payload["devices"][0]["vendor"] == "Shelly"
