"""Typed system inventory remains bounded and exposes no command arguments."""
import importlib.util
import json
from pathlib import Path

import pytest

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.core.ssh_session import SshConnectionError
from ssh_mcp_bridge.models.config import Config, HostConfig
from ssh_mcp_bridge.models.policy import Grant, PolicyDenied
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore


def load_helper():
    path = Path(__file__).parents[1] / "deploy/target/system_inventory.py"
    spec = importlib.util.spec_from_file_location("system_inventory_helper", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_target_inventory_uses_fixed_argv_and_never_reads_process_arguments(monkeypatch):
    helper = load_helper()
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if argv[0].endswith("uname"):
            return "Linux x86_64\n"
        if argv[0].endswith("uptime"):
            return "up 1 hour\n"
        if argv[0].endswith("df"):
            return "Filesystem 1B-blocks Used Available Capacity Mounted on\n/dev/root 1000 400 600 40% /\n"
        if argv[0].endswith("ps"):
            return "1 systemd 0.0 0.1\n2 python 1.2 0.4\n"
        if argv[0].endswith("systemctl"):
            return "mcpz-managed.service loaded active running MCPZ\n"
        return None

    monkeypatch.setattr(helper, "run", run)
    monkeypatch.setattr(helper.Path, "read_text", lambda path: {
        "/proc/loadavg": "0.1 0.2 0.3 1/2 3",
        "/proc/stat": "cpu0 1 2\ncpu1 3 4\n",
        "/proc/uptime": "3600.0 7200.0",
        "/proc/meminfo": "MemTotal: 1000 kB\nMemAvailable: 500 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
    }[str(path)])
    data = helper.collect()
    assert data["system"]["cpu_count"] == 2
    assert data["memory"]["total_bytes"] == 1024000
    assert data["processes"][0]["name"] == "systemd"
    assert "args" not in json.dumps(data).lower()
    assert all("args" not in " ".join(argv) for argv in calls)
    assert calls[0] == ["/usr/bin/uname", "-srm"]
    assert calls[1] == ["/usr/bin/uptime", "-p"]
    assert calls[2] == ["/usr/bin/df", "-P", "-B1", "/"]
    assert calls[3] == ["/usr/bin/ps", "-eo", "pid=,comm=,pcpu=,pmem=", "--sort=-pcpu"]


def test_target_fixed_command_output_is_hard_capped():
    helper = load_helper()
    assert helper.run(["/usr/bin/printf", "012345"], cap=5) is None
    assert helper.run(["/usr/bin/printf", "safe"], cap=5) == "safe"


def test_inventory_grant_required_and_untrusted_payload_rejected(tmp_path, monkeypatch):
    host = HostConfig(name="one", host="fixture.invalid", username="fixture",
                      private_key_path="/private/one", host_key_fingerprint="SHA256:" + "A" * 43)
    config = Config(hosts=[host], grants=[Grant("oidc:alice", "one", "viewer", ("system.inventory",))])
    manager = SshSessionManager(config)
    good = {"timestamp": 123, "system": {"platform": "Linux x86_64", "cpu_count": 2,
            "load_average": [0.1, 0.2, 0.3], "uptime_seconds": 55.0, "uptime": "up 1 minute"},
            "memory": {"total_bytes": 1000, "available_bytes": 500,
                       "swap_total_bytes": 0, "swap_free_bytes": 0},
            "disk": {"filesystem": "/dev/root", "total_bytes": 1000, "used_bytes": 400,
                     "available_bytes": 600, "mount": "/"},
            "processes": [{"pid": 1, "name": "init", "cpu_percent": 0.0, "memory_percent": 0.1}],
            "services": [{"name": "mcpz-managed.service", "load": "loaded", "active": "active", "sub": "running"}],
            "errors": []}
    def execute(command, **kwargs):
        assert command == "mcpz-inventory-v1"
        return type("Result", (), {"exit_status": 0, "truncated": False,
                                     "output": json.dumps(good)})()
    monkeypatch.setattr(manager, "_get_or_create_session",
                        lambda alias: type("Session", (), {"execute_command": staticmethod(execute)})())
    state = StateStore(tmp_path / "state" / "state.db")
    service = McpService(manager, state)
    token = current_subject.set("oidc:alice")
    try:
        result = service.system_inventory("one")
        assert result["host"] == "one" and result["memory"]["total_bytes"] == 1000
        good["processes"][0]["args"] = "TOKEN=should-not-pass"
        with pytest.raises(PolicyDenied):
            service.system_inventory("one")
    finally:
        current_subject.reset(token)
        service.jobs.stop()
    assert "should-not-pass" not in str(state.export_audit())

    denied_manager = SshSessionManager(config)
    monkeypatch.setattr(denied_manager, "_get_or_create_session",
                        lambda alias: (_ for _ in ()).throw(
                            SshConnectionError(alias, OSError("private endpoint detail"))))
    denied_service = McpService(denied_manager, StateStore(tmp_path / "unreachable" / "state.db"))
    token = current_subject.set("oidc:alice")
    try:
        unreachable = denied_service.system_inventory("one")
        assert unreachable["health"] == "unreachable"
        assert unreachable["errors"] == ["ssh_unreachable"]
        assert "private endpoint detail" not in str(unreachable)
    finally:
        current_subject.reset(token)
        denied_service.jobs.stop()

    denied = SshSessionManager(Config(hosts=[host]))
    calls = []
    monkeypatch.setattr(denied, "_get_or_create_session", lambda alias: calls.append(alias))
    token = current_subject.set("oidc:alice")
    try:
        with pytest.raises(PolicyDenied):
            denied.execute_operation("one", "system.inventory", {})
    finally:
        current_subject.reset(token)
    assert calls == []
