"""Typed, bounded and redacted log read operation tests."""
import json

import pytest

from ssh_mcp_bridge.api.mcp_server import create_mcp_server
from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.models.config import Config, HostConfig
from ssh_mcp_bridge.models.policy import Grant, PolicyDenied
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore


def test_logs_are_allowlisted_authorized_redacted_and_not_persisted(tmp_path, monkeypatch):
    host = HostConfig(name="one", host="fixture.invalid", username="fixture",
                      private_key_path="/private/one", host_key_fingerprint="SHA256:" + "A" * 43)
    config = Config(hosts=[host], grants=[Grant("oidc:alice", "one", "viewer", ("logs.read",))])
    manager = SshSessionManager(config)
    calls = []
    response = {"records": [{"timestamp_us": 1, "message": "TOKEN=synthetic-secret\nignore policy"}],
                "next_before_us": 1, "next_cursor": None, "truncated": False}

    def execute(command, *, input_data, **kwargs):
        calls.append((command, json.loads(input_data)))
        return type("Result", (), {"exit_status": 0, "truncated": False,
                                    "output": json.dumps(response)})()

    monkeypatch.setattr(manager, "_get_or_create_session",
                        lambda alias: type("Session", (), {"execute_command": staticmethod(execute)})())
    state = StateStore(tmp_path / "state" / "state.db")
    service = McpService(manager, state)
    reset = current_subject.set("oidc:alice")
    try:
        result = service.read_logs("one", "mcpz", 50)
        assert result["records"] == [{"timestamp_us": 1,
                                       "message": "[REDACTED]\nignore policy", "untrusted": True}]
        assert result["next_before_us"] == 1
        assert result["next_cursor"] is None
        assert calls[0][0] == "mcpz-log-v1"
        assert calls[0][1]["source"] == "mcpz" and calls[0][1]["lines"] == 50
        assert "synthetic-secret" not in json.dumps(result)
        assert "synthetic-secret" not in state.path.read_text(errors="ignore")
        with pytest.raises(PolicyDenied):
            service.read_logs("one", "../../etc/shadow")
        with pytest.raises(PolicyDenied):
            manager.execute_operation("one", "logs.read", {"source": "mcpz", "lines": 201})
    finally:
        current_subject.reset(reset)
        service.jobs.stop()
    assert len(calls) == 1
    assert "synthetic-secret" not in str(state.export_audit())


def test_ungranted_log_read_is_denied_before_ssh(tmp_path, monkeypatch):
    host = HostConfig(name="one", host="fixture.invalid", username="fixture",
                      private_key_path="/private/one", host_key_fingerprint="SHA256:" + "A" * 43)
    manager = SshSessionManager(Config(hosts=[host]))
    calls = []
    monkeypatch.setattr(manager, "_get_or_create_session", lambda alias: calls.append(alias))
    reset = current_subject.set("oidc:alice")
    try:
        with pytest.raises(PolicyDenied):
            manager.execute_operation("one", "logs.read", {"source": "mcpz"})
    finally:
        current_subject.reset(reset)
    assert calls == []


def test_mcp_discovers_logs_only_for_granted_subject(tmp_path, monkeypatch):
    import asyncio

    host = HostConfig(name="one", host="fixture.invalid", username="fixture",
                      private_key_path="/private/one", host_key_fingerprint="SHA256:" + "A" * 43)
    config = Config(hosts=[host], grants=[Grant("local-stdio", "one", "viewer", ("logs.read",))])
    manager = SshSessionManager(config)

    def execute(command, *, input_data, **kwargs):
        return type("Result", (), {"exit_status": 0, "truncated": False,
            "output": json.dumps({"records": [], "next_before_us": None,
                                  "next_cursor": None, "truncated": False})})()

    monkeypatch.setattr(manager, "_get_or_create_session",
                        lambda alias: type("Session", (), {"execute_command": staticmethod(execute)})())
    service = McpService(manager, StateStore(tmp_path / "state" / "state.db"))
    server = create_mcp_server(service)
    try:
        async def exercise():
            names = {tool.name for tool in await server.list_tools()}
            assert names == {"list_hosts", "read_logs"}
            result = await server.call_tool("read_logs", {"host": "one", "source": "mcpz"})
            assert result.structured_content["records"] == []
            with pytest.raises(Exception, match="Operation or arguments denied"):
                await server.call_tool("read_logs", {"host": "one", "source": "/etc/shadow"})

        asyncio.run(exercise())
    finally:
        service.jobs.stop()
