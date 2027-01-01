import pytest
from types import SimpleNamespace

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.models.config import Config, HostConfig
from ssh_mcp_bridge.models.policy import Grant, PolicyDenied
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore


def host(name):
    return HostConfig(name=name, host="fixture.invalid", username="fixture",
                      private_key_path="/private/" + name, host_key_fingerprint="SHA256:" + "A"*43)


@pytest.fixture
def setup(tmp_path, monkeypatch):
    config = Config(hosts=[host("one"), host("two")], grants=[
        Grant("oidc:alice", "one", "viewer", ("host.health",)),
        Grant("oidc:operator", "one", "operator", ("service.restart",)),
    ])
    manager = SshSessionManager(config)
    calls = []
    monkeypatch.setattr(manager, "_get_or_create_session", lambda alias: SimpleNamespace(
        execute_command=lambda command: calls.append((alias, command)) or SimpleNamespace(exit_status=0)))
    state = StateStore(tmp_path / "state" / "state.db")
    return manager, McpService(manager, state), calls


@pytest.mark.parametrize("subject,alias,operation,args", [
    (None, "one", "host.health", {}),
    ("oidc:bob", "one", "host.health", {}),
    ("oidc:alice", "two", "host.health", {}),
    ("oidc:alice", "one", "raw", {}),
    ("oidc:alice", "one", "host.health", {"check": "ssh;id"}),
    ("oidc:alice", "one", "host.health", {"check": "ssh", "command": "id"}),
    ("oidc:operator", "one", "service.restart", {"service": "mcpz"}),
    ("local-stdio", "one", "host.health", {}),
])
def test_direct_execution_boundary_denies_before_ssh(setup, subject, alias, operation, args):
    manager, _, calls = setup
    reset = current_subject.set(subject)
    try:
        with pytest.raises(PolicyDenied):
            manager.execute_operation(alias, operation, args)
    finally:
        current_subject.reset(reset)
    assert calls == []


def test_allowed_service_audit_and_safe_projection(setup):
    manager, service, calls = setup
    reset = current_subject.set("oidc:alice")
    try:
        assert service.list_hosts() == [{"name": "one"}]
        assert service.host_health("one") == {"host": "one", "check": "ssh", "healthy": True}
        with pytest.raises(PolicyDenied):
            service.host_health("two")
        with pytest.raises(PolicyDenied):
            service.upload_file("one", "/private/one", "/tmp/file")
    finally:
        current_subject.reset(reset)
    assert calls == [("one", "/bin/true")]
    assert sum(e["outcome"] == "denied" for e in service.state.export_audit()) == 2


def test_unknown_host_and_invalid_grant_role():
    with pytest.raises(ValueError):
        Config(hosts=[host("one")], grants=[Grant("oidc:alice", "two", "viewer", ("host.health",))])
    with pytest.raises(ValueError):
        Grant("oidc:alice", "one", "viewer", ("service.restart",))
