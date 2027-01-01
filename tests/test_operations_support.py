"""Readiness, backup, retention and shutdown of the gateway."""
import json
import sqlite3
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import ssh_mcp_bridge.app as app_module
from ssh_mcp_bridge import admin
from ssh_mcp_bridge.api.http_server import create_http_server
from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.models.config import Config, OAuthConfig, SecurityConfig, ServerConfig
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.state import StateStore


@pytest.fixture
def service(tmp_path):
    path = tmp_path.resolve() / "state" / "state.db"
    server = ServerConfig(host="0.0.0.0", enable_http=True, auth_mode="oidc", allowed_hosts=["mcp.example.com"], oauth=OAuthConfig(
        enabled=True, issuer="https://idp.example.com/", audience="a", jwks_uri="https://idp.example.com/jwks", base_url="https://mcp.example.com"))
    manager = SshSessionManager(Config(server=server, security=SecurityConfig(state_path=str(path))))
    manager.start()
    built = McpService(manager, StateStore(path))
    yield built
    built.jobs.stop()
    manager.stop()


def call(service, client=("127.0.0.1", 5000), **headers):
    app = create_http_server(service, service.session_manager.config.server)
    return TestClient(app, base_url="http://127.0.0.1:8080", client=client).get("/ready", headers=headers)


def test_readiness_reflects_real_state_and_stays_local(service):
    good = call(service)
    assert good.status_code == 200 and good.json()["status"] == "ready"
    assert call(service, client=("172.30.87.1", 5000)).status_code == 404
    assert call(service, **{"X-Forwarded-For": "127.0.0.1"}).status_code == 404
    service.state.path.chmod(0o644)
    assert call(service).status_code == 503
    service.state.path.chmod(0o600)
    service.jobs.stop()
    assert call(service).status_code == 503


def test_readiness_fails_on_a_full_volume(service, monkeypatch):
    from ssh_mcp_bridge.storage import state
    monkeypatch.setattr(state.shutil, "disk_usage", lambda _p: SimpleNamespace(free=1))
    assert call(service).status_code == 503


def insert(state, name, job_state, age_days):
    stamp = int(time.time()) - age_days * 86400
    with state.transaction() as conn:
        conn.execute("INSERT INTO plans VALUES (?,?,?,?,?,?,?,?,?)", (name, "a", "h", "o", "{}", "d" * 64, "high", stamp + 300, stamp))
        if job_state:
            conn.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,?)", ("ap" + name, name, "b", "d" * 64, "consumed", stamp, stamp))
            conn.execute("""INSERT INTO jobs(id,plan_id,actor,host,operation,idempotency_key,state,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?)""", ("job" + name, name, "a", "h", "o", name, job_state, stamp, stamp))
            conn.execute("INSERT INTO audit_events VALUES (?,?,?,?,?,?,?,?,?)", ("au" + name, "a", "h", "job", "allowed", "c", "job" + name, "ap" + name, stamp))


def test_prune_keeps_recent_and_uncertain_work(service):
    state = service.state
    for values in (("old", "succeeded", 60), ("uncertain", "outcome_unknown", 60), ("recent", "succeeded", 1), ("undecided", None, 60)):
        insert(state, *values)
    assert state.prune_history(retention_days=30) == {"audit_events": 1, "jobs": 1, "approvals": 1, "plans": 2}
    with state.transaction() as conn:
        assert {r[0] for r in conn.execute("SELECT id FROM plans")} == {"uncertain", "recent"}
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    with pytest.raises(ValueError):
        state.prune_history(retention_days=1)


def test_backup_verify_and_damage_detection(service, tmp_path, capsys):
    insert(service.state, "kept", "succeeded", 1)
    private = tmp_path.resolve() / "backups"
    target, argv = private / "one.db", ["--state", str(service.state.path)]
    assert admin.main([*argv, "backup", str(target)]) == 0
    assert json.loads(capsys.readouterr().out)["jobs"] == 1
    assert admin.main([*argv, "backup", str(target)]) == 1  # never overwrites
    assert admin.main(["verify", str(target)]) == 0
    restored = StateStore(target)
    assert restored.export_audit()[0]["id"] == "aukept"
    with open(target, "r+b") as handle:
        handle.seek(4096)
        handle.write(b"\xff" * 4096)
    assert admin.main(["verify", str(target)]) == 1
    assert admin.main(["--state", str(tmp_path / "missing.db"), "prune", "--days", "30"]) == 1
    assert not (tmp_path / "missing.db").exists()
    with pytest.raises(sqlite3.Error):
        sqlite3.connect(target).execute("SELECT * FROM missing")


def test_ready_command_fails_when_nothing_listens():
    with pytest.raises(SystemExit, match="not ready"):
        admin.main(["ready", "--port", "1"])


def test_application_always_shuts_down(monkeypatch, tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text("server: {}\n")
    calls = []

    class Fake:
        def __init__(self, _config): pass
        def initialize(self): calls.append("initialize")
        def run(self): raise KeyboardInterrupt
        def shutdown(self): calls.append("shutdown")
    monkeypatch.setattr(app_module, "Application", Fake)
    monkeypatch.setattr("sys.argv", ["mcpz", str(config)])
    with pytest.raises(SystemExit) as stopped:
        app_module.main()
    assert stopped.value.code == 0 and calls == ["initialize", "shutdown"]
