"""Idempotency, cancellation, bounds, recovery and ownership of durable jobs."""
import threading
import time
import uuid
from types import SimpleNamespace

import pytest

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.core.ssh_session import OutcomeUnknown
from ssh_mcp_bridge.models.config import Config, HostConfig
from ssh_mcp_bridge.models.policy import Grant, PolicyDenied
from ssh_mcp_bridge.services.jobs import JobRunner
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore, actor_reference


def make_runner(tmp_path, monkeypatch):
    hosts = [HostConfig(name=alias, host="fixture.invalid", username="fixture",
                        private_key_path="/private/"+alias, host_key_fingerprint="SHA256:"+"A"*43)
             for alias in ("one", "two")]
    manager = SshSessionManager(Config(hosts=hosts, grants=[
        Grant("oidc:alice", "one", "viewer", ("host.health",)),
        Grant("oidc:bob", "one", "viewer", ("host.health",))]))
    entered = threading.Event()
    calls = []

    def execute(command, *, cancel):
        calls.append(command)
        entered.set()
        if cancel.wait(3):
            raise OutcomeUnknown("Cancelled")
        return SimpleNamespace(exit_status=0, truncated=False)

    monkeypatch.setattr(manager, "_get_or_create_session", lambda alias: SimpleNamespace(execute_command=execute))
    state = StateStore(tmp_path / "state" / "state.db")
    return manager, state, JobRunner(manager, state), entered, calls


def test_capacity_idempotency_cancel_and_owner(tmp_path, monkeypatch):
    manager, state, runner, entered, calls = make_runner(tmp_path, monkeypatch)
    reset = current_subject.set("oidc:alice")
    try:
        key = str(uuid.uuid4())
        job = runner.submit("one", "host.health", {"check": "ssh"}, key)
        assert entered.wait(2)
        assert runner.submit("one", "host.health", {"check": "ssh"}, key)["id"] == job["id"]
        with pytest.raises(PolicyDenied):
            runner.submit("one", "host.health", {"check": "uptime"}, key)
        with pytest.raises(PolicyDenied, match="capacity"):
            runner.submit("one", "host.health", {})
        with pytest.raises(ValueError, match="already has a worker"):
            JobRunner(manager, state)
        with state.transaction() as conn:
            before = tuple(conn.execute("SELECT state, cancel_requested, updated_at FROM jobs WHERE id=?", (job["id"],)).fetchone())
        assert runner.status(job["id"])["id"] == job["id"]
        with state.transaction() as conn:
            assert tuple(conn.execute("SELECT state, cancel_requested, updated_at FROM jobs WHERE id=?", (job["id"],)).fetchone()) == before
        other = current_subject.set("oidc:bob")
        try:
            with pytest.raises(PolicyDenied):
                runner.status(job["id"])
            with pytest.raises(PolicyDenied):
                runner.status(job["id"], cancel=True)
        finally:
            current_subject.reset(other)
        assert runner.status(job["id"], cancel=True)["cancel_requested"]
        for _ in range(100):
            status = runner.status(job["id"])
            if status["state"] == "outcome_unknown":
                break
            time.sleep(0.01)
        assert status["state"] == "outcome_unknown"
        assert calls == ["/bin/true"]
    finally:
        current_subject.reset(reset)
        runner.stop()


def test_restart_does_not_replay(tmp_path, monkeypatch):
    manager, state, runner, _, calls = make_runner(tmp_path, monkeypatch)
    runner.stop()
    with state.transaction() as conn:
        for status in ("queued", "running"):
            conn.execute("""INSERT INTO jobs(id,actor,host,operation,idempotency_key,state,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?)""", (str(uuid.uuid4()), actor_reference("oidc:alice"), "one",
                    "host.health", str(uuid.uuid4()), status, 1, 1))
    restarted = JobRunner(manager, state)
    try:
        with state.transaction() as conn:
            assert {row[0] for row in conn.execute("SELECT state FROM jobs")} == {"cancelled", "outcome_unknown"}
        assert calls == []
    finally:
        restarted.stop()
