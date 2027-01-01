"""No real writes: synthetic adapter proves approval state machine."""
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from types import SimpleNamespace

import pytest

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.models.config import Config, HostConfig, SecurityConfig
from ssh_mcp_bridge.models.policy import CATALOG, Grant, PolicyDenied
from ssh_mcp_bridge.services import approvals as approval_module
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore


def host(name):
    return HostConfig(name=name, host="fixture.invalid", username="fixture",
                      private_key_path="/private/" + name, host_key_fingerprint="SHA256:"+"A"*43)


@pytest.fixture
def setup(tmp_path, monkeypatch):
    manager = SshSessionManager(Config(hosts=[host("one"), host("two")], grants=[
        Grant("oidc:requester", "one", "operator", ("service.restart",)),
        Grant("oidc:approver", "one", "approver", ("service.restart",)),
        Grant("oidc:other", "two", "approver", ("service.restart",)),
    ], security=SecurityConfig(writes_enabled=True, state_path=str(tmp_path / "state" / "state.db"))))
    calls = []
    baseline = ["a"*64]
    monkeypatch.setitem(CATALOG, "service.restart", replace(CATALOG["service.restart"], enabled=True))
    monkeypatch.setattr(manager, "preview_write_precondition", lambda *a: baseline[0])
    monkeypatch.setattr(manager, "execute_approved_operation", lambda *a, **kw:
                        calls.append((a, kw["preconditions"])) or {"exit_code": 0, "truncated": False})
    service = McpService(manager, StateStore(tmp_path / "state" / "state.db"))
    reset = current_subject.set("oidc:requester")
    try:
        yield manager, service, baseline, calls
    finally:
        current_subject.reset(reset)
        service.jobs.stop()


def preview(service):
    return service.plan_operation("one", "service.restart", "mcpz")


def decide(service, plan, operator="oidc:approver", decision="approve"):
    return service.approvals.decide(plan["plan"]["id"], operator, plan["digest"], decision)


def test_concurrent_decision_exactly_once_and_no_raw_bypass(setup):
    manager, service, _, calls = setup
    plan = preview(service)
    assert not calls
    with pytest.raises(PolicyDenied):
        manager.execute_operation("one", "service.restart", {"service": "mcpz"})
    with pytest.raises(PolicyDenied):
        service.jobs.submit("one", "service.restart", {"service": "mcpz"})
    def attempt():
        try:
            return decide(service, plan)
        except PolicyDenied:
            return None
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: attempt(), range(2)))
    result = next(x for x in outcomes if x)
    assert sum(x is not None for x in outcomes) == 1
    for _ in range(100):
        status = service.job_status(result["job_id"])
        if status["state"] not in {"queued", "running"}:
            break
        time.sleep(0.01)
    assert status["state"] == "succeeded" and len(calls) == 1
    with pytest.raises(PolicyDenied):
        decide(service, plan)
    with service.state.transaction() as conn:
        assert conn.execute("SELECT count(*) FROM approvals WHERE state='consumed'").fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM jobs").fetchone()[0] == 1


def test_wrong_actor_host_digest_rejection_and_kill_switch(setup):
    manager, service, _, calls = setup
    plan = preview(service)
    for operator in ("oidc:requester", "oidc:other", "oidc:unknown"):
        with pytest.raises(PolicyDenied):
            decide(service, plan, operator)
    with pytest.raises(PolicyDenied):
        decide(service, {**plan, "digest": "b"*64})
    manager.config.security.writes_enabled = False
    with pytest.raises(PolicyDenied):
        decide(service, plan)
    assert decide(service, plan, decision="reject")["state"] == "rejected"
    manager.config.security.writes_enabled = True
    with pytest.raises(PolicyDenied):
        decide(service, plan)
    assert not calls


def test_expired_and_tampered_plans_fail_closed(setup, monkeypatch):
    _, service, _, calls = setup
    plan = preview(service)
    with monkeypatch.context() as patch:
        patch.setattr(approval_module, "time", SimpleNamespace(time=lambda: plan["plan"]["expires_at"] + 1))
        with pytest.raises(PolicyDenied):
            decide(service, plan)
    with service.state.transaction() as conn:
        # Simulate privileged DB tampering after bypassing the immutable trigger.
        conn.execute("DROP TRIGGER immutable_plan")
        conn.execute("UPDATE plans SET canonical_payload='{}' WHERE id=?", (plan["plan"]["id"],))
    with pytest.raises(PolicyDenied):
        decide(service, plan)
    assert not calls


@pytest.mark.parametrize("change", ["baseline", "kill", "sentinel", "requester", "approver", "host"])
def test_worker_revalidates_after_approval(setup, monkeypatch, change):
    manager, service, baseline, calls = setup
    plan = preview(service)
    queued = []
    monkeypatch.setattr(service.jobs.pool, "submit", lambda *a: queued.append(a))
    decision = decide(service, plan)
    if change == "baseline":
        baseline[0] = "b"*64
    elif change == "kill":
        manager.config.security.writes_enabled = False
    elif change == "sentinel":
        (service.state.path.parent / "STOP_WRITES").touch(mode=0o600)
    elif change in {"requester", "approver"}:
        manager.config.grants[:] = [g for g in manager.config.grants if g.subject != "oidc:" + change]
    else:
        manager.config.hosts[0] = replace(manager.config.hosts[0], host="changed.invalid")
    func, *args = queued[0]
    func(*args)
    with service.state.transaction() as conn:
        assert conn.execute("SELECT state FROM jobs WHERE id=?", (decision["job_id"],)).fetchone()[0] == "failed"
    assert not calls
