"""Gateway boundary for typed target operations: grants, binding, redaction, outcomes."""
import asyncio
import base64
import importlib
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ssh_mcp_bridge.api.mcp_server import create_mcp_server
from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.models.config import Config, HostConfig, SecurityConfig
from ssh_mcp_bridge.models.operations import TARGET_OPERATIONS, TARGET_TOOLS
from ssh_mcp_bridge.models.policy import Grant, PolicyDenied, TargetDenied
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore

CHANGE = {"service": "nginx.service", "action": "restart"}


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    signer = tmp_path / "signer.pem"
    signer.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    signer.chmod(0o600)
    host = HostConfig(name="one", host="fixture.invalid", username="mcpz-agent", private_key_path="/private/one",
                      host_key_fingerprint="SHA256:" + "A" * 43, privileged_operations=True)
    path = tmp_path / "state" / "state.db"
    manager = SshSessionManager(Config(hosts=[host], grants=[
        Grant("oidc:viewer", "one", "viewer", ("services.list",)),
        Grant("oidc:requester", "one", "operator", ("services.change", "services.list")),
        Grant("oidc:approver", "one", "approver", ("services.change",)),
    ], security=SecurityConfig(writes_enabled=True, state_path=str(path), approval_signing_key_path=str(signer))))
    responses = {"mcpz-op-plan-v1": (0, {"status": "ok", "state": "a" * 64, "preview": {"note": "reviewed service restart"}}),
                 "mcpz-op-query-v1": (0, {"status": "ok", "result": {"log": "PASSWORD=hunter2"}}),
                 "mcpz-op-apply-v1": (0, {"status": "succeeded", "result": {"active": "active"}})}
    calls = []

    def execute(command, *, input_data=None, cancel=None, timeout=20):
        calls.append((command, input_data, timeout))
        code, payload = responses[command]
        return SimpleNamespace(exit_status=code, truncated=False, output=json.dumps(payload))
    monkeypatch.setattr(manager, "_get_or_create_session", lambda alias: SimpleNamespace(execute_command=execute))
    service = McpService(manager, StateStore(path))
    reset = current_subject.set("oidc:requester")
    yield SimpleNamespace(service=service, manager=manager, calls=calls, responses=responses, key=key)
    current_subject.reset(reset)
    service.jobs.stop()


def finish(gateway, plan):
    job = gateway.service.approvals.decide(plan["plan"]["id"], "oidc:approver", plan["digest"], "approve")["job_id"]
    for _ in range(300):
        status = gateway.service.job_status(job)
        if status["state"] not in {"queued", "running"}:
            return status
        time.sleep(0.01)
    raise AssertionError("job did not finish")


def test_gateway_and_target_catalogs_match(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy" / "target"))
    for name in [n for n in sys.modules if n == "operations" or n.startswith("ops_")]:
        monkeypatch.delitem(sys.modules, name)
    target = importlib.import_module("operations")
    assert set(target.READS) == {n for n, s in TARGET_OPERATIONS.items() if not s.writes}
    assert set(target.WRITES) == {n for n, s in TARGET_OPERATIONS.items() if s.writes}


def test_reads_require_grant_and_are_redacted(gateway):
    result = gateway.service.read_target("one", "services.list", {})
    assert result["untrusted"] and "hunter2" not in json.dumps(result)
    gateway.calls.clear()
    for operation, args in (("services.change", CHANGE), ("packages.list", {}), ("unknown.op", {}),
                            ("services.list", {"unit": "x"})):
        with pytest.raises(PolicyDenied):
            gateway.service.read_target("one", operation, args)
    reset = current_subject.set("oidc:viewer")
    try:
        with pytest.raises(PolicyDenied):
            gateway.service.plan_target("one", "services.change", CHANGE)
    finally:
        current_subject.reset(reset)
    assert gateway.calls == []


def test_approved_apply_is_signed_over_operation_args_and_state(gateway):
    plan = gateway.service.plan_target("one", "services.change", CHANGE)
    assert plan["plan"]["preview"] == {"note": "reviewed service restart"}
    assert not any(call[0] == "mcpz-op-apply-v1" for call in gateway.calls)
    status = finish(gateway, plan)
    assert status["state"] == "succeeded" and status["result"]["detail"] == {"active": "active"}
    command, data, timeout = gateway.calls[-1]
    assert command == "mcpz-op-apply-v1" and timeout == TARGET_OPERATIONS["services.change"].timeout
    expected, job, expiry, operation, encoded, signature = data.decode().split(" ")
    assert json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))) == CHANGE
    gateway.key.public_key().verify(bytes.fromhex(signature), "\n".join(
        ["mcpz-op-apply-v1", "one", expected, job, expiry, operation, encoded, ""]).encode())


@pytest.mark.parametrize("code,status,state", [(65, "denied", "failed"), (70, "failed", "failed"),
                                               (76, "unknown", "outcome_unknown"), (1, "", "outcome_unknown"),
                                               (0, "garbage", "outcome_unknown")])
def test_target_outcomes_are_reported_honestly(gateway, code, status, state):
    gateway.responses["mcpz-op-apply-v1"] = (code, {"status": status, "reason": "health check failed"})
    result = finish(gateway, gateway.service.plan_target("one", "services.change", CHANGE))
    assert result["state"] == state
    assert result["result"]["reason"] == "Target refused: health check failed"


def test_changed_target_state_stops_before_apply(gateway):
    plan = gateway.service.plan_target("one", "services.change", CHANGE)
    gateway.responses["mcpz-op-plan-v1"] = (0, {"status": "ok", "state": "b" * 64, "preview": {}})
    assert finish(gateway, plan)["state"] == "failed"
    assert not any(call[0] == "mcpz-op-apply-v1" for call in gateway.calls)


def test_target_reason_is_fixed_text_only(gateway):
    gateway.responses["mcpz-op-plan-v1"] = (65, {"status": "denied", "reason": "package is not approved"})
    with pytest.raises(TargetDenied, match="package is not approved"):
        gateway.service.plan_target("one", "services.change", CHANGE)
    gateway.responses["mcpz-op-plan-v1"] = (65, {"status": "denied", "reason": "<script>\ninjected"})
    with pytest.raises(TargetDenied) as error:
        gateway.service.plan_target("one", "services.change", CHANGE)
    assert "script" not in str(error.value)


def test_every_target_operation_has_a_typed_tool(gateway):
    mcp = create_mcp_server(gateway.service)
    gateway.manager.config.grants[:] = [
        Grant("local-stdio", "one", "operator", tuple(TARGET_OPERATIONS))]

    async def exercise():
        tools = {tool.name: tool for tool in await mcp.list_tools()}
        assert set(TARGET_TOOLS) <= set(tools)
        schema = json.dumps(tools["plan_services_change"].parameters)
        assert "restart" in schema and "nginx" not in schema
        assert tools["services_list"].annotations.read_only_hint
        assert not tools["plan_services_change"].annotations.read_only_hint
        assert tools["job_status"].annotations.read_only_hint is True
        assert tools["job_status"].annotations.destructive_hint is False
        assert tools["job_status"].annotations.open_world_hint is False
        assert tools["cancel_job"].annotations is None or not tools["cancel_job"].annotations.read_only_hint
        result = await mcp.call_tool("plan_services_change", {"host": "one", "args": CHANGE})
        assert result.structured_content["state"] == "pending"
        assert (await mcp.call_tool("services_list", {"host": "one"})).structured_content["untrusted"]
        for bad in ({"host": "one", "args": {**CHANGE, "approved": True}}, {"host": "one", "args": "x"}, {"host": "one"}):
            with pytest.raises(Exception, match="denied"):
                await mcp.call_tool("plan_services_change", bad)
    asyncio.run(exercise())


def test_sensitive_preview_cannot_be_approved(gateway):
    gateway.responses["mcpz-op-plan-v1"] = (0, {"status": "ok", "state": "a" * 64,
                                              "preview": {"password": "synthetic-value"}})  # pragma: allowlist secret (synthetic fixture)
    with pytest.raises(PolicyDenied, match="credential-like"):
        gateway.manager.preview_target_operation("one", "services.change", CHANGE)
    # Public service intentionally returns only the fixed policy error.
    with pytest.raises(PolicyDenied, match="denied by policy"):
        gateway.service.plan_target("one", "services.change", CHANGE)
    with gateway.service.state.transaction() as conn:
        assert conn.execute("SELECT count(*) FROM plans").fetchone()[0] == 0
