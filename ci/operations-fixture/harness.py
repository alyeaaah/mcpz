"""Drive the real gateway service, approvals, SSH, sudo and root helper."""
import json
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import paramiko

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.core.ssh_session import fingerprint
from ssh_mcp_bridge.models.config import Config, HostConfig, SecurityConfig
from ssh_mcp_bridge.models.operations import TARGET_OPERATIONS
from ssh_mcp_bridge.models.policy import Grant, PolicyDenied
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore

ALIAS = "privileged-fixture"


class Gateway:
    def __init__(self, service):
        self.service = service

    def read(self, operation, **args):
        return self.service.read_target(ALIAS, operation, args)

    def plan(self, operation, **args):
        return self.service.plan_target(ALIAS, operation, args)

    def approve(self, plan):
        job = self.service.approvals.decide(plan["plan"]["id"], "oidc:approver", plan["digest"], "approve")["job_id"]
        for _ in range(4000):
            status = self.service.job_status(job)
            if status["state"] not in {"queued", "running"}:
                return status
            time.sleep(0.05)
        raise AssertionError("job did not finish")

    def apply(self, operation, expect="succeeded", **args):
        status = self.approve(self.plan(operation, **args))
        assert status["state"] == expect, json.dumps(status)
        return status.get("result", {})

    def denied(self, operation, reason="", **args):
        call = self.plan if TARGET_OPERATIONS[operation].writes else self.read
        try:
            call(operation, **args)
        except PolicyDenied as error:
            assert reason in str(error), f"{operation}: {error}"
            return
        raise AssertionError(f"{operation} {args} was accepted")


@contextmanager
def gateway():
    pin = fingerprint(paramiko.HostKeys("/keys/known_hosts")["fixture"]["ssh-ed25519"])
    host = HostConfig(name=ALIAS, host="fixture", username="mcpz-agent", private_key_path="/keys/privileged",
                      host_key_fingerprint=pin, privileged_operations=True)
    writes = tuple(name for name, spec in TARGET_OPERATIONS.items() if spec.writes)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "state.db"
        manager = SshSessionManager(Config(hosts=[host], grants=[
            Grant("oidc:requester", ALIAS, "operator", tuple(TARGET_OPERATIONS)),
            Grant("oidc:approver", ALIAS, "approver", writes),
        ], security=SecurityConfig(writes_enabled=True, state_path=str(path),
                                   approval_signing_key_path="/keys/approval-signer.pem")))
        manager.start()
        service = McpService(manager, StateStore(path))
        reset = current_subject.set("oidc:requester")
        try:
            yield Gateway(service)
        finally:
            current_subject.reset(reset)
            service.jobs.stop()
            manager.stop()
