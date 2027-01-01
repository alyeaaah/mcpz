"""End-to-end approved add, new pinned handshake, switch and revoke."""
from dataclasses import replace
from pathlib import Path
import tempfile
import time

import paramiko

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.core.ssh_session import SshConnectionError, SshSession, fingerprint
from ssh_mcp_bridge.models.config import Config, HostConfig, SecurityConfig
from ssh_mcp_bridge.models.policy import Grant, PolicyDenied
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.keys import KeyStore
from ssh_mcp_bridge.storage.state import StateStore


def approve(service, plan):
    result = service.approvals.decide(plan["plan"]["id"], "oidc:approver", plan["digest"], "approve")
    for _ in range(300):
        status = service.job_status(result["job_id"])
        if status["state"] not in {"queued", "running"}:
            break
        time.sleep(0.05)
    assert status["state"] == "succeeded", status


def main():
    pin = fingerprint(paramiko.HostKeys("/keys/known_hosts")["fixture"]["ssh-ed25519"])
    alias = "privileged-fixture"
    with tempfile.TemporaryDirectory() as tmp:
        state = StateStore(Path(tmp) / "state.db")
        store = KeyStore(state)
        old = store.adopt_ssh(Path("/keys/privileged"), alias)
        new = store.generate("ssh", alias)
        host = HostConfig(name=alias, host="fixture", username="mcpz-agent",
                          private_key_path=str(store.path(old["id"])), host_key_fingerprint=pin,
                          privileged_operations=True)
        grants = [Grant("oidc:requester", alias, "operator", ("key.enroll", "key.revoke")),
                  Grant("oidc:approver", alias, "approver", ("key.enroll", "key.revoke"))]
        security = SecurityConfig(writes_enabled=True, state_path=str(state.path),
                                  approval_signing_key_path="/keys/approval-signer.pem")
        manager = SshSessionManager(Config(hosts=[host], grants=grants, security=security))
        manager.start()
        service = McpService(manager, state)
        reset = current_subject.set("oidc:requester")
        try:
            store.verify_target(host, old["id"])
            try:
                service.plan_key_rotation(alias, "key.revoke", old["id"], new["id"])
                raise AssertionError("Unverified replacement accepted")
            except PolicyDenied:
                pass
            approve(service, service.plan_key_rotation(alias, "key.enroll", new["id"]))
            assert store.info(new["id"])["verified_at"]
            assert store.info(old["id"])["state"] == "active"
            store.verify_target(host, old["id"])
            try:
                service.plan_key_rotation(alias, "key.revoke", old["id"], new["id"])
                raise AssertionError("Revoke before selecting new credential accepted")
            except PolicyDenied:
                pass
        finally:
            service.jobs.stop()
            manager.stop()
        # Simulate operator switching the inventory and restarting the gateway.
        switched = replace(host, private_key_path=str(store.path(new["id"])))
        manager = SshSessionManager(Config(hosts=[switched], grants=grants, security=security))
        manager.start()
        service = McpService(manager, state)
        try:
            approve(service, service.plan_key_rotation(alias, "key.revoke", old["id"], new["id"]))
            assert store.info(old["id"])["state"] == "revoked"
            store.verify_target(switched, new["id"])
            old_session = SshSession(host)
            try:
                old_session.connect()
                raise AssertionError("Old key still connects after approved revoke")
            except SshConnectionError:
                pass
            finally:
                old_session.close()
        finally:
            current_subject.reset(reset)
            service.jobs.stop()
            manager.stop()
    print("Approved key rotation: new credential tested and selected before old revoked; old access denied")


if __name__ == "__main__":
    main()
