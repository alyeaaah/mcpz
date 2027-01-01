"""Real SSH + sudo + root-owned helper in a network-isolated synthetic Ubuntu."""
import sys
import tempfile
import time
from pathlib import Path

import paramiko
from cryptography.hazmat.primitives import serialization

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.core.ssh_session import SshConnectionError, SshSession, fingerprint
from ssh_mcp_bridge.models.config import Config, HostConfig, SecurityConfig
from ssh_mcp_bridge.models.policy import Grant
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore


def main():
    pin = fingerprint(paramiko.HostKeys("/keys/known_hosts")["fixture"]["ssh-ed25519"])
    alias = "privileged-fixture"
    host = HostConfig(name=alias, host="fixture", username="mcpz-agent",
                      private_key_path="/keys/privileged", host_key_fingerprint=pin,
                      privileged_operations=True)
    signer_path = "/keys/approval-signer.pem"
    if "--revoked" in sys.argv:
        try:
            SshSession(host).connect()
        except SshConnectionError:
            print("Revoked target credential denied")
            return
        raise AssertionError("Revoked target credential accepted")

    session = SshSession(host)
    try:
        assert session.execute_command("/bin/true").exit_status == 0
        for command in ["id", "/bin/sh", "sudo -n /bin/sh", "sudo -n /usr/bin/systemctl restart ssh",
                        "docker run --privileged", "mcpz-restart-v1; id", "mcpz-state-v1 extra"]:
            assert session.execute_command(command).exit_status != 0
        assert session.execute_command("mcpz-restart-v1", input_data=b"invalid").exit_status != 0
        transport = session.client.get_transport()
        try:
            channel = transport.open_channel("direct-tcpip", ("127.0.0.1", 22), ("127.0.0.1", 1234), timeout=3)
            channel.close()
            raise AssertionError("Forwarding accepted")
        except paramiko.ChannelException:
            pass
        try:
            session.client.open_sftp()
            raise AssertionError("SFTP accepted")
        except (paramiko.SSHException, EOFError):
            pass
    finally:
        session.close()

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "state.db"
        config = Config(hosts=[host], grants=[
            Grant("oidc:requester", alias, "operator", ("service.restart",)),
            Grant("oidc:approver", alias, "approver", ("service.restart",)),
        ], security=SecurityConfig(writes_enabled=True, state_path=str(path), approval_signing_key_path=signer_path))
        manager = SshSessionManager(config)
        manager.start()
        service = McpService(manager, StateStore(path))
        reset = current_subject.set("oidc:requester")
        try:
            preview = service.plan_operation(alias, "service.restart", "mcpz")
            result = service.approvals.decide(preview["plan"]["id"], "oidc:approver", preview["digest"], "approve")
            for _ in range(200):
                status = service.job_status(result["job_id"])
                if status["state"] not in {"queued", "running"}:
                    break
                time.sleep(0.05)
            assert status["state"] == "succeeded", status
            # Replay identical synthetic proof cannot restart again.
            from uuid import UUID
            expected = preview["plan"]["preconditions"]["target_state"]
            job = UUID(result["job_id"]).hex
            expiry = str(preview["plan"]["expires_at"])
            key = serialization.load_pem_private_key(Path(signer_path).read_bytes(), password=None)
            message = f"mcpz-restart-v1\n{alias}\n{expected}\n{job}\n{expiry}\n".encode("ascii")
            signature = key.sign(message).hex()
            replay = manager._get_or_create_session(alias).execute_command(
                "mcpz-restart-v1", input_data=f"{expected} {job} {expiry} {signature}".encode("ascii"))
            assert replay.exit_status != 0
        finally:
            current_subject.reset(reset)
            service.jobs.stop()
            manager.stop()
    print("Least privilege fixture: approved restart once; raw shell/sudo/Docker/SFTP/forwarding, invalid proof and replay denied")


if __name__ == "__main__":
    main()
