"""Exercise only a synthetic, network-isolated SSH target with strict trust."""
from pathlib import Path

import paramiko

from ssh_mcp_bridge.core.ssh_session import SshConnectionError, SshSession, fingerprint
from ssh_mcp_bridge.models.config import HostConfig


def connect(known_hosts: Path, key: str) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.load_host_keys(str(known_hosts))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        client.connect("fixture", username="fixture", key_filename=key,
                       allow_agent=False, look_for_keys=False, timeout=5,
                       banner_timeout=5, auth_timeout=5)
    except BaseException:
        client.close()
        raise
    return client


def main() -> None:
    key = "/keys/client"
    with connect(Path("/keys/known_hosts"), key) as client:
        _, stdout, stderr = client.exec_command("printf fixture-ok", timeout=5)
        assert stdout.read() == b"fixture-ok"
        assert stderr.read() == b""
        assert stdout.channel.recv_exit_status() == 0
    for hostfile, exception in [("empty_hosts", paramiko.SSHException),
                                ("wrong_hosts", paramiko.BadHostKeyException)]:
        try:
            with connect(Path("/keys") / hostfile, key):
                raise AssertionError("untrusted host connected")
        except exception:
            pass
    for file, trusted in [("known_hosts", True), ("wrong_hosts", False)]:
        keys = paramiko.HostKeys("/keys/" + file)
        pin = fingerprint(keys["fixture"]["ssh-ed25519"])
        session = SshSession(HostConfig(name="fixture", host="fixture", username="fixture",
                                        private_key_path=key, host_key_fingerprint=pin))
        try:
            if trusted:
                assert session.execute_command("printf fixture-ok").output == "fixture-ok"
                large = session.execute_command("(head -c 1200000 /dev/zero) & head -c 1200000 /dev/zero >&2; wait")
                assert large.exit_status == 0 and large.truncated and len(large.output) <= 65537
            else:
                try:
                    session.connect()
                    raise AssertionError("MCPZ accepted wrong pin")
                except SshConnectionError:
                    pass
        finally:
            session.close()
    print("SSH fixture: verified host succeeded; unknown and wrong keys rejected")


if __name__ == "__main__":
    main()
