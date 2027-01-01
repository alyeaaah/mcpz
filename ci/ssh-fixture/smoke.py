"""Exercise only a synthetic, network-isolated SSH target with strict trust."""
from pathlib import Path

import paramiko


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
    print("SSH fixture: verified host succeeded; unknown and wrong keys rejected")


if __name__ == "__main__":
    main()
