"""Stage and apply one independently signed fixture file replacement."""
import base64
import hashlib
import json
import time
import uuid
from pathlib import Path

import paramiko
from cryptography.hazmat.primitives import serialization

from ssh_mcp_bridge.core.ssh_session import SshSession, fingerprint
from ssh_mcp_bridge.models.config import HostConfig


def main():
    known = Path("/keys/known_hosts").read_text().split()
    pinned = fingerprint(paramiko.Ed25519Key(data=base64.b64decode(known[2])))
    target = HostConfig(name="fixture", host="fixture", username="mcpz-agent",
                        private_key_path="/keys/privileged", host_key_fingerprint=pinned,
                        privileged_operations=True)
    old = b"bounded fixture content\n"
    new = b"approved fixture replacement\n"
    expected = hashlib.sha256(old).hexdigest()
    digest = hashlib.sha256(new).hexdigest()
    job = uuid.uuid4().hex
    expiry = str(int(time.time()) + 120)
    path = "/srv/mcpz-fixture/readme.txt"
    path_field = base64.urlsafe_b64encode(path.encode()).decode().rstrip("=")
    signer = serialization.load_pem_private_key(Path("/keys/approval-signer.pem").read_bytes(), password=None)
    message = ("\n".join(["mcpz-file-write-v1", "privileged-fixture", expected,
                          job, expiry, path_field, digest]) + "\n").encode("ascii")
    signature = signer.sign(message).hex()
    session = SshSession(target)
    try:
        stage = json.dumps({"operation": "stage-stream", "stage_id": job,
                            "sha256": digest, "size": len(new)},
                           separators=(",", ":")).encode() + b"\n" + new
        staged = session.execute_command("mcpz-file-stage-v1", input_data=stage)
        assert staged.exit_status == 0 and json.loads(staged.output)["offset"] == len(new)
        proof = " ".join([expected, job, expiry, path_field, digest, signature]).encode("ascii")
        applied = session.execute_command("mcpz-file-write-v1", input_data=proof)
        assert applied.exit_status == 0 and json.loads(applied.output)["sha256"] == digest
        read = session.execute_command("mcpz-file-read-v1", input_data=json.dumps({
            "action": "read", "path": path, "offset": 0, "length": 12000, "limit": 100
        }, separators=(",", ":")).encode())
        assert read.exit_status == 0 and base64.b64decode(json.loads(read.output)["data"]) == new
        replay = session.execute_command("mcpz-file-write-v1", input_data=proof)
        assert replay.exit_status != 0
    finally:
        session.close()
    print("SSH file fixture: signed replacement passed; replay denied")


if __name__ == "__main__":
    main()
