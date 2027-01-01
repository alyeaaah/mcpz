"""Exercise scoped file metadata and chunk download over pinned SSH."""
import base64
import json
from pathlib import Path

import paramiko

from ssh_mcp_bridge.core.ssh_session import SshSession, fingerprint
from ssh_mcp_bridge.models.config import HostConfig


def request(action, path, offset=0, length=12000, limit=100):
    return json.dumps({"action": action, "path": path, "offset": offset,
                       "length": length, "limit": limit}, separators=(",", ":")).encode()


def main():
    known = Path("/keys/known_hosts").read_text().split()
    pinned = fingerprint(paramiko.Ed25519Key(data=base64.b64decode(known[2])))
    target = HostConfig(name="fixture", host="fixture", username="mcpz-agent",
                        private_key_path="/keys/privileged", host_key_fingerprint=pinned,
                        privileged_operations=True)
    session = SshSession(target)
    try:
        for action in ("stat", "list", "read"):
            result = session.execute_command("mcpz-file-read-v1", input_data=request(
                action, "/srv/mcpz-fixture/readme.txt" if action != "list" else "/srv/mcpz-fixture"))
            assert result.exit_status == 0 and not result.truncated
            payload = json.loads(result.output)
            if action == "stat":
                assert payload["type"] == "file" and payload["size"] > 0
            elif action == "list":
                assert any(entry["name"] == "readme.txt" for entry in payload["entries"])
            else:
                assert base64.b64decode(payload["data"]) == b"bounded fixture content\n"
                assert payload["sha256"]
        denied = session.execute_command("mcpz-file-read-v1", input_data=request("read", "/etc/shadow"))
        assert denied.exit_status != 0
        injected = session.execute_command("mcpz-file-read-v1; id", input_data=b"{}")
        assert injected.exit_status != 0
    finally:
        session.close()
    print("SSH file fixture: scoped stat/list/download passed; outside root and injection denied")


if __name__ == "__main__":
    main()
