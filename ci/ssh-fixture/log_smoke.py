"""Exercise the constrained target log helper over pinned synthetic SSH."""
import json
import time
from pathlib import Path

from ssh_mcp_bridge.core.ssh_session import SshSession, fingerprint
from ssh_mcp_bridge.models.config import HostConfig


def main():
    known = Path("/keys/known_hosts").read_text().split()
    import paramiko
    pinned = fingerprint(paramiko.Ed25519Key(data=__import__("base64").b64decode(known[2])))
    target = HostConfig(name="fixture", host="fixture", username="mcpz-agent",
                        private_key_path="/keys/privileged", host_key_fingerprint=pinned,
                        privileged_operations=True)
    session = SshSession(target)
    try:
        request = {"source": "nginx_access", "lines": 10, "since": int(time.time()) - 60,
                   "before_us": None, "cursor": None}
        result = session.execute_command("mcpz-log-v1", input_data=json.dumps(request).encode())
        assert result.exit_status == 0 and not result.truncated
        payload = json.loads(result.output)
        assert len(payload["records"]) == 1
        assert payload["records"][0]["message"] == "fixture access line"
        request["source"] = "/etc/shadow"
        denied = session.execute_command("mcpz-log-v1", input_data=json.dumps(request).encode())
        assert denied.exit_status != 0
        assert "root:" not in denied.output
    finally:
        session.close()
    print("SSH log fixture: fixed source passed; arbitrary source denied")


if __name__ == "__main__":
    main()
