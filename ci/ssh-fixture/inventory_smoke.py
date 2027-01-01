"""Exercise typed inventory through the pinned SSH forced-command boundary."""
import base64
import json
from pathlib import Path

import paramiko

from ssh_mcp_bridge.core.ssh_session import SshSession, fingerprint
from ssh_mcp_bridge.models.config import HostConfig


def main():
    known = Path("/keys/known_hosts").read_text().split()
    pinned = fingerprint(paramiko.Ed25519Key(data=base64.b64decode(known[2])))
    target = HostConfig(name="fixture", host="fixture", username="mcpz-agent",
                        private_key_path="/keys/privileged", host_key_fingerprint=pinned,
                        privileged_operations=True)
    session = SshSession(target)
    try:
        result = session.execute_command("mcpz-inventory-v1")
        assert result.exit_status == 0 and not result.truncated
        payload = json.loads(result.output)
        assert payload["timestamp"] > 0
        assert isinstance(payload["system"]["cpu_count"], int)
        assert isinstance(payload["memory"], dict) and isinstance(payload["disk"], dict)
        assert payload["processes"] and all(set(item) == {"pid", "name", "cpu_percent", "memory_percent"}
                                            for item in payload["processes"])
        assert payload["services"][0]["name"] == "mcpz-managed.service"
        assert "args" not in json.dumps(payload).lower()
        denied = session.execute_command("mcpz-inventory-v1; id")
        assert denied.exit_status != 0
    finally:
        session.close()
    print("SSH inventory fixture: bounded typed sections passed; injected command denied")


if __name__ == "__main__":
    main()
