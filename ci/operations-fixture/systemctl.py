#!/usr/bin/python3 -I
"""Synthetic service manager for the disposable fixture. nginx itself is real."""
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

STATE = Path("/var/lib/mcpz-target/fixture-units.json")
COUNTER = Path("/var/lib/mcpz-target/fixture-counter")


def load():
    return json.loads(STATE.read_text()) if STATE.exists() else {"demo.service": {"active": "inactive", "id": "0" * 32}}


def nginx_running():
    try:
        os.kill(int(Path("/run/nginx.pid").read_text()), 0)
        return True
    except (OSError, ValueError):
        return False


def known(unit):
    return {"nginx.service": Path("/usr/sbin/nginx"), "docker.service": Path("/usr/share/docker-ce/version"),
            "demo.service": Path("/"), "failing.service": Path("/")}.get(unit, Path("/nonexistent")).exists()


def main(argv):
    units = load()
    if argv[0] == "show":
        unit = argv[-1]
        wanted = argv[2].split("=", 1)[1].split(",")
        if unit == "mcpz-managed.service":
            values = {"LoadState": "loaded", "ActiveState": "active", "SubState": "running",
                      "InvocationID": f"{int(COUNTER.read_text()):032x}",
                      "FragmentPath": "/etc/systemd/system/mcpz-managed.service", "DropInPaths": ""}
        else:
            unit_state = units.get(unit, {"active": "inactive", "id": ""})
            active = unit_state["active"] if unit != "nginx.service" else ("active" if nginx_running() else "inactive")
            values = {"Id": unit, "LoadState": "loaded" if known(unit) else "not-found", "ActiveState": active,
                      "SubState": "running" if active == "active" else "dead", "UnitFileState": "enabled",
                      "FragmentPath": "/lib/systemd/system/" + unit, "InvocationID": unit_state["id"]}
        print("\n".join(f"{name}={values.get(name, '')}" for name in wanted))
        return 0
    action, unit = argv[0], argv[-1]
    if action not in {"start", "stop", "restart", "reload"}:
        return 64
    if unit == "mcpz-managed.service":
        COUNTER.write_text(f"{int(COUNTER.read_text()) + 1}\n")
        return 0
    if not known(unit) or unit == "failing.service":
        return 1
    if unit == "nginx.service":
        if action in {"stop", "restart"} and nginx_running():
            subprocess.run(["/usr/sbin/nginx", "-s", "quit"], check=True, stderr=subprocess.DEVNULL)
            for _ in range(50):
                if not nginx_running():
                    break
                subprocess.run(["/usr/bin/sleep", "0.1"])
        command = {"start": [], "restart": [], "reload": ["-s", "reload"]}.get(action)
        if command is not None and subprocess.run(["/usr/sbin/nginx", *command], stdout=subprocess.DEVNULL,
                                                  stderr=subprocess.DEVNULL).returncode:
            return 1
    units[unit] = {"active": "inactive" if action == "stop" else "active", "id": uuid.uuid4().hex}
    STATE.write_text(json.dumps(units))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
