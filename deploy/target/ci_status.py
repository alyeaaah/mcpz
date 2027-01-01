#!/usr/bin/python3 -I
"""Print one project's deployed revision and health for CI. Read-only, no input.

Only for a forced command bound to a dedicated key; it cannot plan or apply.
"""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ops_common as common  # noqa: E402
import ops_compose  # noqa: E402


def main(argv):
    try:
        if len(argv) != 1:
            raise common.Denied("one project is required")
        status = ops_compose.status({"project": argv[0]})
    except Exception:
        print(json.dumps({"status": "unavailable"}))
        return 65
    containers = status["containers"]
    healthy = bool(containers) and all(c["state"] == "running" and c["health"] in {"healthy", "none"} for c in containers)
    print(json.dumps({"status": "ok", "project": status["project"], "revision": status["revision"], "healthy": healthy}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
