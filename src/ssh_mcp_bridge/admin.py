"""Operator-only maintenance, run locally in the gateway container. Never an MCP tool."""
import argparse
import json
import sqlite3
import sys
import urllib.error
import urllib.request
from pathlib import Path

from ssh_mcp_bridge.storage.state import StateStore, _private_file


def ready(port: int) -> dict:
    """Used by the container health check; the gateway answers this only on loopback."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/ready", timeout=5) as response:
            return json.loads(response.read(4096))
    except (OSError, urllib.error.URLError, ValueError):
        raise SystemExit("not ready") from None


def verify(path: Path) -> dict:
    """Check a backup without changing it."""
    if not path.exists():
        raise ValueError("backup does not exist")
    _private_file(path)
    connection = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    try:
        if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or connection.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("backup is damaged")
        return {"schema": connection.execute("PRAGMA user_version").fetchone()[0],
                **{table: connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                   for table in ("plans", "approvals", "jobs", "audit_events", "key_metadata")}}
    except sqlite3.DatabaseError:
        raise ValueError("backup is damaged") from None
    finally:
        connection.close()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ssh_mcp_bridge.admin", description=__doc__)
    parser.add_argument("--state", type=Path, default=None, help="state database (default: MCPZ_STATE_PATH)")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("ready", help="exit 0 when the running gateway can serve requests").add_argument("--port", type=int, default=8080)
    commands.add_parser("backup", help="consistent online copy to a new private file").add_argument("file", type=Path)
    commands.add_parser("verify", help="check a backup").add_argument("file", type=Path)
    export = commands.add_parser("export-audit", help="print audit events as JSON lines")
    export.add_argument("--since", type=int, default=0, help="Unix time")
    export.add_argument("--limit", type=int, default=10000)
    commands.add_parser("prune", help="delete finished history older than this").add_argument("--days", type=int, required=True)
    options = parser.parse_args(argv)
    try:
        if options.command == "ready":
            result = ready(options.port)
        elif options.command == "verify":
            result = verify(options.file)
        else:
            import os
            path = options.state or Path(os.getenv("MCPZ_STATE_PATH", "~/.local/share/mcpz/state.db"))
            if not path.expanduser().exists():
                raise ValueError("state database does not exist")
            state = StateStore(path)
            if options.command == "backup":
                state.backup(options.file)
                result = verify(options.file)
            elif options.command == "prune":
                result = state.prune_history(retention_days=options.days)
            else:
                for event in state.export_audit(limit=options.limit, since=options.since):
                    print(json.dumps(event, sort_keys=True))
                return 0
    except (ValueError, OSError, sqlite3.Error) as error:
        print(f"error: {error if isinstance(error, ValueError) else type(error).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
