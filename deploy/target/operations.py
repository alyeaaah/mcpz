#!/usr/bin/python3 -I
"""Closed catalog of typed target operations: query, plan and signed apply.

Runs only as a child of the root-owned `privileged` helper. Every operation
revalidates its own arguments against /etc/mcpz/operations.json; the gateway's
validation is never trusted.
"""
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ops_common as common  # noqa: E402
import ops_compose  # noqa: E402
import ops_docker  # noqa: E402
import ops_docker_change  # noqa: E402
import ops_docker_run  # noqa: E402
import ops_docker_setup  # noqa: E402
import ops_git  # noqa: E402
import ops_nginx  # noqa: E402
import ops_system  # noqa: E402
import ops_tls  # noqa: E402

MODULES = (ops_system, ops_docker_setup, ops_docker, ops_docker_change, ops_docker_run, ops_compose, ops_nginx,
           ops_tls, ops_git)
READS = {name: handler for module in MODULES for name, handler in module.READS.items()}
# name -> (plan(args) -> (preview, state), apply(args, preview, job) -> result)
WRITES = {name: pair for module in MODULES for name, pair in module.WRITES.items()}
MAX_REQUEST = 16 * 1024
MAX_PREVIEW = 20 * 1024


def plan_digest(operation, args, preview, state):
    if len(common.canonical(preview)) > MAX_PREVIEW:
        raise common.Denied("plan is too large to review; narrow the request")
    return common.sha256(common.canonical(
        {"operation": operation, "args": args, "preview": preview, "state": state}))


def build_plan(operation, args):
    if operation not in WRITES:
        raise common.Denied("unknown operation")
    preview, state = WRITES[operation][0](args)
    return preview, plan_digest(operation, args, preview, state)


def apply(operation, args, expected, job):
    try:
        # Compose apply must use the same snapshot that was checked here.
        if operation in {"compose.deploy", "compose.rollback", "docker.create"}:
            prepare = {"compose.deploy": ops_compose.prepare_deploy, "compose.rollback": ops_compose.prepare_rollback,
                       "docker.create": ops_docker_run.prepare_create}[operation]
            preview, state, prepared = prepare(args)
            digest = plan_digest(operation, args, preview, state)
        else:
            preview, digest = build_plan(operation, args)
            prepared = None
        if digest != expected:
            return 65, {"status": "denied", "reason": "target state changed after approval"}
        result = (WRITES[operation][1](args, preview, job, prepared) if prepared is not None
                  else WRITES[operation][1](args, preview, job))
        return 0, {"status": "succeeded", "result": result}
    except common.Denied as error:
        return 65, {"status": "denied", "reason": str(error)}
    except common.Failed as error:
        return 70, {"status": "failed", "reason": str(error), "result": error.detail}
    except common.Uncertain as error:
        return 76, {"status": "unknown", "reason": str(error), "result": error.detail}
    except Exception:
        # A mutation may have started; never claim that nothing happened.
        return 76, {"status": "unknown", "reason": "operation interrupted; reconcile the target manually"}


def record(job, operation, outcome):
    """Durable local outcome, so a lost SSH connection can be reconciled by root."""
    results = common.private_dir(common.STATE / "results")
    common.atomic_write(results / (job + ".json"),
                        common.canonical({"operation": operation, **outcome}).encode(), 0o600)
    for stale in sorted(results.glob("*.json"), key=lambda p: p.stat().st_mtime)[:-500]:
        stale.unlink(missing_ok=True)


def main(argv):
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        if len(raw) > MAX_REQUEST:
            raise common.Denied("request too large")
        request = json.loads(raw)
        if not isinstance(request, dict) or not isinstance(request.get("args"), dict):
            raise common.Denied("invalid request")
        operation, args = request.get("operation"), request["args"]
        if argv == ["query"] and set(request) == {"operation", "args"}:
            if operation not in READS:
                raise common.Denied("unknown operation")
            code, payload = 0, {"status": "ok", "result": READS[operation](args)}
        elif argv == ["plan"] and set(request) == {"operation", "args"}:
            preview, digest = build_plan(operation, args)
            code, payload = 0, {"status": "ok", "preview": preview, "state": digest}
        elif argv == ["apply"] and set(request) == {"operation", "args", "expected", "job"}:
            code, payload = apply(operation, args, request["expected"], request["job"])
            record(request["job"], operation, payload)
        else:
            raise common.Denied("invalid request")
    except common.Denied as error:
        code, payload = 65, {"status": "denied", "reason": str(error)}
    except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError):
        code, payload = 65, {"status": "denied", "reason": "operation unavailable"}
    output = common.canonical(payload)
    if len(output) > common.MAX_RESULT:
        if argv == ["apply"]:
            output = common.canonical({"status": payload["status"], "reason": "result too large; see target record"})
        else:
            code, output = 65, common.canonical({"status": "denied", "reason": "response exceeded limit"})
    sys.stdout.write(output + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
