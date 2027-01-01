"""Exercise the target Docker helpers against a real local engine.

Runs the helper modules unprivileged with a temporary policy. It uses only the
Docker CLI of the developer or CI runner, touches only resources it labels and
names with a random prefix, and removes them afterwards. No privileged
container and no Docker socket mount.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy" / "target"))
import operations  # noqa: E402
import ops_common as common  # noqa: E402
import ops_docker as docker_ops  # noqa: E402

PREFIX = "mcpzit" + uuid.uuid4().hex[:8]
BASE = "docker.io/library/python:3.12-slim@" + next(
    line.split("@")[1].split()[0] for line in (ROOT / "Dockerfile").read_text().splitlines() if line.startswith("FROM"))
LABEL = f"{docker_ops.MANAGED}=true"


def cli(*argv, ok=True):
    result = subprocess.run([docker_ops.DOCKER, *argv], capture_output=True, text=True)
    assert not ok or result.returncode == 0, result.stderr
    return result.stdout.strip()


def configure(tmp):
    root = Path(tmp).resolve()
    common.CONFIG, common.STATE, common.OWNER_UID = root / "etc", root / "state", os.geteuid()
    common.CONFIG.mkdir(mode=0o700)
    common.STATE.mkdir(mode=0o700)
    docker_ops.DOCKER = shutil.which("docker")
    endpoint = subprocess.run([docker_ops.DOCKER, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
                              capture_output=True, text=True, check=True).stdout.strip()
    docker_ops.DOCKER_ENV.update(DOCKER_HOST=endpoint, DOCKER_CONFIG=os.environ.get("DOCKER_CONFIG", str(Path.home() / ".docker")))
    common.ENV["PATH"] += ":" + str(Path(docker_ops.DOCKER).parent)
    return root


def set_policy(**sections):
    path = common.CONFIG / "operations.json"
    path.write_text(json.dumps({"version": 1, "docker": {
        "registries": ["docker.io/library/python", PREFIX + ".example.invalid/app"], "ports": [[28000, 28999]],
        "protected_volumes": [PREFIX + "-protected"]}, "projects": {}, **sections}))
    path.chmod(0o600)


def read(operation, **args):
    return operations.READS[operation](args)


def apply(operation, expect=0, **args):
    preview, digest = operations.build_plan(operation, args)
    code, outcome = operations.apply(operation, args, digest, uuid.uuid4().hex)
    assert code == expect, (operation, code, outcome)
    return preview, outcome


def denied(call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except common.Denied as error:
        return str(error)
    raise AssertionError(f"accepted {args} {kwargs}")


def plan_denied(operation, **args):
    return denied(operations.build_plan, operation, args)


def check_reads():
    """#20"""
    cli("run", "-d", "--name", PREFIX + "-web", "--label", LABEL, "-e", "API_TOKEN=synthetic-value", "--network", "none",
        BASE, "python", "-c", "import time\nfor i in range(500): print('line', i, flush=True)\ntime.sleep(300)")
    cli("run", "-d", "--name", PREFIX + "-foreign", "--label", f"{docker_ops.PROJECT_LABEL}=someone-else", "--network", "none",
        BASE, "sleep", "300")
    listed = read("docker.list", kind="container", offset=0, limit=50)
    assert PREFIX + "-web" in {i["name"] for i in listed["items"]} and listed["outside_scope"] >= 1
    assert PREFIX + "-foreign" not in json.dumps(listed)
    shown = read("docker.inspect", kind="container", name=PREFIX + "-web")
    assert "API_TOKEN" in shown["environment_names"] and "synthetic-value" not in json.dumps(shown)
    for kind in docker_ops.KINDS:
        read("docker.list", kind=kind, offset=0, limit=5)
    for name in (PREFIX + "-foreign", PREFIX + "-missing"):
        assert "not managed" in denied(read, "docker.inspect", kind="container", name=name)
        denied(read, "docker.logs", container=name, lines=5, since_minutes=5)
        denied(read, "docker.stats", containers=[name])
    denied(read, "docker.logs", container="--help", lines=5, since_minutes=5)
    logs = read("docker.logs", container=PREFIX + "-web", lines=50, since_minutes=5)
    assert 0 < len(logs["lines"]) <= 50
    assert read("docker.stats", containers=[PREFIX + "-web"])["stats"][0]["name"] == PREFIX + "-web"
    print("docker reads: scoped inventory, redacted inspect, bounded logs and stats passed")


SUITES = [check_reads]


def cleanup():
    for kind, flags in (("container", ["-aq"]), ("network", ["-q"]), ("volume", ["-q"])):
        for identifier in cli(kind, "ls", *flags, "--filter", f"name={PREFIX}", ok=False).split():
            cli(kind, "rm", "-f", identifier, ok=False)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        configure(tmp)
        set_policy()
        cli("pull", "-q", BASE)
        try:
            for suite in SUITES:
                suite()
        finally:
            cleanup()


if __name__ == "__main__":
    main()
