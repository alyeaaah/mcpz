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
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy" / "target"))
import operations  # noqa: E402
import ops_common as common  # noqa: E402
import ops_docker as docker_ops  # noqa: E402
import ops_docker_change as changes  # noqa: E402

PREFIX = "mcpzit" + uuid.uuid4().hex[:8]
# A disposable target workload fixture is independent of the gateway base.
BASE = "docker.io/library/python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"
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


def check_resources():
    """#21"""
    net, vol, keep = (PREFIX + s for s in ("-net", "-vol", "-protected"))
    apply("docker.network", action="create", name=net, internal=True)
    plan_denied("docker.network", action="create", name=net, internal=True)
    apply("docker.volume", action="create", name=vol)
    cli("volume", "create", "--label", LABEL, keep)
    cli("volume", "create", PREFIX + "-unowned")
    cli("run", "-d", "--name", PREFIX + "-user", "--label", LABEL, "--network", net, "-v", f"{vol}:/data", BASE, "sleep", "300")
    assert "connected" in plan_denied("docker.network", action="remove", name=net, internal=False)
    cli("stop", "-t", "0", PREFIX + "-user")
    assert "connected" in plan_denied("docker.network", action="remove", name=net, internal=False), "stopped container"
    assert "used by" in plan_denied("docker.volume", action="remove", name=vol)
    assert "protected" in plan_denied("docker.volume", action="remove", name=keep)
    assert "not managed" in plan_denied("docker.volume", action="remove", name=PREFIX + "-unowned")
    plan_denied("docker.network", action="remove", name="bridge", internal=False)
    cli("rm", "-f", PREFIX + "-user")
    # The engine may live in a VM, so its volume path is not readable here. Archive a stand-in directory.
    data = common.STATE / "stand-in"
    data.mkdir()
    (data / "row").write_text("kept")
    changes.mountpoint, changes.measure = lambda item: data, lambda path: 4
    changes.TAR = shutil.which("tar")
    original = changes.run
    changes.run = lambda argv, **kw: original([a for a in argv if a not in {"--xattrs", "--acls"}], **kw)
    _, outcome = apply("docker.volume", action="remove", name=vol)
    assert b"kept" in Path(outcome["result"]["backup"]).read_bytes()
    assert cli("volume", "ls", "-q", "--filter", f"name={vol}") == ""
    cli("create", "--name", PREFIX + "-old", "--label", LABEL, BASE, "true")
    cli("create", "--name", PREFIX + "-old-foreign", BASE, "true")
    preview, outcome = apply("docker.cleanup", kind="container")
    assert PREFIX + "-old" in [i["name"] for i in preview["remove"]]
    assert PREFIX + "-web" not in [i["name"] for i in preview["remove"]]
    apply("docker.cleanup", kind="network")
    left = cli("ps", "-a", "--format", "{{.Names}}").split()
    assert PREFIX + "-old" not in left and PREFIX + "-old-foreign" in left and PREFIX + "-web" in left
    assert cli("network", "ls", "-q", "--filter", f"name={net}") == ""
    assert {keep, PREFIX + "-unowned"} <= set(cli("volume", "ls", "-q").split())
    print("docker resources: lifecycle, in-use/protected/unowned refusal, backup and exact cleanup passed")


SERVER = "import http.server as h; h.ThreadingHTTPServer(('', 8000), h.SimpleHTTPRequestHandler).serve_forever()"


def write_context(name, body):
    path = common.STATE / name
    path.mkdir(exist_ok=True)
    (path / "Dockerfile").write_text(body)
    return {"path": str(path), "dockerfile": "Dockerfile"}


def container_args(**overrides):
    return {"name": PREFIX + "-app", "image": BASE, "command": ["python", "-c", SERVER], "environment_file": None,
            "network": None, "ports": [{"host": 28080, "container": 8000}], "volumes": [], "memory_mb": 64, "cpus": 1,
            "read_only": True, "user": "1000", "capabilities": [], "health_timeout": 15, **overrides}


def check_containers():
    """#22"""
    tag = f"mcpz.local/{PREFIX}:one"
    health = 'HEALTHCHECK --interval=1s --retries=2 CMD ["python", "-c", "%s"]\n'
    good = write_context("good", f"FROM {BASE}\nWORKDIR /site\n" + health % "import urllib.request as u; u.urlopen('http://127.0.0.1:8000')")
    bad = write_context("bad", f"FROM {BASE}\n" + health % "raise SystemExit(1)")
    evil = write_context("evil", "FROM docker.io/library/alpine:latest\n")
    set_policy()
    base_policy = json.loads((common.CONFIG / "operations.json").read_text())["docker"]
    set_policy(docker={**base_policy, "build_contexts": {"good": good, "bad": bad, "evil": evil}})
    assert apply("docker.image", action="pull", reference=BASE, tag=None)[0]["no_changes"]
    plan_denied("docker.image", action="pull", reference="docker.io/library/python:3.12-slim", tag=None)
    plan_denied("docker.image", action="build", reference="evil", tag=tag)
    _, outcome = apply("docker.image", action="build", reference="good", tag=tag)
    image = outcome["result"]["image_id"]
    unhealthy = apply("docker.image", action="build", reference="bad", tag=tag.replace("one", "bad"))[1]["result"]["image_id"]
    try:
        _, outcome = apply("docker.create", **container_args(image=image))
        assert outcome["result"]["health"] == "healthy"
        with urllib.request.urlopen("http://127.0.0.1:28080/", timeout=5) as response:
            assert response.status == 200
        item = json.loads(cli("inspect", PREFIX + "-app"))[0]["HostConfig"]
        assert item["CapDrop"] == ["ALL"] and not item["Privileged"] and item["Memory"] == 64 * 1024 * 1024
        assert item["PortBindings"]["8000/tcp"][0]["HostIp"] == "127.0.0.1" and not item["Binds"]
        plan_denied("docker.create", **container_args(image=image))
        assert "used by" in plan_denied("docker.image", action="remove", reference=tag, tag=None)
        failing = container_args(name=PREFIX + "-bad", image=unhealthy, ports=[])
        _, outcome = apply("docker.create", expect=70, **failing)
        assert "removed" in outcome["reason"] and PREFIX + "-bad" not in cli("ps", "-a", "--format", "{{.Names}}").split()
        apply("docker.container", name=PREFIX + "-app", action="restart")
        plan_denied("docker.container", name=PREFIX + "-app", action="remove")
        plan_denied("docker.container", name=PREFIX + "-foreign", action="stop")
        apply("docker.container", name=PREFIX + "-app", action="stop")
        apply("docker.container", name=PREFIX + "-app", action="remove")
        apply("docker.image", action="tag", reference=tag, tag=tag.replace("one", "two"))
        for suffix in ("one", "two", "bad"):
            apply("docker.image", action="remove", reference=tag.replace("one", suffix), tag=None)
    finally:
        cli("image", "rm", "-f", *(tag.replace("one", s) for s in ("one", "two", "bad")), ok=False)
    print("docker lifecycle: build, hardened create, health rollback, restart, stop and remove passed")


def check_compose():
    """#23"""
    name, root = PREFIX + "app", common.STATE / "project"
    root.mkdir()
    secret = common.STATE / "app.env"
    secret.write_text("DB_PASSWORD=synthetic-value\n")  # pragma: allowlist secret (synthetic example or test fixture)
    secret.chmod(0o600)
    (root / "web").mkdir()
    (root / "web" / "Dockerfile").write_text(f"FROM {BASE}\nCOPY index.html /site/index.html\nWORKDIR /site\n")
    set_policy(projects={name: {"directory": str(root), "environment_file": str(secret), "health_timeout": 20}})

    def write(version, healthy=True):
        (root / "web" / "index.html").write_text(version)
        probe = f"import urllib.request as u; assert u.urlopen('http://127.0.0.1:8000').read() == b'{version if healthy else 'never'}'"
        (root / "compose.yaml").write_text(json.dumps({"services": {
            "web": {"build": "web", "command": ["python", "-c", SERVER], "ports": ["28081:8000"], "user": 1000,
                    "environment": {"DB_PASSWORD": "${DB_PASSWORD}"}, "volumes": ["data:/data"],
                    "healthcheck": {"test": ["CMD", "python", "-c", probe], "interval": "1s", "retries": 3}},
            "worker": {"image": BASE, "command": ["sleep", "300"], "depends_on": {"web": {"condition": "service_healthy"}}},
        }, "volumes": {"data": None}}))

    def served():
        with urllib.request.urlopen("http://127.0.0.1:28081/", timeout=5) as response:
            return response.read().decode()
    try:
        write("one")
        preview, _ = apply("compose.deploy", project=name, revision=None)
        assert preview["rollback_to"] is None and "synthetic-value" not in json.dumps(preview)
        assert served() == "one" and "DB_PASSWORD=synthetic-value" in cli("exec", f"{name}-web-1", "env")
        write("two")
        apply("compose.deploy", project=name, revision=None)
        assert served() == "two"
        write("three", healthy=False)
        _, outcome = apply("compose.deploy", expect=70, project=name, revision=None)
        assert outcome["result"]["rolled_back_to"] and served() == "two", outcome
        # No health check, exits repeatedly: must not be mistaken for a healthy release.
        document = json.loads((root / "compose.yaml").read_text())
        document["services"] = {"web": {**document["services"]["web"], "command": ["sh", "-c", "sleep 1; exit 1"]}}
        del document["services"]["web"]["healthcheck"]
        (root / "compose.yaml").write_text(json.dumps(document))
        apply("compose.deploy", expect=70, project=name, revision=None)
        assert served() == "two"
        apply("compose.rollback", project=name)
        assert served() == "one"
        assert len(read("compose.status", project=name)["containers"]) == 2
        assert read("compose.logs", project=name, service="web", lines=10, since_minutes=5)["lines"]
        plan_denied("docker.volume", action="remove", name=f"{name}_data")
        apply("compose.down", project=name)
        assert f"{name}_data" in cli("volume", "ls", "-q").split() and read("compose.status", project=name)["containers"] == []
        plan_denied("compose.deploy", project="other", revision=None)
    finally:
        cli("compose", "--project-name", name, "down", "--volumes", ok=False)
        for image in cli("image", "ls", "-q", "--filter", f"reference=mcpz.local/{name}/*").split():
            cli("image", "rm", "-f", image, ok=False)
    print("compose: deploy, upgrade, unhealthy auto-rollback, explicit rollback and volume-safe down passed")


def check_git_deploy():
    """#24: fetched revision to running release, then an unhealthy revision rolls back."""
    from types import SimpleNamespace
    git, name = operations.ops_git, PREFIX + "git"
    upstream, git.BASE, git.PROTOCOL, git.URL = common.STATE / "upstream", common.STATE / "git", "file", "file:///.*"
    git.GIT, git.KEYGEN = shutil.which("git"), shutil.which("ssh-keygen")
    git.account = lambda: SimpleNamespace(pw_uid=os.geteuid(), pw_gid=os.getegid())

    def run_as_self(argv, user=None, **options):
        result = common.run(argv, **options)
        if sys.platform == "darwin" and "init" in argv:  # Keys Git adds only on macOS developer machines.
            for key in ("core.ignorecase", "core.precomposeunicode"):
                subprocess.run([git.GIT, "config", "--file", argv[-1] + "/.git/config", "--unset", key])
        return result
    git.run = run_as_self
    upstream.mkdir()
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", **{f"GIT_{role}_{key}": "t" for role in ("AUTHOR", "COMMITTER")
                                                           for key in ("NAME", "EMAIL")}}

    def upstream_git(*argv):
        return subprocess.run(["git", "-C", str(upstream), *argv], check=True, capture_output=True, text=True, env=env).stdout.strip()

    def commit(version, healthy=True):
        (upstream / "index.html").write_text(version)
        (upstream / "Dockerfile").write_text(f"FROM {BASE}\nCOPY index.html /site/index.html\nWORKDIR /site\n")
        probe = f"import urllib.request as u; assert u.urlopen('http://127.0.0.1:8000').read() == b'{version if healthy else 'never'}'"
        (upstream / "compose.yaml").write_text(json.dumps({"services": {"web": {
            "build": ".", "command": ["python", "-c", SERVER], "ports": ["28082:8000"],
            "healthcheck": {"test": ["CMD", "python", "-c", probe], "interval": "1s", "retries": 3}}}}))
        upstream_git("add", "-A")
        upstream_git("commit", "-qm", version)
        apply("git.fetch", repository="app", branch="main")
        return upstream_git("rev-parse", "HEAD")

    def served():
        with urllib.request.urlopen("http://127.0.0.1:28082/", timeout=5) as response:
            return response.read().decode()
    upstream_git("init", "-q", "-b", "main")
    set_policy(projects={name: {"repository": "app", "health_timeout": 20}}, repositories={"app": {
        "url": f"file://{upstream}", "branches": ["main"], "known_hosts": ["x ssh-ed25519 AAAA"]}})
    try:
        apply("git.deploy_key", repository="app", action="create")
        good = commit("git one")
        plan_denied("compose.deploy", project=name, revision=None)
        plan_denied("compose.deploy", project=name, revision="0" * 40)
        preview, _ = apply("compose.deploy", project=name, revision=good)
        assert preview["revision"] == good and served() == "git one"
        bad = commit("git two", healthy=False)
        apply("compose.deploy", expect=70, project=name, revision=bad)
        assert served() == "git one" and read("compose.status", project=name)["revision"] == good
    finally:
        cli("compose", "--project-name", name, "down", "--volumes", ok=False)
        for image in cli("image", "ls", "-q", "--filter", f"reference=mcpz.local/{name}/*").split():
            cli("image", "rm", "-f", image, ok=False)
    print("git to compose: pinned revision deployed and unhealthy revision rolled back")


SUITES = [check_reads, check_resources, check_containers, check_compose, check_git_deploy]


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
