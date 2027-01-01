"""Docker scope, projection and argument rules without an engine."""
import json

import pytest

from tests.target_support import load_target

DIGEST = "@sha256:" + "a" * 64
POLICY = {"docker": {"registries": ["docker.io/library/nginx", "ghcr.io/example"], "ports": [[8000, 8100], [80, 90]],
                     "protected_volumes": ["keep"]}, "projects": {"app": {}}}


@pytest.fixture
def target(monkeypatch, tmp_path):
    operations, common = load_target(monkeypatch, tmp_path, POLICY)
    return operations, common, operations.ops_docker


@pytest.mark.parametrize("reference,allowed", [
    ("docker.io/library/nginx:1.27" + DIGEST, True), ("ghcr.io/example/app" + DIGEST, True),
    ("ghcr.io/example/app:1", False), ("ghcr.io/examples/app" + DIGEST, False), ("nginx" + DIGEST, False),
    ("docker.io/library/nginx-evil" + DIGEST, False), ("evil.example/ghcr.io/example/app" + DIGEST, False),
    ("--help" + DIGEST, False), ("ghcr.io/example/../x" + DIGEST, False)])
def test_images_require_digest_and_approved_repository(target, reference, allowed):
    assert target[2].image_allowed(reference) is allowed


def test_ports_never_include_privileged_range(target):
    docker = target[2]
    assert docker.port_allowed(8000) and not docker.port_allowed(8101) and not docker.port_allowed(True)
    assert docker.port_allowed(80) is False


def test_foreign_resources_look_missing_and_inspect_hides_secrets(target, monkeypatch):
    operations, common, docker = target
    item = {"Name": "/web", "Id": "f" * 64, "Config": {"Image": "x", "Labels": {docker.PROJECT_LABEL: "app", "note": "label-secret"},
            "Env": ["DB_PASSWORD=env-secret"], "Cmd": ["--token=cmd-secret"], "User": ""},
            "State": {"Status": "running", "ExitCode": 0, "StartedAt": "now"}, "HostConfig": {"Privileged": False},
            "Mounts": [{"Type": "bind", "Source": "/host-secret", "Destination": "/x", "RW": True}],
            "NetworkSettings": {"Ports": {}, "Networks": {}}}
    monkeypatch.setattr(docker, "inspect_all", lambda kind, ids: [item])
    shown = json.dumps(docker.docker_inspect({"kind": "container", "name": "web"}))
    assert "secret" not in shown and "DB_PASSWORD" in shown and '"other_mounts": 1' in shown
    with pytest.raises(common.Denied, match="exact"):
        docker.docker_inspect({"kind": "container", "name": "ffff"})
    item["Config"]["Labels"][docker.PROJECT_LABEL] = "other"
    with pytest.raises(common.Denied, match="not managed"):
        docker.docker_inspect({"kind": "container", "name": "web"})
    item["Config"]["Labels"][docker.MANAGED] = "true"
    with pytest.raises(common.Denied, match="not managed"):
        docker.docker_inspect({"kind": "container", "name": "web"})


def test_volume_is_kept_when_backup_fails(target, monkeypatch):
    operations, common, docker = target
    change = operations.ops_docker_change
    item = {"Name": "data", "Driver": "local", "Options": None, "Labels": {docker.MANAGED: "true"}, "CreatedAt": "then",
            "Mountpoint": "/var/lib/docker/volumes/data/_data"}
    monkeypatch.setattr(change, "scoped", lambda kind, name: item)
    monkeypatch.setattr(change, "users_of", lambda name: [])
    monkeypatch.setattr(change, "measure", lambda path: 10)
    monkeypatch.setattr(change, "run", lambda *a, **kw: common.Output(1, b"", b"", False))
    monkeypatch.setattr(change, "mutate", lambda *a, **kw: pytest.fail("volume removed without a backup"))
    args = {"action": "remove", "name": "data"}
    digest = operations.build_plan("docker.volume", args)[1]
    code, outcome = operations.apply("docker.volume", args, digest, "a" * 32)
    assert code == 70 and "not removed" in outcome["reason"]
    assert list((common.STATE / "volume-backups").iterdir()) == []
    for change_item in ({"Options": {"type": "none", "o": "bind", "device": "/"}}, {"Mountpoint": "/etc"}):
        with pytest.raises(common.Denied, match="plain local"):
            change.mountpoint({**item, **change_item})
    with pytest.raises(common.Denied, match="protected"):
        operations.build_plan("docker.volume", {"action": "remove", "name": "keep"})


NGINX = "docker.io/library/nginx:1" + DIGEST


@pytest.mark.parametrize("text", [
    "FROM nginx:latest", "FROM $BASE", "FROM --platform=x " + NGINX, "ARG X=evil\nFROM ${X}", "",
    "# syntax=evil/frontend\nFROM " + NGINX, "#escape=`\nFROM " + NGINX,
    f"FROM {NGINX}\nADD https://evil.example/x /x", f"FROM {NGINX}\nONBUILD RUN id",
    f"FROM {NGINX}\nCOPY --from=evil.example/x /a /b", f"FROM {NGINX}\nCOPY \\\n--from=evil.example/x /a /b",
    f"FROM {NGINX}\nRUN --mount=type=bind,from=evil.example/x id", f"FROM {NGINX}\nRUN --security=insecure id",
    f"FROM {NGINX}\nRUN cat <<EOF\nx\nEOF", f"FROM {NGINX}\nRUN a \\\n\nFROM evil", f"FROM {NGINX}\nRUN a \\",
    f"from {NGINX}\nfrom evil"])
def test_dockerfile_subset_rejects_hidden_or_unpinned_inputs(target, text):
    operations, common, _ = target
    with pytest.raises(common.Denied):
        operations.ops_docker_run.check_dockerfile(text)


def test_dockerfile_subset_accepts_multistage(target):
    text = f"FROM {NGINX} AS build\n# note\nRUN make \\\n  && make install\nFROM scratch\nCOPY --from=build --chown=1:1 /a /b\nCOPY --from=0 /a /c\n"
    assert target[0].ops_docker_run.check_dockerfile(text) == [NGINX]


def test_build_context_rejects_links_and_detects_change(target, tmp_path):
    operations, common, _ = target
    runner, root = operations.ops_docker_run, tmp_path.resolve() / "context"
    root.mkdir()
    (root / "file").write_text("one")
    first = runner.tree_digest(root, tmp_path / "copy")
    assert (tmp_path / "copy" / "file").read_text() == "one"
    (root / "file").write_text("two")
    assert runner.tree_digest(root) != first
    (root / "link").symlink_to("/etc/passwd")
    with pytest.raises(common.Denied, match="symbolic"):
        runner.tree_digest(root)


@pytest.mark.parametrize("change", [
    {"ports": [{"host": 22, "container": 22}]}, {"ports": [{"host": 9999, "container": 80}]},
    {"volumes": [{"name": "/etc", "target": "/x", "read_only": False}]},
    {"volumes": [{"name": "data", "target": "/var/run/docker.sock", "read_only": False}]},
    {"volumes": [{"name": "data", "target": "/a/../../etc", "read_only": False}]},
    {"capabilities": ["SYS_ADMIN"]}, {"memory_mb": 999999}, {"image": "docker.io/library/nginx:latest"},
    {"image": "ghcr.io/other/app" + DIGEST}, {"network": "host; id"}, {"user": "root"}, {"privileged": True},
    {"name": "--privileged"}, {"command": ["a\nb"]}])
def test_unsafe_container_parameters_never_reach_docker(target, monkeypatch, change):
    operations, common, _ = target
    runner = operations.ops_docker_run
    monkeypatch.setattr(runner, "exists", lambda *a: False)
    monkeypatch.setattr(runner, "scoped", lambda kind, name: {"Id": name})
    args = {"name": "web", "image": NGINX, "command": [], "environment_file": None, "network": None,
            "ports": [{"host": 8000, "container": 80}], "volumes": [], "memory_mb": 64, "cpus": 1, "read_only": True,
            "user": None, "capabilities": [], "health_timeout": 5}
    assert operations.build_plan("docker.create", args)[0]["published_on"] == "127.0.0.1"
    with pytest.raises(common.Denied):
        operations.build_plan("docker.create", {**args, **change})


def test_environment_file_exposes_names_only(target, tmp_path):
    operations, common, _ = target
    path = tmp_path.resolve() / "app.env"
    path.write_text("# note\nDB_PASSWORD=synthetic\n")
    path.chmod(0o600)
    assert operations.ops_docker_run.read_environment(path)[1] == ["DB_PASSWORD"]
    path.chmod(0o640)
    with pytest.raises(common.Denied):
        operations.ops_docker_run.read_environment(path)


def test_no_follow_context_and_bounded_archive(target, tmp_path):
    operations, common, _ = target
    import os
    import sys
    root = tmp_path.resolve() / "context"
    root.mkdir()
    file = root / "file"
    file.write_text("fixture")
    os.link(file, root / "hardlink")
    with pytest.raises(common.Denied, match="hard links"):
        operations.ops_docker_run.tree_digest(root)
    with (tmp_path / "archive").open("wb") as sink:
        with pytest.raises(common.Denied, match="quota"):
            common.run([sys.executable, "-c", "print('a' * 200)"], sink=sink, sink_limit=50)
    assert (tmp_path / "archive").stat().st_size <= 50
