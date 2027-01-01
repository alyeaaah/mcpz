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
