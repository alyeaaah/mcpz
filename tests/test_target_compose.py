"""The Compose subset refuses anything that could widen a project's reach."""
import json

import pytest

from tests.target_support import load_target

yaml = pytest.importorskip("yaml")
IMAGE = "ghcr.io/example/app@sha256:" + "a" * 64


@pytest.fixture
def target(monkeypatch, tmp_path):
    root = tmp_path.resolve() / "app"
    root.mkdir()
    operations, common = load_target(monkeypatch, tmp_path, {
        "docker": {"registries": ["ghcr.io/example"], "ports": [[8000, 8010]], "max_memory_mb": 512},
        "projects": {"app": {"directory": str(root)}}})
    return operations, common, operations.ops_compose, root


def render(target, document):
    text = document if isinstance(document, str) else json.dumps(document)
    return target[2].render("app", text, target[3], ["DB_PASSWORD"])[0]


def test_hardening_is_always_applied(target):
    release = render(target, f"""
services:
  web:
    image: {IMAGE}
    ports: ["8000:80"]
    environment: {{DB_PASSWORD: "${{DB_PASSWORD}}", MODE: production, PRICE: "$$5"}}
    volumes: ["data:/data:ro"]
volumes: {{data: }}
""")
    web = release["services"]["web"]
    assert web["ports"] == ["127.0.0.1:8000:80"] and web["cap_drop"] == ["ALL"] and web["mem_limit"] == "256m"
    assert web["security_opt"] == ["no-new-privileges:true"] and web["pull_policy"] == "never"


@pytest.mark.parametrize("option", [
    {"privileged": True}, {"network_mode": "host"}, {"pid": "host"}, {"ipc": "host"}, {"devices": ["/dev/sda"]},
    {"cap_add": ["SYS_ADMIN"]}, {"cap_drop": []}, {"security_opt": ["seccomp:unconfined"]}, {"env_file": "/etc/shadow"},
    {"extends": {"file": "/etc/x", "service": "y"}}, {"volumes": ["/:/host"]}, {"volumes": ["./x:/x"]},
    {"volumes": ["data:/x"]}, {"volumes": [{"type": "bind", "source": "/", "target": "/x"}]}, {"ports": ["80"]},
    {"ports": ["0.0.0.0:8000:80"]}, {"ports": ["9000:80"]}, {"ports": ["8000-8005:80-85"]}, {"image": "ghcr.io/example/app:latest"},
    {"image": "${IMAGE}"}, {"environment": {"X": "${HOME}"}}, {"environment": {"X": "$HOME"}},
    {"environment": {"DB_PASSWORD": "literal"}}, {"environment": ["API_TOKEN=literal"]}, {"environment": ["HOST_VARIABLE"]},  # pragma: allowlist secret (synthetic example or test fixture)
    {"command": "sh -c id"}, {"command": ["echo", "${DB_PASSWORD}"]}, {"mem_limit": "9g"}, {"userns_mode": "host"},
    {"labels": {"io.mcpz.managed": "false"}}, {"networks": ["other"]}, {"runtime": "x"}, {"build": "."},
    {"volumes_from": ["x"]}, {"secrets": ["x"]}, {"configs": ["x"]}, {"user": "root"}, {"cpus": 99}, {"restart": "sometimes"},
    {"depends_on": ["missing"]}, {"healthcheck": {"test": "curl x"}}, {"tmpfs": ["/x:exec"]}])
def test_unsafe_service_options_are_refused(target, option):
    with pytest.raises(target[1].Denied):
        render(target, {"services": {"web": {"image": IMAGE, **option}}})


@pytest.mark.parametrize("document", [
    "[]", "services: {}", "a: &a 1\nb: *a", "services: {web: {image: x, image: y}}", "x: " + "y" * 70000, ": : :",
    "services: {web: {image: " + IMAGE + "}}\ninclude: [/etc/x]",
    "services: {web: {image: " + IMAGE + "}}\nvolumes: {data: {driver_opts: {type: none, o: bind, device: /}}}",
    "services: {web: {image: " + IMAGE + "}}\nvolumes: {data: {external: true}}",
    "services: {web: {image: " + IMAGE + "}}\nnetworks: {x: {driver: host}}",
    "services: {web: {image: " + IMAGE + "}}\nname: other",
    "services: {web: !!python/object/apply:os.system [id]}",
    "base: {image: x}\nservices: {web: {<<: {privileged: true}, image: " + IMAGE + "}}"])
def test_ambiguous_or_external_documents_are_refused(target, document):
    with pytest.raises(target[1].Denied):
        render(target, document)


@pytest.mark.parametrize("context", ["/etc", "..", "../x", "a/../..", "https://evil.example/x.git", "${X}", "a b"])
def test_build_context_stays_in_project(target, context):
    with pytest.raises(target[1].Denied):
        render(target, {"services": {"web": {"build": context}}})


def prepare(target, monkeypatch, healthy):
    operations, common, compose, root = target
    (root / "compose.yaml").write_text(json.dumps({"services": {"web": {"image": IMAGE}}}))
    monkeypatch.setattr(compose, "containers", lambda name: [])
    monkeypatch.setattr(compose, "exists", lambda *a: True)
    monkeypatch.setattr(compose, "image_id", lambda ref: "sha256:" + "b" * 64)
    started = []
    monkeypatch.setattr(compose, "activate", lambda name, release, path, timeout: (
        started.append(release["services"]["web"]["pids_limit"]) or (healthy(release), {})))
    return started


def deploy(target, job, pids=256):
    operations, _, _, root = target
    (root / "compose.yaml").write_text(json.dumps({"services": {"web": {"image": IMAGE, "pids_limit": pids}}}))
    args = {"project": "app", "revision": None}
    return operations.apply("compose.deploy", args, operations.build_plan("compose.deploy", args)[1], job * 32)


def test_failed_release_restores_previous_and_failed_rollback_is_unknown(target, monkeypatch):
    unhealthy = {300}
    started = prepare(target, monkeypatch, lambda release: release["services"]["web"]["pids_limit"] not in unhealthy)
    assert deploy(target, "a")[0] == 0
    code, outcome = deploy(target, "b", pids=300)
    assert code == 70 and outcome["result"]["rolled_back_to"] == "a" * 32 and started == [256, 300, 256]
    assert target[2].pointer("app") == ("a" * 32, None)
    unhealthy.add(256)
    assert deploy(target, "c", pids=300)[0] == 76


def test_tampered_release_and_missing_environment_block_rollback(target, monkeypatch):
    prepare(target, monkeypatch, lambda release: True)
    deploy(target, "a")
    deploy(target, "b", pids=100)
    stored = target[2].project_dir("app") / "releases" / ("a" * 32 + ".json")
    stored.write_text(stored.read_text().replace('"pids_limit":256', '"pids_limit":999'))
    with pytest.raises(target[1].Denied, match="damaged"):
        target[0].build_plan("compose.rollback", {"project": "app"})


def test_full_diff_required(target):
    with pytest.raises(target[1].Denied, match="complete approval"):
        target[2].difference({"command": ["a" * 9000]}, {"command": ["b" * 9000]})


def test_preexisting_build_tag_is_not_trusted(target, monkeypatch):
    operations, common, compose, root = target
    (root / "Dockerfile").write_text(f"FROM {IMAGE}\n")
    (root / "compose.yaml").write_text(json.dumps({"services": {"web": {"build": "."}}}))
    monkeypatch.setattr(compose, "containers", lambda name: [])
    monkeypatch.setattr(compose, "exists", lambda kind, name: kind == "image")
    monkeypatch.setattr(compose, "build_image", lambda *args: pytest.fail("unexpected build"))
    monkeypatch.setattr(compose, "activate", lambda *args: pytest.fail("unverified image activated"))
    args = {"project": "app", "revision": None}
    code, result = operations.apply("compose.deploy", args, operations.build_plan("compose.deploy", args)[1], "a" * 32)
    assert code == 65 and "tag already exists" in result["reason"]


def test_fresh_build_runs_immutable_image_id(target, monkeypatch):
    operations, common, compose, root = target
    (root / "Dockerfile").write_text(f"FROM {IMAGE}\n")
    (root / "compose.yaml").write_text(json.dumps({"services": {"web": {"build": "."}}}))
    identity, built, activated = "sha256:" + "c" * 64, [], []
    monkeypatch.setattr(compose, "containers", lambda name: [])
    monkeypatch.setattr(compose, "exists", lambda *a: False)
    monkeypatch.setattr(compose, "image_id", lambda ref: identity)
    monkeypatch.setattr(compose, "build_image", lambda description, tag, job: built.append(tag) or identity)
    monkeypatch.setattr(compose, "activate", lambda name, release, path, timeout:
                        (activated.append(release["services"]["web"]["image"]) or True, {}))
    args = {"project": "app", "revision": None}
    code, _ = operations.apply("compose.deploy", args, operations.build_plan("compose.deploy", args)[1], "a" * 32)
    assert code == 0 and built[0].endswith("-" + "a" * 16) and activated == [identity]
    record = compose.release_data("app", "a" * 32)
    assert record["image_ids"] == {"web": identity}
    assert record["compose"]["services"]["web"]["image"] == identity


def test_snapshot_does_not_reload_after_digest_check(target, monkeypatch):
    operations, common, compose, root = target
    started = prepare(target, monkeypatch, lambda release: True)
    args = {"project": "app", "revision": None}
    expected = operations.build_plan("compose.deploy", args)[1]
    original = compose.prepare_deploy
    calls = []
    def changed_after_check(args):
        verified = original(args)
        calls.append(True)
        (root / "compose.yaml").write_text(json.dumps({"services": {"web": {"image": IMAGE, "pids_limit": 999}}}))
        return verified
    monkeypatch.setattr(compose, "prepare_deploy", changed_after_check)
    assert operations.apply("compose.deploy", args, expected, "a" * 32)[0] == 0
    assert started == [256] and calls == [True]


def test_environment_snapshot_not_reloaded(target, monkeypatch, tmp_path):
    from tests.target_support import write_policy
    operations, common, compose, root = target
    env = tmp_path.resolve() / "env"
    env.write_text("MODE=before\n")
    env.chmod(0o600)
    write_policy(tmp_path, {"docker": {"registries": ["ghcr.io/example"]},
                            "projects": {"app": {"directory": str(root), "environment_file": str(env)}}})
    prepare(target, monkeypatch, lambda release: True)
    args = {"project": "app", "revision": None}
    expected = operations.build_plan("compose.deploy", args)[1]
    original = compose.prepare_deploy
    seen = []
    def changed_after_check(args):
        verified = original(args)
        env.write_text("MODE=after\n")
        return verified
    monkeypatch.setattr(compose, "prepare_deploy", changed_after_check)
    monkeypatch.setattr(compose, "activate", lambda name, release, path, timeout:
                        (seen.append(path.read_text()) or True, {}))
    assert operations.apply("compose.deploy", args, expected, "a" * 32)[0] == 0
    assert seen == ["MODE=before\n"]
    assert not list(compose.project_dir("app").glob(".environment-*"))
    with pytest.raises(common.Denied, match="environment changed"):
        operations.build_plan("compose.deploy", args)


def test_rollback_rejects_replaced_image_identity(target, monkeypatch):
    operations, common, compose, root = target
    prepare(target, monkeypatch, lambda release: True)
    assert deploy(target, "a")[0] == 0
    assert deploy(target, "b", pids=100)[0] == 0
    monkeypatch.setattr(compose, "image_id", lambda ref: "sha256:" + "c" * 64)
    with pytest.raises(common.Denied, match="identity changed"):
        operations.build_plan("compose.rollback", {"project": "app"})
