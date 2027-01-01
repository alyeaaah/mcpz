"""Package and service allowlists, impact binding and failure reporting."""
import json

import pytest

from tests.target_support import install_fake, load_target, write_policy

POLICY = {"packages": ["htop", "nginx", "nginx-common"], "services": ["nginx.service", "ssh.service"]}
DB = "htop\tii \t1.0\nlibc6\tii \t2.0\n"


@pytest.fixture
def target(monkeypatch, tmp_path):
    operations, common = load_target(monkeypatch, tmp_path, POLICY)
    return operations, common, operations.ops_system


def plan(operations, operation, **args):
    return operations.build_plan(operation, args)


def test_unapproved_package_flags_and_shapes_never_reach_apt(target, monkeypatch):
    operations, common, system = target
    fake = install_fake(monkeypatch, common, system, [])
    for packages in (["openssh-server"], ["--force-yes"], ["htop;id"], ["htop=1.0"], [], ["htop", "htop"], "htop"):
        with pytest.raises(common.Denied):
            plan(operations, "packages.change", action="install", packages=packages)
    for args in ({"action": "full-upgrade", "packages": ["htop"]},
                 {"action": "install", "packages": ["htop"], "extra": 1}, {"action": "install"}):
        with pytest.raises(common.Denied):
            operations.build_plan("packages.change", args)
    assert fake.calls == []


@pytest.mark.parametrize("action,simulation", [
    ("install", "Inst nginx (1.2 repo [arm64])\nRemv htop [1.0]\n"),
    ("remove", "Remv htop [1.0]\nRemv database [3]\n"),
    ("remove", "Remv htop [1.0]\nRemv openssh-server [9]\n"),
    ("install", "Inst libc6 [2.0] (2.1 repo [arm64])\nInst nginx (1.2 repo [arm64])\n"),
    ("upgrade", "Inst htop [1.0] (1.1 repo [arm64])\nInst other [1] (2 repo [arm64])\n"),
])
def test_side_effects_outside_policy_are_refused(target, monkeypatch, action, simulation):
    operations, common, system = target
    install_fake(monkeypatch, common, system, [([system.APT, "-s"], simulation), (["/usr/bin/dpkg-query"], DB)])
    with pytest.raises(common.Denied):
        plan(operations, "packages.change", action=action, packages=["htop" if action != "install" else "nginx"])


def test_install_pins_reviewed_versions_and_detects_drift(target, monkeypatch):
    operations, common, system = target
    database, simulation = [DB], ["Inst nginx-common (1.2 repo [all])\nInst nginx (1.2 repo [arm64])\n"]

    def install(argv, kwargs):
        database[0] += "nginx\tii \t1.2\nnginx-common\tii \t1.2\n"
        return ""
    fake = install_fake(monkeypatch, common, system, [
        ([system.APT, "-s"], lambda *a: simulation[0]), (["/usr/bin/dpkg-query"], lambda *a: database[0]),
        ([system.APT, "-y"], install), (["/usr/bin/dpkg", "--audit"], ""), (["/usr/bin/apt-mark"], "")])
    args = {"action": "install", "packages": ["nginx"]}
    preview, digest = operations.build_plan("packages.change", args)
    assert [i["name"] for i in preview["install"]] == ["nginx", "nginx-common"]
    simulation[0] = simulation[0].replace("1.2", "1.3")
    assert operations.apply("packages.change", args, digest, "a" * 32)[0] == 65
    assert not any(call[1] == "-y" for call in fake.calls)
    simulation[0] = simulation[0].replace("1.3", "1.2")
    code, outcome = operations.apply("packages.change", args, digest, "a" * 32)
    assert code == 0 and outcome["result"]["changed"]
    command = next(call for call in fake.calls if call[1] == "-y")
    assert command[-2:] == ["nginx=1.2", "nginx-common=1.2"]
    simulation[0] = ""
    preview, digest = operations.build_plan("packages.change", args)
    assert preview["no_changes"]
    assert operations.apply("packages.change", args, digest, "b" * 32)[1]["result"]["changed"] is False


def test_failed_apt_and_unconfigured_package_are_distinguished(target, monkeypatch):
    operations, common, system = target
    audit = [""]
    install_fake(monkeypatch, common, system, [
        ([system.APT, "-s"], "Inst nginx (1.2 repo [arm64])\n"), (["/usr/bin/dpkg-query"], DB),
        ([system.APT, "-y"], (100, "")), (["/usr/bin/dpkg", "--audit"], lambda *a: audit[0])])
    args = {"action": "install", "packages": ["nginx"]}
    digest = operations.build_plan("packages.change", args)[1]
    assert operations.apply("packages.change", args, digest, "a" * 32)[0] == 70
    audit[0] = "nginx is half configured"
    assert operations.apply("packages.change", args, digest, "a" * 32)[0] == 76


def unit(active, name="nginx.service", load="loaded"):
    return (f"Id={name}\nLoadState={load}\nActiveState={active}\nSubState=x\nUnitFileState=enabled\n"
            f"FragmentPath=/lib/x\nInvocationID=1\n")


def test_service_policy_protection_and_verified_result(target, monkeypatch):
    operations, common, system = target
    state = ["inactive"]

    def start(argv, kwargs):
        state[0] = "active"
        return ""
    fake = install_fake(monkeypatch, common, system, [
        ([system.SYSTEMCTL, "show"], lambda *a: unit(state[0])), ([system.SYSTEMCTL, "start"], start),
        ([system.SYSTEMCTL, "restart"], (1, ""))])
    for service in ("ssh.service", "other.service", "nginx.service --now", "nginx"):
        with pytest.raises(common.Denied):
            plan(operations, "services.change", service=service, action="stop")
    assert fake.calls == []
    with pytest.raises(common.Denied, match="active"):
        plan(operations, "services.change", service="nginx.service", action="reload")
    args = {"service": "nginx.service", "action": "start"}
    digest = operations.build_plan("services.change", args)[1]
    assert operations.apply("services.change", args, digest, "a" * 32)[1]["result"] == {"changed": True, "active": "active"}
    assert operations.apply("services.change", args, digest, "b" * 32)[0] == 65, "state changed since approval"
    args["action"] = "restart"
    digest = operations.build_plan("services.change", args)[1]
    assert operations.apply("services.change", args, digest, "c" * 32)[0] == 70


def test_missing_policy_and_unsafe_policy_deny_everything(target, monkeypatch, tmp_path):
    operations, common, system = target
    write_policy(tmp_path, {})
    with pytest.raises(common.Denied):
        operations.READS["services.list"]({}) if common.policy("services") else None
    (tmp_path / "etc" / "operations.json").chmod(0o644)
    with pytest.raises(common.Denied, match="unsafe"):
        common.policy("packages", [])
    (tmp_path / "etc" / "operations.json").unlink()
    with pytest.raises(common.Denied, match="not installed"):
        common.policy("packages", [])


def test_entrypoint_records_outcome_and_hides_exceptions(target, monkeypatch, capsys):
    import io
    from types import SimpleNamespace
    operations, common, system = target

    def call(mode, request):
        monkeypatch.setattr(operations.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(json.dumps(request).encode())))
        code = operations.main([mode])
        return code, json.loads(capsys.readouterr().out)
    assert call("query", {"operation": "packages.change", "args": {}})[0] == 65
    assert call("plan", {"operation": "packages.list", "args": {}})[0] == 65
    monkeypatch.setitem(operations.WRITES, "services.change", (
        lambda args: ({}, None), lambda *a: (_ for _ in ()).throw(KeyError("secret detail"))))
    digest = operations.build_plan("services.change", {})[1]
    code, payload = call("apply", {"operation": "services.change", "args": {}, "expected": digest, "job": "d" * 32})
    assert code == 76 and payload["status"] == "unknown" and "secret" not in json.dumps(payload)
    assert json.loads((common.STATE / "results" / ("d" * 32 + ".json")).read_text())["status"] == "unknown"
