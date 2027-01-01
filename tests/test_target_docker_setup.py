"""Docker bootstrap refuses unverified sources and preserves existing runtimes."""
import pytest

from tests.target_support import install_fake, load_target, write_policy

PACKAGES = ("containerd.io", "docker-buildx-plugin", "docker-ce", "docker-ce-cli", "docker-compose-plugin")
VERSIONS = {name: "1.0" for name in PACKAGES}
PIN = "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"  # pragma: allowlist secret (public signing key fingerprint)


@pytest.fixture
def target(monkeypatch, tmp_path):
    operations, common = load_target(monkeypatch, tmp_path, {"docker_engine": {"versions": VERSIONS}})
    setup = operations.ops_docker_setup
    root = tmp_path.resolve()
    (root / "os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n')
    for name in ("SOURCE", "KEYRING"):
        monkeypatch.setattr(setup, name, root / "state" / name)
    monkeypatch.setattr(setup, "OS_RELEASE", root / "os-release")
    monkeypatch.setattr(setup, "DOCKER_BINARY", root / "docker")
    monkeypatch.setattr(setup, "CONFIG", root / "etc")
    (root / "etc" / "docker-archive-keyring.asc").write_text("synthetic")
    (root / "etc" / "docker-archive-keyring.asc").chmod(0o644)
    return operations, common, setup, root


def responses(setup, *, database="bash\tii \t1\n", pin=PIN, update=0, simulation=None):
    simulation = simulation or "".join(f"Inst {name} (1.0 repo [arm64])\n" for name in PACKAGES)
    return [(["/usr/bin/dpkg", "--print-architecture"], "arm64\n"),
            (["/usr/bin/gpg"], f"pub:::\nfpr:::::::::{pin}:\n"), ([setup.APT, "-s"], simulation),
            (["/usr/bin/dpkg-query"], lambda *a: database() if callable(database) else database),
            ([setup.APT, "-q"], (update, "")), ([setup.APT, "-y"], (100, ""))]


def fake(monkeypatch, target, **kwargs):
    operations, common, setup, _ = target
    runner = install_fake(monkeypatch, common, setup, responses(setup, **kwargs))
    monkeypatch.setattr(operations.ops_system, "run", runner)
    return runner


def test_wrong_key_conflicts_and_policy_are_refused(target, monkeypatch, tmp_path):
    operations, common, setup, root = target
    fake(monkeypatch, target, pin="0" * 40)
    with pytest.raises(common.Denied, match="fingerprint"):
        operations.build_plan("docker.install", {})
    for database in ("docker.io\tii \t1\n", "docker-ce\tii \t0.9\n"):
        fake(monkeypatch, target, database=database)
        with pytest.raises(common.Denied, match="already exists"):
            operations.build_plan("docker.install", {})
    fake(monkeypatch, target)
    setup.DOCKER_BINARY.touch()
    with pytest.raises(common.Denied, match="already exists"):
        operations.build_plan("docker.install", {})
    setup.DOCKER_BINARY.unlink()
    for engine in ({"versions": {"docker-ce": "1"}}, {"versions": VERSIONS, "repository": "http://mirror.example.invalid"},
                   {"versions": VERSIONS, "fingerprint": "A" * 40}, {"versions": {**VERSIONS, "docker-ce": "1 --force"}}):
        write_policy(root, {"docker_engine": engine})
        with pytest.raises(common.Denied):
            operations.build_plan("docker.install", {})


@pytest.mark.parametrize("failure", [
    {"update": 100}, {"simulation": "Remv nginx [1]\nInst docker-ce (1.0 r [arm64])\n"},
    {"simulation": "Inst libc6 [1] (2 r [arm64])\n"}, {}])
def test_any_failure_removes_the_added_repository(target, monkeypatch, failure):
    operations, common, setup, _ = target
    runner = fake(monkeypatch, target, **failure)
    digest = operations.build_plan("docker.install", {})[1]
    code, outcome = operations.apply("docker.install", {}, digest, "a" * 32)
    assert code == 70, outcome
    assert not setup.SOURCE.exists() and not setup.KEYRING.exists()
    assert any(call[1] == "-y" for call in runner.calls) is (failure == {})
    assert not any("sh" in call[0].rsplit("/", 1)[-1] or "curl" in call[0] for call in runner.calls)
