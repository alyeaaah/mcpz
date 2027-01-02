"""The shipped deployment files must keep the limits the runbook promises."""
import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from ssh_mcp_bridge.version import __version__
from tests.target_support import load_target

ROOT = Path(__file__).resolve().parents[1]


def test_compose_stays_private_and_limited():
    service = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]["mcpz"]
    assert service["ports"] == ["127.0.0.1:${MCPZ_PORT:-8080}:8080"]
    assert service["read_only"] is True and service["cap_drop"] == ["ALL"]
    assert service["security_opt"] == ["no-new-privileges:true"] and "privileged" not in service
    assert service["mem_limit"] == service["memswap_limit"] == "512m" and service["pull_policy"] == "never"
    assert service["healthcheck"]["test"][-1] == "ready" and not service["user"].startswith("0")
    assert service["cpus"] == 1.0 and service["pids_limit"] == 128
    assert service["logging"] == {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}}
    assert service["tmpfs"] == ["/tmp:size=64m,mode=1777,noexec,nosuid,nodev"]
    mounts = service["volumes"]
    assert not any("docker.sock" in m for m in mounts)
    assert all(m.endswith(":ro") for m in mounts if "config.yaml" in m or "runtime/ssh" in m)


def test_ingress_replaces_client_supplied_forwarding_headers():
    text = (ROOT / "deploy/gateway/nginx.example.conf").read_text()
    assert "proxy_add_x_forwarded_for" not in text and "X-Forwarded-For $remote_addr" in text
    assert "location = /ready { return 404; }" in text


def test_example_policy_is_accepted_by_the_target_helpers(monkeypatch, tmp_path):
    example = json.loads((ROOT / "deploy/target/operations.example.json").read_text())
    assert example.pop("version") == 1
    operations, common = load_target(monkeypatch, tmp_path, example)
    docker = operations.ops_docker
    assert docker.port_allowed(8000) and not docker.port_allowed(9000)
    assert set(docker.projects()) == {"app"}
    assert example["projects"]["app"]["repository"] in example["repositories"]
    assert docker.image_allowed("docker.io/library/nginx@sha256:" + "a" * 64)


@pytest.fixture
def host(tmp_path):
    """A prepared directory and stand-in tools, so only MCPZ's own checks vary."""
    for name in ("ssh", "state", "backups"):
        (tmp_path / "runtime" / name).mkdir(parents=True, mode=0o700)
    (tmp_path / "config.yaml").write_text("server:\n  auth_mode: oidc\nsecurity:\n  writes_enabled: false\n")
    tools = tmp_path / "bin"
    tools.mkdir()
    for name, body in {"docker": "exit 0", "df": "printf 'h\\nfs 9 9 9999999 1%% /\\n'",
                       "awk": "case \"$*\" in *MemAvailable*) echo ${FAKE_MEMORY:-4096};; *) exec /usr/bin/awk \"$@\";; esac"}.items():
        (tools / name).write_text(f"#!/bin/bash\n{body}\n")
        (tools / name).chmod(0o755)

    def run(**env):
        return subprocess.run(["bash", str(ROOT / "deploy/gateway/preflight.sh"), str(tmp_path), "1"], capture_output=True, text=True,
                              env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}", **env})
    return tmp_path, run


def test_preflight_passes_then_reports_each_problem(host):
    path, run = host
    good = run()
    assert good.returncode == 0, good.stdout
    (path / "runtime/ssh/web").write_text("synthetic")
    (path / "runtime/ssh/web").chmod(0o644)
    (path / "runtime/state").chmod(0o755)
    (path / "config.yaml").write_text("server:\n  auth_mode: none\n")
    bad = run()
    assert bad.returncode == 1
    for message in ("key in runtime/ssh is readable", "runtime/state must be", "auth_mode must be oidc"):
        assert message in bad.stdout
    assert "web" not in bad.stdout and "synthetic" not in bad.stdout


@pytest.mark.skipif(not Path("/proc/meminfo").exists(), reason="Linux only")
def test_preflight_refuses_a_host_without_memory_headroom(host):
    result = host[1](FAKE_MEMORY="500")
    assert result.returncode == 1 and "only 500 MiB" in result.stdout


def test_version_has_one_source_and_release_notes():
    assert (ROOT / f"docs/releases/{__version__}.md").exists()
    assert 'dynamic = ["version"]' in (ROOT / "pyproject.toml").read_text()
