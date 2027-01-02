"""One-time encrypted image export and intentionally inert bootstrap boundaries."""
import gzip
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from fastapi.testclient import TestClient

from ssh_mcp_bridge.api.http_server import create_http_server
from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.models.config import load_config
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.state import StateStore

ROOT = Path(__file__).resolve().parents[1]


def test_bootstrap_is_inert(tmp_path):
    compose = yaml.safe_load((ROOT / "deploy/gateway/compose.bootstrap.yml").read_text())["services"]["mcpz"]
    assert compose["network_mode"] == "none" and "ports" not in compose and "networks" not in compose
    assert "build" not in compose and compose["pull_policy"] == "never"
    assert compose["read_only"] is True and compose["cap_drop"] == ["ALL"]
    assert compose["mem_limit"] == compose["memswap_limit"] == "512m"
    assert not any("docker.sock" in volume or "runtime/ssh" in volume for volume in compose["volumes"])
    raw = yaml.safe_load((ROOT / "deploy/gateway/bootstrap.example.yaml").read_text())
    raw["security"]["state_path"] = str(tmp_path / "state" / "state.db")
    config_file = tmp_path / "config.yaml"
    config_file.write_text(yaml.safe_dump(raw))
    config = load_config(config_file)
    assert not config.hosts and not config.grants and not config.security.writes_enabled
    assert config.security.approval_signing_key_path is None and config.security.dashboard is None
    manager = SshSessionManager(config)
    manager.start()
    service = McpService(manager, StateStore(Path(config.security.state_path)))
    try:
        app = create_http_server(service, config.server)
        with TestClient(app, base_url="http://127.0.0.1:8080", client=("127.0.0.1", 1000)) as client:
            assert client.get("/ready").status_code == 200
            assert client.get("/ready", headers={"X-Forwarded-For": "127.0.0.1"}).status_code == 404
            assert client.post("/mcp", json={}).status_code == 400
        with TestClient(app, base_url="https://127.0.0.1", client=("127.0.0.1", 1000)) as client:
            assert client.get("/api/v1/hosts").status_code == 401
    finally:
        service.jobs.stop()
        manager.stop()


def test_export_encrypted_only_and_integrity(tmp_path):
    key, public = tmp_path / "recipient.key", tmp_path / "recipient.pem"
    subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=fixture",
                    "-keyout", str(key), "-out", str(public)], check=True, capture_output=True)
    fingerprint = subprocess.check_output(["openssl", "x509", "-in", public, "-noout", "-fingerprint", "-sha256"], text=True).strip().split("=")[1]
    fake = tmp_path / "docker"
    fake.write_text('''#!/bin/bash
set -e
case "$1" in
 image)
   case "$*" in *'{{.Id}}'*) echo "$FIXTURE_ID";; *) echo "$FIXTURE_REV";; esac;;
 save) printf 'synthetic-image-bytes'; test "${FAIL_SAVE:-0}" = 0;;
 *) exit 99;;
esac
''')
    fake.chmod(0o755)
    revision, image_id = "a" * 40, "sha256:" + "b" * 64
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}", FIXTURE_ID=image_id, FIXTURE_REV=revision)
    out = tmp_path / "out"
    args = ["bash", str(ROOT / "ci/rollout/export-image.sh"), "mcpz-ci:local", image_id, revision, str(public), fingerprint]
    subprocess.run([*args, str(out)], check=True, env=env, capture_output=True)
    assert {p.name for p in out.iterdir()} == {"image.tar.gz.cms", "manifest.txt", "sha256.txt"}
    subprocess.run(["sha256sum", "-c", "sha256.txt"], cwd=out, check=True, capture_output=True)
    assert image_id in (out / "manifest.txt").read_text()
    enc = out / "image.tar.gz.cms"
    decrypt = ["openssl", "cms", "-decrypt", "-binary", "-inform", "DER", "-recip", str(public), "-inkey", str(key)]
    plain = subprocess.check_output([*decrypt, "-in", str(enc)])
    assert gzip.decompress(plain) == b"synthetic-image-bytes"
    corrupt = tmp_path / "corrupt.cms"
    data = bytearray(enc.read_bytes())
    data[-18] ^= 1
    corrupt.write_bytes(data)
    assert subprocess.run([*decrypt, "-in", str(corrupt)], capture_output=True).returncode != 0
    bad_id = tmp_path / "bad-id"
    denied = subprocess.run([*args, str(bad_id)], env=env | {"FIXTURE_ID": "sha256:" + "c" * 64}, capture_output=True, text=True)
    assert denied.returncode != 0 and "image identity mismatch" in denied.stderr
    assert not bad_id.exists()
    bad_revision = tmp_path / "bad-revision"
    denied = subprocess.run([*args, str(bad_revision)], env=env | {"FIXTURE_REV": "d" * 40}, capture_output=True, text=True)
    assert denied.returncode != 0 and "OCI revision mismatch" in denied.stderr
    assert not bad_revision.exists()
    missing_cert = tmp_path / "missing-cert"
    denied = subprocess.run([*args[:-2], str(missing_cert), fingerprint, str(missing_cert)], env=env, capture_output=True, text=True)
    assert denied.returncode != 0 and "certificate unreadable or expired" in denied.stderr
    assert not missing_cert.exists()
    bad_fp = tmp_path / "bad-fingerprint"
    denied = subprocess.run([*args[:-1], "invalid-fingerprint", str(bad_fp)], env=env, capture_output=True, text=True)
    assert denied.returncode != 0 and "certificate fingerprint mismatch" in denied.stderr
    assert not bad_fp.exists()
    denied = subprocess.run([*args, str(out)], env=env, capture_output=True, text=True)
    assert denied.returncode != 0 and "new private export directory" in denied.stderr
    assert {p.name for p in out.iterdir()} == {"image.tar.gz.cms", "manifest.txt", "sha256.txt"}
    bad_export = tmp_path / "bad-export"
    assert subprocess.run([*args, str(bad_export)], env=env | {"FAIL_SAVE": "1"}, capture_output=True).returncode != 0
    assert not list(bad_export.iterdir())


def test_transfer_is_one_shot_and_after_scan():
    workflow = yaml.load((ROOT / ".github/workflows/tests.yml").read_text(), Loader=yaml.BaseLoader)
    steps = workflow["jobs"]["batch-validation"]["steps"]
    scan = next(i for i, step in enumerate(steps) if step.get("uses", "").startswith("aquasecurity/trivy-action@"))
    encrypt = next(i for i, step in enumerate(steps) if step.get("name", "").startswith("Encrypt the exact scanned image"))
    upload = next(i for i, step in enumerate(steps) if step.get("uses", "").startswith("actions/upload-artifact@"))
    probe = next(i for i, step in enumerate(steps) if step.get("name") == "No-network private client probe of the same image")
    build = next(i for i, step in enumerate(steps) if step.get("id") == "image-build")
    operations = next(i for i, step in enumerate(steps) if step.get("name") == "Typed target operations on a disposable Ubuntu target")
    identity = next(i for i, step in enumerate(steps) if step.get("id") == "verify-image-before-scan")
    assert build < operations < identity < scan < probe < encrypt < upload
    image_id_env = "${{ steps.image-build.outputs.image_id }}"
    assert steps[operations]["env"]["SCANNED_IMAGE_ID"] == image_id_env
    assert '--pinned-image "$SCANNED_IMAGE_ID" "$GITHUB_SHA"' in steps[operations]["run"]
    assert steps[identity]["env"]["SCANNED_IMAGE_ID"] == image_id_env
    assert 'verify-image.sh mcpz-ci:local "$SCANNED_IMAGE_ID" "$GITHUB_SHA"' in steps[identity]["run"]
    assert "steps.verify-image-before-scan.conclusion == 'success'" in steps[scan]["if"]
    assert "steps.image-scan.conclusion == 'success'" in steps[probe]["if"]
    assert steps[probe]["env"]["SCANNED_IMAGE_ID"] == image_id_env
    probe_command = steps[probe]["run"]
    assert "--tmpfs /tmp:size=128m,mode=1777,noexec,nosuid,nodev" in probe_command
    assert 'verify-image.sh mcpz-ci:local "$SCANNED_IMAGE_ID" "$GITHUB_SHA"' in probe_command
    assert '"$SCANNED_IMAGE_ID" /probe/rollout/private_probe.py' in probe_command
    assert "--network none --read-only" in probe_command
    assert "--memory 512m --memory-swap 512m --cpus 1 --pids-limit 128" in probe_command
    assert "--cap-drop ALL --security-opt no-new-privileges=true" in probe_command
    assert steps[encrypt]["if"] == steps[upload]["if"]
    assert "success()" in steps[upload]["if"] and "github.run_attempt == 1" in steps[upload]["if"]
    assert "github.event.before == env.TRANSFER_PREDECESSOR" in steps[upload]["if"]
    assert workflow["jobs"]["batch-validation"]["env"]["TRANSFER_PREDECESSOR"] == "657eecbaf1e5b76159eb349913c0f78a3a8efc04"  # pragma: allowlist secret (public git commit SHA)
    assert "github.event_name == 'push'" in steps[upload]["if"] and "refs/heads/staging" in steps[upload]["if"]
    artifact = steps[upload]["with"]
    assert artifact["retention-days"] == "1" and artifact["if-no-files-found"] == "error"
    assert {Path(line).name for line in artifact["path"].splitlines()} == {"image.tar.gz.cms", "manifest.txt", "sha256.txt"}
    assert "private" not in (ROOT / "ci/rollout/transfer-recipient.pem").read_text().lower()


def test_private_probe_volume_headroom(tmp_path, monkeypatch):
    from ssh_mcp_bridge.storage import state as storage

    store = StateStore(tmp_path / "state" / "state.db")
    used = store.path.stat().st_size
    mib = 1024 * 1024
    assert used > 0
    monkeypatch.setattr(storage.shutil, "disk_usage", lambda _path: SimpleNamespace(free=64 * mib - used))
    with pytest.raises(ValueError, match="State volume is almost full"):
        store.check_ready()
    monkeypatch.setattr(storage.shutil, "disk_usage", lambda _path: SimpleNamespace(free=128 * mib - used))
    store.check_ready()


def test_operations_fixture_preserves_ci_image_identity(tmp_path):
    fake = tmp_path / "docker"
    fake.write_text('''#!/bin/bash
printf '%s\n' "$*" >> "$DOCKER_LOG"
case "$1 $2" in
 "image inspect") case "$*" in *'{{.Id}}'*) echo "$FIXTURE_ID";; *) echo "$FIXTURE_REV";; esac;;
 "build -q") exit 42;; # Stop before any fixture or image is built.
 *) exit 0;;
esac
''')
    fake.chmod(0o755)
    log = tmp_path / "calls.log"
    image_id, revision = "sha256:" + "a" * 64, "b" * 40
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}", DOCKER_LOG=str(log),
               FIXTURE_ID=image_id, FIXTURE_REV=revision)
    script = ["bash", str(ROOT / "ci/operations-fixture/run.sh")]
    pinned = [*script, "--pinned-image", image_id, revision]
    bad = subprocess.run(pinned, cwd=ROOT, env=env | {"FIXTURE_ID": "sha256:" + "c" * 64}, capture_output=True, text=True)
    assert bad.returncode == 1 and "identity mismatch" in bad.stderr
    assert "build" not in log.read_text()
    log.unlink()
    bad = subprocess.run(pinned, cwd=ROOT, env=env | {"FIXTURE_REV": "d" * 40}, capture_output=True, text=True)
    assert bad.returncode == 1 and "revision mismatch" in bad.stderr
    assert "build" not in log.read_text()
    log.unlink()
    assert subprocess.run(pinned, cwd=ROOT, env=env, capture_output=True).returncode == 42
    calls = log.read_text().splitlines()
    assert all(line.startswith("image inspect mcpz-ci:local") for line in calls[:2])
    assert calls[2] == "build -q -t mcpz-ci-fixture:local -f ci/ssh-fixture/Dockerfile ."
    assert not any(line.startswith("build") and "mcpz-ci:local" in line for line in calls)
    log.unlink()
    assert subprocess.run([*script, "--build-local"], cwd=ROOT, env=env, capture_output=True).returncode == 42
    calls = log.read_text().splitlines()
    assert calls[0].startswith("build -q -t mcpz-operations-local:")
    assert "mcpz-ci:local" not in log.read_text()
    log.unlink()
    assert subprocess.run(script, cwd=ROOT, env=env, capture_output=True).returncode == 2
    assert not log.exists()
