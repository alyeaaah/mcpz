"""Rootless tests of exact target dispatcher and signed-proof validation."""
import importlib.util
import io
import hashlib
import os
import stat
from pathlib import Path
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def load(name):
    path = Path(__file__).resolve().parents[1] / "deploy" / "target" / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("command", ["", "id", "/bin/sh", "mcpz-state-v1 extra",
                                     "mcpz-restart-v1; id", "sudo -n /bin/bash", "docker run --privileged",
                                     "mcpz-restart-v1\n", "mcpz-restart-v1 "])
def test_dispatch_denies_raw_and_injection(command):
    with pytest.raises(ValueError):
        load("dispatch").command_argv(command)


def test_dispatch_exact_argv():
    module = load("dispatch")
    assert module.command_argv("mcpz-restart-v1") == [
        "/usr/bin/sudo", "-n", "/usr/local/libexec/mcpz/privileged", "restart"]
    assert module.command_argv("mcpz-log-v1") == [
        "/usr/bin/sudo", "-n", "/usr/local/libexec/mcpz/privileged", "read-logs"]
    assert module.command_argv("mcpz-file-read-v1") == [
        "/usr/bin/sudo", "-n", "/usr/local/libexec/mcpz/privileged", "read-file"]
    with pytest.raises(ValueError):
        module.command_argv("mcpz-log-v1; id")


def test_log_helper_only_reads_fixed_paths_and_rejects_bad_requests(tmp_path, monkeypatch):
    helper = load("read_logs")
    monkeypatch.setattr(helper.time, "time", lambda: 10_000)
    target = tmp_path / "access.log"
    target.write_text("one\ntwo\nTOKEN=synthetic-value\n")
    monkeypatch.setitem(helper.FILES, "nginx_access", target)
    monkeypatch.setattr(helper.sys, "stdin", type("Input", (), {
        "buffer": io.BytesIO(b'{"source":"nginx_access","lines":2,"since":1,"before_us":null,"cursor":null}')
    })())
    assert helper._request() == ("nginx_access", 2, 1, None, None)
    monkeypatch.setattr(helper.sys, "stdin", type("Input", (), {
        "buffer": io.BytesIO(b'{"source":"auth","lines":2,"since":1,"before_us":null,"cursor":null}')
    })())
    with pytest.raises(ValueError):
        helper._request()
    monkeypatch.setattr(helper.sys, "stdin", type("Input", (), {
        "buffer": io.BytesIO(b'{"source":"nginx_access","lines":2,"since":1,"before_us":null,"cursor":null}')
    })())
    records, cursor, truncated = helper._file_records(target, 2, 1)
    assert [r["message"] for r in records] == ["two", "TOKEN=synthetic-value"]
    assert cursor == "f:4" and truncated
    older, older_cursor, older_truncated = helper._file_records(target, 2, 1, cursor)
    assert [r["message"] for r in older] == ["one"]
    assert older_cursor is None and not older_truncated
    bad = tmp_path / "secret.log"
    bad.write_text("must not be read")
    assert "auth" not in set(helper.FILES) | set(helper.JOURNALS)
    link = tmp_path / "linked.log"
    link.symlink_to(bad)
    with pytest.raises(OSError):
        helper._file_records(link, 2, 1)


def test_file_helper_uses_configured_roots_and_blocks_traversal_and_symlinks(tmp_path, monkeypatch):
    helper = load("read_files")
    root = tmp_path / "root"
    root.mkdir()
    secret = root / ".env"
    secret.write_text("TOKEN=hidden")
    text = root / "readme.txt"
    text.write_text("safe file payload")
    (root / "secret.txt").write_text("not selectable")
    link = root / "linked.txt"
    link.symlink_to(text)
    monkeypatch.setattr(helper, "_roots", lambda: [str(root)])
    assert helper._path(str(text)) == str(root)
    result = helper._read(str(text), str(root), 0, 4)
    assert result["data"] == "c2FmZQ==" and result["next_offset"] == 4
    listing = helper._list(str(root), str(root), 20)
    names = {entry["name"] for entry in listing["entries"]}
    assert ".env" not in names and "secret.txt" not in names
    assert next(item for item in listing["entries"] if item["name"] == "linked.txt")["type"] == "symlink"
    with pytest.raises(ValueError):
        helper._path(str(root / ".." / "outside"))
    with pytest.raises(OSError):
        helper._read(str(link), str(root), 0, 4)


def test_file_write_stage_apply_and_target_change_rejection(tmp_path, monkeypatch):
    helper = load("write_files")
    root = tmp_path / "write-root"
    state = tmp_path / "state"
    root.mkdir()
    state.mkdir(mode=0o700)
    target = root / "settings.conf"
    original = b"old setting\n"
    replacement = b"approved setting\n"
    target.write_bytes(original)
    monkeypatch.setattr(helper, "STATE", state)
    monkeypatch.setattr(helper, "OWNER_UID", os.geteuid())
    monkeypatch.setattr(helper, "_write_roots", lambda: [str(root)])
    stage_id = "a" * 32
    desired = hashlib.sha256(replacement).hexdigest()
    expected = hashlib.sha256(original).hexdigest()
    response = helper.stage_stream({"stage_id": stage_id, "sha256": desired,
                                    "size": len(replacement)}, io.BytesIO(replacement))
    assert response["offset"] == len(replacement)
    result = helper.apply({"path": str(target), "stage_id": stage_id,
                           "sha256": desired, "expected": expected})
    assert target.read_bytes() == replacement
    assert result["backup_id"] == stage_id
    assert (state / (stage_id + ".backup")).read_bytes() == original

    second_id = "b" * 32
    newer = b"new unapproved value\n"
    helper.stage_stream({"stage_id": second_id,
                         "sha256": hashlib.sha256(newer).hexdigest(),
                         "size": len(newer)}, io.BytesIO(newer))
    with pytest.raises(ValueError, match="target changed"):
        helper.apply({"path": str(target), "stage_id": second_id,
                      "sha256": hashlib.sha256(newer).hexdigest(), "expected": expected})
    assert target.read_bytes() == replacement

    rollback_id = "c" * 32
    final_content = b"replacement before rollback\n"
    helper.stage_stream({"stage_id": rollback_id,
                         "sha256": hashlib.sha256(final_content).hexdigest(),
                         "size": len(final_content)}, io.BytesIO(final_content))
    real_fsync = helper.os.fsync
    failed_directory_sync = False

    def fail_once_on_directory(fd):
        nonlocal failed_directory_sync
        if not failed_directory_sync and stat.S_ISDIR(os.fstat(fd).st_mode):
            failed_directory_sync = True
            raise OSError("synthetic directory fsync failure")
        return real_fsync(fd)

    monkeypatch.setattr(helper.os, "fsync", fail_once_on_directory)
    with pytest.raises(OSError, match="synthetic directory fsync failure"):
        helper.apply({"path": str(target), "stage_id": rollback_id,
                      "sha256": hashlib.sha256(final_content).hexdigest(),
                      "expected": hashlib.sha256(replacement).hexdigest()})
    assert target.read_bytes() == replacement


def test_real_signature_replay_and_stale_baseline(tmp_path, monkeypatch):
    helper = load("privileged")
    config, state = tmp_path / "config", tmp_path / "state"
    config.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    signer = Ed25519PrivateKey.generate()
    (config / "approval-public.pem").write_bytes(signer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    (config / "target-alias").write_text("fixture")
    monkeypatch.setattr(helper, "CONFIG", config)
    monkeypatch.setattr(helper, "STATE", state)
    monkeypatch.setattr(helper.os, "geteuid", lambda: 0)
    # Root ownership is verified in the actual Ubuntu fixture, not faked in production.
    monkeypatch.setattr(helper, "private_regular", lambda *a, **kw: None)
    baseline = ["a"*64]
    monkeypatch.setattr(helper, "state_digest", lambda: baseline[0])
    actual_run = helper.subprocess.run
    calls = []

    def run(args, **kwargs):
        if args[0] == "/usr/bin/openssl":
            return actual_run(args, **kwargs)
        assert args == [helper.SYSTEMCTL, "restart", "--no-ask-password", "mcpz-managed.service"]
        calls.append(args)
        return type("Result", (), {"returncode": 0})()

    monkeypatch.setattr(helper.subprocess, "run", run)
    job, expiry = "b"*32, str(int(time.time())+100)
    message = helper.signed_message("fixture", baseline[0], job, expiry)
    signature = signer.sign(message).hex()
    proof = [baseline[0], job, expiry, signature]
    monkeypatch.setattr(helper, "read_proof", lambda: proof)
    assert helper.main(["restart"]) == 0
    assert helper.main(["restart"]) != 0
    assert len(calls) == 1
    proof[1] = "c"*32   # signature no longer valid
    assert helper.main(["restart"]) != 0
    proof[3] = signer.sign(helper.signed_message("fixture", proof[0], proof[1], expiry)).hex()
    baseline[0] = "d"*64
    assert helper.main(["restart"]) != 0
    assert len(calls) == 1


def test_gateway_approved_adapter_signs_bound_proof(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from uuid import uuid4
    from ssh_mcp_bridge.core.session_manager import SshSessionManager
    from ssh_mcp_bridge.models.config import Config, HostConfig, SecurityConfig
    from ssh_mcp_bridge.models.policy import Grant, PolicyDenied
    from ssh_mcp_bridge.services.mcp_service import McpService
    from ssh_mcp_bridge.storage.identity import current_subject
    from ssh_mcp_bridge.storage.state import StateStore

    signer = Ed25519PrivateKey.generate()
    keypath = tmp_path / "signer.pem"
    keypath.write_bytes(signer.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    keypath.chmod(0o600)
    host = HostConfig(name="fixture", host="fixture.invalid", username="mcpz-agent",
        private_key_path="/private/fixture", host_key_fingerprint="SHA256:"+"A"*43, privileged_operations=True)
    state = StateStore(tmp_path / "state" / "state.db")
    config = Config(hosts=[host], security=SecurityConfig(writes_enabled=True,
        state_path=str(state.path), approval_signing_key_path=str(keypath)), grants=[
            Grant("oidc:requester", "fixture", "operator", ("service.restart",)),
            Grant("oidc:approver", "fixture", "approver", ("service.restart",)),
        ])
    manager = SshSessionManager(config)
    calls = []
    baseline = "a"*64

    def execute(command, **kwargs):
        if command == "mcpz-state-v1":
            return SimpleNamespace(exit_status=0, truncated=False, output=baseline)
        assert command == "mcpz-restart-v1"
        expected, job, expiry, proof = kwargs["input_data"].decode().split()
        signer.public_key().verify(bytes.fromhex(proof),
            load("privileged").signed_message("fixture", expected, job, expiry))
        calls.append(job)
        return SimpleNamespace(exit_status=0, truncated=False)

    monkeypatch.setattr(manager, "_get_or_create_session", lambda alias: SimpleNamespace(execute_command=execute))
    service = McpService(manager, state)
    reset = current_subject.set("oidc:requester")
    try:
        with pytest.raises(PolicyDenied):
            manager.execute_approved_operation("fixture", "service.restart", {"service": "mcpz"},
                preconditions={}, state=state, job_id=str(uuid4()))
        preview = service.plan_operation("fixture", "service.restart", "mcpz")
        result = service.approvals.decide(preview["plan"]["id"], "oidc:approver", preview["digest"], "approve")
        for _ in range(100):
            status = service.job_status(result["job_id"])
            if status["state"] not in {"queued", "running"}:
                break
            time.sleep(0.01)
        assert status["state"] == "succeeded" and len(calls) == 1
    finally:
        current_subject.reset(reset)
        service.jobs.stop()


def test_target_key_update_atomic_backup_and_replacement(tmp_path, monkeypatch):
    helper = load("privileged")
    auth_dir, state = tmp_path / "auth", tmp_path / "state"
    auth_dir.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    auth = auth_dir / "mcpz-agent"
    def blob():
        return Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode().split()[1]
    old, new = blob(), blob()
    original = ("restrict ssh-ed25519 " + old + "\n").encode()
    auth.write_bytes(original)
    monkeypatch.setattr(helper, "AUTH_FILE", auth)
    monkeypatch.setattr(helper, "STATE", state)
    monkeypatch.setattr(helper, "private_regular", lambda *a, **kw: None)
    with pytest.raises(ValueError):
        helper.update_authorized("key-revoke", [old, new], "a"*32)
    assert auth.read_bytes() == original
    helper.update_authorized("key-enroll", [new], "b"*32)
    assert old.encode() in auth.read_bytes() and new.encode() in auth.read_bytes()
    assert (state / ("b"*32 + ".authorized.bak")).read_bytes() == original
    helper.update_authorized("key-revoke", [old, new], "c"*32)
    assert old.encode() not in auth.read_bytes() and new.encode() in auth.read_bytes()
    assert old.encode() in (state / ("c"*32 + ".authorized.bak")).read_bytes()
    assert auth.stat().st_mode & 0o777 == 0o644


def test_signed_key_update_binds_public_material_and_preserves_old(tmp_path, monkeypatch):
    helper = load("privileged")
    config, state, auth_dir = (tmp_path / name for name in ("config", "state", "auth"))
    for path in (config, state, auth_dir):
        path.mkdir(mode=0o700)
    signer = Ed25519PrivateKey.generate()
    (config / "approval-public.pem").write_bytes(signer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    (config / "target-alias").write_text("fixture")
    def blob():
        return Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode().split()[1]
    old, new = blob(), blob()
    auth = auth_dir / "mcpz-agent"
    auth.write_text("restrict ssh-ed25519 " + old + "\n")
    monkeypatch.setattr(helper, "CONFIG", config)
    monkeypatch.setattr(helper, "STATE", state)
    monkeypatch.setattr(helper, "AUTH_FILE", auth)
    monkeypatch.setattr(helper.os, "geteuid", lambda: 0)
    monkeypatch.setattr(helper, "private_regular", lambda *a, **kw: None)
    expiry = str(int(time.time())+100)
    baseline = helper.key_state_digest()
    job = "a"*32
    proof = [baseline, job, expiry, new, signer.sign(
        helper.signed_message("fixture", baseline, job, expiry, "key-enroll", [new])).hex()]
    monkeypatch.setattr(helper, "read_proof", lambda: proof)
    wrong = proof[3]
    proof[3] = blob()
    assert helper.main(["key-enroll"]) != 0
    assert old in auth.read_text() and new not in auth.read_text()
    proof[3] = wrong
    assert helper.main(["key-enroll"]) == 0
    assert old in auth.read_text() and new in auth.read_text()
    assert helper.main(["key-enroll"]) != 0
    baseline = helper.key_state_digest()
    job = "b"*32
    proof[:] = [baseline, job, expiry, old, new, signer.sign(
        helper.signed_message("fixture", baseline, job, expiry, "key-revoke", [old, new])).hex()]
    assert helper.main(["key-revoke"]) == 0
    assert old not in auth.read_text() and new in auth.read_text()


def test_apply_file_request_is_accepted_by_write_helper_framing(monkeypatch):
    """The privileged wrapper and write helper must agree on newline framing."""
    import base64
    import json
    from types import SimpleNamespace

    privileged, writer = load("privileged"), load("write_files")
    sent = []
    monkeypatch.setattr(privileged.subprocess, "run", lambda argv, **kw: (
        sent.append(kw["input"]) or SimpleNamespace(stdout=b"{}", returncode=0)))
    monkeypatch.setattr(privileged.sys, "stdout", SimpleNamespace(buffer=io.BytesIO()))
    path = "/srv/" + "é" * 600
    field = base64.urlsafe_b64encode(path.encode()).decode().rstrip("=")
    assert privileged.apply_file([field, "b" * 64], "a" * 32, "c" * 64) == 0
    seen = []
    monkeypatch.setattr(writer, "apply", lambda request: seen.append(request) or {"ok": True})
    monkeypatch.setattr(writer.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(sent[0])))
    monkeypatch.setattr(writer.sys, "stdout", io.StringIO())
    assert writer.main() == 0
    assert seen == [{"path": path, "stage_id": "a" * 32, "sha256": "b" * 64, "expected": "c" * 64}]
    assert json.loads(sent[0])["operation"] == "apply"
