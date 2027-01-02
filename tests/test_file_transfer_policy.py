"""Tests for file-transfer safety policy."""

import stat
import json
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.models.config import Config, SecurityConfig
from ssh_mcp_bridge.models.config import HostConfig
from ssh_mcp_bridge.models.policy import Grant, PolicyDenied
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.services.mcp_service import McpService
from ssh_mcp_bridge.storage.state import StateStore


class FakeSftp:
    """Small in-memory SFTP implementation for transfer integration tests."""

    def __init__(self):
        self.files = {"/remote/source.txt": b"hello"}
        self.directories = {"/remote", "/uploads", "/home/test"}
        self.closed = 0

    def normalize(self, path):
        if path == ".":
            return "/home/test"
        if path.startswith("/"):
            return path
        return f"/home/test/{path}".rstrip("/")

    def stat(self, path):
        if path in self.directories:
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_size=0, st_mtime=1)
        if path in self.files:
            return SimpleNamespace(
                st_mode=stat.S_IFREG | 0o640,
                st_size=len(self.files[path]),
                st_mtime=2,
            )
        raise FileNotFoundError(path)

    def listdir_attr(self, path):
        prefix = f"{path.rstrip('/')}/"
        entries = []
        for file_path, content in self.files.items():
            if file_path.startswith(prefix) and "/" not in file_path[len(prefix) :]:
                entries.append(
                    SimpleNamespace(
                        filename=file_path[len(prefix) :],
                        st_mode=stat.S_IFREG | 0o640,
                        st_size=len(content),
                        st_mtime=2,
                    )
                )
        return entries

    def get(self, remote_path, local_path):
        Path(local_path).write_bytes(self.files[remote_path])

    def put(self, local_path, remote_path):
        self.files[remote_path] = Path(local_path).read_bytes()

    def close(self):
        self.closed += 1


class FakeSftpSession:
    def __init__(self, sftp):
        self.sftp = sftp

    def open_sftp(self):
        return self.sftp


def test_local_path_allowlist_allows_child_path(tmp_path):
    """Allow local paths under configured roots."""
    manager = SshSessionManager(
        Config(
            security=SecurityConfig(
                allowed_local_paths=[str(tmp_path)],
            )
        )
    )

    allowed = manager._validate_local_path(tmp_path / "nested" / "file.txt")

    assert allowed == tmp_path / "nested" / "file.txt"


def test_local_path_allowlist_rejects_outside_path(tmp_path):
    """Reject local paths outside configured roots."""
    manager = SshSessionManager(
        Config(
            security=SecurityConfig(
                allowed_local_paths=[str(tmp_path / "allowed")],
            )
        )
    )

    with pytest.raises(ValueError, match="outside allowed paths"):
        manager._validate_local_path(tmp_path / "blocked.txt")


def test_transfer_size_limit_is_enforced():
    """Reject transfers larger than the configured size limit."""
    manager = SshSessionManager(
        Config(
            security=SecurityConfig(
                max_file_transfer_mb=1,
            )
        )
    )

    with pytest.raises(ValueError, match="File is too large"):
        manager._check_transfer_size(2 * 1024 * 1024)


def test_sha256_file(tmp_path):
    """Compute local file digest for transfer results."""
    path = tmp_path / "payload.txt"
    path.write_text("hello", encoding="utf-8")
    manager = SshSessionManager(Config())

    assert (
        manager._sha256_file(Path(path)) == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e730"  # pragma: allowlist secret (synthetic example or test fixture)
        "43362938b9824"
    )


@pytest.mark.parametrize("method,args", [
    ("stat_remote_path", ("remote", "/remote/source.txt")),
    ("list_remote_directory", ("remote", "/remote", 10)),
    ("download_file", ("remote", "/remote/source.txt", "/tmp/dest")),
    ("upload_file", ("remote", "/tmp/source", "/uploads/file")),
])
def test_raw_sftp_denied_before_session(method, args, monkeypatch):
    manager = SshSessionManager(Config())
    monkeypatch.setattr(manager, "_get_or_create_session", lambda *a: pytest.fail("SSH bypass"))
    with pytest.raises(ValueError, match="Raw SFTP is disabled"):
        getattr(manager, method)(*args)


def test_scoped_file_read_uses_only_typed_fixed_command_and_validates_output(monkeypatch):
    host = HostConfig(name="one", host="fixture.invalid", username="fixture",
                      private_key_path="/private/one", host_key_fingerprint="SHA256:" + "A" * 43)
    config = Config(hosts=[host], grants=[Grant("oidc:alice", "one", "viewer", ("files.read",))])
    manager = SshSessionManager(config)
    calls = []
    payload = {"name": "readme.txt", "type": "file", "size": 4, "mtime": 1,
               "sha256": "a" * 64, "offset": 0, "next_offset": None, "data": "dGVzdA=="}

    def execute(command, **kwargs):
        calls.append((command, kwargs))
        return type("Result", (), {"exit_status": 0, "truncated": False,
                                     "output": json.dumps(payload)})()

    monkeypatch.setattr(manager, "_get_or_create_session",
                        lambda alias: type("Session", (), {"execute_command": staticmethod(execute)})())
    token = current_subject.set("oidc:alice")
    try:
        result = manager.execute_operation("one", "files.read", {
            "action": "read", "path": "/srv/allowed/readme.txt", "offset": 0, "length": 4,
        })
        assert result["host"] == "one" and result["untrusted"] is True
        assert result["data"] == "dGVzdA==" and result["sha256"] == "a" * 64
        assert calls[0][0] == "mcpz-file-read-v1"
        assert b"/srv/allowed/readme.txt" in calls[0][1]["input_data"]
        with pytest.raises(PolicyDenied):
            manager.execute_operation("one", "files.read", {
                "action": "stat", "path": "/etc/shadow", "arbitrary": True,
            })
    finally:
        current_subject.reset(token)


def test_file_read_grant_required_before_ssh(monkeypatch):
    host = HostConfig(name="one", host="fixture.invalid", username="fixture",
                      private_key_path="/private/one", host_key_fingerprint="SHA256:" + "A" * 43)
    manager = SshSessionManager(Config(hosts=[host]))
    calls = []
    monkeypatch.setattr(manager, "_get_or_create_session", lambda alias: calls.append(alias))
    token = current_subject.set("oidc:alice")
    try:
        with pytest.raises(PolicyDenied):
            manager.execute_operation("one", "files.read", {"action": "stat", "path": "/srv/allowed"})
    finally:
        current_subject.reset(token)
    assert calls == []


def test_file_write_plan_binds_source_digest_target_and_requires_independent_approval(tmp_path, monkeypatch):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    source = allowed / "settings.conf"
    source.write_text("new=approved\n", encoding="utf-8")
    host = HostConfig(name="one", host="fixture.invalid", username="mcpz-agent",
                      private_key_path="/private/one", host_key_fingerprint="SHA256:" + "A" * 43,
                      privileged_operations=True)
    config = Config(hosts=[host], grants=[
        Grant("oidc:alice", "one", "operator", ("files.write",)),
        Grant("oidc:approver", "one", "approver", ("files.write",)),
    ], security=SecurityConfig(allowed_local_paths=[str(allowed)], writes_enabled=True,
                              state_path=str(tmp_path / "state" / "state.db"),
                              approval_signing_key_path=str(tmp_path / "keys" / "approval.pem")))
    manager = SshSessionManager(config)
    remote_hash = "b" * 64
    monkeypatch.setattr(manager, "_remote_file_stat", lambda host, path: {
        "name": "settings.conf", "type": "file", "size": 4, "mtime": 1, "sha256": remote_hash,
    })
    monkeypatch.setattr(manager, "_remote_file_preview", lambda host, path: {
        "sha256": remote_hash, "size": 4, "data": b"old=1\n",
    })
    service = McpService(manager, StateStore(Path(config.security.state_path)))
    token = current_subject.set("oidc:alice")
    try:
        plan = service.plan_file_write("one", str(source), "/srv/mcpz/app/settings.conf")
        assert plan["state"] == "pending"
        assert plan["plan"]["operation"] == "files.write"
        assert plan["plan"]["args"]["sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
        assert plan["plan"]["preconditions"]["target_state"] == remote_hash
        with pytest.raises(PolicyDenied):
            service.upload_file("one", str(source), "/srv/mcpz/app/settings.conf")
    finally:
        current_subject.reset(token)
        service.jobs.stop()
