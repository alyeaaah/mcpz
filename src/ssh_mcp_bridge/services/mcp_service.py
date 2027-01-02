"""MCP service layer - business logic for MCP tools."""

import logging
import functools
import difflib
import uuid
import time
import os
import hashlib
from pathlib import Path
from typing import Dict, List

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.core.ssh_session import SshConnectionError
from ssh_mcp_bridge.models.policy import PolicyDenied, TargetDenied
from ssh_mcp_bridge.models.operations import TARGET_OPERATIONS
from ssh_mcp_bridge.services.jobs import JobRunner
from ssh_mcp_bridge.services.approvals import ApprovalService
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore
from ssh_mcp_bridge.storage.keys import KeyStore
from ssh_mcp_bridge.storage.redaction import redact

logger = logging.getLogger(__name__)


def audited(method):
    @functools.wraps(method)
    def wrapped(self, *args, **kwargs):
        subject = current_subject.get()
        if not subject:
            raise ValueError("Verified identity required")
        alias = args[0] if args else kwargs.get("host")
        host = self.session_manager.config.get_host(alias) if alias else None
        safe_alias = host.name if host else None
        correlation = str(uuid.uuid4())
        self.state.audit(subject, safe_alias, method.__name__, "attempt", correlation)
        if alias is not None and host is None:
            self.state.audit(subject, None, method.__name__, "denied", correlation)
            raise PolicyDenied("Operation denied by policy")
        try:
            result = method(self, *args, **kwargs)
        except TargetDenied:
            # Fixed helper text explaining which target rule refused the request.
            self.state.audit(subject, safe_alias, method.__name__, "denied", correlation)
            raise
        except ValueError:
            self.state.audit(subject, safe_alias, method.__name__, "denied", correlation)
            raise PolicyDenied("Operation denied by policy") from None
        except Exception:
            self.state.audit(subject, safe_alias, method.__name__, "failed", correlation)
            raise RuntimeError("Operation failed") from None
        self.state.audit(subject, safe_alias, method.__name__, "allowed", correlation)
        return result
    return wrapped


class McpService:
    """Service layer for MCP tool operations."""

    def __init__(self, session_manager: SshSessionManager, state: StateStore):
        """Initialize MCP service.

        Args:
            session_manager: SSH session manager instance
        """
        self.session_manager = session_manager
        self.state = state
        self.key_store = KeyStore(state)
        self.session_manager.key_store = self.key_store
        self.jobs = JobRunner(session_manager, state)
        self.approvals = ApprovalService(session_manager, state, self.jobs)

    def visible_tools(self, subject: str | None) -> set[str]:
        tools = self.session_manager.policy.visible_tools(subject)
        if any(name == "host_health" or name.startswith("plan_") for name in tools):
            tools.update({"job_status", "cancel_job"})
        return tools

    @audited
    def list_hosts(self) -> List[Dict[str, str]]:
        return [{"name": alias} for alias in self.session_manager.policy.visible_hosts(current_subject.get())]

    @audited
    def host_health(self, host: str, check: str = "ssh", idempotency_key: str | None = None) -> dict:
        return self.jobs.submit(host, "host.health", {"check": check}, idempotency_key)

    @audited
    def system_inventory(self, host: str) -> dict:
        try:
            return self.session_manager.execute_operation(host, "system.inventory", {})
        except (SshConnectionError, TimeoutError):
            # Keep transport errors generic and avoid leaking endpoint details.
            if not self.session_manager.policy.permits(current_subject.get(), host, "system.inventory"):
                raise PolicyDenied("Operation denied by policy") from None
            return {"host": host, "health": "unreachable", "timestamp": int(time.time()),
                    "system": None, "memory": None, "disk": None,
                    "processes": None, "services": None, "errors": ["ssh_unreachable"]}

    @audited
    def read_logs(self, host: str, source: str, lines: int = 100,
                  since: int | None = None, before_us: int | None = None,
                  cursor: str | None = None) -> dict:
        args = {"source": source, "lines": lines}
        if since is not None:
            args["since"] = since
        if before_us is not None:
            args["before_us"] = before_us
        if cursor is not None:
            args["cursor"] = cursor
        return self.session_manager.execute_operation(host, "logs.read", args)

    @audited
    def plan_operation(self, host: str, operation: str, service: str) -> dict:
        return self.approvals.preview(host, operation, {"service": service})

    @audited
    def plan_key_rotation(self, host: str, operation: str, key_id: str, replacement_id: str | None = None) -> dict:
        args = {"key_id": key_id}
        if replacement_id is not None:
            args["replacement_id"] = replacement_id
        return self.approvals.preview(host, operation, args)

    @audited
    def plan_file_write(self, host: str, local_path: str, remote_path: str) -> dict:
        if not self.session_manager.policy.can_plan(current_subject.get(), host, "files.write"):
            raise PolicyDenied("Operation denied by policy")
        fd, digest, source_size = self.session_manager._open_local_source(local_path)
        try:
            source_preview = os.read(fd, 4096)
            os.lseek(fd, 0, os.SEEK_SET)
            verify_digest = hashlib.sha256()
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                verify_digest.update(chunk)
            if verify_digest.hexdigest() != digest:
                raise PolicyDenied("Local file changed while preparing plan")
        finally:
            os.close(fd)
        target = self.session_manager._remote_file_stat(host, remote_path)
        if target.get("type") != "file" or not isinstance(target.get("sha256"), str):
            raise PolicyDenied("Target must be an existing regular file")
        remote = self.session_manager._remote_file_preview(host, remote_path)
        if remote["sha256"] != target["sha256"]:
            raise PolicyDenied("Target changed while preparing plan")
        try:
            old_text = remote["data"].decode("utf-8")
            new_text = source_preview.decode("utf-8")
            if any(ord(char) < 32 and char not in "\n\r\t" for char in old_text + new_text):
                raise UnicodeError
            diff = "".join(difflib.unified_diff(
                old_text.splitlines(keepends=True), new_text.splitlines(keepends=True),
                fromfile="remote/current", tofile="planned/replacement", n=2))
            if source_size > 4096 or remote["size"] > 4096:
                diff += "\n[diff preview limited to the first 4 KiB; the full SHA-256 and size are in the plan]"
            if len(diff) > 8192:
                diff = diff[:8192] + "\n[diff truncated]"
        except UnicodeError:
            diff = "[text diff unavailable; compare the approved SHA-256 values]"
        diff = redact(diff)
        if len(diff) > 8192:
            diff = diff[:8160] + "\n[redacted preview truncated]"
        args = {"local_path": str(Path(local_path).expanduser().resolve(strict=True)),
                "remote_path": remote_path, "sha256": digest,
                "target_sha256": target["sha256"], "diff_preview": diff}
        return self.approvals.preview(host, "files.write", args)

    @audited
    def read_target(self, host: str, operation: str, args: dict) -> dict:
        if operation not in TARGET_OPERATIONS or TARGET_OPERATIONS[operation].writes:
            raise PolicyDenied("Operation denied by policy")
        return self.session_manager.execute_operation(host, operation, args)

    @audited
    def plan_target(self, host: str, operation: str, args: dict) -> dict:
        if operation not in TARGET_OPERATIONS or not TARGET_OPERATIONS[operation].writes:
            raise PolicyDenied("Operation denied by policy")
        return self.approvals.preview(host, operation, args)

    def job_status(self, job_id: str) -> dict:
        return self.jobs.status(job_id)

    def cancel_job(self, job_id: str) -> dict:
        return self.jobs.status(job_id, cancel=True)

    @audited
    def execute_command(self, host: str, command: str):
        raise PolicyDenied("Raw commands are disabled")

    @audited
    def get_working_directory(self, host: str):
        raise PolicyDenied("Shared shell is disabled")

    @audited
    def stat_remote_path(self, host: str, remote_path: str):
        return self.session_manager.execute_operation(host, "files.read", {
            "action": "stat", "path": remote_path,
        })

    @audited
    def list_remote_directory(self, host: str, remote_path: str, limit: int = 200):
        return self.session_manager.execute_operation(host, "files.read", {
            "action": "list", "path": remote_path, "limit": limit,
        })

    @audited
    def download_file(self, host: str, remote_path: str, offset: int = 0, length: int = 12000):
        return self.session_manager.execute_operation(host, "files.read", {
            "action": "read", "path": remote_path, "offset": offset, "length": length,
        })

    @audited
    def upload_file(self, host: str, local_path: str, remote_path: str, overwrite: bool = False):
        raise PolicyDenied("Raw SFTP is disabled")

    @audited
    def get_file_transfer_config(self):
        return {"max_file_transfer_bytes": self.session_manager.config.security.max_file_transfer_mb * 1024 * 1024,
                "max_download_chunk_bytes": 12000,
                "remote_roots": "configured on each target in /etc/mcpz/file-roots.json",
                "approved_replacements_enabled": self.session_manager.config.security.writes_enabled,
                "independent_approval_required": True,
                "creation_and_deletion_enabled": False}

    @audited
    def close_session(self, host: str):
        raise PolicyDenied("Raw session control is disabled")

    @audited
    def get_session_stats(self):
        raise PolicyDenied("Raw session control is disabled")
