"""MCP service layer - business logic for MCP tools."""

import logging
import functools
import uuid
import time
from typing import Dict, List

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.core.ssh_session import SshConnectionError
from ssh_mcp_bridge.models.policy import PolicyDenied
from ssh_mcp_bridge.services.jobs import JobRunner
from ssh_mcp_bridge.services.approvals import ApprovalService
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore
from ssh_mcp_bridge.storage.keys import KeyStore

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
        if tools & {"host_health", "plan_operation", "plan_key_rotation"}:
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
        raise PolicyDenied("Raw SFTP is disabled")

    @audited
    def list_remote_directory(self, host: str, remote_path: str, limit: int = 200):
        raise PolicyDenied("Raw SFTP is disabled")

    @audited
    def download_file(self, host: str, remote_path: str, local_path: str, overwrite: bool = False):
        raise PolicyDenied("Raw SFTP is disabled")

    @audited
    def upload_file(self, host: str, local_path: str, remote_path: str, overwrite: bool = False):
        raise PolicyDenied("Raw SFTP is disabled")

    @audited
    def get_file_transfer_config(self):
        raise PolicyDenied("Raw SFTP is disabled")

    @audited
    def close_session(self, host: str):
        raise PolicyDenied("Raw session control is disabled")

    @audited
    def get_session_stats(self):
        raise PolicyDenied("Raw session control is disabled")
