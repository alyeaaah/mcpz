"""MCP service layer - business logic for MCP tools."""

import logging
import functools
import uuid
from typing import Dict, List

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.models.policy import PolicyDenied
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore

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

    def visible_tools(self, subject: str | None) -> set[str]:
        return self.session_manager.policy.visible_tools(subject)

    @audited
    def list_hosts(self) -> List[Dict[str, str]]:
        return [{"name": alias} for alias in self.session_manager.policy.visible_hosts(current_subject.get())]

    @audited
    def host_health(self, host: str, check: str = "ssh") -> dict:
        return self.session_manager.execute_operation(host, "host.health", {"check": check})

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
