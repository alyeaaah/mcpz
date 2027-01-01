"""MCP service layer - business logic for MCP tools."""

import logging
import functools
import uuid
from typing import Any, Dict, List

from ssh_mcp_bridge.core.session_manager import SshSessionManager
from ssh_mcp_bridge.models.results import CommandResult
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.state import StateStore
from ssh_mcp_bridge.storage.redaction import redact

logger = logging.getLogger(__name__)


def _safe_result(value):
    if isinstance(value, CommandResult):
        # Arbitrary remote output cannot be proved secret-free. Typed operation
        # output will be introduced by the policy and worker issues.
        return value.model_copy(update={"output": "[untrusted output omitted]"})
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {key: _safe_result(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_safe_result(item) for item in value]
    return value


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
            raise ValueError("Unknown host alias")
        try:
            result = _safe_result(method(self, *args, **kwargs))
        except ValueError:
            self.state.audit(subject, safe_alias, method.__name__, "denied", correlation)
            raise ValueError("Operation rejected") from None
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

    @audited
    def list_hosts(self) -> List[Dict[str, str]]:
        """List all configured SSH hosts.

        Returns:
            List of hosts with name and description
        """
        logger.debug("Listing all configured hosts")
        return self.session_manager.list_hosts()

    @audited
    def execute_command(self, host: str, command: str) -> CommandResult:
        """Execute command on specified host.

        Args:
            host: Host name
            command: Command to execute

        Returns:
            Command execution result

        Raises:
            ValueError: If host not found
        """
        logger.info("Executing command on %s (length=%d)", host, len(command))
        return self.session_manager.execute_command(host, command)

    @audited
    def get_working_directory(self, host: str) -> Dict[str, str]:
        """Get current working directory for host.

        Args:
            host: Host name

        Returns:
            Working directory information

        Raises:
            ValueError: If host not found
        """
        logger.debug(f"Getting working directory for {host}")
        return self.session_manager.get_working_directory(host)

    @audited
    def stat_remote_path(self, host: str, remote_path: str) -> Dict[str, Any]:
        """Get metadata for a remote file or directory."""
        logger.debug("Getting remote path metadata for %s", host)
        return self.session_manager.stat_remote_path(host, remote_path)

    @audited
    def list_remote_directory(
        self, host: str, remote_path: str, limit: int = 200
    ) -> Dict[str, Any]:
        """List files in a remote directory."""
        logger.debug("Listing remote directory for %s", host)
        return self.session_manager.list_remote_directory(host, remote_path, limit)

    @audited
    def download_file(
        self,
        host: str,
        remote_path: str,
        local_path: str,
        overwrite: bool = False,
    ) -> Dict[str, Any]:
        """Download one file from a remote SSH host to the MCP server filesystem."""
        logger.info("Downloading file from %s", host)
        return self.session_manager.download_file(host, remote_path, local_path, overwrite)

    @audited
    def upload_file(
        self,
        host: str,
        local_path: str,
        remote_path: str,
        overwrite: bool = False,
    ) -> Dict[str, Any]:
        """Upload one file from the MCP server filesystem to a remote SSH host."""
        logger.info("Uploading file to %s", host)
        return self.session_manager.upload_file(host, local_path, remote_path, overwrite)

    @audited
    def get_file_transfer_config(self) -> Dict[str, Any]:
        """Return file-transfer limits and server-side path policy."""
        security = self.session_manager.config.security
        return {
            "mode": "server-side",
            "local_path_meaning": (
                "Paths are local to the MCP server process. In STDIO mode this is the "
                "client machine; in HTTP mode this is the remote MCP server host."
            ),
            "allowed_local_paths": security.allowed_local_paths,
            "allowed_remote_write_paths": security.allowed_remote_write_paths,
            "max_file_transfer_mb": security.max_file_transfer_mb,
        }

    @audited
    def close_session(self, host: str) -> Dict[str, str]:
        """Close SSH session for host.

        Args:
            host: Host name

        Returns:
            Session closure status
        """
        logger.info(f"Closing session for {host}")
        return self.session_manager.close_session(host)

    @audited
    def get_session_stats(self) -> Dict[str, Any]:
        """Get statistics about active sessions.

        Returns:
            Session statistics
        """
        with self.session_manager.lock:
            stats: Dict[str, Any] = {
                "total_hosts": len(self.session_manager.config.hosts),
                "active_host_connections": len(self.session_manager.sessions),
                "total_sessions": sum(
                    len(sessions) for sessions in self.session_manager.sessions.values()
                ),
                "hosts": {},
            }

            for host_name, sessions in self.session_manager.sessions.items():
                stats["hosts"][host_name] = {
                    "session_count": len(sessions),
                    "connected": any(s.connected for s in sessions),
                }

            return stats
