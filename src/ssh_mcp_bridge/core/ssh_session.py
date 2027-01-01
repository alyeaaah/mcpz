"""SSH session management."""

import base64
import hashlib
import hmac
import logging
import os
import stat
import re
import socket
import time
import uuid
from typing import Optional

import paramiko

from ssh_mcp_bridge.models.config import valid_fingerprint
from ssh_mcp_bridge.models.results import CommandResult

logger = logging.getLogger(__name__)


class SshConnectionError(Exception):
    """SSH connection error with user-friendly messages."""

    def __init__(self, host_name: str, original_error: Exception):
        self.host_name = host_name
        self.message = self._create_friendly_message(original_error)
        super().__init__(self.message)

    def _create_friendly_message(self, error: Exception) -> str:
        """Create user-friendly error message."""
        error_str = str(error)

        if "Network is unreachable" in error_str or "Errno 51" in error_str:
            return f"Connection to '{self.host_name}' failed: Network is unreachable"
        if "nodename nor servname provided" in error_str or "Errno 8" in error_str:
            return f"Connection to '{self.host_name}' failed: Host not found"
        if "Connection refused" in error_str or "Errno 111" in error_str or "Errno 61" in error_str:
            return f"Connection to '{self.host_name}' failed: Connection refused"
        if "timed out" in error_str.lower() or isinstance(error, socket.timeout):
            return f"Connection to '{self.host_name}' failed: Connection timed out"
        if isinstance(error, paramiko.AuthenticationException):
            return f"Connection to '{self.host_name}' failed: Authentication failed"
        if isinstance(error, paramiko.SSHException):
            return f"Connection to '{self.host_name}' failed: SSH trust or protocol error"

        return f"Connection to '{self.host_name}' failed"


def fingerprint(key: paramiko.PKey) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


class PinnedHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """Check exact pre-enrolled key before any SSH authentication."""

    def __init__(self, expected: str):
        if not valid_fingerprint(expected):
            raise ValueError("Missing or invalid host key pin")
        self.expected = expected

    def missing_host_key(self, client, hostname, key):
        if not hmac.compare_digest(fingerprint(key), self.expected):
            raise paramiko.SSHException("Host key verification failed")


def load_private_key(path: str) -> paramiko.PKey:
    # No symlink, shared filesystem identity, device, FIFO or permissive mode.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077
                or info.st_uid != os.geteuid() or info.st_nlink != 1):
            raise ValueError("Insecure private key file")
        for key_type in (paramiko.Ed25519Key, paramiko.RSAKey):
            handle.seek(0)
            try:
                return key_type.from_private_key(handle)
            except paramiko.SSHException:
                continue
        raise ValueError("Unsupported private key")


# Environment variables to disable pagers
PAGER_DISABLE_ENV = {
    "PAGER": "cat",
    "SYSTEMD_PAGER": "",
    "GIT_PAGER": "cat",
    "LESS": "-F -X -R",
    "MANPAGER": "cat",
    "BAT_PAGER": "",
}

PAGER_COMMANDS = {
    "journalctl": "--no-pager",
    "systemctl": "--no-pager",
    "git": "--no-pager",
}


class SshSession:
    """Manages a persistent SSH connection."""

    def __init__(self, host_config, execution_mode: str = "exec", disable_pager: bool = True):
        self.host_config = host_config
        self.execution_mode = execution_mode
        self.disable_pager = disable_pager
        self.client: Optional[paramiko.SSHClient] = None
        self.shell_channel: Optional[paramiko.Channel] = None
        self.last_access = time.time()
        self.connected = False

    def connect(self):
        """Establish SSH connection."""
        if self.connected:
            return

        logger.info("Connecting to alias %s", self.host_config.name)
        client = paramiko.SSHClient()
        try:
            client.set_missing_host_key_policy(PinnedHostKeyPolicy(self.host_config.host_key_fingerprint))
            pkey = load_private_key(self.host_config.private_key_path)
            client.connect(
                hostname=self.host_config.host, port=self.host_config.port,
                username=self.host_config.username, timeout=15, banner_timeout=15,
                auth_timeout=15, look_for_keys=False, allow_agent=False, pkey=pkey,
            )
        except Exception as error:
            client.close()
            logger.warning("SSH connection failed for alias %s (%s)",
                           self.host_config.name, type(error).__name__)
            raise SshConnectionError(self.host_config.name, error) from None
        self.client = client

        if self.execution_mode == "shell":
            self.shell_channel = self.client.invoke_shell(width=120, height=40)
            self.shell_channel.settimeout(1.0)
            time.sleep(1.0)

            # Drain initial output
            attempts = 0
            while attempts < 10:
                if self.shell_channel.recv_ready():
                    try:
                        self.shell_channel.recv(65535)
                        time.sleep(0.1)
                    except socket.timeout:
                        break
                else:
                    break
                attempts += 1

            # Disable echo
            self.shell_channel.send("stty -echo\n")
            time.sleep(0.3)
            while self.shell_channel.recv_ready():
                self.shell_channel.recv(65535)
                time.sleep(0.05)

        self.connected = True
        self.last_access = time.time()
        logger.info(f"Connected to {self.host_config.name}")

    def execute_command(self, command: str) -> CommandResult:
        """Execute command on SSH session."""
        if not self.connected:
            self.connect()

        self.last_access = time.time()

        try:
            if self.execution_mode == "exec":
                return self._execute_exec_mode(command)
            else:
                return self._execute_shell_mode(command)
        except Exception as error:
            logger.error(
                "Command execution failed on %s (%s)",
                self.host_config.name,
                type(error).__name__,
            )
            self.close()
            raise

    def open_sftp(self) -> paramiko.SFTPClient:
        """Open an SFTP client on the current SSH connection."""
        if not self.connected:
            self.connect()
        if not self.client:
            raise RuntimeError("SSH client not available")
        self.last_access = time.time()
        return self.client.open_sftp()

    def _preprocess_command(self, command: str) -> str:
        """Preprocess command to disable pagers."""
        if not self.disable_pager:
            return command

        command_parts = command.strip().split()
        if command_parts:
            base_cmd = command_parts[0]
            if base_cmd in PAGER_COMMANDS:
                pager_flag = PAGER_COMMANDS[base_cmd]
                if pager_flag and pager_flag not in command:
                    command = f"{base_cmd} {pager_flag} {' '.join(command_parts[1:])}"

        env_prefix = " ".join([f"{k}='{v}'" for k, v in PAGER_DISABLE_ENV.items()])
        return f"export {env_prefix}; {command}"

    def _execute_exec_mode(self, command: str) -> CommandResult:
        """Execute command in exec mode (stateless)."""
        processed_command = self._preprocess_command(command)
        logger.debug("Executing command on %s (length=%d)", self.host_config.name, len(command))

        start_time = time.time()
        if self.client is None:
            raise RuntimeError("SSH client not available")
        stdin, stdout, stderr = self.client.exec_command(processed_command, timeout=60)

        stdout_data = stdout.read().decode("utf-8", errors="replace")
        stderr_data = stderr.read().decode("utf-8", errors="replace")
        exit_status = stdout.channel.recv_exit_status()
        execution_time = time.time() - start_time

        output = stdout_data
        if stderr_data:
            output += "\n" + stderr_data

        success = exit_status == 0
        status_icon = "✓" if success else "✗"
        logger.info(
            "[%s] %s command completed with exit status %d (%.2fs)",
            self.host_config.name,
            status_icon,
            exit_status,
            execution_time,
        )

        return CommandResult(
            host=self.host_config.name,
            output=output.strip(),
            success=success,
            exit_status=exit_status,
        )

    def _execute_shell_mode(self, command: str) -> CommandResult:
        """Execute command in shell mode (stateful)."""
        if not self.shell_channel:
            raise RuntimeError("Shell channel not available")

        logger.debug("Executing command on %s (length=%d)", self.host_config.name, len(command))
        start_time = time.time()

        start_marker = f"__START_{uuid.uuid4().hex}__"
        end_marker = f"__END_{uuid.uuid4().hex}__"

        # Clear buffer
        while self.shell_channel.recv_ready():
            self.shell_channel.recv(65535)
            time.sleep(0.05)

        processed_command = self._preprocess_command(command)
        full_command = (
            f"printf '%s\\n' '{start_marker}'\n"
            f"{processed_command}\n"
            "__ssh_mcp_exit_status=$?\n"
            f"printf '\\n%s:%s\\n' '{end_marker}' \"$__ssh_mcp_exit_status\"\n"
            "unset __ssh_mcp_exit_status\n"
        )
        self.shell_channel.send(full_command)

        # Collect output
        output = ""
        timeout = 60
        consecutive_empty_reads = 0
        max_empty_reads = 20
        end_marker_pattern = re.compile(rf"{re.escape(end_marker)}:(\d+)")

        while True:
            if time.time() - start_time > timeout:
                raise TimeoutError(f"Command timed out after {timeout} seconds")

            try:
                if self.shell_channel.recv_ready():
                    chunk = self.shell_channel.recv(4096).decode("utf-8", errors="replace")
                    if chunk:
                        output += chunk
                        consecutive_empty_reads = 0
                        if end_marker_pattern.search(output):
                            break
                    else:
                        consecutive_empty_reads += 1
                else:
                    consecutive_empty_reads += 1

                if consecutive_empty_reads >= max_empty_reads and end_marker_pattern.search(output):
                    break

                time.sleep(0.1)
            except socket.timeout:
                consecutive_empty_reads += 1
                if consecutive_empty_reads >= max_empty_reads and end_marker_pattern.search(output):
                    break

        status_match = end_marker_pattern.search(output)
        if not status_match:
            raise RuntimeError("Shell command completed without an exit-status marker")
        exit_status = int(status_match.group(1))

        # Extract content between markers.
        if start_marker in output:
            start_idx = output.find(start_marker) + len(start_marker)
            output = output[start_idx : status_match.start()]
        else:
            output = output[: status_match.start()]

        # Clean up output
        lines = output.split("\n")
        cleaned_lines: list[str] = []
        for line in lines:
            if not cleaned_lines and not line.strip():
                continue
            if command.strip() in line and len(cleaned_lines) == 0:
                continue
            if start_marker in line or end_marker in line:
                continue
            cleaned_lines.append(line)

        while cleaned_lines and not cleaned_lines[-1].strip():
            cleaned_lines.pop()

        output = "\n".join(cleaned_lines)
        execution_time = time.time() - start_time
        success = exit_status == 0
        status_icon = "✓" if success else "✗"

        logger.info(
            "[%s] %s command completed with exit status %d (%.2fs)",
            self.host_config.name,
            status_icon,
            exit_status,
            execution_time,
        )

        return CommandResult(
            host=self.host_config.name,
            output=output,
            success=success,
            exit_status=exit_status,
        )

    def get_working_directory(self) -> str:
        """Get current working directory."""
        result = self.execute_command("pwd")
        return result.output.strip()

    def close(self):
        """Close SSH connection."""
        if self.shell_channel:
            try:
                self.shell_channel.close()
            except Exception:
                pass
            self.shell_channel = None

        if self.client:
            try:
                self.client.close()
            except Exception:
                pass
            self.client = None

        self.connected = False
        logger.info(f"Closed session to {self.host_config.name}")

    def is_idle(self, timeout_minutes: int) -> bool:
        """Check if session is idle."""
        idle_seconds = time.time() - self.last_access
        return idle_seconds > (timeout_minutes * 60)
