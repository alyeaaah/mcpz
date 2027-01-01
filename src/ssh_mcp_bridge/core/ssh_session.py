"""SSH session management."""

import base64
import hashlib
import hmac
import logging
import os
import stat
import socket
import time
import threading
from typing import Optional

import paramiko

from ssh_mcp_bridge.models.config import valid_fingerprint
from ssh_mcp_bridge.models.results import CommandResult

logger = logging.getLogger(__name__)


class ExecutionCancelled(RuntimeError):
    """Cancellation confirmed before sending the exec request."""


class OutcomeUnknown(RuntimeError):
    """Remote execution may have begun; never replay automatically."""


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
        if self.execution_mode != "exec":
            raise ValueError("Shared shell disabled")
        if self.connected:
            return

        logger.info("Connecting to alias %s", self.host_config.name)
        client = paramiko.SSHClient()
        try:
            client.set_missing_host_key_policy(PinnedHostKeyPolicy(self.host_config.host_key_fingerprint))
            pkey = load_private_key(self.host_config.private_key_path)
            client.connect(
                hostname=self.host_config.host, port=self.host_config.port,
                username=self.host_config.username, timeout=5, banner_timeout=5,
                auth_timeout=5, look_for_keys=False, allow_agent=False, pkey=pkey,
            )
        except Exception as error:
            client.close()
            logger.warning("SSH connection failed for alias %s (%s)",
                           self.host_config.name, type(error).__name__)
            raise SshConnectionError(self.host_config.name, error) from None
        self.client = client

        self.connected = True
        self.last_access = time.time()
        logger.info(f"Connected to {self.host_config.name}")

    def execute_command(self, command: str, *, cancel=None, timeout: float = 20) -> CommandResult:
        """Bounded noninteractive execution; no raw channel exposed to callers."""
        if self.execution_mode != "exec":
            raise ValueError("Shared shell disabled")
        if cancel is not None and cancel.is_set():
            raise ExecutionCancelled("Execution cancelled before dispatch")
        if not self.connected:
            self.connect()
        self.last_access = time.time()
        try:
            return self._execute_exec_mode(command, cancel=cancel, timeout=timeout)
        except Exception as error:
            logger.warning("Execution failed on alias %s (%s)", self.host_config.name, type(error).__name__)
            self.close()
            raise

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

    def _execute_exec_mode(self, command: str, *, cancel=None, timeout: float = 20) -> CommandResult:
        """Interleave both SSH streams; retain at most 32 KiB each."""
        deadline = time.monotonic() + timeout
        if self.client is None:
            raise RuntimeError("SSH client not available")
        transport = self.client.get_transport()
        if transport is None or not transport.is_active():
            raise OutcomeUnknown("SSH connection lost")
        channel = transport.open_session(timeout=min(timeout, 5))
        channel.settimeout(0.2)
        request_done = threading.Event()
        request_errors: list[Exception] = []

        def request_exec():
            try:
                channel.exec_command(self._preprocess_command(command))
                channel.shutdown_write()
            except Exception as error:
                request_errors.append(error)
            finally:
                request_done.set()

        # Paramiko's exec-request acknowledgement wait is not bounded by
        # channel.settimeout. Closing the channel releases a stalled request.
        worker = threading.Thread(target=request_exec, daemon=True)
        stdout, stderr = bytearray(), bytearray()
        truncated = False
        total = 0

        def check_deadline():
            if cancel is not None and cancel.is_set():
                raise OutcomeUnknown("Execution cancelled; remote outcome unknown")
            if time.monotonic() >= deadline:
                raise OutcomeUnknown("Execution timed out; remote outcome unknown")

        try:
            if cancel is not None and cancel.is_set():
                raise ExecutionCancelled("Execution cancelled before dispatch")
            check_deadline()
            worker.start()
            while not request_done.wait(0.02):
                check_deadline()
            if request_errors:
                raise OutcomeUnknown("SSH execution acknowledgement failed")
            while True:
                check_deadline()
                progress = False
                for ready, receive, buffer in ((channel.recv_ready, channel.recv, stdout),
                                                (channel.recv_stderr_ready, channel.recv_stderr, stderr)):
                    if ready():
                        data = receive(32768)
                        total += len(data)
                        remaining = 32768 - len(buffer)
                        buffer.extend(data[:remaining])
                        truncated |= len(data) > remaining
                        progress = True
                if total > 4 * 1024 * 1024:
                    raise OutcomeUnknown("Remote stream limit exceeded")
                if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                    status = channel.recv_exit_status()
                    if status < 0:
                        raise OutcomeUnknown("Missing remote exit status")
                    break
                if not transport.is_active():
                    raise OutcomeUnknown("SSH connection lost; remote outcome unknown")
                if not progress:
                    time.sleep(0.01)
            output = stdout.decode("utf-8", errors="replace")
            if stderr:
                output += "\n" + stderr.decode("utf-8", errors="replace")
            return CommandResult(host=self.host_config.name, output=output.strip(),
                                 success=status == 0, exit_status=status, truncated=truncated)
        except (OutcomeUnknown, ExecutionCancelled):
            raise
        except Exception:
            raise OutcomeUnknown("Remote outcome unknown") from None
        finally:
            channel.close()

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
