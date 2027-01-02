"""SSH session pool manager."""

import base64
import hashlib
import json
import logging
import posixpath
import os
import re
import uuid
from contextlib import contextmanager
import stat
import threading
import time
from collections import defaultdict
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from typing import Dict, List

from ssh_mcp_bridge.core.ssh_session import OutcomeUnknown, SshSession, fingerprint, load_private_key
from ssh_mcp_bridge.models.config import Config
from ssh_mcp_bridge.models.operations import TARGET_OPERATIONS
from ssh_mcp_bridge.models.policy import (
    FileReadArgs,
    FileWriteArgs,
    HealthArgs,
    InventoryArgs,
    LogArgs,
    Policy,
    PolicyDenied,
    TargetDenied,
)
from ssh_mcp_bridge.storage.identity import current_subject
from ssh_mcp_bridge.storage.keys import KeyStore
from ssh_mcp_bridge.storage.redaction import redact, redact_data

logger = logging.getLogger(__name__)


class SshSessionManager:
    """Manages pool of SSH sessions with cleanup."""

    def __init__(self, config: Config):
        self.config = config
        self.policy = Policy(config)
        self.key_store: KeyStore | None = None
        self.operation_locks = {host.name: threading.Lock() for host in config.hosts}
        self.sessions: Dict[str, List[SshSession]] = defaultdict(list)
        self.lock = threading.RLock()
        self.cleanup_thread = None
        self.running = False

    def start(self):
        """Start session manager and cleanup thread."""
        if any(host.execution_mode != "exec" for host in self.config.hosts):
            raise ValueError("Shared shell sessions are disabled")
        # Verify separate credential material before accepting any requests.
        try:
            keys = [fingerprint(load_private_key(host.private_key_path)) for host in self.config.hosts]
        except Exception:
            raise ValueError("Inventory contains an unreadable or insecure SSH credential") from None
        if len(keys) != len(set(keys)):
            raise ValueError("Each host must use distinct SSH key material")
        if any(host.privileged_operations for host in self.config.hosts):
            signer = self._approval_signer()
            public = signer.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
            blob = base64.b64decode(public.split()[1])
            signer_pin = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
            if signer_pin in keys:
                raise ValueError("Approval signer cannot reuse an SSH credential")
        logger.info("Starting SSH session manager")
        self.running = True

        self.cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self.cleanup_thread.start()

    def stop(self):
        """Stop session manager and close all sessions."""
        logger.info("Stopping SSH session manager")
        self.running = False

        if self.cleanup_thread:
            self.cleanup_thread.join(timeout=5)

        with self.lock:
            for host_sessions in self.sessions.values():
                for session in host_sessions:
                    try:
                        session.close()
                    except Exception as e:
                        logger.error(f"Error closing session: {e}")
            self.sessions.clear()

    def list_hosts(self) -> List[Dict[str, str]]:
        """List all configured hosts."""
        return [{"name": name} for name in self.policy.visible_hosts(current_subject.get())]

    @contextmanager
    def _operation_slot(self, host):
        lock = self.operation_locks.get(host)
        if lock is None or not lock.acquire(blocking=False):
            raise PolicyDenied("Target busy or unavailable")
        try:
            yield
        finally:
            lock.release()

    def execute_operation(self, host: str, operation: str, args: dict, *, cancel=None) -> dict:
        """The only supported execution entry; re-authorize at SSH boundary."""
        validated = self.policy.authorize(current_subject.get(), host, operation, args)
        if operation in TARGET_OPERATIONS:
            payload = self._target_call(host, "query", operation, validated.model_dump(), cancel=cancel)
            if not isinstance(payload.get("result"), dict):
                raise PolicyDenied("Target helper returned an invalid response")
            return {"host": host, "untrusted": True, **redact_data(payload["result"])}
        if operation == "logs.read":
            if not isinstance(validated, LogArgs):
                raise PolicyDenied("Operation denied by policy")
            config = self.config.get_host(host)
            if config is None or config.execution_mode != "exec":
                raise PolicyDenied("Operation denied by policy")
            request = json.dumps(validated.model_dump(), sort_keys=True, separators=(",", ":")).encode()
            with self._operation_slot(host):
                result = self._get_or_create_session(host).execute_command(
                    "mcpz-log-v1", cancel=cancel, input_data=request
                )
            if result.exit_status != 0 or result.truncated:
                raise PolicyDenied("Log source unavailable or response exceeded limits")
            try:
                payload = json.loads(result.output)
                if (not isinstance(payload, dict) or set(payload) != {"records", "next_before_us", "next_cursor", "truncated"}
                        or not isinstance(payload["records"], list) or len(payload["records"]) > validated.lines
                        or type(payload["truncated"]) is not bool
                        or (payload["next_before_us"] is not None and type(payload["next_before_us"]) is not int)
                        or (payload["next_cursor"] is not None
                            and (validated.source not in {"nginx_access", "nginx_error"}
                                 or not isinstance(payload["next_cursor"], str)
                                 or not re.fullmatch(r"f:[0-9]{1,20}", payload["next_cursor"])))
                        or (payload["next_before_us"] is not None
                            and validated.source not in {"mcpz", "docker"})):
                    raise ValueError
                records = []
                for record in payload["records"]:
                    if (not isinstance(record, dict) or set(record) != {"timestamp_us", "message"}
                            or type(record["timestamp_us"]) is not int or record["timestamp_us"] < 0
                            or not isinstance(record["message"], str)):
                        raise ValueError
                    records.append({"timestamp_us": record["timestamp_us"],
                                    "message": redact(record["message"][:4096]),
                                    "untrusted": True})
                return {"host": host, "source": validated.source, "records": records,
                        "next_before_us": payload["next_before_us"], "next_cursor": payload["next_cursor"],
                        "truncated": payload["truncated"]}
            except (ValueError, TypeError, json.JSONDecodeError):
                raise PolicyDenied("Log source returned an invalid response") from None
        if operation == "system.inventory":
            if not isinstance(validated, InventoryArgs):
                raise PolicyDenied("Operation denied by policy")
            config = self.config.get_host(host)
            if config is None or config.execution_mode != "exec":
                raise PolicyDenied("Operation denied by policy")
            with self._operation_slot(host):
                result = self._get_or_create_session(host).execute_command("mcpz-inventory-v1", cancel=cancel)
            if result.exit_status != 0 or result.truncated:
                raise PolicyDenied("System inventory unavailable or response exceeded limits")
            try:
                payload = json.loads(result.output)
                expected = {"timestamp", "system", "memory", "disk", "processes", "services", "errors"}
                if not isinstance(payload, dict) or set(payload) != expected:
                    raise ValueError
                if type(payload["timestamp"]) is not int or payload["timestamp"] < 0:
                    raise ValueError
                if not isinstance(payload["system"], dict) or set(payload["system"]) != {
                        "platform", "cpu_count", "load_average", "uptime_seconds", "uptime"}:
                    raise ValueError
                system = payload["system"]
                if (system["platform"] is not None and (not isinstance(system["platform"], str) or len(system["platform"]) > 256)
                        or system["uptime"] is not None and (not isinstance(system["uptime"], str) or len(system["uptime"]) > 256)
                        or system["cpu_count"] is not None and (type(system["cpu_count"]) is not int or not 1 <= system["cpu_count"] <= 4096)
                        or system["uptime_seconds"] is not None and (type(system["uptime_seconds"]) not in {int, float} or system["uptime_seconds"] < 0)
                        or system["load_average"] is not None and (not isinstance(system["load_average"], list) or len(system["load_average"]) != 3
                            or any(type(v) not in {int, float} or v < 0 for v in system["load_average"]))):
                    raise ValueError
                for section, fields in (("memory", {"total_bytes", "available_bytes", "swap_total_bytes", "swap_free_bytes"}),
                                        ("disk", {"filesystem", "total_bytes", "used_bytes", "available_bytes", "mount"})):
                    item = payload[section]
                    if item is None:
                        continue
                    if not isinstance(item, dict) or set(item) != fields:
                        raise ValueError
                    for key, value in item.items():
                        if key.endswith("_bytes") and value is not None and (type(value) is not int or value < 0):
                            raise ValueError
                        if key in {"filesystem", "mount"} and (not isinstance(value, str) or len(value) > 128):
                            raise ValueError
                if not isinstance(payload["processes"], list) or len(payload["processes"]) > 128:
                    raise ValueError
                for item in payload["processes"]:
                    if (not isinstance(item, dict) or set(item) != {"pid", "name", "cpu_percent", "memory_percent"}
                            or type(item["pid"]) is not int or item["pid"] < 0 or not isinstance(item["name"], str)
                            or len(item["name"]) > 128 or type(item["cpu_percent"]) not in {int, float}
                            or type(item["memory_percent"]) not in {int, float}):
                        raise ValueError
                if not isinstance(payload["services"], list) or len(payload["services"]) > 64:
                    raise ValueError
                for item in payload["services"]:
                    if (not isinstance(item, dict) or set(item) != {"name", "load", "active", "sub"}
                            or any(not isinstance(item[key], str) or len(item[key]) > limit
                                   for key, limit in (("name", 160), ("load", 32), ("active", 32), ("sub", 32)))):
                        raise ValueError
                if not isinstance(payload["errors"], list) or len(payload["errors"]) > 5 or any(
                        item not in {"system", "memory", "disk", "processes", "services", "output_truncated"}
                        for item in payload["errors"]):
                    raise ValueError
                return {"host": host, "health": "degraded" if payload["errors"] else "healthy", **payload}
            except (ValueError, TypeError, json.JSONDecodeError):
                raise PolicyDenied("System inventory returned an invalid response") from None
        if operation == "files.read":
            if not isinstance(validated, FileReadArgs):
                raise PolicyDenied("Operation denied by policy")
            config = self.config.get_host(host)
            if config is None or config.execution_mode != "exec":
                raise PolicyDenied("Operation denied by policy")
            request = json.dumps(validated.model_dump(), sort_keys=True, separators=(",", ":")).encode()
            with self._operation_slot(host):
                result = self._get_or_create_session(host).execute_command(
                    "mcpz-file-read-v1", cancel=cancel, input_data=request
                )
            if result.exit_status != 0 or result.truncated:
                raise PolicyDenied("File operation denied or response exceeded limits")
            try:
                payload = json.loads(result.output)
                if validated.action == "stat":
                    if (not isinstance(payload, dict) or set(payload) not in (
                            {"name", "type", "size", "mtime"},
                            {"name", "type", "size", "mtime", "sha256"})):
                        raise ValueError
                    self._validate_file_metadata(payload)
                elif validated.action == "list":
                    if (not isinstance(payload, dict) or set(payload) != {"entries", "truncated"}
                            or type(payload["truncated"]) is not bool or not isinstance(payload["entries"], list)
                            or len(payload["entries"]) > validated.limit):
                        raise ValueError
                    for entry in payload["entries"]:
                        self._validate_file_metadata(entry)
                else:
                    if (not isinstance(payload, dict) or set(payload) != {
                            "name", "type", "size", "mtime", "sha256", "offset", "next_offset", "data"}
                            or payload["type"] != "file" or payload["offset"] != validated.offset
                            or not isinstance(payload["sha256"], str)
                            or not re.fullmatch(r"[a-f0-9]{64}", payload["sha256"])
                            or payload["next_offset"] is not None and type(payload["next_offset"]) is not int
                            or not isinstance(payload["data"], str)):
                        raise ValueError
                    self._validate_file_metadata({key: payload[key] for key in ("name", "type", "size", "mtime")})
                    raw = base64.b64decode(payload["data"], validate=True)
                    if len(raw) > validated.length or payload["offset"] + len(raw) > payload["size"]:
                        raise ValueError
                    expected_next = payload["offset"] + len(raw)
                    if (payload["next_offset"] is None and expected_next < payload["size"]
                            or payload["next_offset"] is not None and payload["next_offset"] != expected_next):
                        raise ValueError
                    payload["data"] = base64.b64encode(raw).decode("ascii")
                    payload["untrusted"] = True
                return {"host": host, "action": validated.action, **payload}
            except (ValueError, TypeError, json.JSONDecodeError):
                raise PolicyDenied("File helper returned an invalid response") from None
        if operation != "host.health" or not isinstance(validated, HealthArgs):
            raise PolicyDenied("Operation denied by policy")
        config = self.config.get_host(host)
        if config is None or config.execution_mode != "exec":
            raise PolicyDenied("Operation denied by policy")
        # No interpolation of user data into shell or argv.
        command = {"ssh": "/bin/true", "uptime": "/usr/bin/uptime"}[validated.check]
        with self._operation_slot(host):
            session = self._get_or_create_session(host)
            result = session.execute_command(command, cancel=cancel) if cancel is not None else session.execute_command(command)
        return {"host": host, "check": validated.check, "healthy": result.exit_status == 0,
                "exit_code": result.exit_status, "truncated": getattr(result, "truncated", False)}

    @staticmethod
    def _validate_file_metadata(item):
        if (not isinstance(item, dict) or set(item) not in (
                {"name", "type", "size", "mtime"}, {"name", "type", "size", "mtime", "sha256"})
                or not isinstance(item["name"], str) or not 1 <= len(item["name"]) <= 255
                or item["type"] not in {"file", "directory", "symlink", "other"}
                or type(item["size"]) is not int or item["size"] < 0
                or type(item["mtime"]) is not int or item["mtime"] < 0):
            raise ValueError
        if "sha256" in item and (not isinstance(item["sha256"], str)
                                  or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"])):
            raise ValueError

    def _rotation_fields(self, config, operation, args):
        if self.key_store is None:
            raise PolicyDenied("Key store unavailable")
        if operation == "key.enroll":
            new = self.key_store.ssh_key(args["key_id"], config.name, "pending")
            return [new["public_key"].split()[1]]
        old = self.key_store.ssh_key(args["key_id"], config.name, "active")
        replacement = self.key_store.ssh_key(args["replacement_id"], config.name, "active")
        if (args["key_id"] == args["replacement_id"] or not replacement["verified_at"]
                or Path(config.private_key_path) != self.key_store.path(args["replacement_id"])):
            raise PolicyDenied("Test and select replacement before revoking old key")
        self.key_store.verify_target(config, args["replacement_id"])
        return [old["public_key"].split()[1], replacement["public_key"].split()[1]]

    def _target_call(self, host: str, mode: str, operation: str, args: dict, *, cancel=None) -> dict:
        """Run one read-only typed helper request and validate its envelope."""
        config = self.config.get_host(host)
        if config is None or not config.privileged_operations:
            raise PolicyDenied("Target helper unavailable")
        request = json.dumps({"operation": operation, "args": args}, sort_keys=True, separators=(",", ":")).encode()
        with self._operation_slot(host):
            result = self._get_or_create_session(host).execute_command(
                f"mcpz-op-{mode}-v1", input_data=request, cancel=cancel, timeout=110)
        payload = self._target_payload(result)
        if result.exit_status != 0 or payload.get("status") != "ok":
            raise TargetDenied(self._target_reason(payload))
        return payload

    @staticmethod
    def _target_payload(result) -> dict:
        try:
            payload = json.loads(result.output) if not result.truncated else None
        except (ValueError, TypeError):
            payload = None
        return payload if isinstance(payload, dict) else {}

    @staticmethod
    def _target_reason(payload: dict) -> str:
        reason = payload.get("reason")
        if isinstance(reason, str) and re.fullmatch(r"[A-Za-z0-9 ,.;:()/_-]{1,200}", reason):
            return f"Target refused: {reason}"
        return "Target refused the operation"

    def preview_target_operation(self, host: str, operation: str, args: dict) -> tuple[str, dict]:
        """Read-only plan computed on the target: impact plus a digest binding it."""
        self.policy.authorize_plan(current_subject.get(), host, operation, args)
        if not self.config.security.approval_signing_key_path:
            raise PolicyDenied("Approval signer unavailable")
        payload = self._target_call(host, "plan", operation, args)
        state, impact = payload.get("state"), payload.get("preview")
        if not isinstance(state, str) or not re.fullmatch(r"[a-f0-9]{64}", state) or not isinstance(impact, dict):
            raise PolicyDenied("Target helper returned an invalid plan")
        if redact_data(impact) != impact:
            raise PolicyDenied("Target preview contains credential-like material; narrow or sanitize the plan")
        return state, impact

    def preview_write_precondition(self, host: str, operation: str, args: dict):
        self.policy.authorize_plan(current_subject.get(), host, operation, args)
        if operation in TARGET_OPERATIONS:
            return self.preview_target_operation(host, operation, args)[0]
        config = self.config.get_host(host)
        if operation == "files.write":
            validated = FileWriteArgs.model_validate(args)
            if config is None or not config.privileged_operations:
                raise PolicyDenied("File write helper unavailable")
            fd, local_digest, _ = self._open_local_source(validated.local_path)
            os.close(fd)
            if local_digest != validated.sha256:
                raise PolicyDenied("Local file changed after planning")
            remote = self._remote_file_stat(host, validated.remote_path)
            if (remote.get("type") != "file" or not isinstance(remote.get("sha256"), str)
                    or remote["sha256"] != validated.target_sha256):
                raise PolicyDenied("Target must be an existing regular file")
            return remote["sha256"]
        if (config is None or not config.privileged_operations or operation not in {"service.restart", "key.enroll", "key.revoke"}
                or not self.config.security.approval_signing_key_path):
            return None
        if operation != "service.restart":
            self._rotation_fields(config, operation, args)
        with self._operation_slot(host):
            result = self._get_or_create_session(host).execute_command(
                "mcpz-state-v1" if operation == "service.restart" else "mcpz-key-state-v1")
        if result.exit_status != 0 or result.truncated or not re.fullmatch(r"[a-f0-9]{64}", result.output):
            raise PolicyDenied("Target precondition unavailable")
        return result.output

    def _approval_signer(self) -> Ed25519PrivateKey:
        path = self.config.security.approval_signing_key_path
        if not path:
            raise PolicyDenied("Approval signer unavailable")
        fd = os.open(Path(path).expanduser(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as key_file:
            info = os.fstat(key_file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
                raise PolicyDenied("Unsafe approval signer")
            key = serialization.load_pem_private_key(key_file.read(8192), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise PolicyDenied("Invalid approval signer")
        return key

    def execute_approved_operation(self, host: str, operation: str, args: dict, *,
                                   preconditions: dict, state, job_id: str, cancel=None):
        # The actual SSH boundary rechecks durable proof; callers cannot supply
        # a model confirmation flag or fabricate a digest to bypass approval.
        from ssh_mcp_bridge.services.approvals import validate_consumed_job

        subject = current_subject.get()
        if subject is None:
            raise PolicyDenied("Independent approval required")
        with state.transaction() as conn:
            plan = validate_consumed_job(conn, self, job_id, subject, host, operation, args)
        config = self.config.get_host(host)
        if (config is None or not config.privileged_operations or operation not in {"service.restart", "key.enroll", "key.revoke", "files.write", *TARGET_OPERATIONS}
                or preconditions != plan["preconditions"] or not self.config.security.approval_signing_key_path):
            raise PolicyDenied("Write adapter unavailable")
        expected = preconditions["target_state"]
        if not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected):
            raise PolicyDenied("Target precondition unavailable")
        # A separate owner-only key; SSH credentials cannot sign approvals.
        key = self._approval_signer()
        job = uuid.UUID(job_id).hex
        expiry = str(plan["expires_at"])
        op = {"service.restart": "restart", "key.enroll": "key-enroll", "key.revoke": "key-revoke",
              "files.write": "file-write"}.get(operation, "op-apply")
        fields = ([operation, base64.urlsafe_b64encode(json.dumps(
                      args, sort_keys=True, separators=(",", ":")).encode()).decode().rstrip("=")]
                  if operation in TARGET_OPERATIONS else
                  [] if operation == "service.restart" else
                  self._rotation_fields(config, operation, args) if operation != "files.write" else
                  [base64.urlsafe_b64encode(args["remote_path"].encode()).decode().rstrip("="), args["sha256"]])
        message = ("\n".join([f"mcpz-{op}-v1", host, expected, job, expiry, *fields]) + "\n").encode("ascii")
        signature = key.sign(message).hex()
        self.policy.authorize_write(subject, host, operation, args)
        with self._operation_slot(host):
            self.policy.authorize_write(subject, host, operation, args)
            session = self._get_or_create_session(host)
            if operation == "files.write":
                self._stage_local_source(session, args, job, cancel=cancel)
            result = session.execute_command(
                f"mcpz-{op}-v1", input_data=" ".join([expected, job, expiry, *fields, signature]).encode("ascii"), cancel=cancel,
                **({"timeout": TARGET_OPERATIONS[operation].timeout} if operation in TARGET_OPERATIONS else {}))
        if operation in TARGET_OPERATIONS:
            return self._target_outcome(result)
        if result.exit_status == 76:
            raise OutcomeUnknown("Privileged outcome unknown")
        if result.exit_status == 0 and operation == "files.write":
            try:
                payload = json.loads(result.output)
                if (not isinstance(payload, dict) or set(payload) != {"sha256", "bytes", "backup_id", "applied_at"}
                        or payload["sha256"] != args["sha256"] or type(payload["bytes"]) is not int
                        or payload["backup_id"] != job or type(payload["applied_at"]) is not int):
                    raise ValueError
            except (ValueError, TypeError, json.JSONDecodeError):
                raise OutcomeUnknown("File applied but result could not be verified") from None
        if result.exit_status == 0 and operation not in {"service.restart", "files.write"}:
            if self.key_store is None:
                raise OutcomeUnknown("Key update metadata unavailable")
            try:
                if operation == "key.enroll":
                    self.key_store.verify_target(config, args["key_id"])
                else:
                    self.key_store.mark_revoked(args["key_id"])
            except Exception:
                raise OutcomeUnknown("Key update applied, verification or metadata uncertain; keep existing access") from None
        return {"exit_code": result.exit_status, "truncated": result.truncated}

    def _target_outcome(self, result) -> dict:
        payload = self._target_payload(result)
        detail = payload.get("result")
        summary = {"status": {0: "succeeded", 65: "denied", 70: "failed"}.get(result.exit_status, "unknown"),
                   **({"reason": self._target_reason(payload)} if "reason" in payload else {}),
                   **({"detail": redact_data(detail)} if isinstance(detail, dict) else {})}
        if result.exit_status not in {0, 64, 65, 70} or (result.exit_status == 0 and payload.get("status") != "succeeded"):
            error = OutcomeUnknown("Target outcome unknown")
            error.summary = summary
            raise error
        return {"exit_code": result.exit_status, "truncated": result.truncated, "summary": summary}

    def execute_command(self, *args, **kwargs):
        raise PolicyDenied("Raw commands are disabled")

    def get_working_directory(self, *args, **kwargs):
        raise PolicyDenied("Shared shell operations are disabled")

    def stat_remote_path(self, *args, **kwargs):
        raise PolicyDenied("Raw SFTP is disabled")

    def list_remote_directory(self, *args, **kwargs):
        raise PolicyDenied("Raw SFTP is disabled")

    def download_file(self, *args, **kwargs):
        raise PolicyDenied("Raw SFTP is disabled")

    def upload_file(self, *args, **kwargs):
        raise PolicyDenied("Raw SFTP is disabled")

    def _open_local_source(self, local_path: str):
        path = Path(local_path).expanduser()
        try:
            resolved = path.resolve(strict=True)
        except OSError:
            raise PolicyDenied("Local source unavailable") from None
        if path != resolved:
            raise PolicyDenied("Local source may not traverse symlinks")
        self._validate_local_path(resolved)
        fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1):
                raise PolicyDenied("Unsafe local source")
            self._check_transfer_size(info.st_size)
            if info.st_size == 0:
                raise PolicyDenied("Empty source files are not supported")
            digest = hashlib.sha256()
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
            os.lseek(fd, 0, os.SEEK_SET)
            return fd, digest.hexdigest(), info.st_size
        except BaseException:
            os.close(fd)
            raise

    def _remote_file_stat(self, host: str, remote_path: str):
        args = FileReadArgs(action="stat", path=remote_path).model_dump()
        config = self.config.get_host(host)
        if config is None or not config.privileged_operations:
            raise PolicyDenied("File helper unavailable")
        request = json.dumps(args, sort_keys=True, separators=(",", ":")).encode()
        with self._operation_slot(host):
            result = self._get_or_create_session(host).execute_command(
                "mcpz-file-read-v1", input_data=request)
        if result.exit_status != 0 or result.truncated:
            raise PolicyDenied("Target file metadata unavailable")
        try:
            payload = json.loads(result.output)
            if not isinstance(payload, dict):
                raise ValueError
            self._validate_file_metadata(payload)
            return payload
        except (ValueError, TypeError, json.JSONDecodeError):
            raise PolicyDenied("Target file metadata invalid") from None

    def _remote_file_preview(self, host: str, remote_path: str, length: int = 4096):
        args = FileReadArgs(action="read", path=remote_path, length=length).model_dump()
        request = json.dumps(args, sort_keys=True, separators=(",", ":")).encode()
        with self._operation_slot(host):
            result = self._get_or_create_session(host).execute_command(
                "mcpz-file-read-v1", input_data=request)
        if result.exit_status != 0 or result.truncated:
            raise PolicyDenied("Target file preview unavailable")
        try:
            payload = json.loads(result.output)
            if (not isinstance(payload, dict) or set(payload) != {
                    "name", "type", "size", "mtime", "sha256", "offset", "next_offset", "data"}
                    or payload.get("type") != "file" or payload.get("offset") != 0
                    or not isinstance(payload.get("sha256"), str)
                    or not re.fullmatch(r"[a-f0-9]{64}", payload["sha256"])
                    or not isinstance(payload.get("data"), str)
                    or type(payload.get("size")) is not int or payload["size"] < 0):
                raise ValueError
            self._validate_file_metadata({key: payload[key] for key in ("name", "type", "size", "mtime")})
            data = base64.b64decode(payload["data"], validate=True)
            if (len(data) > length
                    or (payload["next_offset"] is None and len(data) < payload["size"])
                    or (payload["next_offset"] is not None and payload["next_offset"] != len(data))):
                raise ValueError
            return {"sha256": payload["sha256"], "size": payload["size"], "data": data}
        except (ValueError, TypeError, json.JSONDecodeError):
            raise PolicyDenied("Target file preview invalid") from None

    def _stage_local_source(self, session, args: dict, job: str, *, cancel=None):
        fd, digest, size = self._open_local_source(args["local_path"])
        transfer_digest = hashlib.sha256()
        content = bytearray()
        try:
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                transfer_digest.update(chunk)
                content.extend(chunk)
            if len(content) != size or transfer_digest.hexdigest() != args["sha256"] or digest != args["sha256"]:
                raise PolicyDenied("Local file changed during staging")
        finally:
            os.close(fd)
        header = json.dumps({"operation": "stage-stream", "stage_id": job,
                             "sha256": args["sha256"], "size": size},
                            sort_keys=True, separators=(",", ":")).encode() + b"\n"
        result = session.execute_command("mcpz-file-stage-v1", input_data=header + content,
                                         cancel=cancel, timeout=120)
        if result.exit_status != 0 or result.truncated:
            raise PolicyDenied("File staging failed")
        try:
            payload = json.loads(result.output)
            if not isinstance(payload, dict) or set(payload) != {"offset"} or payload["offset"] != size:
                raise ValueError
        except (ValueError, TypeError, json.JSONDecodeError):
            raise PolicyDenied("File staging returned an invalid response") from None

    def close_session(self, *args, **kwargs):
        raise PolicyDenied("Raw session control is disabled")

    def _require_host(self, host_name: str):
        """Raise if host is not configured."""
        if not self.config.get_host(host_name):
            raise ValueError("Unknown host alias")

    def _validate_local_path(self, path: Path) -> Path:
        """Validate a local path against the configured allowlist."""
        resolved_path = path.expanduser().resolve(strict=False)
        protected = [Path(self.config.security.state_path).expanduser().absolute().parent]
        protected.extend(Path(host.private_key_path).parent for host in self.config.hosts)
        if self.config.security.approval_signing_key_path:
            protected.append(Path(self.config.security.approval_signing_key_path).expanduser().parent)
        if any(self._is_relative_to(resolved_path, root.resolve()) for root in protected):
            raise ValueError("Protected runtime path")
        allowed_paths = [
            Path(allowed).expanduser().resolve(strict=False)
            for allowed in self.config.security.allowed_local_paths
        ]

        if not any(self._is_relative_to(resolved_path, allowed) for allowed in allowed_paths):
            allowed = ", ".join(str(path) for path in allowed_paths)
            raise ValueError(
                f"Local path is outside allowed paths: {resolved_path}. Allowed: {allowed}"
            )

        return resolved_path

    def _resolve_local_target(self, local_path: str) -> Path:
        """Resolve a local download target without requiring it to exist."""
        return Path(local_path).expanduser().resolve(strict=False)

    def _validate_remote_write_path(self, sftp, remote_path: str):
        """Validate a remote write target against the configured allowlist."""
        allowed_roots = [
            self._expand_remote_allowed_path(sftp, path)
            for path in self.config.security.allowed_remote_write_paths
        ]
        normalized_path = posixpath.normpath(remote_path)

        if not any(
            normalized_path == root or normalized_path.startswith(f"{root.rstrip('/')}/")
            for root in allowed_roots
        ):
            allowed = ", ".join(allowed_roots)
            raise ValueError(
                f"Remote path is outside allowed write paths: {normalized_path}. Allowed: {allowed}"
            )

    def _expand_remote_allowed_path(self, sftp, path: str) -> str:
        """Expand a remote allowlist path."""
        if path == "~" or path.startswith("~/"):
            home = self._normalize_remote_path(sftp, ".")
            suffix = path[2:] if path.startswith("~/") else ""
            return posixpath.normpath(posixpath.join(home, suffix))
        return posixpath.normpath(path)

    def _resolve_remote_upload_target(self, sftp, remote_path: str, fallback_name: str) -> str:
        """Resolve the final remote upload path."""
        remote_path = remote_path.strip()
        if not remote_path:
            raise ValueError("remote_path is required")

        if remote_path.endswith("/"):
            parent = self._normalize_remote_path(sftp, remote_path)
            return posixpath.join(parent, fallback_name)

        parent, filename = posixpath.split(remote_path)
        if not filename:
            filename = fallback_name

        normalized_parent = self._normalize_remote_path(sftp, parent or ".")
        return posixpath.normpath(posixpath.join(normalized_parent, filename))

    def _normalize_remote_path(self, sftp, remote_path: str) -> str:
        """Normalize a remote path through the SFTP server."""
        if not remote_path or not remote_path.strip():
            raise ValueError("remote_path is required")
        return posixpath.normpath(sftp.normalize(remote_path))

    def _check_transfer_size(self, size_bytes: int):
        """Validate file size against configured limit."""
        max_bytes = self.config.security.max_file_transfer_mb * 1024 * 1024
        if size_bytes > max_bytes:
            raise ValueError(f"File is too large: {size_bytes} bytes. Limit: {max_bytes} bytes")

    def _sha256_file(self, path: Path) -> str:
        """Compute SHA-256 for a local file."""
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _file_type(self, mode: int) -> str:
        """Return a portable file type string from an st_mode value."""
        if stat.S_ISDIR(mode):
            return "directory"
        if stat.S_ISLNK(mode):
            return "symlink"
        if stat.S_ISREG(mode):
            return "file"
        return "other"

    def _is_relative_to(self, path: Path, parent: Path) -> bool:
        """Compatibility wrapper for Path.is_relative_to."""
        try:
            path.relative_to(parent)
            return True
        except ValueError:
            return False

    def _get_or_create_session(self, host_name: str) -> SshSession:
        """Get existing session or create new one."""
        with self.lock:
            host_sessions = self.sessions.get(host_name, [])

            # Try to find a connected session
            for session in host_sessions:
                if session.connected:
                    return session

            # Check max sessions limit
            max_sessions = self.config.session.max_sessions_per_host
            if len(host_sessions) >= max_sessions:
                logger.warning(f"Max sessions reached for {host_name}, removing oldest")
                oldest = host_sessions.pop(0)
                oldest.close()

            # Create new session
            host_config = self.config.get_host(host_name)
            if host_config is None:
                raise ValueError("Unknown host alias")
            session = SshSession(
                host_config,
                execution_mode=host_config.execution_mode,
                disable_pager=host_config.disable_pager,
            )
            session.connect()

            host_sessions.append(session)
            self.sessions[host_name] = host_sessions

            return session

    def _cleanup_loop(self):
        """Periodic cleanup of idle sessions."""
        while self.running:
            try:
                time.sleep(60)
                self._cleanup_idle_sessions()
            except Exception as e:
                logger.error(f"Error in cleanup loop: {e}")

    def _cleanup_idle_sessions(self):
        """Remove idle sessions."""
        timeout = self.config.session.idle_timeout

        with self.lock:
            for host_name, host_sessions in list(self.sessions.items()):
                active_sessions = []

                for session in host_sessions:
                    if session.is_idle(timeout):
                        logger.info(f"Closing idle session to {host_name}")
                        session.close()
                    else:
                        active_sessions.append(session)

                if active_sessions:
                    self.sessions[host_name] = active_sessions
                else:
                    del self.sessions[host_name]
