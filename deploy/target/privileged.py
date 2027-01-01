#!/usr/bin/python3 -I
"""Root-owned narrowly scoped helper; no shell, arbitrary unit or arguments."""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import select
import subprocess
import sys
import tempfile
import time

CONFIG = Path("/etc/mcpz")
STATE = Path("/var/lib/mcpz-target")
SYSTEMCTL = "/usr/bin/systemctl"
UNIT = "mcpz-managed.service"
AUTH_FILE = Path("/etc/ssh/authorized_keys/mcpz-agent")
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "SYSTEMD_PAGER": "cat"}


def private_regular(path, *, directory=False):
    info = path.lstat()
    correct_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not correct_type or info.st_uid != 0 or info.st_mode & 0o022 or path.resolve() != path:
        raise ValueError("Unsafe root-owned path")


def state_digest():
    result = subprocess.run([SYSTEMCTL, "show", "--no-pager", "--property=LoadState,ActiveState,SubState,InvocationID,FragmentPath,DropInPaths", UNIT],
                            check=True, capture_output=True, timeout=5, env=ENV)
    if len(result.stdout) > 4096:
        raise ValueError("Invalid unit state")
    fields = dict(line.split("=", 1) for line in result.stdout.decode("ascii").splitlines())
    if (fields.get("LoadState") != "loaded" or fields.get("ActiveState") != "active"
            or fields.get("SubState") != "running" or not re.fullmatch(r"[a-f0-9]{32}", fields.get("InvocationID", ""))
            or fields.get("FragmentPath") != "/etc/systemd/system/mcpz-managed.service"
            or fields.get("DropInPaths") != ""):
        raise ValueError("Unreviewed or inactive unit")
    private_regular(Path(fields["FragmentPath"]))
    return hashlib.sha256(result.stdout).hexdigest()


def signed_message(alias, expected, job, expiry, operation="restart", fields=()):
    return ("\n".join([f"mcpz-{operation}-v1", alias, expected, job, expiry, *fields]) + "\n").encode("ascii")


def public_blob(value):
    if not re.fullmatch(r"[A-Za-z0-9+/=]{68}", value):
        raise ValueError("Invalid public key")
    blob = base64.b64decode(value, validate=True)
    if (len(blob) != 51 or blob[:4] != struct.pack(">I", 11) or blob[4:15] != b"ssh-ed25519"
            or blob[15:19] != struct.pack(">I", 32) or base64.b64encode(blob).decode() != value):
        raise ValueError("Invalid Ed25519 key")
    return value


def authorized_entries():
    private_regular(AUTH_FILE.parent, directory=True)
    private_regular(AUTH_FILE)
    data = AUTH_FILE.read_bytes()
    if not data or len(data) > 65536:
        raise ValueError("Invalid authorized key size")
    entries = []
    for line in data.decode("ascii").splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[:2] != ["restrict", "ssh-ed25519"]:
            raise ValueError("Unexpected authorized key options")
        entries.append((public_blob(fields[2]), line))
    if len({blob for blob, _ in entries}) != len(entries):
        raise ValueError("Duplicate authorized key")
    return data, entries


def key_state_digest():
    data, _ = authorized_entries()
    return hashlib.sha256(data).hexdigest()


def update_authorized(operation, fields, job):
    data, entries = authorized_entries()
    public = public_blob(fields[0])
    existing = {blob for blob, _ in entries}
    if operation == "key-enroll":
        if public in existing:
            raise ValueError("Key already installed")
        entries.append((public, "restrict ssh-ed25519 " + public))
    else:
        replacement = public_blob(fields[1])
        if replacement == public or replacement not in existing or public not in existing or len(existing) < 2:
            raise ValueError("Replacement required before revoke")
        entries = [(blob, line) for blob, line in entries if blob != public]
    backup = STATE / (job + ".authorized.bak")
    fd = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    directory = os.open(STATE, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=AUTH_FILE.parent, delete=False) as handle:
            tmp = Path(handle.name)
            os.fchmod(handle.fileno(), 0o644)
            handle.write(("\n".join(line for _, line in entries) + "\n").encode("ascii"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, AUTH_FILE)
        directory = os.open(AUTH_FILE.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def check_signature(message, signature):
    pub = CONFIG / "approval-public.pem"
    private_regular(pub)
    with tempfile.TemporaryDirectory(dir=STATE) as tmp:
        msg, sig = Path(tmp) / "msg", Path(tmp) / "sig"
        msg.write_bytes(message)
        sig.write_bytes(bytes.fromhex(signature))
        result = subprocess.run(["/usr/bin/openssl", "pkeyutl", "-verify", "-pubin",
                                 "-inkey", str(pub), "-rawin", "-in", str(msg), "-sigfile", str(sig)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3, env=ENV)
        if result.returncode:
            raise ValueError("Invalid approval proof")


def read_proof():
    deadline = time.monotonic() + 3
    data = bytearray()
    limit = 2048
    while len(data) <= limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([0], [], [], remaining)[0]:
            raise ValueError("Proof timeout")
        chunk = os.read(0, limit + 1 - len(data))
        if not chunk:
            return data.decode("ascii").split(" ")
        data.extend(chunk)
    raise ValueError("Proof too large")


def read_logs():
    """Run the root-owned, fixed-source read-only collector."""
    request = sys.stdin.buffer.read(1025)
    if len(request) > 1024:
        return 64
    result = subprocess.run(["/usr/bin/python3", "-I", "/usr/local/libexec/mcpz/read_logs.py"],
                            input=request, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=15, env=ENV)
    if len(result.stdout) > 512 * 1024:
        return 65
    sys.stdout.buffer.write(result.stdout)
    return result.returncode


def read_inventory():
    """Run the root-owned, fixed-command inventory collector."""
    result = subprocess.run(["/usr/bin/python3", "-I", "/usr/local/libexec/mcpz/system_inventory.py"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=15, env=ENV)
    if len(result.stdout) > 24 * 1024:
        return 65
    sys.stdout.buffer.write(result.stdout)
    return result.returncode


def read_file():
    """Run the root-owned, bounded file browser under configured roots."""
    request = sys.stdin.buffer.read(16 * 1024 + 1)
    if len(request) > 16 * 1024:
        return 64
    result = subprocess.run(["/usr/bin/python3", "-I", "/usr/local/libexec/mcpz/read_files.py"],
                            input=request, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=20, env=ENV)
    if len(result.stdout) > 24 * 1024:
        return 65
    sys.stdout.buffer.write(result.stdout)
    return result.returncode


def stage_file():
    result = subprocess.run(["/usr/bin/python3", "-I", "/usr/local/libexec/mcpz/write_files.py"],
                            stdin=0, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=120, env=ENV)
    if len(result.stdout) > 1024:
        return 65
    sys.stdout.buffer.write(result.stdout)
    return result.returncode


def apply_file(fields, job, expected):
    if len(fields) != 2:
        return 64
    try:
        padding = "=" * (-len(fields[0]) % 4)
        path = base64.urlsafe_b64decode(fields[0] + padding).decode("utf-8")
        request = json.dumps({"operation": "apply", "path": path, "stage_id": job,
                              "sha256": fields[1], "expected": expected}, separators=(",", ":")).encode() + b"\n"
    except (ValueError, UnicodeError):
        return 64
    result = subprocess.run(["/usr/bin/python3", "-I", "/usr/local/libexec/mcpz/write_files.py"],
                            input=request, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=30, env=ENV)
    if len(result.stdout) > 2048:
        return 65
    sys.stdout.buffer.write(result.stdout)
    return result.returncode


def main(argv):
    if os.geteuid() != 0:
        return 64
    try:
        private_regular(CONFIG, directory=True)
        private_regular(STATE, directory=True)
        if STATE.stat().st_mode & 0o077:
            return 64
        if argv == ["state"]:
            print(state_digest())
            return 0
        if argv == ["key-state"]:
            print(key_state_digest())
            return 0
        if argv == ["read-logs"]:
            return read_logs()
        if argv == ["system-inventory"]:
            return read_inventory()
        if argv == ["read-file"]:
            return read_file()
        if argv == ["stage-file"]:
            return stage_file()
        if len(argv) != 1 or argv[0] not in {"restart", "key-enroll", "key-revoke", "file-write"}:
            return 64
        operation = argv[0]
        proof = read_proof()
        field_count = {"restart": 0, "key-enroll": 1, "key-revoke": 2, "file-write": 2}[operation]
        if len(proof) != 4 + field_count:
            return 64
        expected, job, expiry = proof[:3]
        fields, signature = proof[3:-1], proof[-1]
        if operation in {"key-enroll", "key-revoke"}:
            for field in fields:
                public_blob(field)
        if operation == "file-write" and (not re.fullmatch(r"[A-Za-z0-9_-]{1,1400}", fields[0])
                                           or not re.fullmatch(r"[a-f0-9]{64}", fields[1])):
            return 64
        if (not re.fullmatch(r"[a-f0-9]{64}", expected) or not re.fullmatch(r"[a-f0-9]{32}", job)
                or not re.fullmatch(r"[0-9]{10}", expiry) or not re.fullmatch(r"[a-f0-9]{128}", signature)):
            return 64
        alias_path = CONFIG / "target-alias"
        private_regular(alias_path)
        alias = alias_path.read_text().strip()
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", alias):
            return 64
        if not int(time.time()) < int(expiry) <= int(time.time()) + 300 or os.path.lexists(CONFIG / "STOP_WRITES"):
            return 65
        check_signature(signed_message(alias, expected, job, expiry, operation, fields), signature)
        lock = os.open(STATE / "restart.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            actual = (state_digest() if operation == "restart" else
                      key_state_digest() if operation in {"key-enroll", "key-revoke"} else expected)
            if actual != expected or os.path.lexists(CONFIG / "STOP_WRITES") or int(expiry) <= int(time.time()):
                return 65
            # Root-only one-use marker is durable BEFORE attempting restart.
            marker = os.open(STATE / job, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            try:
                os.fsync(marker)
            finally:
                os.close(marker)
            directory = os.open(STATE, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            if operation != "restart":
                if operation == "file-write":
                    try:
                        return apply_file(fields, job, expected)
                    except (OSError, subprocess.SubprocessError):
                        return 76
                try:
                    update_authorized(operation, fields, job)
                    return 0
                except (OSError, ValueError):
                    return 76
            try:
                result = subprocess.run([SYSTEMCTL, "restart", "--no-ask-password", UNIT], timeout=10,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV)
                # A nonzero/timeout after dispatch may have stopped the old unit.
                return 0 if result.returncode == 0 else 76
            except (OSError, subprocess.TimeoutExpired):
                return 76
        finally:
            os.close(lock)
    except (ValueError, OSError, subprocess.SubprocessError, UnicodeError):
        return 65


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
