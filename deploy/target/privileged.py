#!/usr/bin/python3 -I
"""Root-owned narrowly scoped helper; no shell, arbitrary unit or arguments."""
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import select
import subprocess
import sys
import tempfile
import time

CONFIG = Path("/etc/mcpz")
STATE = Path("/var/lib/mcpz-target")
SYSTEMCTL = "/usr/bin/systemctl"
UNIT = "mcpz-managed.service"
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


def signed_message(alias, expected, job, expiry):
    return f"mcpz-restart-v1\n{alias}\n{expected}\n{job}\n{expiry}\n".encode("ascii")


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
    while len(data) <= 512:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([0], [], [], remaining)[0]:
            raise ValueError("Proof timeout")
        chunk = os.read(0, 513 - len(data))
        if not chunk:
            return data.decode("ascii").split(" ")
        data.extend(chunk)
    raise ValueError("Proof too large")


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
        if argv != ["restart"]:
            return 64
        expected, job, expiry, signature = read_proof()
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
        check_signature(signed_message(alias, expected, job, expiry), signature)
        lock = os.open(STATE / "restart.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if state_digest() != expected or os.path.lexists(CONFIG / "STOP_WRITES") or int(expiry) <= int(time.time()):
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
