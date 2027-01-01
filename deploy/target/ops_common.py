"""Shared bounded primitives for root-owned typed operations. Standard library only."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import select
import signal
import stat
import subprocess
import tempfile
import time

CONFIG = Path("/etc/mcpz")
STATE = Path("/var/lib/mcpz-target")
OWNER_UID = 0
MAX_RESULT = 24 * 1024
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
       "SYSTEMD_PAGER": "cat", "HOME": "/nonexistent"}


class Denied(ValueError):
    """Refused before any mutation. The message is fixed text, never raw input."""


class Failed(RuntimeError):
    """A mutation failed with a definite, reported end state."""

    def __init__(self, reason, **detail):
        super().__init__(reason)
        self.detail = detail


class Uncertain(RuntimeError):
    """A mutation may be partly applied; an operator must reconcile."""

    def __init__(self, reason, **detail):
        super().__init__(reason)
        self.detail = detail


class Output:
    def __init__(self, code, stdout, stderr, truncated):
        self.code, self.stdout, self.stderr, self.truncated = code, stdout, stderr, truncated

    @property
    def text(self):
        return self.stdout.decode("utf-8", "replace")


def _demote(user):
    account = pwd.getpwnam(user)
    if account.pw_uid == 0:
        raise Denied("unprivileged helper account required")
    return {"user": account.pw_uid, "group": account.pw_gid, "extra_groups": []}


def run(argv, *, timeout=30, cap=256 * 1024, data=None, env=None, cwd="/", user=None,
        clip=False, sink=None, sink_limit=None):
    """Run fixed argv without a shell; cap memory and kill the group on timeout.

    With clip, output past the cap is discarded and flagged; otherwise it fails closed.
    """
    options = _demote(user) if user else {}
    with tempfile.TemporaryFile() as source:
        if data is not None:
            source.write(data)
            source.seek(0)
        process = subprocess.Popen(argv, stdin=source if data is not None else subprocess.DEVNULL,
                                   stdout=sink if sink is not None and sink_limit is None else subprocess.PIPE,
                                   stderr=subprocess.PIPE, env={**ENV, **(env or {})}, cwd=cwd,
                                   close_fds=True, start_new_session=True, **options)
    deadline = time.monotonic() + timeout
    buffers = {process.stderr: bytearray()}
    if process.stdout is not None:
        buffers[process.stdout] = bytearray()
    streams, truncated, written = set(buffers), False, 0
    try:
        while streams:
            remaining = deadline - time.monotonic()
            ready = select.select(list(streams), [], [], max(0, remaining))[0] if remaining > 0 else []
            if not ready:
                raise subprocess.TimeoutExpired(argv[0], timeout)
            for stream in ready:
                chunk = os.read(stream.fileno(), 65536)
                if not chunk:
                    streams.discard(stream)
                    continue
                if stream is process.stdout and sink is not None and sink_limit is not None:
                    if len(chunk) > sink_limit - written:
                        raise Denied("archive exceeds storage quota")
                    sink.write(chunk)
                    written += len(chunk)
                    continue
                room = cap - len(buffers[stream])
                buffers[stream].extend(chunk[:max(0, room)])
                if len(chunk) > room:
                    truncated = True
                    if stream is process.stdout and not clip:
                        raise Denied("command output exceeded limit")
        code = process.wait(timeout=max(0.01, deadline - time.monotonic()))
    except BaseException:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
        process.wait()
        raise
    finally:
        for stream in buffers:
            stream.close()
    return Output(code, bytes(buffers.get(process.stdout, b"")), bytes(buffers[process.stderr]), truncated)


def check(argv, reason, **kwargs):
    """Read-only command that must succeed; stderr is never surfaced."""
    try:
        result = run(argv, **kwargs)
    except (OSError, subprocess.SubprocessError):
        raise Denied(reason) from None
    if result.code != 0:
        raise Denied(reason)
    return result


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def sha256(value):
    return hashlib.sha256(value if isinstance(value, bytes) else value.encode("utf-8")).hexdigest()


def trusted(path, *, directory=False, private=False):
    """Root-owned, not group/world writable, no symlink in the path."""
    info = path.lstat()
    expected = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if (not expected or info.st_uid != OWNER_UID or info.st_mode & (0o077 if private else 0o022)
            or path.resolve() != path):
        raise Denied("unsafe root-owned path")
    return info


def policy(section, default=None):
    """One section of the operator-maintained allowlist. Absent means nothing is allowed."""
    path = CONFIG / "operations.json"
    try:
        trusted(path, private=True)
        if path.stat().st_size > 256 * 1024:
            raise Denied("operations policy is too large")
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise Denied("operations policy is not installed") from None
    except (OSError, ValueError) as error:
        raise error if isinstance(error, Denied) else Denied("invalid operations policy") from None
    if not isinstance(data, dict) or data.get("version") != 1:
        raise Denied("invalid operations policy")
    value = data.get(section, default)
    if value is None or (default is not None and type(value) is not type(default)):
        raise Denied("operation area is not enabled in the target policy")
    return value


def fields(args, **rules):
    """Validate an exact argument set; a rule is a regex, a tuple of values, or a predicate."""
    if not isinstance(args, dict) or set(args) != set(rules):
        raise Denied("invalid arguments")
    for name, rule in rules.items():
        value = args[name]
        if isinstance(rule, str):
            valid = isinstance(value, str) and re.fullmatch(rule, value) is not None
        elif isinstance(rule, tuple):
            valid = any(value == item and type(value) is type(item) for item in rule)
        else:
            valid = rule(value)
        if not valid:
            raise Denied("invalid arguments")
    return args


def optional(rule):
    return lambda value: value is None or (re.fullmatch(rule, value) is not None
                                           if isinstance(rule, str) and isinstance(value, str)
                                           else callable(rule) and rule(value))


def integer(low, high):
    return lambda value: type(value) is int and low <= value <= high


def boolean(value):
    return type(value) is bool


def names(pattern, limit):
    return lambda value: (isinstance(value, list) and 1 <= len(value) <= limit
                          and all(isinstance(v, str) and re.fullmatch(pattern, v) for v in value)
                          and len(set(value)) == len(value))


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path, data, mode=0o644):
    """Durably replace one file inside an already trusted directory."""
    fd, name = tempfile.mkstemp(prefix=".mcpz-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    fsync_dir(path.parent)


def open_directory(path):
    """Walk absolute paths through directory fds; never follow a symlink."""
    if not path.is_absolute() or ".." in path.parts:
        raise Denied("unsafe directory path")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_regular(path, limit, *, private=False):
    """Capture an immutable bounded copy without following path links."""
    try:
        parent = open_directory(path.parent)
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        finally:
            os.close(parent)
        with os.fdopen(fd, "rb") as handle:
            before = os.fstat(handle.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit
                    or private and (before.st_uid != OWNER_UID or before.st_mode & 0o077)):
                raise Denied("unsafe or oversized file")
            data = handle.read(limit + 1)
            after = os.fstat(handle.fileno())
            if (len(data) != before.st_size or len(data) > limit or after.st_size != before.st_size
                    or after.st_mtime_ns != before.st_mtime_ns or after.st_ctime_ns != before.st_ctime_ns):
                raise Denied("file changed while being read")
            return data
    except OSError:
        raise Denied("file is unavailable or uses unsafe links") from None


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    trusted(path, directory=True, private=True)
    return path


def read_json(path, default=None):
    try:
        trusted(path)
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def clip_text(text, limit):
    return text if len(text) <= limit else text[:limit] + "\n[truncated]"
