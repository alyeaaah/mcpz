"""Stage bounded chunks and atomically replace one existing file under write roots."""
import base64
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import stat
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from read_files import _open_dir, _write_roots

STATE = Path("/var/lib/mcpz-target")
MAX_INPUT = 16 * 1024
MAX_HEADER = 8 * 1024
MAX_FILE = 100 * 1024 * 1024
MAX_TOTAL_STAGE = 200 * 1024 * 1024
MAX_TOTAL_BACKUPS = 1024 * 1024 * 1024
OWNER_UID = 0
SENSITIVE = re.compile(r"(?i)(^\.ssh$|^\.env(?:\.|$)|private.?key|authorized.?keys|credential|secret|(^|[._-])id_(?:rsa|dsa|ed25519)(?:$|[._-]))")


def validate_path(value):
    if (not isinstance(value, str) or not value.startswith("/") or len(value) > 1024
            or value != posixpath.normpath(value) or ".." in value.split("/")
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or any(SENSITIVE.search(part) for part in value.split("/") if part)):
        raise ValueError("invalid target path")
    roots = [root for root in _write_roots() if value.startswith(root.rstrip("/") + "/")]
    if not roots:
        raise ValueError("target outside write roots")
    return max(roots, key=len)


def digest_fd(fd):
    digest = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            break
        digest.update(chunk)
    os.lseek(fd, 0, os.SEEK_SET)
    return digest.hexdigest()


def stage(request):
    if set(request) != {"stage_id", "offset", "sha256", "data"}:
        raise ValueError("invalid stage request")
    stage_id, offset, expected, encoded = (request["stage_id"], request["offset"],
                                           request["sha256"], request["data"])
    if (not isinstance(stage_id, str) or not re.fullmatch(r"[a-f0-9]{32}", stage_id)
            or type(offset) is not int or offset < 0 or not isinstance(expected, str)
            or not re.fullmatch(r"[a-f0-9]{64}", expected) or not isinstance(encoded, str)):
        raise ValueError("invalid stage request")
    data = base64.b64decode(encoded, validate=True)
    if not data or len(data) > 10_000 or offset + len(data) > MAX_FILE:
        raise ValueError("invalid stage size")
    path = STATE / (stage_id + ".upload")
    now = time.time()
    for entry in STATE.glob("*.upload"):
        try:
            info = entry.stat(follow_symlinks=False)
            if (stat.S_ISREG(info.st_mode) and info.st_uid == OWNER_UID
                    and info.st_mtime < now - 3600):
                entry.unlink()
        except OSError:
            continue
    flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
    if offset == 0:
        flags |= os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER_UID or info.st_nlink != 1
                or info.st_size != offset):
            raise ValueError("stage offset mismatch")
        total = 0
        for entry in STATE.glob("*.upload"):
            try:
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISREG(info.st_mode) and info.st_uid == OWNER_UID:
                    total += info.st_size
            except OSError:
                continue
        if total > MAX_TOTAL_STAGE - len(data):
            raise ValueError("stage quota exceeded")
        view = memoryview(data)
        while view:
            count = os.write(fd, view)
            view = view[count:]
        os.fsync(fd)
        return {"offset": offset + len(data)}
    finally:
        os.close(fd)


def stage_stream(request, stream):
    if set(request) != {"stage_id", "sha256", "size"}:
        raise ValueError("invalid stage header")
    stage_id, expected, size = request["stage_id"], request["sha256"], request["size"]
    if (not isinstance(stage_id, str) or not re.fullmatch(r"[a-f0-9]{32}", stage_id)
            or not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected)
            or type(size) is not int or not 1 <= size <= MAX_FILE):
        raise ValueError("invalid stage header")
    now = time.time()
    for entry in STATE.glob("*.upload"):
        try:
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_uid == OWNER_UID and info.st_mtime < now - 3600:
                entry.unlink()
        except OSError:
            continue
    total = 0
    for entry in STATE.glob("*.upload"):
        try:
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_uid == OWNER_UID:
                total += info.st_size
        except OSError:
            continue
    if total > MAX_TOTAL_STAGE - size:
        raise ValueError("stage quota exceeded")
    path = STATE / (stage_id + ".upload")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    digest = hashlib.sha256()
    remaining = size
    try:
        while remaining:
            chunk = stream.read(min(1024 * 1024, remaining))
            if not chunk:
                raise ValueError("stage stream ended early")
            remaining -= len(chunk)
            digest.update(chunk)
            view = memoryview(chunk)
            while view:
                count = os.write(fd, view)
                view = view[count:]
        if stream.read(1) or digest.hexdigest() != expected:
            raise ValueError("stage digest mismatch")
        os.fsync(fd)
        return {"offset": size}
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    finally:
        os.close(fd)


def apply(request):
    if set(request) != {"path", "stage_id", "sha256", "expected"}:
        raise ValueError("invalid apply request")
    path, stage_id, expected_hash, expected_current = (request["path"], request["stage_id"],
                                                        request["sha256"], request["expected"])
    root = validate_path(path)
    if (not isinstance(stage_id, str) or not re.fullmatch(r"[a-f0-9]{32}", stage_id)
            or not isinstance(expected_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_hash)
            or not isinstance(expected_current, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_current)):
        raise ValueError("invalid apply request")
    suffix = path[len(root):].lstrip("/").split("/")
    if not suffix or any(not part for part in suffix):
        raise ValueError("invalid target path")
    parent_path = posixpath.join(root, *suffix[:-1]) if len(suffix) > 1 else root
    parent_fd = _open_dir(parent_path)
    name = suffix[-1]
    stage_path = STATE / (stage_id + ".upload")
    backup_path = STATE / (stage_id + ".backup")
    temp_name = ".mcpz-" + stage_id + ".tmp"
    replaced = False
    try:
        target_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
        try:
            old = os.fstat(target_fd)
            if not stat.S_ISREG(old.st_mode) or old.st_size > MAX_FILE or digest_fd(target_fd) != expected_current:
                raise ValueError("target changed")
            backup_total = 0
            now = time.time()
            for entry in STATE.glob("*.backup"):
                try:
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode) and info.st_uid == OWNER_UID:
                        if info.st_mtime < now - 30 * 86400:
                            entry.unlink()
                        else:
                            backup_total += info.st_size
                except OSError:
                    continue
            if backup_total > MAX_TOTAL_BACKUPS - old.st_size:
                raise ValueError("backup quota exceeded")
            backup_fd = os.open(backup_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            try:
                os.lseek(target_fd, 0, os.SEEK_SET)
                while True:
                    chunk = os.read(target_fd, 1024 * 1024)
                    if not chunk:
                        break
                    view = memoryview(chunk)
                    while view:
                        count = os.write(backup_fd, view)
                        view = view[count:]
                os.fsync(backup_fd)
            finally:
                os.close(backup_fd)
            mode, uid, gid = stat.S_IMODE(old.st_mode) & 0o777, old.st_uid, old.st_gid
        finally:
            os.close(target_fd)
        stage_fd = os.open(stage_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            stage_info = os.fstat(stage_fd)
            if (not stat.S_ISREG(stage_info.st_mode) or stage_info.st_uid != OWNER_UID
                    or stage_info.st_nlink != 1 or stage_info.st_size > MAX_FILE
                    or digest_fd(stage_fd) != expected_hash):
                raise ValueError("staged content mismatch")
            temp_fd = os.open(temp_name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                              mode, dir_fd=parent_fd)
            try:
                os.fchown(temp_fd, uid, gid)
                os.fchmod(temp_fd, mode)
                while True:
                    chunk = os.read(stage_fd, 1024 * 1024)
                    if not chunk:
                        break
                    view = memoryview(chunk)
                    while view:
                        count = os.write(temp_fd, view)
                        view = view[count:]
                os.fsync(temp_fd)
            finally:
                os.close(temp_fd)
        finally:
            os.close(stage_fd)
        os.replace(temp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        replaced = True
        os.fsync(parent_fd)
        os.unlink(stage_path)
        return {"sha256": expected_hash, "bytes": stage_info.st_size,
                "backup_id": stage_id, "applied_at": int(time.time())}
    except BaseException:
        if replaced and backup_path.exists():
            restore_name = ".mcpz-" + stage_id + ".restore"
            backup_fd = os.open(backup_path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                restore_fd = os.open(restore_name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                                     0o600, dir_fd=parent_fd)
                try:
                    while True:
                        chunk = os.read(backup_fd, 1024 * 1024)
                        if not chunk:
                            break
                        view = memoryview(chunk)
                        while view:
                            count = os.write(restore_fd, view)
                            view = view[count:]
                    os.fsync(restore_fd)
                finally:
                    os.close(restore_fd)
            finally:
                os.close(backup_fd)
            os.replace(restore_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            os.fsync(parent_fd)
        try:
            os.unlink(temp_name, dir_fd=parent_fd)
        except OSError:
            pass
        raise
    finally:
        os.close(parent_fd)


def main():
    try:
        # A 1024-character path can expand to six ASCII bytes per character.
        header = sys.stdin.buffer.readline(MAX_HEADER + 1)
        if len(header) > MAX_HEADER or not header.endswith(b"\n"):
            raise ValueError("request too large")
        request = json.loads(header)
        if not isinstance(request, dict):
            raise ValueError("invalid request")
        operation = request.pop("operation", None)
        payload = (stage_stream(request, sys.stdin.buffer) if operation == "stage-stream" else
                   stage(request) if operation == "stage" else
                   apply(request) if operation == "apply" else None)
        if payload is None:
            raise ValueError("invalid operation")
        sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
        return 0
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        sys.stdout.write('{"error":"file write denied"}\n')
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
