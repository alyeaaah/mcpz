#!/usr/bin/python3 -I
"""Bounded file metadata/list/download helper, restricted to root-owned roots config."""

import base64
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import stat
import sys

CONFIG = Path("/etc/mcpz/file-roots.json")
MAX_INPUT = 16 * 1024
MAX_OUTPUT = 24 * 1024
MAX_FILE = 100 * 1024 * 1024
SENSITIVE = re.compile(r"(?i)(^\.ssh$|^\.env(?:\.|$)|private.?key|authorized.?keys|credential|secret|(^|[._-])id_(?:rsa|dsa|ed25519)(?:$|[._-]))")


def _trusted_file(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or info.st_nlink != 1 or path.resolve() != path):
        raise ValueError("unsafe config")


def _roots():
    _trusted_file(CONFIG)
    data = json.loads(CONFIG.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {"read_roots", "write_roots"}:
        raise ValueError("invalid roots config")
    roots = data["read_roots"]
    if (not isinstance(roots, list) or not roots or len(roots) > 32
            or any(not isinstance(root, str) or not root.startswith("/")
                   or root != posixpath.normpath(root) or ".." in root.split("/") for root in roots)):
        raise ValueError("invalid roots config")
    return roots


def _write_roots():
    _trusted_file(CONFIG)
    data = json.loads(CONFIG.read_text(encoding="utf-8"))
    roots = data.get("write_roots") if isinstance(data, dict) else None
    if (not isinstance(roots, list) or len(roots) > 32
            or any(not isinstance(root, str) or not root.startswith("/")
                   or root != posixpath.normpath(root) or ".." in root.split("/") for root in roots)):
        raise ValueError("invalid roots config")
    return roots


def _path(value, allow_write=False):
    if (not isinstance(value, str) or not value.startswith("/") or len(value) > 1024
            or value != posixpath.normpath(value) or ".." in value.split("/")
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or any(SENSITIVE.search(part) for part in value.split("/") if part)):
        raise ValueError("invalid path")
    roots = _roots()
    matches = [root for root in roots if value == root or value.startswith(root.rstrip("/") + "/")]
    if allow_write:
        roots = _write_roots()
        matches += [root for root in roots if value == root or value.startswith(root.rstrip("/") + "/")]
    if not matches:
        raise ValueError("path outside configured roots")
    return max(matches, key=len)


def _open_dir(path):
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.split("/"):
            if not part:
                continue
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def _parent(path, root):
    suffix = path[len(root):].lstrip("/")
    parts = suffix.split("/") if suffix else []
    if not parts:
        return _open_dir(root), ""
    parent = posixpath.join(root, *parts[:-1]) if len(parts) > 1 else root
    return _open_dir(parent), parts[-1]


def _metadata(name, info):
    if stat.S_ISREG(info.st_mode):
        kind = "file"
    elif stat.S_ISDIR(info.st_mode):
        kind = "directory"
    elif stat.S_ISLNK(info.st_mode):
        kind = "symlink"
    else:
        kind = "other"
    return {"name": name[:255], "type": kind,
            "size": info.st_size if stat.S_ISREG(info.st_mode) else 0,
            "mtime": int(info.st_mtime)}


def _stat(path, root):
    parent, name = _parent(path, root)
    try:
        info = os.fstat(parent) if not name else os.stat(name, dir_fd=parent, follow_symlinks=False)
        payload = _metadata(name or posixpath.basename(root) or "/", info)
        if stat.S_ISREG(info.st_mode):
            if info.st_size > MAX_FILE:
                raise ValueError("file size limit")
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent) if name else os.dup(parent)
            try:
                digest = hashlib.sha256()
                while True:
                    chunk = os.read(fd, 1024 * 1024)
                    if not chunk:
                        break
                    digest.update(chunk)
                payload["sha256"] = digest.hexdigest()
            finally:
                os.close(fd)
        return payload
    finally:
        os.close(parent)


def _list(path, root, limit):
    directory = _open_dir(path)
    try:
        entries = []
        with os.scandir(directory) as iterator:
            for entry in iterator:
                name = entry.name
                if (not name or name in {".", ".."} or SENSITIVE.search(name)
                        or any(ord(char) < 32 or ord(char) == 127 for char in name)):
                    continue
                info = entry.stat(follow_symlinks=False)
                entries.append(_metadata(name, info))
                if len(entries) >= limit:
                    break
        entries.sort(key=lambda item: item["name"])
        return {"entries": entries, "truncated": len(entries) == limit}
    finally:
        os.close(directory)


def _read(path, root, offset, length):
    parent, name = _parent(path, root)
    if not name:
        os.close(parent)
        raise ValueError("not a regular file")
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE or not 0 <= offset <= info.st_size:
                raise ValueError("invalid file")
            digest = hashlib.sha256()
            os.lseek(fd, 0, os.SEEK_SET)
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
            os.lseek(fd, offset, os.SEEK_SET)
            data = os.read(fd, min(length, max(0, info.st_size - offset)))
            return {"name": name, "type": "file", "size": info.st_size,
                    "mtime": int(info.st_mtime), "sha256": digest.hexdigest(),
                    "offset": offset, "next_offset": offset + len(data) if offset + len(data) < info.st_size else None,
                    "data": base64.b64encode(data).decode("ascii")}
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def main():
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError("request too large")
        request = json.loads(raw)
        if (not isinstance(request, dict) or set(request) != {"action", "path", "offset", "length", "limit"}
                or request["action"] not in {"stat", "list", "read"}
                or type(request["offset"]) is not int or type(request["length"]) is not int
                or type(request["limit"]) is not int or not 0 <= request["offset"] <= MAX_FILE
                or not 1 <= request["length"] <= 12000 or not 1 <= request["limit"] <= 200):
            raise ValueError("invalid request")
        root = _path(request["path"], allow_write=request["action"] == "stat")
        if request["action"] == "stat":
            payload = _stat(request["path"], root)
        elif request["action"] == "list":
            payload = _list(request["path"], root, request["limit"])
        else:
            payload = _read(request["path"], root, request["offset"], request["length"])
        output = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode()
        if len(output) > MAX_OUTPUT:
            return 65
        sys.stdout.buffer.write(output + b"\n")
        return 0
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        sys.stdout.write('{"error":"file operation denied"}\n')
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
