#!/usr/bin/python3 -I
"""Read only explicitly approved log sources with bounded output."""

import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import sys
import time

JOURNALS = {"mcpz": "mcpz-managed.service", "docker": "docker.service"}
FILES = {"nginx_access": Path("/var/log/nginx/access.log"),
         "nginx_error": Path("/var/log/nginx/error.log")}
MAX_REQUEST = 1024
MAX_OUTPUT = 24 * 1024
MAX_FILE = 256 * 1024
MAX_LINE = 65536


def _request():
    data = sys.stdin.buffer.read(MAX_REQUEST + 1)
    if len(data) > MAX_REQUEST:
        raise ValueError("invalid request")
    value = json.loads(data)
    if not isinstance(value, dict) or set(value) != {"source", "lines", "since", "before_us", "cursor"}:
        raise ValueError("invalid request")
    source, lines, since, before, cursor = (value[k] for k in
                                            ("source", "lines", "since", "before_us", "cursor"))
    now = int(time.time())
    if (source not in set(JOURNALS) | set(FILES) or type(lines) is not int or not 1 <= lines <= 200
            or type(since) is not int or not now - 7 * 86400 <= since <= now
            or (before is not None and (type(before) is not int or before < since * 1_000_000
                                        or before > now * 1_000_000))):
        raise ValueError("invalid request")
    if (cursor is not None and (source not in FILES or not isinstance(cursor, str)
                                or not re.fullmatch(r"f:[0-9]{1,20}", cursor))):
        raise ValueError("invalid cursor")
    if source in JOURNALS and cursor is not None:
        raise ValueError("invalid cursor")
    if source in FILES and before is not None:
        raise ValueError("invalid cursor")
    return source, lines, since, before, cursor


def _file_records(path, lines, since, cursor=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("unsafe log file")
        if info.st_mtime < since:
            return [], None, False
        end = info.st_size if cursor is None else int(cursor[2:])
        if not 0 <= end <= info.st_size:
            raise ValueError("invalid cursor")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            start = max(0, end - MAX_FILE)
            handle.seek(start)
            raw = handle.read(end - start)
    finally:
        os.close(fd)
    clipped = start > 0
    if start > 0:
        boundary = raw.find(b"\n")
        if boundary < 0:
            return [], None, True
        start += boundary + 1
        raw = raw[boundary + 1:]
    rows = raw.splitlines(keepends=True)
    selected = rows[-lines:]
    selected_start = start + sum(len(row) for row in rows[:-len(selected)]) if selected else start
    has_older = selected_start > 0
    stamp = info.st_mtime_ns // 1000
    records = []
    offset = selected_start
    for row in selected:
        records.append({"timestamp_us": stamp,
                        "message": row.rstrip(b"\r\n").decode("utf-8", "replace")[:4096],
                        "file_offset": offset})
        offset += len(row)
    next_cursor = f"f:{selected_start}" if has_older else None
    return records, next_cursor, clipped or has_older


def _journal_records(source, lines, since, before):
    until = before / 1_000_000 if before is not None else time.time()
    until_arg = f"@{until:.6f}"
    argv = ["/usr/bin/journalctl", "--no-pager", "--quiet", "--output=json", "--reverse",
            "--unit", JOURNALS[source], "--since", f"@{since}", "--until", until_arg,
            "--lines", str(lines + 1)]
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               env={"PATH": "/usr/bin:/bin", "LANG": "C", "SYSTEMD_PAGER": "cat"})
    records = []
    consumed = 0
    clipped = False
    try:
        while len(records) < lines + 1:
            if process.stdout is None or consumed >= MAX_OUTPUT:
                clipped = True
                break
            ready, _, _ = select.select([process.stdout], [], [], 5)
            if not ready:
                raise ValueError("log query timed out")
            line = process.stdout.readline(MAX_LINE + 1)
            if not line:
                break
            consumed += len(line)
            if len(line) > MAX_LINE or not line.endswith(b"\n"):
                clipped = True
                while True:
                    remainder = process.stdout.readline(MAX_LINE + 1)
                    consumed += len(remainder)
                    if not remainder or remainder.endswith(b"\n") or consumed > MAX_OUTPUT:
                        break
                continue
            entry = json.loads(line)
            message = entry.get("MESSAGE")
            stamp = entry.get("__REALTIME_TIMESTAMP")
            if isinstance(message, str) and isinstance(stamp, str) and stamp.isdigit():
                records.append({"timestamp_us": int(stamp), "message": message[:4096]})
        process.kill() if process.poll() is None else None
        code = process.wait(timeout=2)
        if code not in {0, -9}:
            raise ValueError("log query failed")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=2)
        if process.stdout is not None:
            process.stdout.close()
    more = len(records) > lines
    records = records[:lines]
    next_before = min((item["timestamp_us"] for item in records), default=None)
    if next_before is not None and more:
        next_before = max(1, next_before - 1)
    return records, next_before if more else None, clipped or more


def main():
    try:
        source, lines, since, before, cursor = _request()
        if source in FILES:
            records, next_cursor, truncated = _file_records(FILES[source], lines, since, cursor)
            next_before = None
        else:
            records, next_before, truncated = _journal_records(source, lines, since, before)
            next_cursor = None
        payload = {"records": records, "next_before_us": next_before,
                   "next_cursor": next_cursor, "truncated": truncated}
        output = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode()
        while len(output) > MAX_OUTPUT:
            payload["truncated"] = True
            if any(len(record["message"]) > 256 for record in payload["records"]):
                for record in payload["records"]:
                    record["message"] = record["message"][:max(256, len(record["message"]) // 2)]
            elif payload["records"]:
                removed = payload["records"].pop()
                if "file_offset" in removed:
                    payload["next_cursor"] = f"f:{removed['file_offset']}"
                else:
                    payload["next_before_us"] = max(since * 1_000_000,
                                                     removed["timestamp_us"] - 1)
            else:
                raise ValueError("response exceeded limit")
            output = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode()
        for record in payload["records"]:
            record.pop("file_offset", None)
        output = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode()
        sys.stdout.buffer.write(output + b"\n")
        return 0
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError):
        sys.stdout.write('{"records":[],"next_before_us":null,"truncated":false}\n')
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
