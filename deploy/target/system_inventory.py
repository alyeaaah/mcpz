#!/usr/bin/python3 -I
"""Read-only, bounded inventory collection with fixed host commands."""

import json
import os
from pathlib import Path
import re
import select
import subprocess
import time

ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
LIMIT = 24 * 1024
PROCESS_LIMIT = 128
SERVICE_LIMIT = 64
def run(argv, timeout=3, cap=8192):
    process = None
    try:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, env=ENV, close_fds=True)
        if process.stdout is None:
            return None
        deadline = time.monotonic() + timeout
        output = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                raise subprocess.TimeoutExpired(argv, timeout)
            chunk = os.read(process.stdout.fileno(), min(4096, cap + 1 - len(output)))
            if not chunk:
                break
            output.extend(chunk)
            if len(output) > cap:
                process.kill()
                process.wait(timeout=1)
                return None
        if process.wait(timeout=max(0.01, deadline - time.monotonic())) != 0:
            return None
        return output.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    finally:
        if process is not None:
            if process.poll() is None:
                process.kill()
                process.wait()
            if process.stdout is not None:
                process.stdout.close()


def memory():
    values = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}:
                values[key] = int(value.strip().split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    if "MemTotal" not in values:
        return None
    return {"total_bytes": values["MemTotal"],
            "available_bytes": values.get("MemAvailable"),
            "swap_total_bytes": values.get("SwapTotal"),
            "swap_free_bytes": values.get("SwapFree")}


def disk():
    output = run(["/usr/bin/df", "-P", "-B1", "/"], cap=2048)
    if not output:
        return None
    rows = output.splitlines()
    if len(rows) != 2:
        return None
    fields = rows[1].split()
    if len(fields) < 6 or not all(part.isdigit() for part in fields[1:4]):
        return None
    return {"filesystem": fields[0][:128], "total_bytes": int(fields[1]),
            "used_bytes": int(fields[2]), "available_bytes": int(fields[3]),
            "mount": fields[-1][:128]}


def processes():
    output = run(["/usr/bin/ps", "-eo", "pid=,comm=,pcpu=,pmem=", "--sort=-pcpu"], cap=16 * 1024)
    if output is None:
        return None
    result = []
    for line in output.splitlines()[:PROCESS_LIMIT]:
        fields = line.split(None, 3)
        if len(fields) != 4 or not fields[0].isdigit():
            continue
        try:
            cpu, mem = float(fields[2]), float(fields[3])
        except ValueError:
            continue
        # comm is the kernel process name; command-line arguments are never collected.
        name = re.sub(r"[^A-Za-z0-9_.:+@-]", "?", fields[1])[:128]
        result.append({"pid": int(fields[0]), "name": name,
                       "cpu_percent": max(0.0, min(cpu, 10000.0)),
                       "memory_percent": max(0.0, min(mem, 100.0))})
    return result


def services():
    output = run(["/usr/bin/systemctl", "list-units", "--type=service", "--all",
                  "--no-legend", "--no-pager", "--plain"], cap=16 * 1024)
    if output is None:
        return None
    result = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 4 or not fields[0].endswith(".service"):
            continue
        name = fields[0]
        if len(name) > 160 or not re.fullmatch(r"[A-Za-z0-9_.@:-]+", name):
            continue
        result.append({"name": name, "load": re.sub(r"[^A-Za-z0-9_.:-]", "?", fields[1])[:32],
                       "active": re.sub(r"[^A-Za-z0-9_.:-]", "?", fields[2])[:32],
                       "sub": re.sub(r"[^A-Za-z0-9_.:-]", "?", fields[3])[:32]})
        if len(result) >= SERVICE_LIMIT:
            break
    return result


def collect():
    uname = run(["/usr/bin/uname", "-srm"], cap=512)
    uptime = run(["/usr/bin/uptime", "-p"], cap=512)
    load = None
    try:
        values = [float(value) for value in Path("/proc/loadavg").read_text().split()[:3]]
        if len(values) == 3:
            load = values
    except (OSError, ValueError):
        pass
    cpu_count = None
    try:
        cpu_count = max(1, len([line for line in Path("/proc/stat").read_text().splitlines()
                                if re.match(r"^cpu[0-9]+\s", line)]))
    except OSError:
        pass
    uptime_seconds = None
    try:
        uptime_seconds = float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        pass
    mem = memory()
    root_disk = disk()
    proc = processes()
    unit_list = services()
    timestamp = int(time.time())
    return {"timestamp": timestamp,
            "system": {"platform": uname.strip()[:256] if uname else None,
                       "cpu_count": cpu_count, "load_average": load,
                       "uptime_seconds": uptime_seconds,
                       "uptime": uptime.strip()[:256] if uptime else None},
            "memory": mem, "disk": root_disk,
            "processes": proc, "services": unit_list,
            "errors": [key for key, value in (("system", uname), ("memory", mem),
                                               ("disk", root_disk), ("processes", proc),
                                               ("services", unit_list)) if value is None]}


def main():
    payload = collect()
    data = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode()
    while len(data) > LIMIT and payload["processes"]:
        payload["processes"].pop()
        if "output_truncated" not in payload["errors"]:
            payload["errors"].append("output_truncated")
        data = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode()
    if len(data) > LIMIT:
        payload["services"] = (payload["services"] or [])[:8]
        payload["errors"].append("output_truncated")
        data = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode()
    if len(data) > LIMIT:
        return 65
    import sys
    sys.stdout.buffer.write(data + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
