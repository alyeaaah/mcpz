#!/usr/bin/python3 -I
"""Root-installed SSH ForceCommand; runs as the unprivileged MCPZ user."""
import os


def command_argv(command):
    if command == "/bin/true":
        return ["/bin/true"]
    if command == "/usr/bin/uptime":
        return ["/usr/bin/uptime"]
    if command == "mcpz-state-v1":
        return ["/usr/bin/sudo", "-n", "/usr/local/libexec/mcpz/privileged", "state"]
    if command == "mcpz-key-state-v1":
        return ["/usr/bin/sudo", "-n", "/usr/local/libexec/mcpz/privileged", "key-state"]
    if command == "mcpz-log-v1":
        return ["/usr/bin/sudo", "-n", "/usr/local/libexec/mcpz/privileged", "read-logs"]
    if command == "mcpz-inventory-v1":
        return ["/usr/bin/sudo", "-n", "/usr/local/libexec/mcpz/privileged", "system-inventory"]
    if command == "mcpz-file-read-v1":
        return ["/usr/bin/sudo", "-n", "/usr/local/libexec/mcpz/privileged", "read-file"]
    if command == "mcpz-file-stage-v1":
        return ["/usr/bin/sudo", "-n", "/usr/local/libexec/mcpz/privileged", "stage-file"]
    if command == "mcpz-file-write-v1":
        return ["/usr/bin/sudo", "-n", "/usr/local/libexec/mcpz/privileged", "file-write"]
    if command in {"mcpz-key-enroll-v1", "mcpz-key-revoke-v1"}:
        return ["/usr/bin/sudo", "-n", "/usr/local/libexec/mcpz/privileged", "key-enroll" if command == "mcpz-key-enroll-v1" else "key-revoke"]
    if command in {"mcpz-op-query-v1", "mcpz-op-plan-v1", "mcpz-op-apply-v1"}:
        return ["/usr/bin/sudo", "-n", "/usr/local/libexec/mcpz/privileged", command[5:-3]]
    if command == "mcpz-restart-v1":
        return ["/usr/bin/sudo", "-n", "/usr/local/libexec/mcpz/privileged", "restart"]
    raise ValueError("Operation denied")


if __name__ == "__main__":
    try:
        argv = command_argv(os.environ.get("SSH_ORIGINAL_COMMAND", ""))
        os.execve(argv[0], argv, {"PATH": "/usr/bin:/bin", "LANG": "C"})
    except (ValueError, OSError):
        raise SystemExit(64)
