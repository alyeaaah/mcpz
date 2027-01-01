"""Owner-only Ed25519 material; model-visible records contain public metadata."""
import base64
import hashlib
import hmac
import stat
import os
import re
import time
import uuid
from pathlib import Path
from dataclasses import replace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ssh_mcp_bridge.core.ssh_session import SshSession, fingerprint, load_private_key
from ssh_mcp_bridge.models.policy import PolicyDenied
from ssh_mcp_bridge.storage.state import StateStore, _private_directory


class KeyStore:
    def __init__(self, state: StateStore):
        self.state = state
        self.directory = state.path.parent / "keys"
        _private_directory(self.directory)

    def path(self, key_id: str) -> Path:
        try:
            value = str(uuid.UUID(key_id))
        except (ValueError, TypeError, AttributeError):
            raise PolicyDenied("Invalid key reference") from None
        if value != key_id:
            raise PolicyDenied("Invalid key reference")
        return self.directory / value

    def generate(self, purpose: str, scope: str) -> dict:
        pattern = r"[a-z][a-z0-9_-]{0,63}" if purpose == "ssh" else r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}"
        if purpose not in {"ssh", "repository", "ci"} or not re.fullmatch(pattern, scope):
            raise ValueError("Invalid key purpose or scope")
        return self._persist(Ed25519PrivateKey.generate(), purpose, scope)

    def _persist(self, key: Ed25519PrivateKey, purpose: str, scope: str) -> dict:
        key_id = str(uuid.uuid4())
        public = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                               serialization.PublicFormat.OpenSSH).decode("ascii")
        pin = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(public.split()[1])).digest()).decode().rstrip("=")
        path = self.path(key_id)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(key.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
                handle.flush()
                os.fsync(handle.fileno())
            with self.state.transaction() as conn:
                conn.execute("""INSERT INTO key_metadata(id,purpose,scope,fingerprint,public_key,state,created_at)
                    VALUES (?,?,?,?,?,'pending',?)""", (key_id, purpose, scope, pin, public, int(time.time())))
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return self.info(key_id)

    def adopt_ssh(self, source: Path, scope: str) -> dict:
        """Explicit operator migration of an existing owner-only Ed25519 key."""
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", scope):
            raise ValueError("Invalid host scope")
        fd = os.open(source.expanduser(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
                raise ValueError("Unsafe source key")
            key = serialization.load_ssh_private_key(handle.read(8192), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Only Ed25519 key adoption supported")
        return self._persist(key, "ssh", scope)

    def info(self, key_id: str) -> dict:
        self.path(key_id)
        with self.state.transaction() as conn:
            row = conn.execute("SELECT * FROM key_metadata WHERE id=?", (key_id,)).fetchone()
            if row is None:
                raise PolicyDenied("Key unavailable")
            return dict(row)

    def list_public(self) -> list[dict]:
        with self.state.transaction() as conn:
            return [dict(row) for row in conn.execute("SELECT * FROM key_metadata ORDER BY created_at,id LIMIT 1000")]

    def ssh_key(self, key_id: str, alias: str, expected_state: str) -> dict:
        record = self.info(key_id)
        if (record["purpose"] != "ssh" or record["scope"] != alias or record["state"] != expected_state
                or fingerprint(load_private_key(str(self.path(key_id)))) != record["fingerprint"]):
            raise PolicyDenied("Key purpose, scope, state or material mismatch")
        return record

    def verify_target(self, host, key_id: str):
        record = self.info(key_id)
        if record["state"] not in {"pending", "active"}:
            raise PolicyDenied("Key unavailable")
        self.ssh_key(key_id, host.name, record["state"])
        candidate = replace(host, private_key_path=str(self.path(key_id)))
        session = SshSession(candidate)
        try:
            if session.execute_command("/bin/true").exit_status != 0:
                raise PolicyDenied("New credential verification failed")
        finally:
            session.close()
        self.mark_verified(key_id)

    def mark_verified(self, key_id: str):
        with self.state.transaction() as conn:
            if not conn.execute("UPDATE key_metadata SET state='active',verified_at=? WHERE id=? AND state IN ('pending','active')",
                                (int(time.time()), key_id)).rowcount:
                raise PolicyDenied("Key unavailable")

    def mark_revoked(self, key_id: str):
        with self.state.transaction() as conn:
            if not conn.execute("UPDATE key_metadata SET state='revoked',rotated_at=? WHERE id=? AND state='active'",
                                (int(time.time()), key_id)).rowcount:
                raise PolicyDenied("Key unavailable")


def verify_host_pin(public_key_file: Path, independently_verified_pin: str) -> str:
    """Offline verification only; never discover a network key or auto-update trust."""
    from ssh_mcp_bridge.models.config import valid_fingerprint
    if not valid_fingerprint(independently_verified_pin):
        raise ValueError("Independently verified fingerprint required")
    with public_key_file.open("rb") as handle:
        key = serialization.load_ssh_public_key(handle.read(8192))
    public = key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    calculated = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(public.split()[1])).digest()).decode().rstrip("=")
    if not hmac.compare_digest(calculated, independently_verified_pin):
        raise ValueError("Host key fingerprint mismatch")
    return calculated


def main():
    """Operator-local CLI; never registered as a remote MCP tool."""
    import argparse
    import json
    parser = argparse.ArgumentParser(description="MCPZ private runtime key store")
    parser.add_argument("--state", required=True, type=Path)
    sub = parser.add_subparsers(dest="command", required=True)
    generate = sub.add_parser("generate")
    generate.add_argument("purpose", choices=["ssh", "repository", "ci"])
    generate.add_argument("scope")
    sub.add_parser("list")
    adopt = sub.add_parser("adopt-ssh")
    adopt.add_argument("scope")
    adopt.add_argument("source", type=Path)
    pin = sub.add_parser("verify-host-pin")
    pin.add_argument("public_key_file", type=Path)
    pin.add_argument("expected_pin")
    verify = sub.add_parser("verify-enrolled")
    verify.add_argument("key_id")
    verify.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    if args.command == "verify-host-pin":
        print(verify_host_pin(args.public_key_file, args.expected_pin))
        return
    store = KeyStore(StateStore(args.state))
    if args.command == "generate":
        result = store.generate(args.purpose, args.scope)
    elif args.command == "list":
        result = store.list_public()
    elif args.command == "adopt-ssh":
        result = store.adopt_ssh(args.source, args.scope)
    else:
        from ssh_mcp_bridge.models.config import load_config
        record = store.info(args.key_id)
        host = load_config(args.config).get_host(record["scope"])
        if host is None or Path(host.private_key_path) != store.path(args.key_id):
            raise SystemExit("Key not selected in configured inventory")
        store.verify_target(host, args.key_id)
        result = store.info(args.key_id)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
