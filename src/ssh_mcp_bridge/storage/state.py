"""Versioned SQLite security state; private, bounded metadata only."""
import fcntl
import hashlib
import os
import shutil
import sqlite3
import stat
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

SCHEMA = (
    """CREATE TABLE plans (
        id TEXT PRIMARY KEY, actor TEXT NOT NULL, host TEXT NOT NULL,
        operation TEXT NOT NULL, canonical_payload TEXT NOT NULL, digest TEXT NOT NULL,
        risk TEXT NOT NULL CHECK(risk IN ('read','write','high')),
        expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL,
        CHECK(expires_at > created_at), CHECK(length(digest)=64))""",
    """CREATE TRIGGER immutable_plan BEFORE UPDATE ON plans
        BEGIN SELECT RAISE(ABORT, 'immutable plan'); END""",
    """CREATE TABLE approvals (
        id TEXT PRIMARY KEY, plan_id TEXT NOT NULL UNIQUE REFERENCES plans(id),
        approver TEXT NOT NULL, digest TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('approved','rejected','consumed')),
        decided_at INTEGER NOT NULL, consumed_at INTEGER,
        CHECK((state='consumed') = (consumed_at IS NOT NULL)))""",
    """CREATE TABLE jobs (
        id TEXT PRIMARY KEY, plan_id TEXT UNIQUE REFERENCES plans(id),
        actor TEXT NOT NULL, host TEXT NOT NULL, operation TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('queued','running','succeeded','failed','cancelled','outcome_unknown')),
        created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
        exit_code INTEGER, truncated INTEGER NOT NULL DEFAULT 0 CHECK(truncated IN (0,1)),
        UNIQUE(actor, idempotency_key))""",
    """CREATE TABLE audit_events (
        id TEXT PRIMARY KEY, actor TEXT NOT NULL, host TEXT, action TEXT NOT NULL,
        outcome TEXT NOT NULL CHECK(outcome IN ('attempt','allowed','denied','failed')),
        correlation_id TEXT NOT NULL, job_id TEXT REFERENCES jobs(id),
        approval_id TEXT REFERENCES approvals(id), created_at INTEGER NOT NULL)""",
    """CREATE INDEX audit_created ON audit_events(created_at)""",
    """CREATE TABLE key_metadata (
        id TEXT PRIMARY KEY, purpose TEXT NOT NULL CHECK(purpose IN ('ssh','repository')),
        scope TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE, public_key TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('pending','active','revoked')),
        created_at INTEGER NOT NULL, rotated_at INTEGER)""",
)

ACTIONS = frozenset({"list_hosts", "host_health", "system_inventory", "read_logs", "plan_operation", "plan_key_rotation", "plan_file_write", "read_target", "plan_target", "execute_command", "get_working_directory", "stat_remote_path",
                     "list_remote_directory", "download_file", "upload_file",
                     "get_file_transfer_config", "close_session", "get_session_stats",
                     "policy", "job", "approval", "key"})


def actor_reference(subject: str) -> str:
    """Correlate verified subjects without persisting arbitrary identity strings."""
    return hashlib.sha256(subject.encode("utf-8")).hexdigest()


def _private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077
            or info.st_uid != os.geteuid() or path.resolve() != path):
        raise ValueError("State directory must be private and owned by MCPZ")


def _private_file(path: Path, *, exclusive: bool = False) -> None:
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    if exclusive:
        flags |= os.O_EXCL
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077
                or info.st_uid != os.geteuid() or info.st_nlink != 1):
            raise ValueError("State file must be private and owned by MCPZ")
    finally:
        os.close(fd)


MAX_DATABASE_BYTES = 64 * 1024 * 1024
MAX_BACKUP_BYTES = 256 * 1024 * 1024
MAX_BACKUP_FILES = 128


class StateStore:
    def __init__(self, path: Path):
        self.path = path.expanduser().absolute()
        _private_directory(self.path.parent)
        _private_file(self.path)
        with self.transaction() as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                for statement in SCHEMA:
                    conn.execute(statement)
                conn.execute("PRAGMA user_version=1")
            elif version not in {1, 2, 3, 4}:
                raise ValueError("Unsupported security state schema")
            if version < 2:
                conn.execute("ALTER TABLE jobs ADD COLUMN args_json TEXT NOT NULL DEFAULT '{}' ")
                conn.execute("ALTER TABLE jobs ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0,1))")
                conn.execute("PRAGMA user_version=2")
            if version < 3:
                conn.execute("ALTER TABLE key_metadata RENAME TO key_metadata_v1")
                conn.execute("""CREATE TABLE key_metadata (
                    id TEXT PRIMARY KEY, purpose TEXT NOT NULL CHECK(purpose IN ('ssh','repository','ci')),
                    scope TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE, public_key TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('pending','active','revoked')),
                    created_at INTEGER NOT NULL, rotated_at INTEGER, verified_at INTEGER)""")
                conn.execute("""INSERT INTO key_metadata(id,purpose,scope,fingerprint,public_key,state,created_at,rotated_at)
                    SELECT id,purpose,scope,fingerprint,public_key,state,created_at,rotated_at FROM key_metadata_v1""")
                conn.execute("DROP TABLE key_metadata_v1")
                conn.execute("""CREATE TRIGGER immutable_key_identity BEFORE UPDATE OF id,purpose,scope,fingerprint,public_key,created_at
                    ON key_metadata BEGIN SELECT RAISE(ABORT, 'immutable key identity'); END""")
                conn.execute("PRAGMA user_version=3")
            if version < 4:
                # Bounded, redacted operation summary; never raw command output.
                conn.execute("ALTER TABLE jobs ADD COLUMN result_json TEXT CHECK(result_json IS NULL OR length(result_json)<=65536)")
                conn.execute("PRAGMA user_version=4")

    def _connect(self) -> sqlite3.Connection:
        _private_file(self.path)
        conn = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA secure_delete=ON")
        page_size = conn.execute("PRAGMA page_size").fetchone()[0]
        # Existing oversized databases cannot grow further; preserve recovery
        # access and allow the operator to prune/compact them offline.
        conn.execute(f"PRAGMA max_page_count={MAX_DATABASE_BYTES // page_size}")
        return conn

    @contextmanager
    def transaction(self):
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def audit(self, subject: str, host: str | None, action: str, outcome: str,
              correlation_id: str, *, job_id: str | None = None,
              approval_id: str | None = None) -> None:
        if action not in ACTIONS:
            raise ValueError("Unregistered audit action")
        # Host must be an inventory alias selected by the caller, never raw input.
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO audit_events VALUES (?,?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), actor_reference(subject), host, action, outcome,
                 correlation_id, job_id, approval_id, int(time.time())),
            )

    def export_audit(self, *, limit: int = 1000, since: int = 0) -> list[dict]:
        if not 1 <= limit <= 10000:
            raise ValueError("Invalid audit export limit")
        with self.transaction() as conn:
            return [dict(row) for row in conn.execute(
                "SELECT * FROM audit_events WHERE created_at>=? ORDER BY created_at,id LIMIT ?",
                (since, limit))]

    def prune_audit(self, *, retention_days: int) -> int:
        if not 1 <= retention_days <= 3650:
            raise ValueError("Invalid audit retention")
        with self.transaction() as conn:
            return conn.execute("DELETE FROM audit_events WHERE created_at<?",
                                (int(time.time()) - retention_days * 86400,)).rowcount

    def prune_history(self, *, retention_days: int) -> dict:
        """Delete old finished work. Uncertain jobs stay until someone reconciles them."""
        if not 7 <= retention_days <= 3650:
            raise ValueError("Retention must be between 7 and 3650 days")
        cutoff = int(time.time()) - retention_days * 86400
        with self.transaction() as conn:
            keep = "SELECT id FROM jobs WHERE state IN ('queued','running','outcome_unknown') OR updated_at>=:cutoff"
            steps = {
                "audit_events": f"created_at<:cutoff AND (job_id IS NULL OR job_id NOT IN ({keep}))",
                "jobs": f"id NOT IN ({keep}) AND id NOT IN (SELECT job_id FROM audit_events WHERE job_id IS NOT NULL)",
                "approvals": """decided_at<:cutoff AND plan_id NOT IN (SELECT plan_id FROM jobs WHERE plan_id IS NOT NULL)
                    AND id NOT IN (SELECT approval_id FROM audit_events WHERE approval_id IS NOT NULL)""",
                "plans": """expires_at<:cutoff AND id NOT IN (SELECT plan_id FROM approvals)
                    AND id NOT IN (SELECT plan_id FROM jobs WHERE plan_id IS NOT NULL)""",
            }
            return {table: conn.execute(f"DELETE FROM {table} WHERE {where}", {"cutoff": cutoff}).rowcount
                    for table, where in steps.items()}

    def check_ready(self) -> None:
        """Prove that state can be read and a write transaction can be opened."""
        with self.transaction() as conn:
            conn.execute("SELECT count(*) FROM key_metadata").fetchone()
            pages = conn.execute("PRAGMA page_count").fetchone()[0]
            free = conn.execute("PRAGMA freelist_count").fetchone()[0]
            page_size = conn.execute("PRAGMA page_size").fetchone()[0]
            if (pages - free) * page_size >= MAX_DATABASE_BYTES * 0.9:
                raise ValueError("State database is approaching its size limit")
        if shutil.disk_usage(self.path.parent).free < 64 * 1024 * 1024:
            raise ValueError("State volume is almost full")

    def backup(self, destination: Path) -> None:
        target = destination.expanduser().absolute()
        _private_directory(target.parent)
        # Serialize cooperating CLI invocations for each private backup directory.
        lock = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self._backup_locked(target)
        finally:
            os.close(lock)

    def _backup_locked(self, target: Path) -> None:
        # Only private regular files count as backups; refuse a directory with
        # unexpected metadata rather than silently following links.
        total, count = 0, 0
        for entry in target.parent.iterdir():
            info = entry.lstat()
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
                count += 1
            elif stat.S_ISLNK(info.st_mode):
                raise ValueError("Unsafe backup directory")
        if count >= MAX_BACKUP_FILES or total + self.path.stat().st_size > MAX_BACKUP_BYTES:
            raise ValueError("Backup quota exceeded; export and prune old backups")
        _private_file(target, exclusive=True)
        source = None
        dest = None
        try:
            source = self._connect()
            dest = sqlite3.connect(target)
            source.backup(dest)
            if total + target.stat().st_size > MAX_BACKUP_BYTES:
                raise ValueError("Backup quota exceeded; export and prune old backups")
            if dest.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("Backup integrity failed")
        except BaseException:
            if dest is not None:
                dest.close()
                dest = None
            target.unlink(missing_ok=True)
            raise
        finally:
            if dest is not None:
                dest.close()
            if source is not None:
                source.close()
