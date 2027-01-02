import sqlite3
import time

import pytest

from ssh_mcp_bridge.storage.redaction import redact
from ssh_mcp_bridge.storage.state import StateStore, actor_reference


def test_audit_persistence_backup_and_restore(tmp_path):
    state = StateStore(tmp_path / "private" / "state.db")
    state.audit("user-one", "one", "policy", "denied", "request-one")
    state.audit("user-one", "one", "policy", "allowed", "request-two")
    reopened = StateStore(state.path)
    events = reopened.export_audit()
    assert {e["outcome"] for e in events} == {"denied", "allowed"}
    assert all(e["actor"] == actor_reference("user-one") and e["host"] == "one" for e in events)
    backup = tmp_path / "backups" / "backup.db"
    reopened.backup(backup)
    assert backup.stat().st_mode & 0o777 == 0o600
    assert StateStore(backup).export_audit() == events
    with pytest.raises(FileExistsError):
        reopened.backup(backup)


def test_integrity_and_atomic_rollback(tmp_path):
    db = StateStore(tmp_path / "private" / "state.db")
    with pytest.raises(sqlite3.IntegrityError):
        with db.transaction() as conn:
            conn.execute("INSERT INTO plans VALUES (?,?,?,?,?,?,?,?,?)",
                         ("p", "a", "one", "read", "{}", "a"*64, "read", 20, 10))
            conn.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,?)",
                         ("a", "missing", "operator", "a"*64, "approved", 11, None))
    with db.transaction() as conn:
        assert conn.execute("SELECT COUNT(*) FROM plans").fetchone()[0] == 0
        conn.execute("INSERT INTO plans VALUES (?,?,?,?,?,?,?,?,?)",
                     ("p", "a", "one", "read", "{}", "a"*64, "read", 20, 10))
    with pytest.raises(sqlite3.IntegrityError):
        with db.transaction() as conn:
            conn.execute("UPDATE plans SET host='two' WHERE id='p'")


def test_retention_and_insecure_path_rejection(tmp_path):
    db = StateStore(tmp_path / "private" / "state.db")
    db.audit("actor", None, "policy", "denied", "id")
    with db.transaction() as conn:
        conn.execute("UPDATE audit_events SET created_at=?", (int(time.time()) - 90*86400,))
    assert db.prune_audit(retention_days=30) == 1
    db.path.chmod(0o644)
    with pytest.raises(ValueError):
        StateStore(db.path)
    with pytest.raises(ValueError):
        db.export_audit()


def test_redaction():
    values = ["Bearer synthetic-bearer", "PASSWORD=fixture-value",
              "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture\n-----END OPENSSH PRIVATE KEY-----",  # pragma: allowlist secret (synthetic redaction fixture)
              "https://fixture:synthetic@example.invalid"]  # pragma: allowlist secret (synthetic redaction fixture)
    for value in values:
        assert "fixture-value" not in redact(value)
        assert "synthetic" not in redact(value)
        assert "PRIVATE KEY" not in redact(value)
        assert "[REDACTED]" in redact(value)


def test_migration_from_v1_retains_audit(tmp_path):
    from ssh_mcp_bridge.storage.state import SCHEMA
    directory = tmp_path / "state"
    directory.mkdir(mode=0o700)
    path = directory / "state.db"
    path.touch(mode=0o600)
    with sqlite3.connect(path) as conn:
        for statement in SCHEMA:
            conn.execute(statement)
        conn.execute("PRAGMA user_version=1")
        conn.execute("INSERT INTO audit_events VALUES (?,?,?,?,?,?,?,?,?)",
                     ("historical", "actor", "one", "policy", "allowed", "request", None, None, 1))
    migrated = StateStore(path)
    assert migrated.export_audit()[0]["id"] == "historical"
    with migrated.transaction() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 4
        assert {"args_json", "cancel_requested"} <= {r[1] for r in conn.execute("PRAGMA table_info(jobs)")}


def test_structured_redaction_and_secret_references():
    from ssh_mcp_bridge.storage.redaction import redact_data, redact
    value = {"password": "synthetic-value", "nested": {"access_token": "fixture-value"},  # pragma: allowlist secret (synthetic fixture)
             "public_key": "public-metadata", "DB_PASSWORD": "${DB_PASSWORD}"}
    result = redact_data(value)
    assert result["password"] == "[REDACTED]" and result["nested"]["access_token"] == "[REDACTED]"
    assert result["public_key"] == "public-metadata" and result["DB_PASSWORD"] == "${DB_PASSWORD}"
    assert "synthetic-value" not in redact('{"password":"synthetic-value"}')  # pragma: allowlist secret (synthetic fixture)


def test_database_and_backup_quota(tmp_path, monkeypatch):
    import sqlite3
    from ssh_mcp_bridge.storage import state as storage
    state = storage.StateStore(tmp_path / "private" / "state.db")
    monkeypatch.setattr(storage, "MAX_DATABASE_BYTES", 256 * 1024)
    with state.transaction() as conn:
        assert conn.execute("PRAGMA max_page_count").fetchone()[0] * conn.execute("PRAGMA page_size").fetchone()[0] == 256 * 1024
        conn.execute("CREATE TABLE fixture (data BLOB)")
    with pytest.raises(sqlite3.DatabaseError):
        with state.transaction() as conn:
            conn.execute("INSERT INTO fixture VALUES (zeroblob(1024*1024))")
    with state.transaction() as conn:
        assert conn.execute("SELECT count(*) FROM fixture").fetchone()[0] == 0
    monkeypatch.setattr(storage, "MAX_BACKUP_BYTES", 1)
    path = tmp_path / "backups" / "backup.db"
    with pytest.raises(ValueError, match="quota"):
        state.backup(path)
    assert not path.exists()
