# Security state and recovery (schema v4)

MCPZ creates a SQLite DB with versioned tables for immutable plans,
approvals, jobs, audit events and public key metadata, plus foreign key
constraints and atomic write transactions. Only the application process
may access the DB. Schema v2 migrates v1 to typed job arguments and cancellation metadata. Schema v3 adds immutable public key identity, CI purpose and verification timestamps. Approval consumption and key rotation are transactional; back up before migration.
No arbitrary command text, raw results, credentials, authorization header
or environment snapshots are persisted. Audit fields are fixed metadata:
hashed verified actor reference, enrolled alias, action, correlation,
outcome, timestamp and optional job/approval IDs. A storage error prevents
starting an operation; a failure while recording completion is an
uncertain outcome, not proof an operation did not occur.

## Private runtime

Default state: `~/.local/share/mcpz/state.db`. In Compose, set up the
private directory `runtime/state` with owner UID 1000 (the MCPZ service
user), mode 0700, before startup. The file is mode 0600. No database or
backup is committed. Reject unsafe owner/mode/symlinks; do not use a
network filesystem or expose the state directory as a transfer root.
Avoid overlapping keys and state with transfer paths.

## Backup, export, retention and recovery

Use operator-local Python (same locked environment and service UID,
never an MCP tool) with `StateStore(Path(...))`. Its `backup(destination)`
uses SQLite's consistent online backup API, verifies integrity and
refuses to overwrite a backup. Store backups only in a private directory
on encrypted storage and apply an external backup retention policy. The application also caps a backup directory at 128 files and 256 MiB; export and remove old verified backups before reaching the limit. SQLite growth is capped at 64 MiB per connection; readiness fails at 90% live page use. Prune completed history and preserve uncertain jobs. Existing oversized databases require offline backup/compaction rather than automatic deletion.
`export_audit(limit=1000, since=...)` returns bounded metadata for external
audit export; `prune_audit(retention_days=...)` explicitly removes expired
audit rows. Set policy per operational needs and export before pruning.
`python -m ssh_mcp_bridge.admin` offers `backup`, `verify`, `export-audit` and `prune`;
see [deployment](DEPLOYMENT.md). Pruning keeps uncertain jobs until they are reconciled.

For restore: stop MCPZ, preserve the current DB in private quarantine,
verify backup integrity, copy the backup into a private directory with
correct owner and mode, then start MCPZ with the restored path. Do not
replay in-flight work. The worker marks interrupted active execution
as outcome_unknown and cancels queued work. Reconcile uncertain remote effects manually.
No downgrade of an unknown schema. Rollback by stopping MCPZ and restoring
the verified pre-migration backup.

## Boundaries

Legacy unrestricted output is withheld at the service boundary until typed
operations provide safe projections. Recognizable PEM/token/environment
values and sensitive structured fields are redacted as defense in depth; recognizable credential material is refused in approval arguments and target previews. Regex redaction alone cannot
guarantee arbitrary text is non-sensitive. The remaining security policy
and job issues are mandatory before any deployment. Run
`python -m pytest tests/test_security_state.py tests/test_http_security.py`
with the locked environment. No production DB, secrets or remote hosts
are used in tests.
