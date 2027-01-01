# Default-deny operation policy

MCPZ no longer exposes inherited arbitrary SSH commands, interactive
shared shells, raw SFTP, arbitrary local paths, or session controls.
Legacy REST URLs are intentionally denied and excluded from OpenAPI;
MCP registers `list_hosts` and authorized typed `host_health`, `system_inventory`, `read_logs`, `job_status`, and `cancel_job`.

The inventory's optional `grants` list is operator-managed and empty
by default. Enroll hosts as described in [SSH inventory](SSH_INVENTORY.md)
before granting access. Example (synthetic identity and alias):

```yaml
grants:
  - subject: "oidc:example-subject"
    host: example-target
    role: viewer
    operations: [host.health]
```

Use the exact signed subject from the configured OIDC issuer prefixed
with `oidc:`. Roles are explicit; no wildcard, inferred role, or grant
from model text. Each subject/host pair has a single grant. Local STDIO
uses reserved `local-stdio` (local OS trust boundary). The loopback-only
development API key uses `dev:configured-api-key` and must not share
remote grants. No grant means no hosts or execution tools; discovery
itself returns an empty list. Stop and restart the service for inventory
or grant changes. Rollback may revoke a grant, but must not restore raw
execution.

| Operation | Risk | Arguments | State |
| --- | --- | --- | --- |
| host.health | read | check: ssh or uptime | Enabled for viewer/operator grant |
| system.inventory | read | host alias | Enabled for viewer/operator grant; reports OS, CPU/load/uptime, memory, root filesystem, process names and systemd service state |
| logs.read | read | source, lines (1–200), since (last 7 days), cursor | Enabled for viewer/operator grant; fixed service units and exact Nginx log files only |
| service.restart | high | service: mcpz | Opt-in only with independent approval and constrained target helper |
| key.enroll | high | key_id: UUID | Approved public key enrollment and fresh pinned SSH verification |
| key.revoke | high | key_id, replacement_id: UUID | Approved revocation only after verified replacement and gateway switch |

`list_hosts` returns aliases only for hosts authorized to the current subject.
Inventory is gathered through a root-owned helper using fixed argv; it has no
caller-controlled command, path, unit, or flags. Process command-line arguments
and environment are never collected. Each section is capped, missing host
utilities are reported in the `errors` field, and output exceeding the SSH
limit fails closed. Inventory is read-only and does not persist the host payload
in SQLite. Health checks run one of two fixed non-interactive commands and
return only job metadata and exit status. Log retrieval sends a bounded typed
request to a fixed target helper; callers cannot provide a path, unit,
shell fragment, or command flag. It reads only the MCPZ or Docker journal,
or the exact Nginx access/error log file. Sensitive files such as auth,
shadow, private key, and environment files are never selectable. Log
messages are redacted before the response, marked untrusted, capped, and
never persisted in SQLite. Journal pages are newest-first; use the returned
`next_before_us` as `before_us` to continue to older journal entries. For
Nginx files, pass `next_cursor` back as `cursor` to continue toward older
lines. Both forms are bound to the selected source and reject traversal.
Remote roles cannot escalate to privileged operations. A separate
operator approval mechanism and independently constrained SSH account
are required for write operations, and the job worker reauthorizes policy before running any queued operation. Dashboard does not yet exist; do not enable it through alternate raw APIs.

Run the locked tests in `tests/test_policy.py`, `tests/test_mcp_tools.py`
and `tests/test_http_security.py` for the grant matrix and transport /
direct execution boundary checks. These tests use synthetic identities
and no live servers.
