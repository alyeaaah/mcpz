# Default-deny operation policy

MCPZ no longer exposes inherited arbitrary SSH commands, interactive
shared shells, raw SFTP, arbitrary local paths, or session controls.
Legacy REST URLs are intentionally denied and excluded from OpenAPI;
MCP registers `list_hosts` and authorized typed `host_health`, `job_status`, `cancel_job`.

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
| service.restart | high | service: mcpz | Opt-in only with independent approval and constrained target helper |
| key.enroll | high | key_id: UUID | Approved public key enrollment and fresh pinned SSH verification |
| key.revoke | high | key_id, replacement_id: UUID | Approved revocation only after verified replacement and gateway switch |

Health checks run one of two fixed non-interactive commands and return
only job metadata and exit status; no arbitrary stdout, shell
fragment, path, or model-controlled flag crosses the execution boundary.
Remote roles cannot escalate to privileged operations. A separate
operator approval mechanism and independently constrained SSH account
are required for write operations, and the job worker reauthorizes policy before running any queued operation. Dashboard does not yet exist; do not enable it through alternate raw APIs.

Run the locked tests in `tests/test_policy.py`, `tests/test_mcp_tools.py`
and `tests/test_http_security.py` for the grant matrix and transport /
direct execution boundary checks. These tests use synthetic identities
and no live servers.
