# Independent approval gate

Every write is default-denied. Model-side `plan_operation` / REST POST
`/api/v1/plans` creates an immutable preview only. It cannot approve,
enqueue a mutation or accept fields such as confirmed/approved.
The canonical JSON (schema version, actor reference, target alias,
operation, typed args, risk, creation/expiry, inventory binding and
target-state digest) is SHA-256 hashed. Plans expire after five minutes,
cannot be updated, and must be recreated when a binding changes.
The target adapter must independently provide and recheck a non-secret
precondition digest; a missing baseline fails closed.

Operator-only approval requires a separate verified OIDC audience and
scope `mcpz:approve`, distinct from the MCP audience, and an explicit
per-host approver grant. The operator cannot be the requester. Example
private configuration (synthetic subjects/aliases):

```yaml
security:
  writes_enabled: false
  approval_audience: operator-api
  approval_origin: https://operator.example.invalid
grants:
  - subject: oidc:requester
    host: example-target
    role: operator
    operations: [service.restart]
  - subject: oidc:human-approver
    host: example-target
    role: approver
    operations: [service.restart]
```

Use an independently authenticated human operator client (separate
OIDC application/audience, no model possession of its token). Its
GET `/operator/plans/{plan_id}` displays the exact plan, digest and
short-lived CSRF token with cache disabled. POST
`/operator/plans/{plan_id}/decision` requires the same operator bearer
token, exact trusted Origin, X-CSRF-Token header and JSON body
`{"digest":"<reviewed digest>","decision":"approve"}` (or reject).
The approval-only token is not accepted by the MCP audience; a
multi-audience token cannot approve. These endpoints are not MCP tools
or in the model-facing OpenAPI. People normally use the
[operator dashboard](DASHBOARD.md) instead of these routes; never pass an
operator token to an AI client.

Inside one SQLite transaction: check plan hash, subject, host, current
grants, expiry, capacity and write gate; insert one consumed approval,
enqueue one job and record the linked audit event. Rejection prevents
later approval. The worker rechecks the consumed approval, plan digest,
grants, host binding, expiry, kill switch, and target state before
dispatch. A single durable job can be dispatched once, never auto-replayed.
Unknown outcomes must be reconciled manually. Test concurrent decisions,
tampering, stale baseline, revocation, wrong actor/host, and both
transport and worker boundaries with the locked tests.

Emergency stop: keep `writes_enabled: false` by default. At runtime,
creating a file named STOP_WRITES in the private state directory
immediately denies new write authorizations; stop the service as well
if active remote work must be reconciled. Removing the sentinel alone
does not approve work. Never deploy with writes enabled until #12's
independent target-side helpers and final security batch are accepted.

The state machine is tested with a synthetic adapter. The #12 scoped target helper is opt-in only; see [least privilege](LEAST_PRIVILEGE.md). No real production target or mutation is used in tests. Rollback by disabling writes, stopping the service,
and restoring a verified private state backup; never re-enable raw
command or bypass approval.
