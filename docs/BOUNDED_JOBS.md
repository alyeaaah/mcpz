# Bounded jobs and uncertain outcomes

Health checks are queued rather than executing inside an HTTP request.
Use MCP `host_health(host, check, idempotency_key)` or REST POST
`/api/v1/host-health` to obtain an opaque job ID. An optional UUID
idempotency key binds verified actor, host, operation and canonical
typed arguments; reuse it when retrying the same request. A conflicting
request is rejected. If omitted, the server generates a new key, so
clients must retain a supplied key for safe retries. Poll with
`job_status(job_id)` or GET `/api/v1/jobs/{job_id}`. Cancel with
`cancel_job(job_id)` or POST `/api/v1/jobs/{job_id}/cancel`.
Only the original actor with a current grant can access a job.

One job per host, three globally; new jobs beyond capacity fail closed.
The single-worker-instance lock prevents another gateway from recovering
a live worker's jobs in the same state volume. The worker rechecks grants
at execution and only fixed typed operations can run. SSH connect,
banner and auth timeouts are five seconds each; command runtime is capped
at 20 seconds (including channel opening); both streams are drained
fairly, up to 32 KiB retained per stream and 4 MiB total wire data before
the channel is closed. No raw output leaves the service or persists.
Log files rotate at 1 MiB with three backups; Compose JSON logs cap at
10 MiB with three files. Audit retention is operator-controlled; see
[security state](SECURITY_STATE.md).

The state machine is queued, running, succeeded, failed, cancelled,
outcome_unknown. Cancelled before dispatch means no exec was sent.
Cancellation or timeout after dispatch closes the SSH channel but
cannot prove remote process termination; report outcome_unknown, not
success, failure or a confirmed cancellation. Missing exit status and
connection loss are likewise uncertain. Startup marks old running jobs
outcome_unknown and queued jobs cancelled; no automatic replay, even
for reads. Manually reconcile remote effects before a new request.
Mutation operations remain disabled pending #9/#12.

Run the job, command, SSH inventory and HTTP regression tests; large
stdout/stderr tests include an in-process SSH server with synthetic keys
and an isolated Ubuntu SSH fixture for batch CI. Restore schema v2 from
a verified private backup; never downgrade in-place or reuse an active
state volume. Do not run a production target.
