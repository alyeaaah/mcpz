# MCPZ — Target architecture
Status: proposed implementation design; inherited code does not yet satisfy these guarantees.

```mermaid
flowchart LR
  AI[MCP-compatible AI client] -->|HTTPS / MCP + OAuth| ING[Trusted TLS ingress]
  OWNER[Human operator] -->|Authenticated browser| ING
  ING --> API[FastMCP / FastAPI]
  API --> POLICY[Identity + policy + operation catalog]
  POLICY --> APPROVAL[Approval and preview service]
  APPROVAL --> DB[(SQLite: jobs / audit / approvals)]
  POLICY --> JOB[Bounded job runner]
  APPROVAL --> JOB
  JOB --> SSH[Paramiko / verified SSH + SFTP]
  SSH --> A[Gateway host SSH]
  SSH --> B[Target VPS B SSH]
  SSH --> C[Target VPS C SSH]
  JOB --> DB
```

## Deployment and boundaries
Single gateway container on a 4 GiB Ubuntu VPS. Two other VPSs are managed through SSH; the gateway host itself is managed by SSH to a configured host address, not privileged container mounts. Targets need SSH, dedicated service users, pinned host keys, and root-owned narrowly scoped operation helpers if needed, not a running MCP agent. No Docker socket, host PID, network admin privileges, whole .ssh mount or provider LLM key. TLS ingress publishes only required routes, the application port binds privately. The operator UI requires separate interactive login/CSRF and explicit authorization; privileged bootstrap is manual. External OIDC is a dependency if used, not an OpenAI API.

## Components and code map
- Preserve internal package `src/ssh_mcp_bridge`; adapt existing API modules (`api/mcp_server.py`, `api/http_server.py`) into transport adapters. No SSH calls directly from endpoints.
- Models/config: versioned validated inventory with opaque aliases, key refs, known_hosts and grants. Admin-only provisioning.
- Policy/operation registry: canonical typed operation schema and risk/rules, explicit target and paths. Deny unknown operation, missing grant, unsafe arguments and unavailable state.
- Services: approvals, audit, credential store, inventory, typed domain adapters, job execution and staging. Existing `services/mcp_service.py` must use the same pathway as REST. Existing `core/ssh_session.py` replaces AutoAddPolicy with pinning and bounded streams.
- Persistence: SQLite migrations, foreign keys, transaction locks; WAL if proven safe, backup and restore. No plaintext private keys in DB or tool output. Restricted runtime key files with restrictive permissions; encrypted backups, configurable audit retention.
- UI: server-rendered templates, separate browser session, grants restricted to authorized approvers, no model-accessible approval API credentials.

## Execution contract
1. Client authenticates; request validated against operation and host grant. Reads are typed and bounded, writes produce canonical plan with current preconditions, risk, expiry and hash.
2. Store immutable plan with requester subject, alias, target identity, operation/version, canonical arguments incl. secret references (not values), preconditions, idempotency key, expiry. Return pending ID to client, not approval secret.
3. Operator views exact plan/diff via dashboard and approves or rejects after login. Atomic approval binds approver, plan hash and expiry; requester cannot approve via MCP/REST. Approval is single use. Worker rechecks target, role, kill switch, preconditions and plan at consumption.
4. Use typed remote operation templates and validated argument escaping (never concatenate model-supplied shell fragments). Privilege helper validates operations independently and runs fixed executable/arguments; deny arbitrary Docker build contexts, bind mounts, privileged mode, host namespace, plugin paths, unsafe Compose directives. No generic sudo including read operations that can invoke a shell.
5. Record job states: pending approval, rejected, expired, queued, running, succeeded, failed, cancelled or outcome_unknown. Parallel stdout/stderr drain within caps; timeout/cancel closes channel or controlled execution handle; do not assert remote process stopped without confirmation. Redact before persistence and output, include exit status, truncation, duration and correlation ID.
6. On config mutation: stage, compare baseline, backup, validate, apply atomically, health check and rollback known-safe previous version; record results and manual recovery if rollback fails. Avoid automatic retry for uncertain effects.

## Conceptual data model
- host(alias, address_ref, user, key_ref, fingerprint, environment, enabled)
- grant(subject, host_id, operation_scope, role)
- operation_plan(id, subject, host_id, canonical_payload, hash, precondition, expires_at, risk)
- approval(id, plan_id, approver, state, decided_at, consumed_at)
- job(id, plan_id, actor, state, timestamps, result_summary, exit_code, truncated)
- audit_event(id, actor, host_id, action, job_id, approval_id, sanitized_outcome, timestamp)
- key_metadata(id, purpose, host/repo ref, fingerprint, public_key, status, rotated_at)
- artifact(id, scoped_path_ref, owner, digest, size, expires_at)
No secrets in logs or serializable models. Use atomic approval+job enqueue and bounded retention with audit export.

## Threat model and tests
Threats: hostile AI input or log prompt injection; stolen token; cross-host leakage; wrong SSH fingerprint; path traversal/symlink race; command/Compose injection; approval tamper/replay; privilege escalation; unbounded output/jobs; supply-chain compromise; gateway outage. Mitigations: fail closed identity and policy, independent approval, pinned keys, typed allowlists, hardened wrappers, bounded resources, redaction, dependency scans, isolation and manual recovery. Exercise both transports plus job/worker/dashboard bypass paths in isolated targets. Review container arguments and all privilege boundaries; root-equivalent capabilities require dedicated security review.

## ADRs
- ADR-001: fork SSH MCP Bridge v2.2.0 (commit 1a7c3393aac1224d659331359e8d7d5c73510d85); retain MIT and namespace; static assessment only. Inherited auto-trust, pass-through command execution, sequential streams, dummy health checks and absent host-granular approval/audit are known production blockers.
- ADR-002: centralized single service with SQLite, remote SSH, no LLM dependency, no target agent daemon. Revisit only with measured resource/load evidence.
- ADR-003: approval outside model, default deny and independent target-side least privilege. Transport authentication alone is not authorization. Security controls take precedence over convenience.
