# MCPZ — Product Requirements Document
**Your Servers. One MCP.** | v0.1 planning baseline | 2027-01-01 | Status: planned, not production-ready

## 1. Problem and outcome
Operators of multiple VPSs repeatedly switch SSH sessions, inspect logs, install packages, configure reverse proxies and deploy workloads. MCPZ provides a single self-hosted MCP endpoint through which an authorized AI client can request these actions without holding target credentials. The human remains responsible for consequential changes. Fork and modify the MIT-licensed SSH MCP Bridge v2.2.0; retain upstream attribution and use the existing Python/FastMCP/Paramiko/FastAPI stack. See [foundation](MCPZ_FOUNDATION.md) and [architecture](MCPZ_ARCHITECTURE.md).

## 2. Users and scenarios
- Owner/operator: configure three Ubuntu VPS aliases, access rights and keys; approve or decline changes in an independent browser session.
- AI-assisted operator: discover authorized VPSs, inspect health and logs, propose a package install, Docker deployment or Nginx change, then observe the job and health after approval.
- Maintainer: review audit records, rotate keys, recover from failed changes and operate via manual SSH when the gateway is offline.

## 3. MVP requirements (P0)
| ID | Feature | Required behavior / acceptance |
|---|---|---|
| F01 | MCP interoperability | Remote Streamable HTTP over HTTPS with OAuth/OIDC discovery, authenticated tool discovery and typed tool schemas. Local stdio for isolated development. Validate local Codex CLI and MCP Inspector for the Codex-first MVP (owner-approved 2027-01-02); retain eligible ChatGPT workspace, Claude custom connector/CLI and Gemini CLI or supported successor as follow-up UAT; document limitations. |
| F02 | Inventory and SSH | Admin enrolls three aliases including gateway host; stores dedicated per-host key references and out-of-band verified host fingerprints. Strict known_hosts, no automatic trust, SSH account isolation, no credentials/addresses in AI responses. Per-principal host and operation grants. |
| F03 | Execution | Typed read-only operations execute immediately when authorized; restricted noninteractive commands via reviewed server templates. Unclassified shell commands denied by default; approved opt-in narrowly scoped commands only, never arbitrary root shell. Writes return pending approval/job IDs; output bounded, concurrent streams, timeout, cancel and honest uncertain state. |
| F04 | Human approval | Preview immutable host, exact operation/arguments/diff, risk, requester and expiry. Independent authenticated human approval; atomic single-use consumption, reauthorize and verify preconditions at execution, reject tampering/replay. Global and per-host write kill switches. |
| F05 | System and logs | CPU, RAM, disk, load, uptime, process and service status; bounded journal/service/application logs with time/filter limits and redaction. Package inventory; approved install/update/remove and service lifecycle. Ubuntu apt; no distribution upgrades or unbounded upgrades. |
| F06 | File management | Bounded list/stat/read and scoped SFTP transfers; approved writes with preview, backup, atomic replacement, checksum/rollback and protection against traversal/symlinks. No key, secret or arbitrary gateway filesystem reads. |
| F07 | Docker management | Install Engine/Compose plugin; list/inspect/stats/logs, create/start/stop/restart/remove containers, image pull/build/tag/remove, network and volume management, Compose validate/up/down/build/logs. Destructive operations require explicit reviewed plans; no unrestricted socket, privileged containers, host mounts or automatic prune. |
| F08 | Nginx and TLS | Install Nginx; list/create/update/enable/disable scoped virtual hosts, reverse proxy and WebSocket templates, preview/backup and nginx -t before reload; restore on failure. Bounded access/error logs, approved reload/restart, certificate issue/renew and expiry via Certbot with DNS prerequisites; no changes to unrelated sites. |
| F09 | SSH/deploy keys | Generate purpose-specific Ed25519 keys, display only public key/fingerprint, test, register authorized keys, rotate and revoke safely. Distinguish gateway SSH, per-repo deploy and CI keys; secrets never sent to AI or committed. |
| F10 | Git deployment | Approved clone/pull/fetch pinned revision from configured repositories, read status, validate Compose, deploy and health-check with previous known-good rollback; repo-scoped GitHub deploy-key/Actions setup via separately authorized workflow, no broad tokens. Secrets remain on target. |
| F11 | Dashboard | Lightweight server-rendered authenticated UI for inventory, connection status, key metadata, pending approvals, exact previews, approve/reject and execution history/audit; CSRF and role checks. No public signup or heavy frontend stack. |
| F12 | Audit and recovery | Every allowed/denied operation tied to identity, host, request/job/approval, timestamps, sanitized outcome. Bounded retention, protected persistence and export. Restore tests, kill switch, operational runbook and manual SSH fallback. |

## 4. Security and privacy constraints (release blockers)
- Default-deny across MCP, REST, dashboard, job workers and SFTP; no bypass via inherited raw-command/shared-shell routes. Read-only is an explicit operation allowlist, not a keyword filter.
- TLS at trusted ingress; validate token issuer, audience, expiry and subject; host/origin allowlist; rate limits; private admin access and secure sessions. No anonymous remote tools.
- No root login, blanket sudo, Docker socket mount, docker-group access for generic SSH users, privileged workloads, arbitrary host mounts or agent forwarding. Use narrowly scoped root-owned validated wrappers where needed; Docker control is root-equivalent and requires restricted policies.
- Treat logs, repo contents and command output as untrusted data, not instructions. Redact sensitive values before responses or persistence. Do not accept AI-supplied approval flags or pass secrets as tool arguments.
- Target endpoints are admin-configured, no arbitrary destination or proxy; protect configuration, keys, staging and SQLite. Never commit actual IPs, credentials or production configs.
- No direct installation on real infrastructure until testing and explicit operator approval. Separate manual bootstrap from managed operations.

## 5. Nonfunctional requirements
- One Docker Compose service plus existing or separately managed TLS ingress and OIDC service; SQLite persistent state, no dedicated Redis/DB/LLM/OpenAI API key.
- 4 GiB gateway host, two additional 2 GiB target hosts, three managed in total. Initial gateway idle RSS target <=256 MiB, memory cap 512 MiB; benchmark on representative host and revise only by reviewed ADR. Existing services take precedence.
- Default bounded output 64 KiB per stream, max two concurrent jobs/host, explicit configurable timeouts and disk quotas; no silent truncation; safe recovery on restart. Targets are design defaults to verify, not measured performance.
- Idempotent changes where possible; locks per conflicting resource; rollback/preconditions and documented manual recovery where rollback cannot be guaranteed. No automatic replay of uncertain writes.
- Versioned schemas/configuration, migrations, unit/integration/security tests, reproducible builds and dependency/secret scans. MIT notice retained.

## 6. Out of scope / P1
Historical metrics and alerts, scheduled or autonomous maintenance, database backup/restore, Kubernetes, multi-tenant SaaS/billing, infrastructure provisioning, browser/VNC remote desktop, arbitrary interactive root shell, automatic approval, full fleet business intelligence. No client compatibility guarantee where remote MCP or write tools aren't supported.

## 7. MVP release criteria
1. All P0 tasks accepted with automated tests and reviewed threat model; no unresolved critical/high security defects.
2. Three synthetic or non-production aliases discoverable; Codex-first required compatibility outcomes documented (unverified clients explicitly marked), with follow-up client acceptance tracked in #50–#52.
3. Repeatable approval-gated package, Docker Compose, Nginx TLS and Git deployment flows on isolated Ubuntu targets; deny unauthorized host, forged/replayed approvals, wrong key, path traversal, privilege escape and secret leakage.
4. Demonstrate failure recovery, restart persistence, bounded logs, cancellation/unknown state, kill switch, backup/restore and rollback.
5. Measure resource budget and conduct staged rollout only after owner review; no live service changes in development. See [roadmap](ROADMAP.md).
