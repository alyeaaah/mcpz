# MCPZ foundation

Status: development baseline; not approved for live infrastructure.

## Product identity

- MCPZ — MCP for VPS via SSH
- Your Servers. One MCP.
- Repository: https://github.com/alyeaaah/mcpz
- Upstream: https://github.com/shashikanth-gs/mcp-ssh-bridge
- Baseline: v2.2.0, commit 1a7c3393aac1224d659331359e8d7d5c73510d85
- License: original MIT license retained.
- Distribution and CLI: `mcpz`; internal namespace `ssh_mcp_bridge` and old CLI alias retained for compatible upstream changes.
- No registry publication until naming, ownership and release gates are explicitly verified.

## Design constraints

One centralized Python/FastMCP service, Docker Compose deployment, remote Streamable HTTP, key-based SSH, no Docker socket, no LLM or provider API key in the gateway. Support clients that implement remote MCP and allow write operations. Local stdio remains available for development. Prefer a small single application with SQLite for future approval and audit records. Use synthetic test credentials and isolated targets.

## MVP modules (P0)

1. Remote MCP interoperability and server discovery.
2. SSH registry, strict fingerprint verification, least privilege and credential isolation.
3. Command execution, bounded logs/output, asynchronous command jobs and cancellation.
4. System health, package installation and service tools.
5. Docker and Docker Compose lifecycle: installation, logs, inspection, images, networks, volumes, cleanup, deploy and rollback.
6. Nginx/SSL: config diff, backup, validation, reload, rollback and certificate management.
7. SSH key generation/rotation, deploy keys, known_hosts and authorized key workflows.
8. Git-based deployment and optional authorized GitHub Actions setup.
9. Restricted file operations and secret-redacted log inspection.
10. Authentication, per-server authorization, independent human approval and audit.
11. Basic dashboard for registry, approvals, execution history and status.

P1: historical monitoring, notifications, database/backup management and scheduled automation.

## Delivery sequence

- Foundation and branding (this change).
- Detailed PRD, architecture decisions and backlog.
- Isolated development smoke tests, dependency audit, reproducible builds, transport compatibility.
- SSH trust and authorization; independent approval service and audit before write tools.
- Typed package, system, Docker and Nginx/SSL tools.
- Keys, Git/deployment and dashboard.
- Test failure cases, recoverability and resource usage before production deployment.

## Safety gates

Do not deploy to production until unknown host keys fail closed, approval replay and tampering are rejected, command and file scope are enforced, logs redact secrets, long jobs have clear timeout semantics, and rollback has been tested. Do not mount a general-purpose SSH directory; the development Compose definition expects a dedicated `runtime/ssh` directory and binds the published port to loopback. This does not by itself fix the inherited SSH trust or command-execution risks.

The inherited guides may still contain old names, upstream container images and examples; these are retained as historical technical references, not supported MCPZ deployment steps. The inherited health checks and security controls require review. A dedicated next-phase hardening task will replace them.

No live target addresses, real credentials, tokens or private keys belong in this public repository.
