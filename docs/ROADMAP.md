# MCPZ — MVP roadmap
Status: development plan | See [PRD](PRD.md) and [target architecture](MCPZ_ARCHITECTURE.md).
 
| Phase | Deliverable | Gate |
|---|---|---|
| 0 | Fork and rebrand; planning | Foundation PR merged; runtime checks still pending |
| 1 | Build/CI, strict SSH, identity, authorization, policy, bounded jobs and audit | Isolated read-only MCP works; no exposed uncontrolled write paths |
| 2 | Human approval, system/logs, files, package/service operations | All write paths default-deny; replay, tampering and rollback tested |
| 3 | Docker installation/lifecycle, Compose, Nginx/TLS | Approved isolated deployment and configuration recovery |
| 4 | Key lifecycle, Git deployment, dashboard | Full operator workflow; no credential exposure |
| 5 | Interop, security/regression, deployment and release | All P0 accepted, resource benchmark and operator sign-off; staged test then real VPS |
| P1 | Alerts/history, scheduling, backup tools | Separate post-MVP backlog |

## Sequencing
Complete CI/isolated fixtures first, then identity + inventory + SSH trust. Enforce common policy across all entry points, implement audit and jobs, then independent approvals. Domain write tasks may be developed against mocks but cannot be enabled until the security gate. Dashboard and typed adapters can progress after the shared interfaces stabilize. Client compatibility smoke tests can start read-only; release matrix must exercise approval workflow. Do not enable upstream GitHub workflows or publish images without reviewed build configuration. No real credentials or VPS details in issues.

## Definition of done for each issue
Implementation and error handling, typed schema and docs, automated positive and negative tests, isolated fixture evidence as relevant, no committed secret, code review, dependency gates completed. Tests must verify denied operations do not reach SSH or privileged helper. PR links issue and records test output, known caveats and rollback where applicable. Do not count a stub or mock-only feature as release acceptance.

## Tracking
Use [GitHub Issues](https://github.com/alyeaaah/mcpz/issues) for individual implementation tasks; each includes priority, requirements, dependency references and Definition of Done. Phase gates are release gates, not promises of calendar deadlines.
