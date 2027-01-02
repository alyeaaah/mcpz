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

## Security-first implementation and integration

Use `main` → `staging` → individual issue branch → PR to `staging`. Implement #2 first; #3, #4 and #5 next; #6 depends on #3/#4; #7 on #5/#6; #9 on #5/#6/#7; #12 on #4/#6/#9; #13 on #4/#5/#9/#12. Add applicable #26 security regressions before unrelated features; final #26 acceptance still requires #17/#19/#21/#24/#25.

Validate each issue locally and review its PR. Run full CI and security scans once per batch on staging, then open a single staging-to-main PR only for an exact successfully validated staging commit containing current main. A change to either branch requires renewed validation. No automatic publish or production deployment. Issues remain open until verified in main and acceptance criteria are satisfied. See [AGENTS.md](../AGENTS.md).

## MVP stabilization

Integrate the release candidate through an explicitly reviewed PR from `feat/mvp-completion` to `staging`. Run full regression and the OS/library image scan before merge; revalidate the exact merged staging commit. Keep real infrastructure access disabled. PR #44 integrated the validated
candidate; the exact staging batch and release gate are recorded in
[release evidence](RELEASE_EVIDENCE.md). #25 uses the owner-approved Codex-first MVP scope: exact candidate local Codex
UAT and protocol regressions are verified; deferred client/real OAuth acceptance
is tracked in #50–#52. #26 exact release validation and #27 owner-approved rollout
remain independent gates.
The disposable CI rehearsal and scan pass do not authorize a real deployment.
Use the [client UAT checklist](CLIENT_COMPATIBILITY.md#owner-led-uat-sign-off-refs-25-5052)
and [rollout acceptance record](DEPLOYMENT.md#owner-rollout-acceptance-record-refs-27).

## Definition of done for each issue
Implementation and error handling, typed schema and docs, automated positive and negative tests, isolated fixture evidence as relevant, no committed secret, code review, dependency gates completed. Tests must verify denied operations do not reach SSH or privileged helper. PR links issue and records test output, known caveats and rollback where applicable. Do not count a stub or mock-only feature as release acceptance.

## Tracking
Use [GitHub Issues](https://github.com/alyeaaah/mcpz/issues) for individual implementation tasks; each includes priority, requirements, dependency references and Definition of Done. Phase gates are release gates, not promises of calendar deadlines.
