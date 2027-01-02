# Release evidence: 3.0.0rc1

Recorded 2027-01-01 on one Apple silicon developer machine with Docker Desktop.
Every server, key, identity and certificate was synthetic and disposable. The original developer-machine results below are historical. Staging commit
`e440a3df50c6b4ef239aa0767b54a7e8ec1d53f6` subsequently passed
[batch 53179696842](https://github.com/alyeaaah/mcpz/actions/runs/53179696842).
[PR #44](https://github.com/alyeaaah/mcpz/pull/44) passed the exact-commit
[release gate](https://github.com/alyeaaah/mcpz/actions/runs/53251159991)
and merged into main as `151870a847d7d6708a84340cc41433087d3bd26d`.
The Git tree matched the validated staging tree. These results do not validate
later changes. A new staging batch is required before another release.

**Verdict: not ready for real servers.** The checks below pass, but the open items
require explicit owner-led acceptance. No deployment or publication has occurred.

## Passed

| Area | Evidence | Reproduce |
| --- | --- | --- |
| Unit and policy tests | 404 passed on Linux, Python 3.12 | `python -m pytest` |
| Lint, types, known-vulnerable Python packages, secrets | Clean | `ci/check.sh` runs them together |
| SSH trust, least privilege, file replacement, key rotation | Wrong and unknown host keys, replay, shell, SFTP and forwarding refused | `bash ci/ssh-fixture/run.sh` |
| Packages, Docker install, Nginx, certificates, Git | Real tools on a disposable Ubuntu container | `bash ci/operations-fixture/run.sh` |
| End to end | Client → plan → dashboard approval → SSH → live site changed | same, suite `e2e` |
| Attacks end to end | Approval replay, wrong role or host, injection, metadata address, raw SSH | same, suite `e2e` |
| Docker and Compose | Lifecycle, failed health rollback, volume-safe removal on a real engine | `PYTHONPATH=src python ci/docker_integration.py` |
| Clients | See [compatibility](CLIENT_COMPATIBILITY.md) | `PYTHONPATH=src python ci/interop_smoke.py` |
| Deployment | Limits, TLS entrance, broken upgrade, rollback, backup, restore, clean stop | `bash ci/rollout/rehearse.sh` |
| Worker recovery | Interrupted jobs become `outcome_unknown`, nothing is replayed | `tests/test_jobs.py` |

Measured with the production Compose file: **about 100 MiB idle** (target 256) and
about the same after 960 HTTP requests, with a 512 MiB limit. Those requests were
unauthenticated or dashboard pages, so they do not measure memory under many SSH jobs.

With 12 clients sending 48 reads to one server at once, 7 were served and 41 refused
by the concurrency limits. Clients must retry; this is deliberate, not a queue.

## Exact staging batch evidence (2027-01-02 Jakarta)

GitHub Actions disposable Ubuntu runner, Python 3.12, with synthetic
identities, credentials and target containers. No real infrastructure accessed.

| Check | Observed result |
| --- | --- |
| Unit/policy tests | 415 passed in 35.76 s; repeat on local exact tree: 415 passed in 34.73 s |
| Ruff, mypy, both dependency audits, secret scan | All passed; 0 secret findings, no known vulnerable Python packages at scan time |
| SSH and CLI | Trusted host accepted; unknown/wrong keys and raw SSH/SFTP/forwarding attempts refused |
| Typed operations | Apt/service, signed synthetic Docker packages, Nginx, ACME fixture, scoped Git clone/advance passed |
| End to end | Real fixture site changed only after dashboard approval; replay, role, host, injection and emergency stop checks passed |
| Concurrent reads | 48 reads / 12 clients in 2.1 s; 6 served, 42 refused by limits; 142 MiB peak including test clients |
| MCP client | FastMCP 4.1.2 / MCP Python SDK 2.2.0; signed-token discovery, read, plan, approval and polling passed |
| Docker/Compose | Reads, resource lifecycle, protected-resource refusals, backup, unhealthy rollback, Git-to-Compose and volume-safe down passed |
| Compose rehearsal | Preflight passed; healthy non-root container, read-only root, no privileged mode, all capabilities dropped, 512 MiB limit, 128 pids, loopback port; TLS ingress checks passed |
| Memory | 97 MiB idle (target 256 MiB), 97 MiB after 960 dashboard/unauthenticated MCP HTTP requests; no restart/OOM |
| Recovery | Broken upgrade refused, rollback retained current state, backup restore matched original state, clean stop |
| Trivy v0.70.0 | Scan passed: zero HIGH/CRITICAL OS/library vulnerabilities and no blocking secret findings; Ubuntu 24.04 image |
| Main release gate | Exact staging SHA success verified; PR #44 merged; main protected |

The memory workload is not sustained SSH job saturation; the concurrent fixture
provides separate bounded-read evidence. The scan covers the built image at
that time, not all future dependencies or configurations.

## Open before any real server

| Item | Why it is open |
| --- | --- |
| Operating system packages in the image | Remediated for the exact validated staging SHA: Ubuntu 24.04 image passed the non-ignoring HIGH/CRITICAL Trivy gate. Rescan each candidate. |
| Real identity provider | Deferred UAT #52; sign-in tested only against synthetic tokens and a fake provider |
| ChatGPT and Claude connectors | Deferred UAT #52; need eligible accounts and an approved reachable endpoint |
| Gemini CLI and Claude Code | Deferred UAT #51 and #50 respectively; connection only, no model called a tool |
| Real Let's Encrypt and GitHub | Tested with a local certificate authority and a local Git server |
| Docker's real package repository | Installation used synthetic signed packages |
| Volume backup | The latest disposable real Docker engine resource backup and cleanup passed; real host backup location and off-site recovery still require operator approval. |
| Full systemd and x86-64 | The Ubuntu target was an arm64 container with a stand-in for systemd |
| Host Nginx to the container | Rehearsed with a proxy container; check `trusted_proxy_ips` on the real host |
| Firewall rules, off-site backup | Described in the runbook, not rehearsed |
| Independent review | Code and tests were written by the same AI assistant |
| GitHub batch CI and branch protection | Verified for PR #44; repeat on exact staging SHA of every future release. |

Owner-approved Codex-first MVP scope (2027-01-02): #25 local Codex and protocol
interop acceptance is documented in [client compatibility](CLIENT_COMPATIBILITY.md).
#50–#52 track deferred client UAT. #26 and #27 still require their own acceptance
and dependency gates. Passing isolated engineering checks does not imply
real-provider or real-host acceptance.
