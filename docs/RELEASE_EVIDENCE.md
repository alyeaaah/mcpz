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
| Packages, Docker install, Nginx, certificates, Git | Real tools on a disposable Ubuntu container | `bash ci/operations-fixture/run.sh --build-local` |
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

## Codex-first #26 release-candidate gate (2027-01-02)

The owner accepted #25 under the documented Codex-first scope. PR #49 merged
into staging as `590fd71ba7598b9dbef1cbc9d371d35aa0bff2b5` (tree
`52516777665de2284668b56c4f12cf0a798cfb8f`). The release gate must revalidate
this updated source, including the corrected test-only TLS chain and read-only
job polling annotation, on the exact subsequently merged staging commit.
Prior batches are historical evidence, not the approval for this candidate.

Fresh local gate on the #26 issue candidate, Python 3.12.16 with the exact
hashed CI dependency list (`python -m pip install --require-hashes
--only-binary=:all: -r ci/requirements.lock` then `bash ci/check.sh`):
415 tests passed in 51.52 seconds, zero skips; pip dependency consistency,
Ruff (0.17.8), mypy (2.5.0, 33 source files), both pip-audit (2.10.1)
dependency scans and detect-secrets (1.5.0, zero findings) all passed.
The shell syntax check `bash -n ci/rollout/rehearse.sh` passed. The candidate
only changes release evidence and test/CI assertions, not runtime code.

| #26 acceptance area | Reproduction and required result |
| --- | --- |
| Authn/authz, CSRF, actor/host and raw-command boundary | `ci/check.sh`: HTTP, MCP, approvals, dashboard, policy and gateway tests; deny forged tokens, approvals and unauthorized operations before execution |
| Replay, concurrent approval, key trust and SSH/SFTP injection | `ci/check.sh`: approvals, SSH inventory, target helpers, file transfer policy; `ci/ssh-fixture/run.sh`: actual disposable Ubuntu SSH, signed privileged helpers, key rotation and replay denial |
| Compose/command injection, SSRF, log and secret leakage | `ci/check.sh`: typed operations, Compose, Nginx, Git, logs and redaction; `ci/operations-fixture/run.sh --build-local`: actual SSH helper and end-to-end negative cases |
| Recovery, state retention, backup/restore, kill switch and rollback | `ci/check.sh`: jobs, approvals, security state and operations support; `ci/docker_integration.py` and `ci/rollout/rehearse.sh`: real disposable Docker backup and rollback, restored state, broken-release refusal |
| Resource limits and bounded load | `ci/rollout/rehearse.sh`: live engine inspect confirms memory+swap cap 512 MiB, 1 CPU, 128 pids and 10 MiB × 3 log rotation; idle ≤256 MiB, loaded ≤384 MiB, no OOM/restart; `ci/operations-fixture/run.sh --build-local`: 48 concurrent reads, report served/refused and measured peak; quota/retention tests assert bounded local state |
| E2E, image and high/critical security scan | `Tests / batch-validation`: exact staging SHA, pinned dependency installation, build local image without publishing, isolated Ubuntu SSH/operation fixtures, MCP client flow, actual Docker helpers, Compose rehearsal, Trivy v0.70.0 non-ignoring HIGH/CRITICAL OS/library and secret scan; every step must succeed |

The disk retention check includes the configured and actual Docker log rotation
caps, SQLite database-size and backup quotas, history pruning, and readiness
refusal with low free disk. It does not measure a production host's future disk
growth or off-site backup performance. Do not substitute historical metrics for
the new run. Docker and Trivy are unavailable in the local cloud development
environment, so the existing isolated Ubuntu GitHub batch is required for the
real-engine portions; local tests alone cannot fulfill #26. The exact batch run
ID, per-step outcomes, observed memory/concurrency metrics and scan results must
be attached to issue #26 / the release PR after this gate runs. This avoids a
self-referential evidence commit invalidating its own successful staging SHA.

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
