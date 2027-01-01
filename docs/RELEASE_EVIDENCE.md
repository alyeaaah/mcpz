# Release evidence: 3.0.0rc1

Recorded 2027-01-01 on one Apple silicon developer machine with Docker Desktop.
Every server, key, identity and certificate was synthetic and disposable. The results below are the original developer-machine evidence, not a validation of later commits. The stabilization integration PR must pass full GitHub CI and a fresh staging batch before release.

**Verdict: not ready for real servers.** The checks below pass, but the open items
need the owner first.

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

## Open before any real server

| Item | Why it is open |
| --- | --- |
| Operating system packages in the image | Trivy gate failed on the pinned Debian base in PR #43: 54 HIGH, 0 CRITICAL package findings, no fixed versions in scanner output. Official Python 3.12 slim tag still resolves to the pinned digest. Alpine is not a drop-in replacement: the locked pydantic-core binary wheel is unavailable for musllinux in the dependency preflight. Bookworm alternative had 88 HIGH and 2 CRITICAL, none with fixed versions. Candidate Ubuntu 24.04 base scan had 2 HIGH with fixed versions; the candidate Dockerfile applies signed security updates and requires a fresh full image scan. Do not merge until remediated and rescanned. |
| Real identity provider | Sign-in was tested only against synthetic tokens and a fake provider |
| ChatGPT and Claude connectors | Need the owner's accounts and a public address |
| Gemini CLI and Claude Code | Connection only; no model called a tool |
| Real Let's Encrypt and GitHub | Tested with a local certificate authority and a local Git server |
| Docker's real package repository | Installation used synthetic signed packages |
| Volume backup | Tested on a stand-in directory, not an engine's own volume path |
| Full systemd and x86-64 | The Ubuntu target was an arm64 container with a stand-in for systemd |
| Host Nginx to the container | Rehearsed with a proxy container; check `trusted_proxy_ips` on the real host |
| Firewall rules, off-site backup | Described in the runbook, not rehearsed |
| Independent review | Code and tests were written by the same AI assistant |
| GitHub batch CI and branch protection | Requires successful full batch on the exact staging SHA and owner-configured required branch rules |

Issues #25, #26 and #27 stay open until their items here are closed.
