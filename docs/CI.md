# Security foundation and batch CI

Supported development/CI and image Python: 3.12. The inherited package metadata supports a wider Python range; only 3.12 is validated here. Use a clean environment:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r ci/requirements.lock
bash ci/check.sh
docker build -t mcpz-ci:local .
bash ci/ssh-fixture/run.sh
bash ci/operations-fixture/run.sh --build-local
PYTHONPATH=src python ci/interop_smoke.py
PYTHONPATH=src python ci/docker_integration.py
bash ci/rollout/rehearse.sh
```

Run the operations fixture before the rehearsal, which reuses its image as a TLS proxy.
`docker_integration.py` uses the local engine but touches only resources it labels.

The runtime and tooling locks pin versions and artifact hashes; regenerated via `uv pip compile --python-version 3.12 --generate-hashes requirements.txt -o requirements.lock` and `uv pip compile --python-version 3.12 --generate-hashes -c requirements.lock ci/requirements.in -o ci/requirements.lock`. Review changes, audit, test, and rebuild before accepting updates. OCI base digests were resolved from Docker Hub's manifest index, not guessed. No registry publication. The Ubuntu fixture generates keys per run, is internal-network-only and verifies host trust with a key retrieved independently through the local Docker control plane. It is disposable; it does not yet prove the application enforces strict SSH trust (#4). No live SSH destinations.

FastMCP 4.0.1 and MCP 2.1.1 had seven reported dependency advisories; the reviewed upgrade to 4.1.2 and 2.2.0 removes those findings in local pip-audit. The secret scan allows only explicitly marked synthetic examples/fixtures and syntactic lockfile hashes; findings fail the check without printing secret values. Do not add allowlist comments to real credentials.

The MVP completion integration PR from `feat/mvp-completion` to `staging` runs the full read-only batch before merge. Ordinary issue PRs still use local checks. The batch builds the pinned image and uses the pinned Trivy action and scanner to fail on HIGH/CRITICAL OS or library vulnerabilities (including unfixed) and secrets. A scanner failure is a failed gate.

Run full `Tests` workflow on staging with manual dispatch, or merge a dedicated PR updating `ci/batch-request.txt` if manual dispatch is not available before the first main release. The release gate requires a completed successful batch for the exact current staging SHA and ancestry from main. A maintainer must configure required `release-gate` status checks and restrict direct pushes to main; workflow code alone is not branch protection.

Rollback: revert the issue PR on staging, rerun checks. Never use a previous vulnerable dependency lock for live deployment. Docker smoke, image scan and resource/security end-to-end gates must be validated before release. No production deployment in this issue.

The hosted operations fixture receives the recorded image ID and OCI revision from the pinned build, verifies the `mcpz-ci:local` tag, and runs the immutable ID instead of rebuilding it. Local fixture builds require `--build-local` and use a separate disposable tag. The scan and private probe verify the same identity; export fails closed on any mismatch.
