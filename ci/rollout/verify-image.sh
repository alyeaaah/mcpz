#!/usr/bin/env bash
# Fail closed if any later build or tag replaced the CI image.
set -euo pipefail
image=${1:?image tag}; expected_id=${2:?expected image ID}; revision=${3:?expected git SHA}
[[ "$expected_id" =~ ^sha256:[a-f0-9]{64}$ && "$revision" =~ ^[a-f0-9]{40}$ ]] || { echo "Invalid expected image identity" >&2; exit 1; }
actual_id=$(docker image inspect "$image" --format '{{.Id}}') || { echo "CI image inspection failed (ID)" >&2; exit 1; }
[[ "$actual_id" == "$expected_id" ]] || { echo "CI image identity mismatch: recorded image ID does not match" >&2; exit 1; }
actual_revision=$(docker image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}') || { echo "CI image inspection failed (revision)" >&2; exit 1; }
[[ "$actual_revision" == "$revision" ]] || { echo "CI image OCI revision mismatch: recorded revision does not match" >&2; exit 1; }
printf 'Verified image ID %s, revision %s\n' "$actual_id" "$actual_revision"
