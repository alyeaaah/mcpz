#!/usr/bin/env bash
# Build MCPZ for both architectures without publishing or tagging an upstream registry.
set -euo pipefail
tag="mcpz:${1:-dev}"
docker buildx build --platform linux/amd64,linux/arm64 -t "$tag" .
printf 'Built %s in buildx cache. No image was pushed.\n' "$tag"
