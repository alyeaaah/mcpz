#!/usr/bin/env bash
# Requires mcpz-ci:local. Internal network, synthetic keys,
# no published port, no privileged container and no Docker socket mount.
set -euo pipefail
work=$(mktemp -d)
name="mcpz-operations-$$"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
ssh-keygen -q -t ed25519 -N '' -f "$work/client"
ssh-keygen -q -t ed25519 -N '' -f "$work/privileged"
openssl genpkey -algorithm ED25519 -out "$work/approval-signer.pem"
chmod 0600 "$work/approval-signer.pem"
openssl pkey -in "$work/approval-signer.pem" -pubout -out "$work/approval-public.pem"
docker build -q -t mcpz-ci-fixture:local -f ci/ssh-fixture/Dockerfile . >/dev/null
docker build -q -t mcpz-ci-operations:local -f ci/operations-fixture/Dockerfile . >/dev/null
docker network create --internal "$name" >/dev/null
docker run -d --name "$name" --network "$name" --network-alias fixture \
  --mount "type=bind,src=$work/client.pub,dst=/fixture/client.pub,readonly" \
  --mount "type=bind,src=$work/privileged.pub,dst=/fixture/privileged.pub,readonly" \
  --mount "type=bind,src=$work/approval-public.pem,dst=/fixture/approval-public.pem,readonly" \
  mcpz-ci-operations:local >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$name" bash -c 'test -s /etc/ssh/ssh_host_ed25519_key.pub && (echo >/dev/tcp/127.0.0.1/22)' 2>/dev/null; then break; fi
  sleep 1
done
printf 'fixture %s\n' "$(docker exec "$name" cat /etc/ssh/ssh_host_ed25519_key.pub)" > "$work/known_hosts"
export MCPZ_FIXTURE="$name"
smoke() {
  docker run --rm --network "$name" --user "$(id -u):$(id -g)" -e PYTHONPATH=/app/src:/fixture \
    --mount "type=bind,src=$work,dst=/keys,readonly" \
    --mount "type=bind,src=$PWD/ci/operations-fixture,dst=/fixture,readonly" \
    --entrypoint python mcpz-ci:local "/fixture/smoke_$1.py"
}
for suite in ${*:-system docker_install}; do smoke "$suite"; done
