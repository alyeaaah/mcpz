#!/usr/bin/env bash
set -euo pipefail
# No public port, no real credentials, no external network after build.
work=$(mktemp -d)
network="mcpz-fixture-$$"
server="mcpz-fixture-$$"
cleanup() {
  docker rm -f "$server" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
ssh-keygen -q -t ed25519 -N '' -f "$work/client"
ssh-keygen -q -t ed25519 -N '' -f "$work/wrong"
docker build -t mcpz-ci-fixture:local ci/ssh-fixture
docker network create --internal "$network" >/dev/null
docker run -d --name "$server" --network "$network" --network-alias fixture \
  --mount "type=bind,src=$work/client.pub,dst=/fixture/client.pub,readonly" \
  mcpz-ci-fixture:local >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$server" bash -c 'test -s /etc/ssh/ssh_host_ed25519_key.pub && (echo >/dev/tcp/127.0.0.1/22)' 2>/dev/null; then break; fi
  sleep 1
done
# Obtain the host key via trusted Docker control plane, not SSH trust-on-first-use.
printf 'fixture %s\n' "$(docker exec "$server" cat /etc/ssh/ssh_host_ed25519_key.pub)" > "$work/known_hosts"
printf 'fixture %s\n' "$(cat "$work/wrong.pub")" > "$work/wrong_hosts"
touch "$work/empty_hosts"
docker run --rm --network none mcpz-ci:local --version
# Run only with synthetic, read-only key files as the current fixture runner UID.
docker run --rm --network "$network" --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$work,dst=/keys,readonly" \
  --mount "type=bind,src=$PWD/ci/ssh-fixture/smoke.py,dst=/tmp/smoke.py,readonly" \
  --entrypoint python mcpz-ci:local /tmp/smoke.py
