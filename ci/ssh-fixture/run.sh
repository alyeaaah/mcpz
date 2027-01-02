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
ssh-keygen -q -t ed25519 -N '' -f "$work/privileged"
openssl genpkey -algorithm ED25519 -out "$work/approval-signer.pem"
chmod 0600 "$work/approval-signer.pem"
openssl pkey -in "$work/approval-signer.pem" -pubout -out "$work/approval-public.pem"
docker build -t mcpz-ci-fixture:local -f ci/ssh-fixture/Dockerfile .
docker network create --internal "$network" >/dev/null
docker run -d --name "$server" --network "$network" --network-alias fixture \
  --mount "type=bind,src=$work/client.pub,dst=/fixture/client.pub,readonly" \
  --mount "type=bind,src=$work/privileged.pub,dst=/fixture/privileged.pub,readonly" \
  --mount "type=bind,src=$work/approval-public.pem,dst=/fixture/approval-public.pem,readonly" \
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
docker run --rm --network "$network" --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$work,dst=/keys,readonly" \
  --mount "type=bind,src=$PWD/ci/ssh-fixture/log_smoke.py,dst=/tmp/log_smoke.py,readonly" \
  --entrypoint python mcpz-ci:local /tmp/log_smoke.py
docker run --rm --network "$network" --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$work,dst=/keys,readonly" \
  --mount "type=bind,src=$PWD/ci/ssh-fixture/inventory_smoke.py,dst=/tmp/inventory_smoke.py,readonly" \
  --entrypoint python mcpz-ci:local /tmp/inventory_smoke.py
docker run --rm --network "$network" --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$work,dst=/keys,readonly" \
  --mount "type=bind,src=$PWD/ci/ssh-fixture/file_read_smoke.py,dst=/tmp/file_read_smoke.py,readonly" \
  --entrypoint python mcpz-ci:local /tmp/file_read_smoke.py
docker run --rm --network "$network" --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$work,dst=/keys,readonly" \
  --mount "type=bind,src=$PWD/ci/ssh-fixture/file_write_smoke.py,dst=/tmp/file_write_smoke.py,readonly" \
  --entrypoint python mcpz-ci:local /tmp/file_write_smoke.py
# Verify sudo itself is narrow even without relying on the forced SSH dispatcher.
test "$(docker exec "$server" id -Gn mcpz-agent)" = mcpz-agent
if docker exec "$server" runuser -u mcpz-agent -- sudo -n /bin/true; then
  echo "Generic sudo unexpectedly allowed" >&2; exit 1
fi
if docker exec "$server" runuser -u mcpz-agent -- sudo -n /usr/local/libexec/mcpz/privileged state extra; then
  echo "Unexpected sudo arguments allowed" >&2; exit 1
fi
docker exec "$server" runuser -u mcpz-agent -- sudo -n /usr/local/libexec/mcpz/privileged state | grep -Ex '[a-f0-9]{64}'
# Real constrained target uses the same helper and sudo rules as documented.
docker run --rm --network "$network" --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$work,dst=/keys,readonly" \
  --mount "type=bind,src=$PWD/ci/ssh-fixture/privileged_smoke.py,dst=/tmp/privileged_smoke.py,readonly" \
  --entrypoint python mcpz-ci:local /tmp/privileged_smoke.py
test "$(docker exec "$server" cat /var/lib/mcpz-target/fixture-counter)" = 2
docker run --rm --network "$network" --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$work,dst=/keys,readonly" \
  --mount "type=bind,src=$PWD/ci/ssh-fixture/key_rotation_smoke.py,dst=/tmp/key_rotation_smoke.py,readonly" \
  --entrypoint python mcpz-ci:local /tmp/key_rotation_smoke.py
test "$(docker exec "$server" sh -c 'find /var/lib/mcpz-target -name "*.authorized.bak" | wc -l')" = 2
test "$(docker exec "$server" sh -c 'wc -l < /etc/ssh/authorized_keys/mcpz-agent')" = 1
docker exec "$server" rm /etc/ssh/authorized_keys/mcpz-agent
docker run --rm --network "$network" --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$work,dst=/keys,readonly" \
  --mount "type=bind,src=$PWD/ci/ssh-fixture/privileged_smoke.py,dst=/tmp/privileged_smoke.py,readonly" \
  --entrypoint python mcpz-ci:local /tmp/privileged_smoke.py --revoked
