#!/usr/bin/env bash
# Rehearse docs/DEPLOYMENT.md with the real Compose file, synthetic keys and a local
# TLS proxy: start, limits, load, backup, bad upgrade, rollback, restore.
# Creates only containers, networks and files named after this process and removes them.
set -euo pipefail
name="mcpzroll$$"; work=$(mktemp -d); work=$(cd "$work" && pwd -P)
export MCPZ_DIR="$work" MCPZ_PORT=${MCPZ_PORT:-28443} MCPZ_SUBNET=172.30.213.0/29 MCPZ_IMAGE="mcpz-rollout:$$"
export MCPZ_UID MCPZ_GID; MCPZ_UID=$(id -u); MCPZ_GID=$(id -g)
compose() { docker compose --project-name "$name" --file docker-compose.yml "$@"; }
admin() { compose exec -T mcpz python -m ssh_mcp_bridge.admin "$@"; }
absent() { if grep -Eq "$1"; then echo "unexpected match: $1"; return 1; fi; }
trap 'echo "rehearsal failed at line $LINENO" >&2' ERR
step() { printf '\n== %s\n' "$1"; }
cleanup() {
  docker rm -f "$name-proxy" >/dev/null 2>&1 || true
  compose down --timeout 5 >/dev/null 2>&1 || true
  docker image rm -f "$MCPZ_IMAGE" "mcpz-rollout-bad:$$" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

step "Prepare private runtime files"
mkdir -p "$work/runtime/ssh" "$work/runtime/state" "$work/runtime/backups" "$work/tls"; chmod 0700 "$work"/runtime/*
ssh-keygen -q -t ed25519 -N '' -f "$work/runtime/ssh/web"
openssl genpkey -algorithm ED25519 -out "$work/runtime/ssh/approval-signer.pem" 2>/dev/null; chmod 0600 "$work/runtime/ssh/approval-signer.pem"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=mcpz.example.invalid \
  -addext subjectAltName=DNS:mcpz.example.invalid -keyout "$work/tls/key.pem" -out "$work/tls/cert.pem" 2>/dev/null
chmod 0644 "$work/tls/key.pem"
cat > "$work/config.yaml" <<YAML
server:
  host: 0.0.0.0
  enable_http: true
  enable_stdio: false
  auth_mode: oidc
  allowed_hosts: [mcpz.example.invalid]
  trusted_proxy_ips: [172.30.213.1, 172.30.213.6]
  oauth: {enabled: true, provider: jwt, issuer: "https://idp.example.invalid/", audience: mcpz, jwks_uri: "https://idp.example.invalid/jwks", base_url: "https://mcpz.example.invalid", required_scopes: ["mcp:read"]}
inventory_version: 1
hosts:
  - {name: web, host: web.example.invalid, username: mcpz-agent, private_key_path: /run/mcpz/ssh/web, privileged_operations: true, host_key_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
grants: [{subject: "oidc:viewer", host: web, role: viewer, operations: [host.health]}]
security:
  writes_enabled: false
  approval_signing_key_path: /run/mcpz/ssh/approval-signer.pem
  approval_audience: operator
  approval_origin: https://mcpz.example.invalid
  dashboard: {client_id: dash, authorization_endpoint: "https://idp.example.invalid/authorize", token_endpoint: "https://idp.example.invalid/token"}
YAML
chmod 0644 "$work/config.yaml"

step "Preflight"
chmod 0755 "$work/runtime/state"
if deploy/gateway/preflight.sh "$work" "$MCPZ_PORT" >/dev/null; then echo "preflight missed a public state directory"; exit 1; fi
chmod 0700 "$work/runtime/state"
deploy/gateway/preflight.sh "$work" "$MCPZ_PORT"

step "Build and start with the production Compose file"
compose build --quiet
compose up --detach --wait --wait-timeout 120
id=$(compose ps -q mcpz)
docker inspect "$id" --format '{{.State.Health.Status}} user={{.Config.User}} readonly={{.HostConfig.ReadonlyRootfs}} privileged={{.HostConfig.Privileged}} caps={{.HostConfig.CapDrop}} memory={{.HostConfig.Memory}} pids={{.HostConfig.PidsLimit}}' | tee "$work/inspect"
grep -q 'healthy .*readonly=true privileged=false caps=\[ALL\] memory=536870912 pids=128' "$work/inspect"
# Check the running engine's actual disk log-rotation and swap caps, not just YAML.
docker inspect "$id" --format '{{.HostConfig.LogConfig.Type}} {{index .HostConfig.LogConfig.Config "max-size"}} {{index .HostConfig.LogConfig.Config "max-file"}} {{.HostConfig.MemorySwap}} {{.HostConfig.NanoCpus}}' | tee "$work/resources"
grep -qx 'json-file 10m 3 536870912 1000000000' "$work/resources"
echo "engine caps: 10 MiB x 3 log files, no extra swap, 1 CPU"
test "$(docker port "$id" | tr -d '\n')" = "8080/tcp -> 127.0.0.1:$MCPZ_PORT"
docker inspect "$id" --format '{{json .Mounts}}' | absent docker.sock

step "TLS entrance and refusals"
sed -e "s#/etc/letsencrypt/live/mcpz.example.invalid/fullchain.pem#/tls/cert.pem#; s#/etc/letsencrypt/live/mcpz.example.invalid/privkey.pem#/tls/key.pem#; s#127.0.0.1:8080#mcpz:8080#" \
  deploy/gateway/nginx.example.conf > "$work/tls/site.conf"
printf 'events {}\nhttp { access_log off; include /tls/site.conf; }\n' > "$work/tls/nginx.conf"
docker run -d --name "$name-proxy" --network "${name}_gateway" --ip 172.30.213.6 --mount "type=bind,src=$work/tls,dst=/tls,readonly" \
  --entrypoint nginx mcpz-ci-operations:local -c /tls/nginx.conf -g 'daemon off;' >/dev/null
sleep 1
request() { docker exec "$name-proxy" curl -s -o /dev/null -w '%{http_code}' --cacert /tls/cert.pem --resolve mcpz.example.invalid:443:127.0.0.1 "$@"; }
expect() { local want=$1 label=$2; shift 2; local got; got=$(request "$@"); test "$got" = "$want" || { echo "$label: expected $want, got $got"; exit 1; }; echo "$label: $got"; }
url=https://mcpz.example.invalid
expect 200 "health through TLS" $url/health
expect 200 "dashboard sign-in page" $url/dashboard
expect 401 "MCP without a token" -X POST -H 'Content-Type: application/json' -d '{}' $url/mcp
expect 401 "API with an invalid token" -H 'Authorization: Bearer x.y.z' $url/api/v1/hosts
expect 404 "readiness hidden from outside" $url/ready
expect 421 "wrong Host header" --resolve other.invalid:443:127.0.0.1 -k https://other.invalid/health
test "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: mcpz.example.invalid' "http://127.0.0.1:$MCPZ_PORT/health")" = 400
echo "plain HTTP on the private port: 400"

step "Memory: idle, then under load"
memory() { docker exec "$id" python -c "
v={k:int(n) for k,n in (l.split() for l in open('/sys/fs/cgroup/memory.stat'))}
print((v['anon']+v['kernel'])//1048576)"; }
sleep 20; idle=$(memory)
docker exec "$name-proxy" sh -c "for w in 1 2 3 4 5 6 7 8; do (for i in \$(seq 1 60); do curl -s -o /dev/null --cacert /tls/cert.pem --resolve mcpz.example.invalid:443:127.0.0.1 $url/dashboard -X GET; curl -s -o /dev/null --cacert /tls/cert.pem --resolve mcpz.example.invalid:443:127.0.0.1 -X POST -d '{}' $url/mcp; done) & done; wait"
loaded=$(memory)
echo "idle ${idle} MiB (target 256), after 960 requests ${loaded} MiB (limit 512)"
test "$idle" -le 256 && test "$loaded" -le 384
test "$(docker inspect "$id" --format '{{.RestartCount}} {{.State.OOMKilled}}')" = "0 false"

step "Backup, then a bad upgrade and rollback"
admin backup /var/backups/mcpz/before.db
before=$(admin export-audit | wc -l | tr -d ' ')
compose exec -T mcpz python -c "
from pathlib import Path; from ssh_mcp_bridge.storage.state import StateStore
StateStore(Path('/var/lib/mcpz/state.db')).audit('oidc:rehearsal', None, 'policy', 'denied', 'after-backup')"
good=$MCPZ_IMAGE
printf 'FROM %s\nENTRYPOINT ["python","-c","import time; time.sleep(600)"]\n' "$good" | docker build -q -t "mcpz-rollout-bad:$$" - >/dev/null
if MCPZ_IMAGE="mcpz-rollout-bad:$$" compose up --detach --wait --wait-timeout 130 >/dev/null 2>&1; then echo "a broken release was reported healthy"; exit 1; fi
echo "broken release correctly reported unhealthy"
MCPZ_IMAGE=$good compose up --detach --wait --wait-timeout 120
admin export-audit | grep -q after-backup && echo "rollback kept current state"

step "Restore the backup"
compose stop --timeout 30 mcpz
mkdir -m 0700 "$work/runtime/quarantine"; mv "$work"/runtime/state/state.db* "$work/runtime/quarantine/"
install -m 0600 "$work/runtime/backups/before.db" "$work/runtime/state/state.db"
compose up --detach --wait --wait-timeout 120
test "$(admin export-audit | wc -l | tr -d ' ')" = "$before"
admin export-audit | absent after-backup
admin verify /var/backups/mcpz/before.db
echo "restored state matches the backup"

step "Clean stop"
compose stop --timeout 30 mcpz
compose logs --no-log-prefix mcpz > "$work/log" 2>&1
tail -15 "$work/log"
docker inspect "$(compose ps -aq mcpz)" --format 'exit={{.State.ExitCode}} oom={{.State.OOMKilled}}'
grep -q 'Application shutdown complete' "$work/log"
absent 'PRIVATE KEY|Traceback' < "$work/log"
echo; echo "Rollout rehearsal passed"
