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
# A tiny upstream application and one pre-existing site that MCPZ must leave alone.
docker exec -d "$name" python3 -c "import http.server as h
class App(h.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path != '/broken' else 500); self.end_headers(); self.wfile.write(b'app ' + self.headers['Host'].encode())
h.ThreadingHTTPServer(('127.0.0.1', 8080), App).serve_forever()"
docker exec "$name" sh -c 'printf "server { listen 80; server_name taken.example.test; return 200 untouched; }\n" > /etc/nginx/sites-available/existing; ln -s /etc/nginx/sites-available/existing /etc/nginx/sites-enabled/existing; find /etc/nginx -type f ! -name "mcpz-*" -exec sha256sum {} + | sort > /tmp/nginx-before'
smoke() {
  docker run --rm --network "$name" --user "$(id -u):$(id -g)" -e PYTHONPATH=/app/src:/fixture \
    --mount "type=bind,src=$work,dst=/keys,readonly" \
    --mount "type=bind,src=$PWD/ci/operations-fixture,dst=/fixture,readonly" \
    --entrypoint python mcpz-ci:local "/fixture/smoke_$1.py"
}
for suite in ${*:-system docker_install nginx}; do smoke "$suite"; done
docker exec "$name" sh -c 'find /etc/nginx -type f ! -name "mcpz-*" -exec sha256sum {} + | sort | diff /tmp/nginx-before -' \
  && echo "Operations fixture: unrelated Nginx files are byte-identical"
