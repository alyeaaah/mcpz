#!/usr/bin/env bash
# Builds isolated fixture images; CI must reuse its recorded gateway image.
# Internal network, synthetic keys,
# no published port, no privileged container and no Docker socket mount.
set -euo pipefail
local_image=""
case ${1:-} in
  --pinned-image)
    image=${2:?expected image ID}; revision=${3:?expected git SHA}
    bash ci/rollout/verify-image.sh mcpz-ci:local "$image" "$revision"
    shift 3
    ;;
  --build-local)
    # A developer-only build can never replace the recorded CI tag.
    local_image="mcpz-operations-local:$$"
    image="$local_image"
    shift
    ;;
  *) echo "Use --pinned-image IMAGE_ID REVISION or --build-local (optional suite names follow)" >&2; exit 2 ;;
esac
work=$(mktemp -d)
name="mcpz-operations-$$"
cleanup() {
  docker rm -f "$name-ca" "$name" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  if [[ -n "$local_image" ]]; then docker image rm "$local_image" >/dev/null 2>&1 || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
ssh-keygen -q -t ed25519 -N '' -f "$work/client"
ssh-keygen -q -t ed25519 -N '' -f "$work/privileged"
openssl genpkey -algorithm ED25519 -out "$work/approval-signer.pem"
chmod 0600 "$work/approval-signer.pem"
openssl pkey -in "$work/approval-signer.pem" -pubout -out "$work/approval-public.pem"
if [[ -n "$local_image" ]]; then docker build -q -t "$local_image" . >/dev/null; fi
docker build -q -t mcpz-ci-fixture:local -f ci/ssh-fixture/Dockerfile . >/dev/null
docker build -q -t mcpz-ci-operations:local -f ci/operations-fixture/Dockerfile . >/dev/null
docker network create --internal "$name" >/dev/null
docker run -d --name "$name" --network "$name" --network-alias fixture \
  --network-alias app.example.test --network-alias other.example.test \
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
# A private ACME test CA (Pebble) answering as the staging directory on this internal network only.
ca_host=acme-staging-v02.api.letsencrypt.org
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$ca_host" \
  -addext "subjectAltName=DNS:$ca_host" -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
chmod 0644 "$work/ca.key"
docker run -d --name "$name-ca" --network "$name" --network-alias "$ca_host" --add-host other.example.test:127.0.0.1 \
  --mount "type=bind,src=$work,dst=/ca,readonly" \
  --mount "type=bind,src=$PWD/ci/operations-fixture/pebble,dst=/pebble,readonly" \
  --entrypoint sh mcpz-ci-operations:local /pebble/start.sh >/dev/null
address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name")
docker exec "$name" sed -i "s/@ADDRESS@/$address/" /etc/mcpz/operations.json
docker cp -q "$work/ca.crt" "$name:/usr/local/share/ca-certificates/fixture-ca.crt"
docker exec "$name" update-ca-certificates >/dev/null 2>&1
docker exec "$name" bash /usr/local/bin/git-server start
smoke() {
  docker run --rm --network "$name" --user "$(id -u):$(id -g)" -e PYTHONPATH=/app/src:/fixture:/shared \
    --mount "type=bind,src=$work,dst=/keys,readonly" \
    --mount "type=bind,src=$PWD/ci/operations-fixture,dst=/fixture,readonly" \
    --mount "type=bind,src=$PWD/ci/https_gateway.py,dst=/shared/https_gateway.py,readonly" \
    --entrypoint python "$image" "/fixture/smoke_$1.py"
}
for suite in ${*:-system docker_install nginx tls git e2e}; do
  if [ "$suite" = tls ]; then  # The manual operator step: registering the ACME account.
    docker exec "$name" certbot register --non-interactive --agree-tos --register-unsafely-without-email \
      --server "https://$ca_host/directory" >/dev/null 2>&1 || { docker logs "$name-ca" | tail -20; exit 1; }
  fi
  if [ "$suite" = git ]; then  # Drives both sides: gateway plans and remote repository events.
    smoke git_key; docker exec "$name" bash /usr/local/bin/git-server register app
    smoke git; docker exec "$name" bash /usr/local/bin/git-server attack
    smoke git_attack; docker exec "$name" bash /usr/local/bin/git-server verify
  else
    smoke "$suite"
  fi
done
docker exec "$name" sh -c 'find /etc/nginx -type f ! -name "mcpz-*" -exec sha256sum {} + | sort | diff /tmp/nginx-before -' \
  && echo "Operations fixture: unrelated Nginx files are byte-identical"
