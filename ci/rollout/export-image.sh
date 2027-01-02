#!/usr/bin/env bash
# Export only encrypted bytes of the already built and scanned local image.
set -euo pipefail
umask 077
image=${1:?image tag}; expected_id=${2:?expected image ID}; revision=${3:?expected git SHA}
recipient=${4:?public certificate}; fingerprint=${5:?expected certificate fingerprint}; out=${6:?new private directory}
[[ "$expected_id" =~ ^sha256:[a-f0-9]{64}$ && "$revision" =~ ^[a-f0-9]{40}$ ]]
test "$(docker image inspect "$image" --format '{{.Id}}')" = "$expected_id"
test "$(docker image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')" = "$revision"
openssl x509 -in "$recipient" -noout -checkend 0 >/dev/null
test "$(openssl x509 -in "$recipient" -noout -fingerprint -sha256 | cut -d= -f2)" = "$fingerprint"
mkdir -m 0700 "$out"
trap 'rm -f "$out/image.tar.gz.cms" "$out/manifest.txt" "$out/sha256.txt"' ERR
# pipefail ensures neither a partial Docker export nor failed compression can be uploaded.
# No plaintext tar or encryption secret is written to disk.
docker save "$image" | gzip -n | openssl cms -encrypt -binary -aes-256-gcm -stream -outform DER \
  -recip "$recipient" -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 -out "$out/image.tar.gz.cms"
(
  cd "$out"
  printf 'revision=%s\nimage_id=%s\nimage_tag=%s\nrecipient_sha256=%s\n' "$revision" "$expected_id" "$image" "$fingerprint" > manifest.txt
  sha256sum image.tar.gz.cms manifest.txt > sha256.txt
  cat manifest.txt sha256.txt
)
trap - ERR
