#!/usr/bin/env bash
# Export only encrypted bytes of the already built and scanned local image.
set -euo pipefail
umask 077
image=${1:?image tag}; expected_id=${2:?expected image ID}; revision=${3:?expected git SHA}
recipient=${4:?public certificate}; fingerprint=${5:?expected certificate fingerprint}; out=${6:?new private directory}
bash "$(dirname "$0")/verify-image.sh" "$image" "$expected_id" "$revision"
openssl x509 -in "$recipient" -noout -checkend 0 >/dev/null 2>&1 || { echo "Recipient certificate unreadable or expired" >&2; exit 1; }
actual_fingerprint=$(openssl x509 -in "$recipient" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2) || { echo "Recipient certificate fingerprint unavailable" >&2; exit 1; }
[[ "$actual_fingerprint" == "$fingerprint" ]] || { echo "Recipient certificate fingerprint mismatch" >&2; exit 1; }
mkdir -m 0700 "$out" 2>/dev/null || { echo "Could not create new private export directory" >&2; exit 1; }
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
