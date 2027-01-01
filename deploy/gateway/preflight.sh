#!/usr/bin/env bash
# Read-only checks before starting or upgrading MCPZ on a gateway host.
# Usage: deploy/gateway/preflight.sh DIRECTORY [PORT]
# DIRECTORY holds config.yaml and runtime/{ssh,state,backups}. Changes nothing.
set -uo pipefail
dir=${1:?directory required}; port=${2:-8080}; failures=0
ok() { printf 'ok    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; failures=$((failures + 1)); }
mode_of() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }
private() { [ -e "$1" ] && [ ! -L "$1" ] && [ $((0$(mode_of "$1") & 077)) -eq 0 ]; }

if docker info >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then ok "Docker Engine and Compose respond"; else bad "Docker Engine or Compose is unavailable"; fi
if [ -r /proc/meminfo ]; then
  available=$(awk '/MemAvailable/ {print int($2 / 1024)}' /proc/meminfo)
  if [ "$available" -ge 768 ]; then ok "${available} MiB memory available"; else bad "only ${available} MiB memory available; 768 needed (512 limit plus headroom)"; fi
fi
free=$(df -Pk "$dir" 2>/dev/null | awk 'NR==2 {print int($4 / 1024)}')
if [ "${free:-0}" -ge 3072 ]; then ok "${free} MiB disk free"; else bad "${free:-0} MiB disk free; 3072 needed for images, state and backups"; fi
if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then bad "port $port is in use (expected only while upgrading)"; else ok "port $port is free"; fi
for path in runtime/ssh runtime/state runtime/backups; do
  if [ -d "$dir/$path" ] && private "$dir/$path"; then ok "$path is private"; else bad "$path must be a directory with mode 0700"; fi
done
for key in "$dir"/runtime/ssh/*; do
  case "$key" in *.pub|*'/*') continue;; esac
  if private "$key"; then ok "key file is private"; else bad "a key in runtime/ssh is readable by others (mode 0600 needed)"; fi
done
if [ -f "$dir/config.yaml" ]; then
  ok "config.yaml exists"
  grep -Eq '^[[:space:]]*writes_enabled:[[:space:]]*true' "$dir/config.yaml" && printf 'note  writes_enabled is true; keep it false until the approved-writes stage\n'
  grep -Eq '^[[:space:]]*auth_mode:[[:space:]]*.?oidc' "$dir/config.yaml" && ok "auth_mode is oidc" || bad "auth_mode must be oidc"
else bad "config.yaml is missing"; fi
if [ "$failures" -eq 0 ]; then echo "Preflight passed"; else echo "Preflight failed: $failures problem(s)"; exit 1; fi
