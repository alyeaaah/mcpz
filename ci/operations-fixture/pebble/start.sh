#!/bin/sh
set -eu
nginx -c /pebble/nginx.conf
export PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0
exec pebble -config /pebble/config.json
