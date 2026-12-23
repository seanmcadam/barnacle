#!/bin/bash
# Replace the running image and keep config, on-disk samples, and keys.
#
# Image A is barnacle:ci from scripts/test.sh docker. This script rebuilds
# image B with version label upgrade-b, retags it as barnacle:ci, and runs
# `docker compose up -d`. Config, the Pebble samples, and /config/keys must
# still be there. A second start with an empty storagePath must not show
# the samples the previous process collected (requirement 3.2).
set -euo pipefail

cd "$(dirname "$0")/.."

. ./integration/config-dir.sh
prepare_ci_config

IMAGE_A=barnacle:ci
IMAGE_B=barnacle:upgrade-b
id_a=$(docker image inspect -f '{{.Id}}' "$IMAGE_A")

compose() {
  docker compose -f integration/compose.yaml "$@"
}

cleanup() {
  status=$?
  compose logs barnacle || true
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  docker tag "$id_a" "$IMAGE_A" >/dev/null 2>&1 || true
  remove_ci_dir "$CI_CONFIG_DIR"
  exit "$status"
}
trap cleanup EXIT

if [ -n "${GITHUB_ACTIONS:-}" ] || [ ! -t 1 ]; then
  export BUILDKIT_PROGRESS=plain
fi

echo "upgrade: building ${IMAGE_B}"
docker build \
  --build-arg VERSION=upgrade-b \
  --build-arg COMMIT=upgrade-test \
  --build-arg DATE=2026-12-11T00:00:00Z \
  --tag "$IMAGE_B" \
  .

compose down -v --remove-orphans >/dev/null 2>&1 || true
own_ci_dir "$CI_CONFIG_DIR"
compose up -d

addr=""
i=0
while [ "$i" -lt 90 ]; do
  addr="$(compose port barnacle 8080 2>/dev/null | tr -d '[:space:]' || true)"
  if [ -n "$addr" ] && curl -fsS "http://${addr}/" >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ -z "$addr" ] || ! curl -fsS "http://${addr}/" >/dev/null 2>&1; then
  echo "upgrade: barnacle did not listen" >&2
  exit 1
fi

curl -fsS -H 'X-Barnacle-Request: 1' -H 'Content-Type: application/json' \
  -d '{"name":"upgrade-keep","address":"192.0.2.40"}' \
  "http://${addr}/api/config/target" >/dev/null

key_json=$(curl -fsS -H 'Content-Type: application/x-www-form-urlencoded' \
  -H 'X-Barnacle-Request: 1' \
  -d 'id=upgrade-key&comment=barnacle&profile=linux' \
  "http://${addr}/api/keys")
if ! printf '%s' "$key_json" | grep '"id": "upgrade-key"' >/dev/null; then
  echo "upgrade: key response had no id" >&2
  printf '%s\n' "$key_json" >&2
  exit 1
fi
if ! printf '%s' "$key_json" | grep '"publicKey":' >/dev/null; then
  echo "upgrade: key response had no public key" >&2
  printf '%s\n' "$key_json" >&2
  exit 1
fi

query() {
  curl -fsS --get "http://${addr}/api/v1/query_range" \
    --data-urlencode "query=$1" \
    --data-urlencode "start=$2" \
    --data-urlencode "end=$3" \
    --data-urlencode "step=1" || true
}

found=0
i=0
while [ "$i" -lt 40 ]; do
  end=$(date +%s)
  start=$((end - 600))
  body=$(query 'host_mem_total_bytes{target="127.0.0.1"}' "$start" "$end")
  if printf '%s' "$body" | grep 'host_mem_total_bytes' && printf '%s' "$body" | grep '"target": "127.0.0.1"'; then
    found=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$found" != 1 ]; then
  echo "upgrade: on-disk samples were not stored" >&2
  exit 1
fi
sample_start=$start
sample_end=$end

sum_file() {
  docker run --rm -v "$CI_CONFIG_DIR":/c:ro alpine:3.25 sha256sum "/c/$1"
}

config_sum=$(sum_file config.json)
key_sum=$(sum_file keys/upgrade-key)
printf '%s\n' "$config_sum" | grep 'config.json'
printf '%s\n' "$key_sum" | grep 'upgrade-key'
before=$(query 'host_mem_total_bytes{target="127.0.0.1"}' "$sample_start" "$sample_end")

echo "upgrade: replacing image and running docker compose up -d"
docker tag "$IMAGE_B" "$IMAGE_A"
compose up -d

id_b=$(docker image inspect -f '{{.Id}}' "$IMAGE_B")
swapped=0
i=0
while [ "$i" -lt 60 ]; do
  cid=$(compose ps -q barnacle 2>/dev/null | awk 'NR == 1 { print; exit }' || true)
  if [ -n "$cid" ]; then
    got=$(docker inspect -f '{{.Image}}' "$cid" 2>/dev/null || true)
    logs=$(docker logs "$cid" 2>&1 || true)
    if [ "$got" = "$id_b" ] && [[ "$logs" == *version=upgrade-b* ]]; then
      addr="$(compose port barnacle 8080 2>/dev/null | tr -d '[:space:]' || true)"
      if [ -n "$addr" ] && curl -fsS "http://${addr}/" >/dev/null 2>&1; then
        swapped=1
        break
      fi
    fi
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$swapped" != 1 ]; then
  echo "upgrade: docker compose up -d did not start image B" >&2
  exit 1
fi

cfg=$(curl -fsS -H 'X-Barnacle-Request: 1' "http://${addr}/api/config")
printf '%s' "$cfg" | grep '"name": "upgrade-keep"'
printf '%s' "$cfg" | grep '"storagePath": "/data"'
printf '%s' "$cfg" | grep '"id": "upgrade-key"'

if [ "$(sum_file config.json)" != "$config_sum" ]; then
  echo "upgrade: config.json changed across the image replacement" >&2
  exit 1
fi
if [ "$(sum_file keys/upgrade-key)" != "$key_sum" ]; then
  echo "upgrade: /config/keys/upgrade-key changed across the image replacement" >&2
  exit 1
fi
keys_page=$(curl -fsS "http://${addr}/keys")
if ! printf '%s' "$keys_page" | grep 'upgrade-key' >/dev/null; then
  echo "upgrade: /keys lost upgrade-key" >&2
  exit 1
fi

after=$(query 'host_mem_total_bytes{target="127.0.0.1"}' "$sample_start" "$sample_end")
if ! printf '%s' "$after" | grep 'host_mem_total_bytes'; then
  echo "upgrade: on-disk samples did not survive the new image" >&2
  printf '%s\n' "$before" >&2
  exit 1
fi

echo "upgrade: ephemeral store must be empty after a new process"
if ! read_ci_file "$CI_CONFIG_DIR" config.json | grep '"storagePath": "/data"'; then
  echo "upgrade: config on disk has no storagePath /data" >&2
  exit 1
fi
# The container runs as UID 10001, so a save leaves config.json mode 0600.
# Rewrite it from a throwaway container, then hand the directory back.
docker run --rm -v "$CI_CONFIG_DIR":/c alpine:3.25 \
  sh -c 'sed -i "s/\"storagePath\": \"\\/data\"/\"storagePath\": \"\"/" /c/config.json && chmod 600 /c/config.json && chown 10001:10001 /c/config.json'
if ! read_ci_file "$CI_CONFIG_DIR" config.json | grep '"storagePath": ""'; then
  echo "upgrade: config on disk was not switched to ephemeral storage" >&2
  exit 1
fi

compose stop barnacle >/dev/null
compose up -d

i=0
addr=""
saw_eph=0
while [ "$i" -lt 60 ]; do
  addr="$(compose port barnacle 8080 2>/dev/null | tr -d '[:space:]' || true)"
  if [ -n "$addr" ] && curl -fsS "http://${addr}/" >/dev/null 2>&1; then
    logs=$(docker logs "$(compose ps -q barnacle)" 2>&1 || true)
    if [[ "$logs" == *'storage ephemeral'* ]]; then
      saw_eph=1
      break
    fi
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$saw_eph" != 1 ]; then
  echo "upgrade: new process did not log storage ephemeral" >&2
  exit 1
fi

fresh=0
i=0
while [ "$i" -lt 40 ]; do
  eph_end=$(date +%s)
  eph_start=$((eph_end - 600))
  body=$(query 'host_mem_total_bytes{target="127.0.0.1"}' "$eph_start" "$eph_end")
  if printf '%s' "$body" | grep 'host_mem_total_bytes'; then
    fresh=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$fresh" != 1 ]; then
  echo "upgrade: ephemeral process stored no samples to restart from" >&2
  exit 1
fi

compose stop barnacle >/dev/null
compose up -d

i=0
while [ "$i" -lt 60 ]; do
  addr="$(compose port barnacle 8080 2>/dev/null | tr -d '[:space:]' || true)"
  if [ -n "$addr" ] && curl -fsS "http://${addr}/" >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ -z "$addr" ] || ! curl -fsS "http://${addr}/" >/dev/null 2>&1; then
  echo "upgrade: process did not return after the ephemeral restart" >&2
  exit 1
fi

gone=$(query 'host_mem_total_bytes{target="127.0.0.1"}' "$eph_start" "$eph_end")
if printf '%s' "$gone" | grep 'host_mem_total_bytes'; then
  echo "upgrade: ephemeral samples survived a new process" >&2
  printf '%s\n' "$gone" >&2
  exit 1
fi
if [ "$(sum_file keys/upgrade-key)" != "$key_sum" ]; then
  echo "upgrade: key file disappeared during the ephemeral restart" >&2
  exit 1
fi

echo "upgrade: config, on-disk samples, and keys survived; ephemeral samples did not"
