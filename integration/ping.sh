#!/bin/sh
# Ping integration. One target answers, one does not. After N failures the
# blackhole has an outage row in the store, and the answering target does not.
# The blackhole also has an SNMP block. A failed ping skips that poll, so
# the outage opens without an SNMP timeout.
set -eu

cd "$(dirname "$0")/.."

. ./integration/config-dir.sh
prepare_ci_config

compose() {
  docker compose -f integration/compose.yaml "$@"
}

compose down -v --remove-orphans >/dev/null 2>&1 || true
own_ci_dir "$CI_CONFIG_DIR"
compose up -d

cleanup() {
  compose logs barnacle || true
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  remove_ci_dir "$CI_CONFIG_DIR"
}
trap cleanup EXIT

ready=0
i=0
while [ "$i" -lt 45 ]; do
  if compose logs barnacle 2>&1 | grep -q 'outage open target=192.0.2.1'; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$ready" != 1 ]; then
  echo "blackhole did not go down" >&2
  exit 1
fi
logs="$(compose logs barnacle 2>&1)"
if printf '%s\n' "$logs" | grep -q 'collect blackhole: timed out'; then
  echo "blackhole poll waited on a downstream timeout" >&2
  printf '%s\n' "$logs" >&2
  exit 1
fi
if printf '%s\n' "$logs" | grep -q 'snmp: dial'; then
  echo "down target ran SNMP" >&2
  printf '%s\n' "$logs" >&2
  exit 1
fi

addr="$(compose port barnacle 8080 | tr -d '[:space:]')"
home="$(mktemp)"
code="$(curl -sS -o "$home" -w '%{http_code}' "http://${addr}/")"
printf 'home %s\n' "$code"
if [ "$code" != "200" ]; then
  echo "home page status $code" >&2
  cat "$home" >&2
  exit 1
fi
for part in 'id="lights"' 'id="status"' 'light-red' 'data-reason="down"' 'blackhole'; do
  if ! grep -q -F "$part" "$home"; then
    echo "home page missing $part" >&2
    cat "$home" >&2
    exit 1
  fi
done
# This fixture has no Display graph targets, so the homepage draws no
# per-target uplink or bandwidth graphs.
if grep -q -F 'id="uplink"' "$home" || grep -q -F 'id="bandwidth"' "$home" \
  || grep -q 'id="uplink-' "$home" || grep -q 'id="bandwidth-' "$home"; then
  echo "home page drew graphs for status-only targets" >&2
  cat "$home" >&2
  exit 1
fi
rm -f "$home"

# A couple more polls so a slow DNS start does not leave the answering
# target's latest sample as a failure.
sleep 3
compose stop barnacle
out="$(compose run --rm -T --no-deps barnacle dump)"
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -F 'device target=192.0.2.1 state=down'
printf '%s\n' "$out" | grep -F 'outage target=192.0.2.1'
printf '%s\n' "$out" | grep -F 'sample series=ping_unreachable target=192.0.2.1'
# The answering target is the hostname "answer". Its device row and
# samples use the canonical IP, and it has no outage.
up_ip="$(printf '%s\n' "$out" | sed -n 's/.*sample series=ping_rtt_avg_ms target=\([0-9.]*\) .*/\1/p' | head -n 1)"
if [ -z "$up_ip" ]; then
  echo "answering target has no RTT sample" >&2
  exit 1
fi
printf '%s\n' "$out" | grep -F "device target=${up_ip} state=up"
printf '%s\n' "$out" | grep -F "sample series=ping_rtt_avg_ms target=${up_ip}"
if printf '%s\n' "$out" | grep -q "outage target=${up_ip} "; then
  echo "up target has an outage" >&2
  exit 1
fi
if printf '%s\n' "$out" | grep -q 'device target=up ' || printf '%s\n' "$out" | grep -q 'device target=blackhole '; then
  echo "dump still prints config names" >&2
  exit 1
fi
