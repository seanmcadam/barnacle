#!/bin/sh
# Ping integration. One target answers, one does not. After N failures the
# blackhole has an outage row in the store, and the answering target does not.
set -eu

cd "$(dirname "$0")/.."

compose() {
  docker compose -f integration/compose.yaml "$@"
}

compose down -v --remove-orphans >/dev/null 2>&1 || true
compose up -d

cleanup() {
  compose logs barnacle || true
  compose down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

ready=0
i=0
while [ "$i" -lt 45 ]; do
  if compose logs barnacle 2>&1 | grep -q 'outage open target=blackhole'; then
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

# A couple more polls so a slow DNS start does not leave the answering
# target's latest sample as a failure.
sleep 3
compose stop barnacle
out="$(compose run --rm -T --no-deps barnacle dump)"
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -F 'device target=up state=up'
printf '%s\n' "$out" | grep -F 'device target=blackhole state=down'
printf '%s\n' "$out" | grep -F 'outage target=blackhole'
if printf '%s\n' "$out" | grep -q 'outage target=up '; then
  echo "up target has an outage" >&2
  exit 1
fi
# An RTT sample exists only after a burst got a reply. The latest
# unreachable sample can be a later loss, so the RTT row is the proof
# that the answering target was up.
printf '%s\n' "$out" | grep -F 'sample series=ping_rtt_avg_ms target=up'
