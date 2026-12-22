#!/bin/sh
# Fetch the home page and check the traffic-light overview.
# The compose stack is the same one ping.sh uses. Blackhole is the
# documentation address 192.0.2.1 and should go red after downAfter.
set -eu

cd "$(dirname "$0")/.."

. ./integration/config-dir.sh
prepare_ci_config

compose() {
  docker compose -f integration/compose.yaml "$@"
}

need() {
  haystack=$1
  needle=$2
  label=$3
  if ! printf '%s\n' "$haystack" | grep -q -F "$needle"; then
    echo "web.sh missing $label" >&2
    printf '%s\n' "$haystack" >&2
    exit 1
  fi
}

compose down -v --remove-orphans >/dev/null 2>&1 || true
compose up -d

cleanup() {
  compose logs barnacle || true
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  remove_ci_dir "$CI_CONFIG_DIR"
}
trap cleanup EXIT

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
if [ -z "$addr" ]; then
  echo "barnacle did not listen" >&2
  exit 1
fi

home=""
i=0
while [ "$i" -lt 40 ]; do
  home="$(curl -fsS "http://${addr}/")"
  if printf '%s\n' "$home" | grep -q 'id="lights"' \
    && printf '%s\n' "$home" | grep -q 'class="light light-red" href="/device/192.0.2.1"' \
    && printf '%s\n' "$home" | grep -q 'blackhole'; then
    break
  fi
  i=$((i + 1))
  sleep 1
done

printf '%s\n' "$home" | grep -q 'id="lights"'
# Lights are the first content region. The status bar follows them.
lights_at="$(printf '%s\n' "$home" | grep -n 'id="lights"' | head -n 1 | cut -d: -f1)"
status_at="$(printf '%s\n' "$home" | grep -n 'id="status"' | head -n 1 | cut -d: -f1)"
if [ -z "$lights_at" ] || [ -z "$status_at" ] || [ "$lights_at" -ge "$status_at" ]; then
  echo "status bar is not below the lights" >&2
  printf '%s\n' "$home" >&2
  exit 1
fi
for part in 'class="light ' 'class="light light-red" href="/device/192.0.2.1"' 'data-reason="down"' 'blackhole' 'id="status"' 'id="uplink"' 'id="bandwidth"'; do
  if ! printf '%s\n' "$home" | grep -q -F "$part"; then
    echo "home page missing $part" >&2
    printf '%s\n' "$home" >&2
    exit 1
  fi
done
# Host stats stay a tile under the lights when host collection is on.
if printf '%s\n' "$home" | grep -q 'id="devices"'; then
  printf '%s\n' "$home" | grep -q 'href="/device/host"'
fi
# Existing name URLs still open. The light itself links by IP when it has one.
curl -fsS "http://${addr}/device/blackhole" | grep -q 'blackhole'
page="$(curl -fsS "http://${addr}/device/192.0.2.1")"
printf '%s\n' "$page" | grep -q 'blackhole'
printf '%s\n' "$page" | grep -q 'id="section-ping"'
printf '%s\n' "$page" | grep -q 'id="section-snmp"'
printf '%s\n' "$page" | grep -q '192.0.2.1'
# blackhole is down, so SNMP and Interfaces are skipped rather than
# showing the last stored interface state. Links to the interface
# pages stay reachable.
need "$page" 'Skipped because ping failed' 'target skip message'
need "$page" 'href="/device/192.0.2.1/interface/eth0"' 'interface link'
ifaces="$(printf '%s\n' "$page" | sed -n '/<h2>Interfaces<\/h2>/,/<section /p')"
if printf '%s\n' "$ifaces" | grep -q '<th>state</th>'; then
  echo "down target still showed interface states" >&2
  printf '%s\n' "$ifaces" >&2
  exit 1
fi
if ! iface="$(curl -fsS "http://${addr}/device/192.0.2.1/interface/eth0")"; then
  echo "interface page fetch failed" >&2
  exit 1
fi
need "$iface" 'eth0' 'interface name'
need "$iface" 'href="/device/192.0.2.1"' 'back link'
need "$iface" 'Skipped because ping failed' 'interface skip message'
need "$iface" 'id="iface-range">1d' 'default range'
# Name URL opens the same interface page.
if ! name_iface="$(curl -fsS "http://${addr}/device/blackhole/interface/eth0")"; then
  echo "named interface page fetch failed" >&2
  exit 1
fi
need "$name_iface" 'eth0' 'named interface page'
# Unknown interface is refused.
code="$(curl -sS -o /dev/null -w '%{http_code}' "http://${addr}/device/192.0.2.1/interface/missing")"
if [ "$code" != "404" ]; then
  echo "unknown interface returned $code" >&2
  exit 1
fi
# Ping-only answer host has no SNMP section.
up_page="$(curl -fsS "http://${addr}/device/up")"
printf '%s\n' "$up_page" | grep -q 'id="section-ping"'
if printf '%s\n' "$up_page" | grep -q 'id="section-snmp"'; then
  echo "ping-only target page showed SNMP" >&2
  printf '%s\n' "$up_page" >&2
  exit 1
fi
# Nested checks keep their own sections. Check-only units are not pinged.
resolver="$(curl -fsS "http://${addr}/device/resolver")"
printf '%s\n' "$resolver" | grep -q 'id="section-check-resolver"'
if printf '%s\n' "$resolver" | grep -q 'id="section-ping"'; then
  echo "check-only target page showed ping" >&2
  printf '%s\n' "$resolver" >&2
  exit 1
fi
