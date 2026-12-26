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
own_ci_dir "$CI_CONFIG_DIR"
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
# Status and menu sit in the top header. Lights follow that header.
lights_at="$(printf '%s\n' "$home" | grep -n 'id="lights"' | head -n 1 | cut -d: -f1)"
status_at="$(printf '%s\n' "$home" | grep -n 'id="status"' | head -n 1 | cut -d: -f1)"
menu_at="$(printf '%s\n' "$home" | grep -n 'id="menu"' | head -n 1 | cut -d: -f1)"
header_at="$(printf '%s\n' "$home" | grep -n 'id="home-head"' | head -n 1 | cut -d: -f1)"
main_at="$(printf '%s\n' "$home" | grep -n '<main>' | head -n 1 | cut -d: -f1)"
if [ -z "$lights_at" ] || [ -z "$status_at" ] || [ -z "$menu_at" ] || [ "$status_at" -ge "$lights_at" ] || [ "$menu_at" -ge "$lights_at" ]; then
  echo "status and menu are not above the lights" >&2
  printf '%s\n' "$home" >&2
  exit 1
fi
if [ -z "$header_at" ] || [ -z "$main_at" ] || [ "$header_at" -ge "$main_at" ]; then
  echo "shared header is not above main" >&2
  printf '%s\n' "$home" >&2
  exit 1
fi
for part in 'class="light ' 'class="light light-red" href="/device/192.0.2.1"' 'data-reason="down"' 'data-schedule=' 'src="/static/reorder.js"' 'blackhole' 'id="status"' 'id="menu"' 'src="/static/tug-banner.jpg"' 'href="https://github.com/seanmcadam/barnacle"'; do
  if ! printf '%s\n' "$home" | grep -q -F "$part"; then
    echo "home page missing $part" >&2
    printf '%s\n' "$home" >&2
    exit 1
  fi
done
if printf '%s\n' "$home" | grep -q -F 'id="uplink"' \
  || printf '%s\n' "$home" | grep -q -F 'id="bandwidth"' \
  || printf '%s\n' "$home" | grep -q 'id="uplink-' \
  || printf '%s\n' "$home" | grep -q 'id="bandwidth-'; then
  echo "home page drew graphs for status-only targets" >&2
  printf '%s\n' "$home" >&2
  exit 1
fi
need_header() {
  page=$1
  label=$2
  for part in 'id="home-head"' 'id="status"' 'id="menu"' 'src="/static/tug-banner.jpg"' 'href="https://github.com/seanmcadam/barnacle"' 'href="/static/favicon.png"'; do
    if ! printf '%s\n' "$page" | grep -q -F "$part"; then
      echo "$label missing shared header $part" >&2
      printf '%s\n' "$page" >&2
      exit 1
    fi
  done
}
need_header "$home" "home"
need_header "$(curl -fsS "http://${addr}/config")" "config"
need_header "$(curl -fsS "http://${addr}/logs")" "logs"
need_header "$(curl -fsS "http://${addr}/probe")" "probe"
need_header "$(curl -fsS "http://${addr}/graph/uplink")" "graph"
need_header "$(curl -fsS "http://${addr}/device/192.0.2.1")" "device"
# Host stats stay a tile under the lights when host collection is on.
if printf '%s\n' "$home" | grep -q 'id="devices"'; then
  printf '%s\n' "$home" | grep -q 'href="/device/host"'
  printf '%s\n' "$home" | grep -q -F 'Barnacle Host and Starlink(s)'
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
need "$iface" 'range=6h' '6h range choice'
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
resolver=""
i=0
while [ "$i" -lt 40 ]; do
  resolver="$(curl -fsS "http://${addr}/device/resolver")"
  if printf '%s\n' "$resolver" | grep -q 'id="section-check-resolver"' \
    && printf '%s\n' "$resolver" | grep -q 'id="section-check-resolver-miss"'; then
    break
  fi
  i=$((i + 1))
  sleep 1
done
printf '%s\n' "$resolver" | grep -q 'id="section-check-resolver"'
printf '%s\n' "$resolver" | grep -q 'id="section-check-resolver-miss"'
if printf '%s\n' "$resolver" | grep -q 'id="section-ping"'; then
  echo "check-only target page showed ping" >&2
  printf '%s\n' "$resolver" >&2
  exit 1
fi

# With no homeGraphs groups, the homepage draws per-target uplink and
# bandwidth graphs when a target is Display graph. Saving groups
# replaces those graphs. A visit group stays in the URL and is not
# written back to config.
cookie="$(mktemp)"
cfgpage="$(curl -fsS -c "$cookie" -b "$cookie" "http://${addr}/config")"
csrf="$(printf '%s\n' "$cfgpage" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -n 1)"
if [ -z "$csrf" ]; then
  echo "config page had no csrf token" >&2
  rm -f "$cookie"
  exit 1
fi
graphs='{"selectedGroup":"latency","groups":[{"id":"latency","title":"Latency","order":1,"graphs":[{"title":"Answer latency","series":[{"target":"up","metric":"ping_rtt_avg_ms"}]}]},{"id":"loss","title":"Loss","order":2,"graphs":[{"title":"Answer loss","series":[{"target":"up","metric":"ping_loss_percent"}]}]}]}'
curl -fsS -c "$cookie" -b "$cookie" -X POST "http://${addr}/config/homegraphs" \
  --data-urlencode "csrf=${csrf}" \
  --data-urlencode "homeGraphs=${graphs}" >/dev/null

grouped=""
i=0
while [ "$i" -lt 40 ]; do
  grouped="$(curl -fsS "http://${addr}/")"
  if printf '%s\n' "$grouped" | grep -q 'id="home-graphs"' \
    && printf '%s\n' "$grouped" | grep -q 'Answer latency' \
    && printf '%s\n' "$grouped" | grep -q 'data-chart'; then
    break
  fi
  i=$((i + 1))
  sleep 1
done
need "$grouped" 'id="home-graphs"' 'homepage graph groups'
need "$grouped" 'Answer latency' 'selected group title'
need "$grouped" 'up ping_rtt_avg_ms' 'group series legend'
need "$grouped" 'data-renderer="native"' 'native group renderer'
need "$grouped" 'id="lights"' 'lights stay above groups'
if printf '%s\n' "$grouped" | grep -q -F 'id="uplink"' \
  || printf '%s\n' "$grouped" | grep -q 'id="uplink-' \
  || printf '%s\n' "$grouped" | grep -q 'id="bandwidth-'; then
  echo "legacy uplink graph stayed after homeGraphs were saved" >&2
  printf '%s\n' "$grouped" >&2
  rm -f "$cookie"
  exit 1
fi
lights_at="$(printf '%s\n' "$grouped" | grep -n 'id="lights"' | head -n 1 | cut -d: -f1)"
graphs_at="$(printf '%s\n' "$grouped" | grep -n 'id="home-graphs"' | head -n 1 | cut -d: -f1)"
if [ -z "$lights_at" ] || [ -z "$graphs_at" ] || [ "$lights_at" -ge "$graphs_at" ]; then
  echo "graph groups are not below the lights" >&2
  printf '%s\n' "$grouped" >&2
  rm -f "$cookie"
  exit 1
fi

other="$(curl -fsS "http://${addr}/?group=loss&range=7d")"
need "$other" 'Answer loss' 'visit group title'
need "$other" 'data-range="7d"' 'visit group kept the range'
need "$other" 'class="on"' 'visit group highlighted the range'
saved="$(curl -fsS -H 'X-Barnacle-Request: 1' "http://${addr}/api/config")"
need "$saved" '"selectedGroup": "latency"' 'visit did not rewrite selectedGroup'
if printf '%s\n' "$saved" | grep -q '"selectedGroup": "loss"'; then
  echo "visit group was written to config" >&2
  printf '%s\n' "$saved" >&2
  rm -f "$cookie"
  exit 1
fi

unknown="$(curl -fsS "http://${addr}/?group=missing")"
need "$unknown" 'Unknown graph group missing' 'unknown group note'
need "$unknown" 'Answer latency' 'unknown group fallback'
rm -f "$cookie"
