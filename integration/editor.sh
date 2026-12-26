#!/bin/sh
# Config editor. Add a device through the HTTP API, add a second, restore
# the previous revision, and check the first device remains. Then probe
# the HTTP target (including the alternate web port), the SNMP agent, and
# the sshd fixture. The suggestion list should name those services.
set -eu

cd "$(dirname "$0")/.."

. ./integration/config-dir.sh
prepare_ci_config

compose() {
  docker compose -f integration/compose.yaml --profile snmp --profile editor "$@"
}

compose down -v --remove-orphans >/dev/null 2>&1 || true
own_ci_dir "$CI_CONFIG_DIR"
compose up -d

cleanup() {
  compose logs barnacle snmp web sshd || true
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  remove_ci_dir "$CI_CONFIG_DIR"
}
trap cleanup EXIT

addr=""
i=0
while [ "$i" -lt 90 ]; do
  addr="$(compose port barnacle 8080 2>/dev/null | tr -d '[:space:]' || true)"
  if [ -n "$addr" ] && curl -fsS "http://${addr}/config" >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ -z "$addr" ] || ! curl -fsS "http://${addr}/config" >/dev/null 2>&1; then
  echo "editor did not listen" >&2
  exit 1
fi

page="$(curl -fsS "http://${addr}/config")"
printf '%s' "$page" | grep -q 'Config sections'
printf '%s' "$page" | grep -q 'Save general'
page="$(curl -fsS "http://${addr}/config?section=targets")"
printf '%s' "$page" | grep -q 'Uplink graph'
printf '%s' "$page" | grep -q 'name="uplink" value="min"'
printf '%s' "$page" | grep -q 'name="uplink" value="avg"'
printf '%s' "$page" | grep -q 'name="uplink" value="max"'
printf '%s' "$page" | grep -q 'name="uplink" value="loss"'
printf '%s' "$page" | grep -q 'name="homeUplink"'
printf '%s' "$page" | grep -q 'name="homeBandwidth"'
printf '%s' "$page" | grep -q 'name="dependsOn"'
printf '%s' "$page" | grep -q 'name="ping"'
page="$(curl -fsS "http://${addr}/config?section=homegraphs")"
printf '%s' "$page" | grep -q 'Homepage graphs'

api() {
  curl -fsS -H 'X-Barnacle-Request: 1' -H 'Content-Type: application/json' "$@"
}

api -d '{"name":"editor-a","address":"192.0.2.50"}' "http://${addr}/api/config/target" >/dev/null
api -d '{"name":"editor-b","address":"192.0.2.51"}' "http://${addr}/api/config/target" >/dev/null

hist="$(curl -fsS -H 'X-Barnacle-Request: 1' "http://${addr}/api/config/history")"
id="$(printf '%s\n' "$hist" | grep -oE '[0-9]{8}T[0-9]{6}[0-9.TZ-]*' | head -n 1)"
if [ -z "$id" ]; then
  echo "history did not record a revision: ${hist}" >&2
  exit 1
fi
api -d "{\"id\":\"${id}\"}" "http://${addr}/api/config/history/restore" >/dev/null

cfg="$(curl -fsS -H 'X-Barnacle-Request: 1' "http://${addr}/api/config")"
printf '%s' "$cfg" | grep -q '"name": "editor-a"'
if printf '%s' "$cfg" | grep -q '"name": "editor-b"'; then
  echo "restore left editor-b in the active config" >&2
  exit 1
fi
curl -fsS "http://${addr}/" | grep -q 'editor-a'

api -d '{"name":"editor-a","address":"192.0.2.50","checks":[{"name":"editor-web","kind":"http","url":"http://192.0.2.50:8080/"}]}' "http://${addr}/api/config/target" >/dev/null
cfg="$(curl -fsS -H 'X-Barnacle-Request: 1' "http://${addr}/api/config")"
printf '%s' "$cfg" | grep -q '"name": "editor-web"'
printf '%s' "$cfg" | grep -q '192.0.2.50:8080'
page="$(curl -fsS "http://${addr}/config?section=targets")"
printf '%s' "$page" | grep -q 'editor-web'
printf '%s' "$page" | grep -q 'no ping\|ping'

found=0
i=0
while [ "$i" -lt 40 ]; do
  end="$(date +%s)"
  start="$((end - 600))"
  body="$(curl -fsS --get "http://${addr}/api/v1/query_range" \
    --data-urlencode 'query=ping_unreachable{target="192.0.2.50"}' \
    --data-urlencode "start=${start}" \
    --data-urlencode "end=${end}" \
    --data-urlencode 'step=1' || true)"
  if printf '%s' "$body" | grep -q 'ping_unreachable' && printf '%s' "$body" | grep -q '192.0.2.50'; then
    found=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$found" != 1 ]; then
  echo "editor-a was not polled" >&2
  exit 1
fi

ready=0
i=0
while [ "$i" -lt 90 ]; do
  end="$(date +%s)"
  start="$((end - 600))"
  web_body="$(curl -fsS --get "http://${addr}/api/v1/query_range" \
    --data-urlencode 'query=http_ok{check="web"}' \
    --data-urlencode "start=${start}" \
    --data-urlencode "end=${end}" \
    --data-urlencode 'step=1' || true)"
  snmp_body="$(curl -fsS --get "http://${addr}/api/v1/query_range" \
    --data-urlencode 'query=if_in_octets_per_second' \
    --data-urlencode "start=${start}" \
    --data-urlencode "end=${end}" \
    --data-urlencode 'step=1' || true)"
  if printf '%s' "$web_body" | grep -q 'http_ok' && printf '%s' "$snmp_body" | grep -q 'if_in_octets_per_second'; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$ready" != 1 ]; then
  echo "web or snmp was not ready for the probe" >&2
  exit 1
fi

# webd.sh and sshd-probe.sh install packages at container start, so wait
# until the alternate HTTP port and SSH banner port are actually listening.
listen=0
i=0
while [ "$i" -lt 90 ]; do
  web8000=0
  ssh22=0
  if compose exec -T barnacle wget -q -O /dev/null "http://web:8000/"; then
    web8000=1
  fi
  if compose logs sshd 2>&1 | grep -q 'Server listening'; then
    ssh22=1
  fi
  if [ "$web8000" = 1 ] && [ "$ssh22" = 1 ]; then
    listen=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$listen" != 1 ]; then
  echo "web:8000 or sshd:22 was not listening for the probe" >&2
  exit 1
fi

web_probe="$(api -d '{"host":"web"}' "http://${addr}/api/probe")"
printf '%s' "$web_probe" | grep -q '"kind": "http"'
printf '%s' "$web_probe" | grep -q 'https://web'
printf '%s' "$web_probe" | grep -q 'http://web:8000'
snmp_probe="$(api -d '{"host":"snmp"}' "http://${addr}/api/probe")"
printf '%s' "$snmp_probe" | grep -q '"kind": "snmp"'
printf '%s' "$snmp_probe" | grep -q 'interfaces:'
ssh_probe="$(api -d '{"host":"sshd"}' "http://${addr}/api/probe")"
printf '%s' "$ssh_probe" | grep -q '"kind": "ssh"'
printf '%s' "$ssh_probe" | grep -q 'SSH-2.0-'

echo "editor ok"
