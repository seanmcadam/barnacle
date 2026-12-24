#!/bin/sh
# SNMP poll plus Grafana provisioning. Barnacle polls snmpd. query_range
# returns a bandwidth point. Grafana loads the datasource and dashboard.
set -eu

cd "$(dirname "$0")/.."

. ./integration/config-dir.sh
prepare_ci_config
# web answers ping and has no SNMP agent, so a poll records snmp_ok 0
# without taking the target down. The shared fixture cannot add this
# target: ping.sh treats any "snmp: dial" log as a blackhole leak, and
# two entries cannot share the answer address.
python3 - "$CI_CONFIG_DIR/config.json" <<'PY'
import json, sys
path = sys.argv[1]
with open(path) as f:
    cfg = json.load(f)
cfg["targets"].append({
    "name": "snmpfail",
    "address": "web",
    "display": "status",
    "downAfter": 30,
    "upAfter": 1,
    "snmp": {
        "port": 1161,
        "version": "2c",
        "community": "public",
        "timeout": "1s",
        "retries": 0,
        "interfaces": [{"name": "eth0", "index": 1, "metrics": []}],
    },
})
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PY

compose() {
  docker compose -f integration/compose.yaml --profile snmp "$@"
}

compose down -v --remove-orphans >/dev/null 2>&1 || true
own_ci_dir "$CI_CONFIG_DIR"
compose up -d

cleanup() {
  compose logs barnacle snmp grafana || true
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  remove_ci_dir "$CI_CONFIG_DIR"
}
trap cleanup EXIT

ready=0
i=0
while [ "$i" -lt 90 ]; do
  if compose logs barnacle 2>&1 | grep -q 'outage open target=192.0.2.1'; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$ready" != 1 ]; then
  echo "barnacle did not start" >&2
  exit 1
fi

addr="$(compose port barnacle 8080 | tr -d '[:space:]')"
# query_range rejects start == end. Back the window up one second so the
# first poll is a valid range even when it lands in the same unix second.
start="$(($(date +%s) - 1))"
found=0
i=0
body=""
while [ "$i" -lt 90 ]; do
  end="$(date +%s)"
  body="$(curl -fsS "http://${addr}/api/v1/query_range?query=if_in_octets_per_second%7Binterface%3D%22lo%22%7D&start=${start}&end=${end}&step=1" || true)"
  if printf '%s' "$body" | grep -q '"resultType": "matrix"' && printf '%s' "$body" | grep -q 'if_in_octets_per_second'; then
    if printf '%s' "$body" | grep -q '"values"'; then
      found=1
      printf '%s\n' "$body"
      break
    fi
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$found" != 1 ]; then
  echo "query_range did not return bandwidth" >&2
  printf '%s\n' "$body" >&2
  exit 1
fi
if printf '%s' "$body" | grep -Eq '"target":[[:space:]]*"switch"'; then
  echo "bandwidth series still labeled with the config name" >&2
  exit 1
fi
if ! printf '%s' "$body" | grep -Eq '"target":[[:space:]]*"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"'; then
  echo "bandwidth series target is not a canonical IP" >&2
  printf '%s\n' "$body" >&2
  exit 1
fi

labels="$(curl -fsS "http://${addr}/api/v1/labels")"
printf '%s\n' "$labels"
printf '%s\n' "$labels" | grep -q '"target"'
printf '%s\n' "$labels" | grep -q '"interface"'

# On-demand scan of the SNMP switch records interface rates for the
# canonical IP. The scheduled poll already wrote the same series; the
# scan must still finish and keep those labels.
cookie="$(mktemp)"
scanpage="$(curl -fsS -c "$cookie" -b "$cookie" "http://${addr}/device/switch/scan")"
csrf="$(printf '%s\n' "$scanpage" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -n 1)"
if [ -z "$csrf" ]; then
  echo "scan page had no csrf token" >&2
  rm -f "$cookie"
  exit 1
fi
scanbody="$(curl -fsS --max-time 30 -c "$cookie" -b "$cookie" -X POST "http://${addr}/device/switch/scan" \
  --data-urlencode "csrf=${csrf}")"
rm -f "$cookie"
if ! printf '%s\n' "$scanbody" | grep -q 'snmp-rates' || ! printf '%s\n' "$scanbody" | grep -q 'interfaces:'; then
  echo "on-demand scan did not record interface rates" >&2
  printf '%s\n' "$scanbody" >&2
  exit 1
fi
scan_start="$(date +%s)"
scan_end="$((scan_start + 5))"
scan_series="$(curl -fsS "http://${addr}/api/v1/query_range?query=if_in_octets_per_second%7Binterface%3D%22lo%22%7D&start=${start}&end=${scan_end}&step=1" || true)"
if ! printf '%s' "$scan_series" | grep -q 'if_in_octets_per_second'; then
  echo "query_range lost bandwidth after the on-demand scan" >&2
  printf '%s\n' "$scan_series" >&2
  exit 1
fi
if printf '%s' "$scan_series" | grep -Eq '"target":[[:space:]]*"switch"'; then
  echo "on-demand scan labeled bandwidth with the config name" >&2
  exit 1
fi

switch_page="$(curl -fsS "http://${addr}/device/switch")"
if ! printf '%s\n' "$switch_page" | grep -q '/interface/'; then
  echo "target page did not link to a scanned interface" >&2
  printf '%s\n' "$switch_page" >&2
  exit 1
fi
iface_href="$(printf '%s\n' "$switch_page" | sed -n 's/.*href="\([^"]*\/interface\/[^"]*\)".*/\1/p' | grep -v '/interface/lo$' | head -n 1)"
if [ -z "$iface_href" ]; then
  iface_href="$(printf '%s\n' "$switch_page" | sed -n 's/.*href="\([^"]*\/interface\/lo\)".*/\1/p' | head -n 1)"
fi
if [ -z "$iface_href" ]; then
  echo "target page had no interface href" >&2
  printf '%s\n' "$switch_page" >&2
  exit 1
fi
iface_page="$(curl -fsS "http://${addr}${iface_href}")"
if ! printf '%s\n' "$iface_page" | grep -q 'if_in_octets_per_second' \
  || ! printf '%s\n' "$iface_page" | grep -q 'if_in_errors_per_second' \
  || ! printf '%s\n' "$iface_page" | grep -q 'id="bandwidth"' \
  || ! printf '%s\n' "$iface_page" | grep -q 'id="errors"'; then
  echo "interface page did not graph bandwidth and errors" >&2
  printf '%s\n' "$iface_page" >&2
  exit 1
fi
iface_name="${iface_href##*/interface/}"
iface_q="$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$iface_name")"
graph_end="$((scan_end + 5))"
for metric in if_in_octets_per_second if_out_octets_per_second if_in_errors_per_second if_out_errors_per_second; do
  graph_body="$(curl -fsS "http://${addr}/api/v1/query_range?query=${metric}%7Binterface%3D%22${iface_q}%22%7D&start=${start}&end=${graph_end}&step=1" || true)"
  if ! printf '%s' "$graph_body" | grep -q "$metric" || ! printf '%s' "$graph_body" | grep -q '"values"'; then
    echo "query_range did not return $metric for scanned interface $iface_name" >&2
    printf '%s\n' "$graph_body" >&2
    exit 1
  fi
done

gaddr="$(compose port grafana 3000 | tr -d '[:space:]')"
gready=0
i=0
sources=""
search=""
while [ "$i" -lt 90 ]; do
  if curl -fsS "http://${gaddr}/api/health" >/dev/null 2>&1; then
    sources="$(curl -fsS -u admin:admin "http://${gaddr}/api/datasources" || true)"
    search="$(curl -fsS -u admin:admin "http://${gaddr}/api/search?query=Barnacle" || true)"
    if printf '%s' "$sources" | grep -q 'prometheus' \
      && printf '%s' "$sources" | grep -q 'http://barnacle:8080' \
      && printf '%s' "$search" | grep -q 'barnacle'; then
      gready=1
      break
    fi
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$gready" != 1 ]; then
  echo "grafana provisioning did not load" >&2
  printf 'datasources %s\n' "$sources" >&2
  printf 'search %s\n' "$search" >&2
  exit 1
fi
printf '%s\n' "$sources"
printf '%s\n' "$search"

ok=0
i=0
okbody=""
while [ "$i" -lt 40 ]; do
  end="$(date +%s)"
  okbody="$(curl -fsS "http://${addr}/api/v1/query_range?query=snmp_ok%7Binterface%3D%22lo%22%7D&start=${start}&end=${end}&step=1" || true)"
  if printf '%s' "$okbody" | grep -q 'snmp_ok' && printf '%s' "$okbody" | grep -q '"values"'; then
    ok=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$ok" != 1 ]; then
  echo "query_range did not return snmp_ok" >&2
  printf '%s\n' "$okbody" >&2
  exit 1
fi

i=0
home=""
page=""
while [ "$i" -lt 40 ]; do
  home="$(curl -fsS "http://${addr}/")"
  page="$(curl -fsS "http://${addr}/device/snmpfail" || true)"
  if printf '%s\n' "$home" | grep -q 'snmpfail' \
    && printf '%s\n' "$home" | grep -q 'SNMP is not answering' \
    && printf '%s\n' "$home" | grep -q 'light-yellow' \
    && printf '%s\n' "$page" | grep -q 'SNMP is not answering' \
    && printf '%s\n' "$page" | grep -q 'not answering'; then
    break
  fi
  i=$((i + 1))
  sleep 1
done
if ! printf '%s\n' "$home" | grep -q 'SNMP is not answering'; then
  echo "homepage did not show the failing SNMP target as yellow" >&2
  printf '%s\n' "$home" >&2
  exit 1
fi
if ! printf '%s\n' "$page" | grep -q 'not answering'; then
  echo "target page did not show the failing SNMP interface" >&2
  printf '%s\n' "$page" >&2
  exit 1
fi
