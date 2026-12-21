#!/bin/sh
# SNMP poll plus Grafana provisioning. Barnacle polls snmpd. query_range
# returns a bandwidth point. Grafana loads the datasource and dashboard.
set -eu

cd "$(dirname "$0")/.."

. ./integration/config-dir.sh
prepare_ci_config

compose() {
  docker compose -f integration/compose.yaml --profile snmp "$@"
}

compose down -v --remove-orphans >/dev/null 2>&1 || true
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
start="$(date +%s)"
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
