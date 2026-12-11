#!/bin/sh
# DNS and HTTP checks. The web container serves HTTPS with a 30-day
# certificate and answers DNS for barnacle.test. Barnacle records status,
# timings, certificate days, and the lookup. Host stats come from the
# container's own /proc.
set -eu

cd "$(dirname "$0")/.."

. ./integration/config-dir.sh
prepare_ci_config

compose() {
  docker compose -f integration/compose.yaml "$@"
}

compose down -v --remove-orphans >/dev/null 2>&1 || true
compose up -d

cleanup() {
  compose logs barnacle web || true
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

query() {
  end="$(date +%s)"
  start="$((end - 600))"
  curl -fsS --get "http://${addr}/api/v1/query_range" \
    --data-urlencode "query=$1" \
    --data-urlencode "start=${start}" \
    --data-urlencode "end=${end}" \
    --data-urlencode "step=1" || true
}

has_series() {
  body="$(query "$1")"
  printf '%s' "$body" | grep -q '"resultType": "matrix"' \
    && printf '%s' "$body" | grep -q "$2"
}

want_value() {
  body="$(query "$1")"
  printf '%s' "$body" | grep -q "$2" && printf '%s' "$body" | grep -q "$3"
}

found=0
i=0
cert=""
while [ "$i" -lt 90 ]; do
  cert="$(query 'http_cert_days{target="web"}')"
  if want_value 'http_ok{target="web"}' 'http_ok' '"1"' \
    && want_value 'dns_ok{target="resolver"}' 'dns_ok' '"1"' \
    && want_value 'http_status_code{target="web"}' 'http_status_code' '"200"' \
    && has_series 'http_total_ms{target="web"}' 'http_total_ms' \
    && has_series 'http_dns_ms{target="web"}' 'http_dns_ms' \
    && has_series 'http_connect_ms{target="web"}' 'http_connect_ms' \
    && has_series 'http_tls_ms{target="web"}' 'http_tls_ms' \
    && has_series 'http_ttfb_ms{target="web"}' 'http_ttfb_ms' \
    && has_series 'http_cert_valid{target="web"}' 'http_cert_valid' \
    && has_series 'dns_lookup_ms{target="resolver"}' 'dns_lookup_ms' \
    && has_series 'host_mem_total_bytes{target="host"}' 'host_mem_total_bytes' \
    && has_series 'host_cpu_percent{target="host"}' 'host_cpu_percent' \
    && has_series 'host_disk_total_bytes{target="host"}' 'host_disk_total_bytes' \
    && printf '%s' "$cert" | grep -q 'http_cert_days'; then
    found=1
    break
  fi
  i=$((i + 1))
  sleep 2
done
if [ "$found" != 1 ]; then
  echo "service checks did not record" >&2
  for q in \
    'http_ok{target="web"}' \
    'dns_ok{target="resolver"}' \
    'http_status_code{target="web"}' \
    'http_cert_days{target="web"}' \
    'host_cpu_percent{target="host"}' \
    'host_mem_total_bytes{target="host"}' \
    'host_disk_total_bytes{target="host"}'
  do
    echo "---- $q" >&2
    query "$q" >&2 || true
  done
  exit 1
fi

days="$(printf '%s' "$cert" | grep -o '"[0-9][0-9.]*"' | tail -n 1 | tr -d '"')"
echo "cert days=$days"
awk -v days="$days" 'BEGIN { if (!(days+0 >= 29 && days+0 <= 31)) exit 1 }' || {
  echo "certificate days $days are outside 29..31" >&2
  printf '%s\n' "$cert" >&2
  exit 1
}

web="$(curl -fsS "http://${addr}/device/web")"
printf '%s\n' "$web" | grep -q 'id="metrics-HTTP"'
printf '%s\n' "$web" | grep -q 'certificate days'
resolver="$(curl -fsS "http://${addr}/device/resolver")"
printf '%s\n' "$resolver" | grep -q 'id="metrics-DNS"'
host="$(curl -fsS "http://${addr}/device/host")"
printf '%s\n' "$host" | grep -q 'id="metrics-Host"'
printf '%s\n' "$host" | grep -q 'memory total bytes'

compose stop barnacle
dump="$(compose run --rm -T --no-deps barnacle dump)"
printf '%s\n' "$dump"
printf '%s\n' "$dump" | grep -F 'device target=web state=up'
printf '%s\n' "$dump" | grep -F 'device target=resolver state=up'
# The dump prints the sample time between the target and the value.
printf '%s\n' "$dump" | grep -E 'sample series=http_ok target=web .* value=1$'
printf '%s\n' "$dump" | grep -E 'sample series=dns_ok target=resolver .* value=1$'
