#!/bin/sh
# Checks for the dev-stack and production Compose fixes.
#
# scripts/dev.sh is run with BARNACLE_DEV_PLAN=1, so Docker is not started.
# The production and dev Compose files are rendered with `docker compose
# config` when the plugin is available.
#
# Not a substitute for scripts/dev-smoke.sh. scripts/test.sh unit runs this
# before go test.

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
DEV=$ROOT/scripts/dev.sh
cd "$ROOT"

fail() {
  printf 'stack.test: %s\n' "$*" >&2
  exit 1
}

eq() {
  if [ "$1" != "$2" ]; then
    printf 'stack.test: %s\n want [%s]\n  got [%s]\n' "$3" "$2" "$1" >&2
    exit 1
  fi
}

sh -n "$DEV"
if command -v bash >/dev/null 2>&1; then
  bash -n "$DEV"
fi

if ! grep -F -q -- '- barnacle-config:/config' compose.yaml; then
  fail "compose.yaml does not mount barnacle-config at /config"
fi
if ! grep -F -q -- '- barnacle-data:/data' compose.yaml; then
  fail "compose.yaml does not mount barnacle-data at /data"
fi
if ! grep -F -q -- '- barnacle-configs:/configs' compose.yaml; then
  fail "compose.yaml does not mount barnacle-configs at /configs"
fi
for name in barnacle-config barnacle-data barnacle-configs; do
  if ! grep -E -q "^  ${name}:$" compose.yaml; then
    fail "compose.yaml is missing volume ${name}"
  fi
done
if ! grep -F -q -- '${BARNACLE_DEV_DIR}/data:/data' compose.dev.yaml; then
  fail "compose.dev.yaml does not mount /data"
fi
if ! grep -F -q -- '${BARNACLE_DEV_DIR}/configs:/configs' compose.dev.yaml; then
  fail "compose.dev.yaml does not mount /configs"
fi
if grep -F -q 'BARNACLE_DEV_BIND:-127.0.0.1' compose.dev.yaml; then
  fail "compose.dev.yaml still pins the default listen address"
fi
if ! grep -F -q 'BARNACLE_LISTEN: ${BARNACLE_LISTEN:-}' compose.dev.yaml; then
  fail "compose.dev.yaml does not pass BARNACLE_LISTEN through"
fi

DEV_DIR=$(mktemp -d)
trap 'rm -rf "$DEV_DIR"' EXIT

unset BARNACLE_DEV_GRAFANA BARNACLE_DEV_HOST_STATS BARNACLE_LISTEN \
  BARNACLE_DEV_BIND BARNACLE_DEV_PORT BARNACLE_DEV_GRAFANA_PORT || true

plan() {
  env \
    BARNACLE_DEV_DIR="$DEV_DIR" \
    BARNACLE_DEV_PLAN=1 \
    BARNACLE_DEV_GRAFANA="${BARNACLE_DEV_GRAFANA-}" \
    BARNACLE_DEV_HOST_STATS="${BARNACLE_DEV_HOST_STATS-}" \
    BARNACLE_LISTEN="${BARNACLE_LISTEN-}" \
    BARNACLE_DEV_BIND="${BARNACLE_DEV_BIND-}" \
    BARNACLE_DEV_PORT="${BARNACLE_DEV_PORT-}" \
    BARNACLE_DEV_GRAFANA_PORT="${BARNACLE_DEV_GRAFANA_PORT-}" \
    "$DEV" "$@"
}

must_fail() {
  if "$@" >/dev/null 2>&1; then
    fail "expected failure: $*"
  fi
}

field() {
  awk -F= -v k="$1" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$DEV_DIR/stack.env"
}

first() {
  printf '%s\n' "$1" | awk 'NR == 1 { print; exit }'
}

reset() {
  rm -rf "$DEV_DIR"
  mkdir -p "$DEV_DIR"
}

write_listen() {
  mkdir -p "$DEV_DIR/config"
  cat > "$DEV_DIR/config/config.json" <<EOF
{
  "storagePath": "/data",
  "listen": "$1",
  "interval": "30s"
}
EOF
}

reset
eq "$(plan up)" "plan up grafana=0 host_stats=0 port=8080 bind=127.0.0.1 listen=config" "plain up"
eq "$(field GRAFANA)" "0" "saved grafana"
eq "$(field HOST_STATS)" "0" "saved host"
eq "$(field LISTEN_OVERRIDE)" "" "no listen pin"

eq "$(plan up --grafana --host-stats)" "plan up grafana=1 host_stats=1 port=8080 bind=127.0.0.1 listen=config" "flags on"
eq "$(field GRAFANA)" "1" "grafana saved on"
eq "$(field HOST_STATS)" "1" "host saved on"
eq "$(plan restart)" "plan restart grafana=1 host_stats=1 port=8080 bind=127.0.0.1" "restart keeps switches"
eq "$(plan up)" "plan up grafana=0 host_stats=0 port=8080 bind=127.0.0.1 listen=config" "plain up clears switches"
eq "$(plan restart)" "plan restart grafana=0 host_stats=0 port=8080 bind=127.0.0.1" "restart follows the new up"

eq "$(plan up --grafana --host-stats --port 9090)" "plan up grafana=1 host_stats=1 port=9090 bind=127.0.0.1 listen=file:127.0.0.1:9090" "port flag"
eq "$(plan up --grafana-port 3001)" "plan up grafana=0 host_stats=0 port=9090 bind=127.0.0.1 listen=config" "port remembered, switches off"
eq "$(field PORT)" "9090" "port stayed"
eq "$(field GRAFANA_PORT)" "3001" "grafana port stayed"

down=$(plan down)
case $down in
  "plan down grafana=0 host_stats=0"*) ;;
  *) fail "down plan: $down" ;;
esac
printf '%s\n' "$down" | grep -F -q "stopped" || fail "down did not report stopped"
if [ -e "$DEV_DIR/stack.env" ]; then
  fail "down left stack.env"
fi
eq "$(plan up)" "plan up grafana=0 host_stats=0 port=8080 bind=127.0.0.1 listen=config" "up after down is a fresh stack"

eq "$(plan up --grafana --host-stats)" "plan up grafana=1 host_stats=1 port=8080 bind=127.0.0.1 listen=config" "enable again"
down=$(plan down)
case $down in
  "plan down grafana=1 host_stats=1"*) ;;
  *) fail "down did not see the enabled stack: $down" ;;
esac
if [ -e "$DEV_DIR/stack.env" ]; then
  fail "down left stack.env after an enabled stack"
fi

reset
eq "$(BARNACLE_DEV_GRAFANA=1 BARNACLE_DEV_HOST_STATS=1 plan up)" "plan up grafana=1 host_stats=1 port=8080 bind=127.0.0.1 listen=config" "env on"
eq "$(BARNACLE_DEV_GRAFANA=0 BARNACLE_DEV_HOST_STATS=0 plan up)" "plan up grafana=0 host_stats=0 port=8080 bind=127.0.0.1 listen=config" "env off"
eq "$(BARNACLE_DEV_GRAFANA=0 plan up --grafana)" "plan up grafana=1 host_stats=0 port=8080 bind=127.0.0.1 listen=config" "flag beats env off"
eq "$(BARNACLE_DEV_GRAFANA=1 BARNACLE_DEV_HOST_STATS=1 plan up --no-grafana --no-host-stats)" "plan up grafana=0 host_stats=0 port=8080 bind=127.0.0.1 listen=config" "no flags beat env on"
eq "$(plan up --grafana --no-grafana --host-stats --no-host-stats)" "plan up grafana=0 host_stats=0 port=8080 bind=127.0.0.1 listen=config" "last off flag wins"
eq "$(plan up --no-grafana --grafana --no-host-stats --host-stats)" "plan up grafana=1 host_stats=1 port=8080 bind=127.0.0.1 listen=config" "last on flag wins"
eq "$(plan up)" "plan up grafana=0 host_stats=0 port=8080 bind=127.0.0.1 listen=config" "clear before restart env check"
eq "$(BARNACLE_DEV_GRAFANA=1 BARNACLE_DEV_HOST_STATS=1 plan restart)" "plan restart grafana=0 host_stats=0 port=8080 bind=127.0.0.1" "restart ignores toggle env"

must_fail plan up --no-such
must_fail plan up --port
must_fail plan up --bind
must_fail env BARNACLE_DEV_GRAFANA=yes BARNACLE_DEV_DIR="$DEV_DIR" BARNACLE_DEV_PLAN=1 "$DEV" up
must_fail env BARNACLE_DEV_GRAFANA=yes BARNACLE_DEV_DIR="$DEV_DIR" BARNACLE_DEV_PLAN=1 "$DEV" restart
must_fail env BARNACLE_DEV_HOST_STATS=2 BARNACLE_DEV_DIR="$DEV_DIR" BARNACLE_DEV_PLAN=1 "$DEV" status

reset
write_listen ":8080"
eq "$(plan up --bind 127.0.0.1 --port 9090)" "plan up grafana=0 host_stats=0 port=9090 bind=127.0.0.1 listen=file:127.0.0.1:9090" "flag listen"
eq "$(field LISTEN_OVERRIDE)" "" "flag does not pin env"
eq "$(awk -F '"' '$2 == "listen" { print $4; exit }' "$DEV_DIR/config/config.json")" "127.0.0.1:9090" "listen rewritten"
if ! grep -F -q '"storagePath": "/data"' "$DEV_DIR/config/config.json"; then
  fail "listen rewrite dropped storagePath"
fi
if ! grep -F -q '"interval": "30s"' "$DEV_DIR/config/config.json"; then
  fail "listen rewrite dropped interval"
fi
eq "$(first "$(plan status)")" "http://127.0.0.1:9090/" "status uses rewritten listen"

write_listen ":8080"
eq "$(BARNACLE_DEV_PORT=9092 plan up)" "plan up grafana=0 host_stats=0 port=9092 bind=127.0.0.1 listen=env:127.0.0.1:9092" "port env pin"
eq "$(awk -F '"' '$2 == "listen" { print $4; exit }' "$DEV_DIR/config/config.json")" ":8080" "env pin leaves the file"
eq "$(field LISTEN_OVERRIDE)" "127.0.0.1:9092" "pin saved"
eq "$(first "$(plan status)")" "http://127.0.0.1:9092/" "status uses the pin"
eq "$(plan up)" "plan up grafana=0 host_stats=0 port=9092 bind=127.0.0.1 listen=config" "next up drops the pin"
eq "$(field LISTEN_OVERRIDE)" "" "pin cleared"
eq "$(first "$(plan status)")" "http://127.0.0.1:8080/" "status falls back to saved listen"

write_listen ":9095"
eq "$(first "$(plan status)")" "http://127.0.0.1:9095/" "status uses saved :9095"
eq "$(BARNACLE_LISTEN=127.0.0.1:9093 plan up)" "plan up grafana=0 host_stats=0 port=9092 bind=127.0.0.1 listen=env:127.0.0.1:9093" "BARNACLE_LISTEN pin"
eq "$(awk -F '"' '$2 == "listen" { print $4; exit }' "$DEV_DIR/config/config.json")" ":9095" "BARNACLE_LISTEN leaves the file"
eq "$(BARNACLE_LISTEN=127.0.0.1:9093 plan up --port 9094)" "plan up grafana=0 host_stats=0 port=9094 bind=127.0.0.1 listen=file:127.0.0.1:9094" "flag beats BARNACLE_LISTEN"
eq "$(field LISTEN_OVERRIDE)" "" "flag cleared the pin"
eq "$(awk -F '"' '$2 == "listen" { print $4; exit }' "$DEV_DIR/config/config.json")" "127.0.0.1:9094" "flag wrote the file"
eq "$(BARNACLE_DEV_BIND=127.0.0.2 BARNACLE_DEV_PORT=9096 plan up)" "plan up grafana=0 host_stats=0 port=9096 bind=127.0.0.2 listen=env:127.0.0.2:9096" "bind and port env"

write_listen ":8080"
eq "$(plan up --bind 0.0.0.0)" "plan up grafana=0 host_stats=0 port=9096 bind=0.0.0.0 listen=file:0.0.0.0:9096" "all interfaces"
eq "$(first "$(plan status)")" "http://127.0.0.1:9096/" "printed URL stays on localhost"

printf '%s\n' keep > "$DEV_DIR/keep"
plan up --grafana >/dev/null
plan down >/dev/null
if [ ! -f "$DEV_DIR/keep" ]; then
  fail "down removed a file in the dev directory"
fi
if [ -e "$DEV_DIR/stack.env" ]; then
  fail "down left stack.env beside kept files"
fi
if [ ! -f "$DEV_DIR/config/config.json" ]; then
  fail "down removed the config"
fi

run_compose() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    docker compose "$@"
    return
  fi
  if [ -x /usr/libexec/docker/cli-plugins/docker-compose ]; then
    /usr/libexec/docker/cli-plugins/docker-compose "$@"
    return
  fi
  return 127
}

if run_compose version >/dev/null 2>&1; then
  rendered=$(BARNACLE_LISTEN= run_compose -f "$ROOT/compose.yaml" config)
  for target in /config /data /configs; do
    if ! printf '%s\n' "$rendered" | grep -F -q "target: ${target}"; then
      fail "rendered compose.yaml missing target ${target}"
    fi
  done
  for name in barnacle-config barnacle-data barnacle-configs; do
    if ! printf '%s\n' "$rendered" | grep -F -q "source: ${name}"; then
      fail "rendered compose.yaml missing volume ${name}"
    fi
  done

  dev_rendered=$(BARNACLE_LISTEN= BARNACLE_DEV_DIR="$DEV_DIR" run_compose -f "$ROOT/compose.dev.yaml" config)
  if printf '%s\n' "$dev_rendered" | grep -F 'BARNACLE_LISTEN' | grep -F '127.0.0.1:8080' >/dev/null; then
    fail "rendered dev compose pins 127.0.0.1:8080"
  fi
  pinned=$(BARNACLE_LISTEN=127.0.0.1:9090 BARNACLE_DEV_DIR="$DEV_DIR" run_compose -f "$ROOT/compose.dev.yaml" config)
  if ! printf '%s\n' "$pinned" | grep -E -q 'BARNACLE_LISTEN[=:][[:space:]]*"?127\.0\.0\.1:9090"?'; then
    fail "rendered dev compose dropped an explicit BARNACLE_LISTEN"
  fi
else
  echo "stack.test: docker compose not available; skipped render check" >&2
fi

echo "stack.test: ok"
