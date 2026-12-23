#!/bin/sh
# Syslog and SNMP traps. Barnacle listens on 514/udp, 514/tcp, and 162/udp
# inside the container. The host ports are ephemeral, so this does not need
# the runner's syslog port to be free. A message on each socket is stored.
# linkDown marks switch/lo down; linkUp closes that outage.
set -eu

cd "$(dirname "$0")/.."

. ./integration/config-dir.sh
prepare_ci_config

export BARNACLE_DEBUG=1

compose() {
  docker compose -f integration/compose.yaml --profile syslog "$@"
}

compose down -v --remove-orphans >/dev/null 2>&1 || true
own_ci_dir "$CI_CONFIG_DIR"
compose up -d

cleanup() {
  compose logs barnacle snmp || true
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  remove_ci_dir "$CI_CONFIG_DIR"
}
trap cleanup EXIT

ready=0
i=0
while [ "$i" -lt 90 ]; do
  if compose logs barnacle 2>&1 | grep -q 'syslog udp' \
    && compose logs barnacle 2>&1 | grep -q 'trap udp'; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$ready" != 1 ]; then
  echo "receivers did not bind" >&2
  exit 1
fi

# compose port takes a number. The protocol is a flag, not "514/udp".
compose port --protocol udp barnacle 514 >/dev/null
compose port --protocol tcp barnacle 514 >/dev/null
compose port --protocol udp barnacle 162 >/dev/null

# The logs page shows the last 24 hours, so the timestamp has to be now.
stamp="$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"
udp="<13>1 ${stamp} ci-sender barnacle - - - barnacle-integration udp"
tcp="<13>1 ${stamp} ci-sender barnacle - - - barnacle-integration tcp"
compose exec -T answer sh -c "printf '%s\n' '$udp' | nc -u -w 1 barnacle 514"
compose exec -T answer sh -c "printf '%s\n' '$tcp' | nc -w 1 barnacle 514"

# The agent package is net-snmp. snmptrap is in net-snmp-tools. Retry while
# snmpd.sh still holds the apk database.
tools=0
i=0
while [ "$i" -lt 30 ]; do
  if compose exec -T snmp apk add --no-cache net-snmp-tools; then
    tools=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$tools" != 1 ]; then
  echo "net-snmp-tools did not install" >&2
  exit 1
fi

trap_ready=0
i=0
while [ "$i" -lt 15 ]; do
  if compose exec -T snmp snmptrap -v 2c -c public barnacle:162 0 1.3.6.1.6.3.1.1.5.3 1.3.6.1.2.1.2.2.1.1.1 i 1; then
    trap_ready=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$trap_ready" != 1 ]; then
  echo "linkDown was not sent" >&2
  exit 1
fi

addr="$(compose port barnacle 8080 | tr -d '[:space:]')"
found=0
page=""
i=0
while [ "$i" -lt 30 ]; do
  page="$(curl -fsS "http://${addr}/logs" || true)"
  if printf '%s' "$page" | grep -q 'barnacle-integration udp' \
    && printf '%s' "$page" | grep -q 'barnacle-integration tcp' \
    && printf '%s' "$page" | grep -q 'linkDown' \
    && printf '%s' "$page" | grep -q '>down<'; then
    found=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$found" != 1 ]; then
  echo "logs page did not record the events" >&2
  printf '%s\n' "$page" >&2
  exit 1
fi

status="$(curl -fsS "http://${addr}/status")"
printf '%s\n' "$status" | grep -q 'integration'
if ! compose logs barnacle 2>&1 | grep -q 'alert target=ci-sender name=integration state=critical'; then
  echo "notifier did not record the rule" >&2
  exit 1
fi

if ! compose exec -T snmp snmptrap -v 2c -c public barnacle:162 0 1.3.6.1.6.3.1.1.5.4 1.3.6.1.2.1.2.2.1.1.1 i 1; then
  echo "linkUp was not sent" >&2
  exit 1
fi

up=0
i=0
while [ "$i" -lt 30 ]; do
  page="$(curl -fsS "http://${addr}/logs" || true)"
  if printf '%s' "$page" | grep -q 'linkUp' && printf '%s' "$page" | grep -q '>up<'; then
    up=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$up" != 1 ]; then
  echo "interface did not recover" >&2
  printf '%s\n' "$page" >&2
  exit 1
fi

compose stop barnacle >/dev/null
out="$(compose run --rm -T --no-deps barnacle dump)"
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -F 'host=ci-sender' | grep -F 'barnacle-integration udp'
printf '%s\n' "$out" | grep -F 'host=ci-sender' | grep -F 'barnacle-integration tcp'
printf '%s\n' "$out" | grep -F 'name=linkDown'
printf '%s\n' "$out" | grep -F 'name=linkUp'
printf '%s\n' "$out" | grep -E 'interface device=[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ name=lo state=up'
printf '%s\n' "$out" | grep -E 'outage target=[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/lo' | grep -v 'duration=-'
printf '%s\n' "$out" | grep -F 'name=integration state=critical'
