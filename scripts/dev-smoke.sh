#!/bin/sh
# Smoke the local dev workflow.
#
# Uses the barnacle:ci image from scripts/test.sh docker. It does not build.
# A generated config points at an Alpine container on the Docker bridge.
# The home page must name that target. Save, restore, export, and import
# round-trip the pretty JSON. A config that fails validation does not
# replace the active file.
#
# Not part of scripts/test.sh all. CI on amd64 runs it after the image exists.

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

if ! command -v curl >/dev/null 2>&1; then
  echo "dev-smoke: curl is required" >&2
  exit 1
fi
if ! command -v docker >/dev/null 2>&1; then
  echo "dev-smoke: docker is required" >&2
  exit 1
fi

TMP=$(mktemp -d)
PORT=18080
while curl -fsS --max-time 1 -o /dev/null "http://127.0.0.1:${PORT}/" 2>/dev/null; do
  PORT=$((PORT + 1))
  if [ "$PORT" -gt 18120 ]; then
    echo "dev-smoke: no free port" >&2
    exit 1
  fi
done

export BARNACLE_DEV_DIR=$TMP
export BARNACLE_DEV_PROJECT=barnacle-dev-smoke
export BARNACLE_DEV_PORT=$PORT
export BARNACLE_DEV_BIND=127.0.0.1
export BARNACLE_DEV_IMAGE=${BARNACLE_DEV_IMAGE:-barnacle:ci}
export BARNACLE_DEV_SKIP_BUILD=1

DEV=$ROOT/scripts/dev.sh
TARGET=barnacle-dev-smoke-target
URL="http://127.0.0.1:${PORT}/"
started=0

# After the container starts, bind mounts are owned by UID 10001 and
# mode 0700/0600, so the host user reads them through a throwaway container.
read_dev() {
  docker run --rm -v "$TMP":/d:ro alpine:3.25 cat "/d/$1"
}

same_dev() {
  a=$(mktemp)
  b=$(mktemp)
  read_dev "$1" > "$a"
  read_dev "$2" > "$b"
  cmp -s "$a" "$b"
  status=$?
  rm -f "$a" "$b"
  return "$status"
}

exists_dev() {
  docker run --rm -v "$TMP":/d:ro alpine:3.25 test -e "/d/$1"
}

cleanup() {
  status=$?
  if [ "$status" -ne 0 ] && [ "$started" = 1 ]; then
    "$DEV" logs || true
  fi
  "$DEV" down || true
  docker rm -f "$TARGET" >/dev/null 2>&1 || true
  # Barnacle creates config/keys as UID 10001 mode 0700. The host user
  # cannot walk that directory, so make the tree removable before deleting it.
  if [ -d "$TMP" ]; then
    docker run --rm -v "$TMP":/c alpine:3.25 \
      sh -c "chmod -R a+rwx /c && chown -R $(id -u):$(id -g) /c" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP"
  exit "$status"
}
trap cleanup EXIT

"$DEV" --help >/dev/null
"$DEV" help >/dev/null
if "$DEV" >/dev/null 2>&1; then
  echo "dev-smoke: no command should fail" >&2
  exit 1
fi
if "$DEV" nosuch >/dev/null 2>&1; then
  echo "dev-smoke: unknown command should fail" >&2
  exit 1
fi
if "$DEV" config new >/dev/null 2>&1; then
  echo "dev-smoke: config new without a name should fail" >&2
  exit 1
fi
if "$DEV" config new '../x' --host >/dev/null 2>&1; then
  echo "dev-smoke: config name ../x should fail" >&2
  exit 1
fi

if ! docker image inspect "$BARNACLE_DEV_IMAGE" >/dev/null 2>&1; then
  echo "dev-smoke: image ${BARNACLE_DEV_IMAGE} not found; run scripts/test.sh docker" >&2
  exit 1
fi

example=$ROOT/deploy/examples/lan.json
if grep -E '192\.168\.|10\.[0-9]|172\.(1[6-9]|2[0-9]|3[01])\.' "$example"; then
  echo "dev-smoke: example config contains a private address" >&2
  exit 1
fi
for addr in 192.0.2.1 198.51.100.20 203.0.113.5; do
  if ! grep -F -q "$addr" "$example"; then
    echo "dev-smoke: example config missing ${addr}" >&2
    exit 1
  fi
done
canon=$(mktemp)
docker run --rm --user 0 --network none \
  -v "${example}:/in/config.json:ro" \
  "$BARNACLE_DEV_IMAGE" check --print /in/config.json > "$canon"
if ! cmp -s "$canon" "$example"; then
  echo "dev-smoke: deploy/examples/lan.json is not canonical" >&2
  diff -u "$example" "$canon" >&2 || true
  exit 1
fi
rm -f "$canon"

docker compose -p "$BARNACLE_DEV_PROJECT" \
  -f "$ROOT/compose.dev.yaml" -f "$ROOT/compose.dev.host.yaml" \
  --profile grafana --project-directory "$ROOT" config >/dev/null

printf '%s\n' '192.0.2.10=fromprompt' '' | "$DEV" config new prompted --interactive >/dev/null
if ! grep -F -q '"name": "fromprompt"' "$TMP/configs/prompted.json"; then
  echo "dev-smoke: interactive config missing fromprompt" >&2
  exit 1
fi

"$DEV" config new lan \
  --ping 192.0.2.1=gateway \
  --ping 198.51.100.20=nas \
  --dns 192.0.2.1=resolver \
  --http https://203.0.113.5=router \
  --snmp 192.0.2.1:public=gateway/eth0 >/dev/null
if ! cmp -s "$TMP/configs/lan.json" "$example"; then
  echo "dev-smoke: config new output does not match deploy/examples/lan.json" >&2
  diff -u "$example" "$TMP/configs/lan.json" >&2 || true
  exit 1
fi
if ! cmp -s "$TMP/config/config.json" "$example"; then
  echo "dev-smoke: active config was not the validated file" >&2
  exit 1
fi

cp "$TMP/config/config.json" "$TMP/before-bad.json"
if "$DEV" config new bad --ping 'not valid' >/dev/null 2>&1; then
  echo "dev-smoke: invalid config was accepted" >&2
  exit 1
fi
if [ -e "$TMP/configs/bad.json" ]; then
  echo "dev-smoke: invalid config was stored" >&2
  exit 1
fi
if ! cmp -s "$TMP/before-bad.json" "$TMP/config/config.json"; then
  echo "dev-smoke: invalid config replaced the active file" >&2
  exit 1
fi

docker rm -f "$TARGET" >/dev/null 2>&1 || true
docker run -d --name "$TARGET" --network bridge alpine:3.25 sleep 3600 >/dev/null
ip=
i=0
while [ "$i" -lt 15 ]; do
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$TARGET" 2>/dev/null || true)
  if [ -n "$ip" ]; then
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ -z "$ip" ]; then
  echo "dev-smoke: target container has no IP" >&2
  exit 1
fi

"$DEV" config new smoke \
  --ping "${ip}=answer" \
  --dns 192.0.2.53=resolver \
  --http http://203.0.113.80=docpage \
  --snmp 198.51.100.1:public=switch/eth0 >/dev/null
for part in '"name": "answer"' '"name": "resolver"' '"name": "docpage"' '"name": "switch"' '"community": "public"' '"storagePath": "/data"'; do
  if ! grep -F -q "$part" "$TMP/configs/smoke.json"; then
    echo "dev-smoke: smoke config missing ${part}" >&2
    exit 1
  fi
done

started=1
up_out=$("$DEV" up)
printf '%s\n' "$up_out"
printf '%s\n' "$up_out" | grep -F -q "$URL"

page=$(mktemp)
fetch() {
  code=$(curl -sS --max-time 5 -o "$page" -w '%{http_code}' "$URL")
  if [ "$code" != 200 ]; then
    echo "dev-smoke: home page status ${code}" >&2
    cat "$page" >&2
    exit 1
  fi
}
fetch
for part in 'id="lights"' 'class="name">answer</span>' 'class="name">resolver</span>' 'class="name">docpage</span>' 'class="name">switch</span>'; do
  if ! grep -F -q "$part" "$page"; then
    echo "dev-smoke: home page missing ${part}" >&2
    cat "$page" >&2
    exit 1
  fi
done

"$DEV" config save copy1 >/dev/null
if ! same_dev configs/copy1.json configs/smoke.json; then
  echo "dev-smoke: save did not keep the active config" >&2
  exit 1
fi
list=$("$DEV" config list)
printf '%s\n' "$list" | grep -F -q 'copy1 active'

"$DEV" config new other --ping 203.0.113.9=otheronly >/dev/null
fetch
if ! grep -F -q 'class="name">otheronly</span>' "$page"; then
  echo "dev-smoke: restored page missing otheronly" >&2
  cat "$page" >&2
  exit 1
fi
if grep -F -q 'class="name">answer</span>' "$page"; then
  echo "dev-smoke: new config still shows answer" >&2
  exit 1
fi

read_dev config/config.json > "$TMP/before-bad.json"
if "$DEV" config new bad --ping 'still bad' >/dev/null 2>&1; then
  echo "dev-smoke: invalid config was accepted while running" >&2
  exit 1
fi
read_dev config/config.json > "$TMP/after-bad.json"
if ! cmp -s "$TMP/before-bad.json" "$TMP/after-bad.json"; then
  echo "dev-smoke: invalid config replaced the running file" >&2
  exit 1
fi
fetch
if ! grep -F -q 'class="name">otheronly</span>' "$page"; then
  echo "dev-smoke: failed config change disturbed the page" >&2
  exit 1
fi

"$DEV" config restore copy1 >/dev/null
fetch
if ! grep -F -q 'class="name">answer</span>' "$page"; then
  echo "dev-smoke: restore did not bring answer back" >&2
  cat "$page" >&2
  exit 1
fi
if grep -F -q 'class="name">otheronly</span>' "$page"; then
  echo "dev-smoke: restore still shows otheronly" >&2
  exit 1
fi

"$DEV" config export copy1 "$TMP/exported.json" >/dev/null
if ! same_dev exported.json configs/copy1.json; then
  echo "dev-smoke: export file differs" >&2
  exit 1
fi
"$DEV" config export copy1 - > "$TMP/exported-stdout.json"
if ! same_dev exported-stdout.json configs/copy1.json; then
  echo "dev-smoke: export stdout differs" >&2
  exit 1
fi
"$DEV" config import copy2 "$TMP/exported.json" >/dev/null
if ! same_dev configs/copy2.json configs/copy1.json; then
  echo "dev-smoke: import differs" >&2
  exit 1
fi
if ! same_dev config/config.json configs/copy1.json; then
  echo "dev-smoke: import activated the file" >&2
  exit 1
fi
printf '%s\n' '{"clock":"nope"}' > "$TMP/broken.json"
if "$DEV" config import broken "$TMP/broken.json" >/dev/null 2>&1; then
  echo "dev-smoke: broken import was accepted" >&2
  exit 1
fi
if exists_dev configs/broken.json; then
  echo "dev-smoke: broken import was stored" >&2
  exit 1
fi

"$DEV" config check >/dev/null
echo "dev-smoke: ok"
rm -f "$page"
