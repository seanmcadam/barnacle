#!/bin/sh
# SSH integration. Barnacle generates a key, this script installs the
# authorized_keys line, preflight passes, and one poll stores load and a
# SMART sample. A replacement host key fails preflight and leaves the pin.
set -eu

cd "$(dirname "$0")/.."

. ./integration/config-dir.sh

SSH_CONFIG_DIR="$(mktemp -d)"
export SSH_CONFIG_DIR
cp integration/ssh-config.json "$SSH_CONFIG_DIR/config.json"
own_ci_dir "$SSH_CONFIG_DIR"

compose() {
  docker compose -f integration/compose.ssh.yaml "$@"
}

compose down -v --remove-orphans >/dev/null 2>&1 || true
compose up -d

cleanup() {
  compose logs barnacle sshd || true
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  remove_ci_dir "$SSH_CONFIG_DIR"
}
trap cleanup EXIT

ready=0
i=0
while [ "$i" -lt 120 ]; do
  if compose logs sshd 2>&1 | grep -q 'Server listening' \
    && compose logs barnacle 2>&1 | grep -q 'listen '; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$ready" != 1 ]; then
  echo "sshd or barnacle did not start" >&2
  exit 1
fi

addr="$(compose port barnacle 8080 | tr -d '[:space:]')"

gen="$(mktemp)"
code="$(curl -sS -o "$gen" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -H 'X-Barnacle-Request: 1' \
  --data 'id=ci&comment=ci&profile=linux&smart=1' \
  "http://${addr}/api/keys")"
printf 'generate %s\n' "$code"
if [ "$code" != "200" ]; then
  echo "key generation failed" >&2
  cat "$gen" >&2
  exit 1
fi
if grep -q 'PRIVATE KEY' "$gen"; then
  echo "generate response contains a private key" >&2
  exit 1
fi

# Install the key with a one-time password instead of copying it into
# the container. The request is made on the container's loopback so the
# plain-HTTP guard accepts it. A second call must leave the account usable.
install_key() {
  pin=$1
  # curl inside the container talks to 127.0.0.1, so the plain-HTTP guard
  # sees a loopback client. The runtime image does not ship curl.
  compose exec -T -u 0 -e PIN="$pin" barnacle sh <<'EOF'
apk add --no-cache curl >/dev/null
body='{"name":"pc","address":"sshd","port":22,"user":"barnacle","login":"admin","password":"ci-install-secret","keyId":"ci","profile":"linux","smart":true,"save":false}'
if [ -n "$PIN" ]; then
  # SHA256 fingerprints are base64 and may contain '/'. Splice the pin
  # into the JSON so a sed s/// replacement cannot treat it as a delimiter.
  body=$(printf '%s,"hostKey":"%s"}' "${body%\}}" "$PIN")
fi
curl -fsS \
  -H 'Content-Type: application/json' \
  -H 'X-Barnacle-Request: 1' \
  -d "$body" \
  http://127.0.0.1:8080/api/preflight/install
EOF
}
unconfirmed="$(install_key "")"
printf '%s\n' "$unconfirmed"
printf '%s\n' "$unconfirmed" | grep -q '"pin"'
pin="$(printf '%s\n' "$unconfirmed" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("pin") or "")')"
if [ -z "$pin" ]; then
  echo "install did not return a host key fingerprint" >&2
  exit 1
fi
install_out="$(install_key "$pin")"
printf '%s\n' "$install_out"
printf '%s\n' "$install_out" | grep -q '"checks"'
again="$(install_key "$pin")"
printf '%s\n' "$again" | grep -q '"checks"'

pre="$(mktemp)"
code="$(curl -sS -o "$pre" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  -H 'X-Barnacle-Request: 1' \
  --data '{"name":"pc","address":"sshd","port":22,"user":"barnacle","keyId":"ci","profile":"linux","smart":true,"save":true}' \
  "http://${addr}/api/preflight")"
printf 'unconfirmed preflight %s\n' "$code"
python3 - "$pre" "$pin" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
if doc.get("saved"):
    sys.stderr.write("preflight saved before host key confirm: %s\n" % json.dumps(doc))
    sys.exit(1)
if doc.get("pin") != sys.argv[2]:
    sys.stderr.write("unconfirmed pin %s != %s\n" % (doc.get("pin"), sys.argv[2]))
    sys.exit(1)
PY
code="$(curl -sS -o "$pre" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  -H 'X-Barnacle-Request: 1' \
  --data "{\"name\":\"pc\",\"address\":\"sshd\",\"port\":22,\"user\":\"barnacle\",\"keyId\":\"ci\",\"profile\":\"linux\",\"smart\":true,\"save\":true,\"hostKey\":\"${pin}\"}" \
  "http://${addr}/api/preflight")"
printf 'preflight %s\n' "$code"
cat "$pre"
printf '\n'
if [ "$code" != "200" ]; then
  echo "preflight request failed" >&2
  exit 1
fi
python3 - "$pre" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
failed = [c for c in doc.get("checks", []) if c.get("status") == "fail"]
if failed or not doc.get("saved"):
    sys.stderr.write("preflight did not pass: %s\n" % json.dumps(doc))
    sys.exit(1)
pin = doc.get("pin") or ""
if not pin.startswith("SHA256:"):
    sys.stderr.write("missing pin\n")
    sys.exit(1)
open("/tmp/barnacle-pin", "w").write(pin)
PY

stored=0
i=0
while [ "$i" -lt 40 ]; do
  q="$(curl -sS -G "http://${addr}/api/v1/query" --data-urlencode 'query=load1')"
  s="$(curl -sS -G "http://${addr}/api/v1/query" --data-urlencode 'query=smart_health_ok')"
  if python3 -c 'import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d.get("data",{}).get("result") else 1)' "$q" \
    && python3 -c 'import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d.get("data",{}).get("result") else 1)' "$s"; then
    stored=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$stored" != 1 ]; then
  echo "load or SMART sample was not stored" >&2
  printf 'load %s\n' "$q"
  printf 'smart %s\n' "$s"
  exit 1
fi
if printf '%s' "$q" | grep -q '"target": "pc"' || printf '%s' "$s" | grep -q '"target": "pc"'; then
  echo "SSH series still labeled with the config name" >&2
  exit 1
fi
echo "stored load and SMART"

ready_before="$(compose logs sshd 2>&1 | grep -c 'sshd ready' || true)"
listen_before="$(compose logs sshd 2>&1 | grep -c 'Server listening' || true)"
compose exec -T sshd rm -f /etc/ssh/keys/ssh_host_ed25519_key /etc/ssh/keys/ssh_host_ed25519_key.pub
compose restart sshd >/dev/null
ready_now=$ready_before
listen_now=$listen_before
i=0
while [ "$i" -lt 120 ]; do
  ready_now="$(compose logs sshd 2>&1 | grep -c 'sshd ready' || true)"
  listen_now="$(compose logs sshd 2>&1 | grep -c 'Server listening' || true)"
  if [ "$ready_now" -gt "$ready_before" ] && [ "$listen_now" -gt "$listen_before" ]; then
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$ready_now" -le "$ready_before" ] || [ "$listen_now" -le "$listen_before" ]; then
  echo "sshd did not listen with the new host key" >&2
  exit 1
fi
sleep 1

bad="$(mktemp)"
code="$(curl -sS -o "$bad" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  -H 'X-Barnacle-Request: 1' \
  --data '{"name":"pc","address":"sshd","port":22,"user":"barnacle","keyId":"ci","profile":"linux","smart":true,"save":true}' \
  "http://${addr}/api/preflight")"
printf 'second preflight %s\n' "$code"
python3 - "$bad" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
host = [c for c in doc.get("checks", []) if c.get("name") == "hostkey"]
if not host or host[0].get("status") != "fail" or doc.get("saved"):
    sys.stderr.write("changed host key was accepted: %s\n" % json.dumps(doc))
    sys.exit(1)
pin = open("/tmp/barnacle-pin").read().strip()
if doc.get("pin") != pin:
    sys.stderr.write("pin changed from %s to %s\n" % (pin, doc.get("pin")))
    sys.exit(1)
PY
read_ci_file "$SSH_CONFIG_DIR" config.json | python3 -c '
import json, sys
cfg = json.load(sys.stdin)
pin = open("/tmp/barnacle-pin").read().strip()
got = cfg["targets"][0]["ssh"]["hostKey"]
if got != pin:
    raise SystemExit("config pin %s != %s" % (got, pin))
'
echo "changed host key refused and pin kept"
