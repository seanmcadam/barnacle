#!/bin/sh
# Run Barnacle from this checkout against devices on the workstation LAN.
#
# The dev directory (default: ${XDG_DATA_HOME:-$HOME/.local/share}/barnacle-dev)
# holds the active config, named configs, keys, and the metric store. It is
# outside the checkout so a Dropbox working tree does not sync LAN addresses.
# Named configs and the active file are the pretty JSON barnacle check
# prints.
# The stack uses the host network, so syslog on 514 and SNMP traps on 162
# are received on the workstation. Stop host rsyslog if it already owns 514.
#
# Usage: scripts/dev.sh <command> [args]
#   up [--port N] [--bind ADDR] [--grafana] [--no-grafana] [--grafana-port N]
#      [--host-stats] [--no-host-stats] [--no-build]
#   down | restart | logs [compose logs args] | status
#   config new|list|save|restore|export|import|check ...

set -eu

ORIG=$(CDPATH='' pwd)
ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

umask 077

IMAGE=${BARNACLE_DEV_IMAGE:-barnacle:dev}
PROJECT=${BARNACLE_DEV_PROJECT:-barnacle-dev}
SKIP_BUILD=${BARNACLE_DEV_SKIP_BUILD:-0}
export BARNACLE_DEV_IMAGE="$IMAGE"

if [ -n "${BARNACLE_DEV_DIR:-}" ]; then
  DEV_DIR=$BARNACLE_DEV_DIR
elif [ -n "${XDG_DATA_HOME:-}" ]; then
  DEV_DIR=$XDG_DATA_HOME/barnacle-dev
elif [ -n "${HOME:-}" ]; then
  DEV_DIR=$HOME/.local/share/barnacle-dev
else
  echo "dev.sh: set HOME or BARNACLE_DEV_DIR" >&2
  exit 1
fi
case $DEV_DIR in
  /*) ;;
  *) DEV_DIR=$(pwd)/$DEV_DIR ;;
esac
DEV_DIR=${DEV_DIR%/}
export BARNACLE_DEV_DIR="$DEV_DIR"
ACTIVE=$DEV_DIR/config/config.json

PORT=8080
BIND=127.0.0.1
GRAFANA=0
GRAFANA_PORT=3000
HOST_STATS=0
# Set for this up when BARNACLE_DEV_BIND, BARNACLE_DEV_PORT, or
# BARNACLE_LISTEN pins the socket. --bind and --port update the config
# instead and leave this empty. Written to stack.env so status and
# restart report the address the running container still has.
LISTEN_OVERRIDE=
LISTEN_FROM_FLAGS=0
BIND_FROM_ENV=0
PORT_FROM_ENV=0
USER_BARNACLE_LISTEN=${BARNACLE_LISTEN-}
URL=
GRAFANA_URL=

usage() {
  cat <<'EOF'
Usage: scripts/dev.sh <command> [args]

Run this checkout on the workstation so the web UI can be reviewed against
LAN devices. State lives in $BARNACLE_DEV_DIR
(default: ${XDG_DATA_HOME:-$HOME/.local/share}/barnacle-dev).

  up [--port N] [--bind ADDR] [--grafana] [--no-grafana] [--grafana-port N]
     [--host-stats] [--no-host-stats] [--no-build]
      Build the image from this tree and start it. A new dev directory
      listens on 127.0.0.1:8080. After that, the saved listen address is
      what the process binds. --bind and --port write that address into
      the active config. Grafana and the host mounts stay off unless
      this up turns them on. Prints the URL.
  down
      Stop and remove the dev containers. Forget the saved port, bind,
      Grafana, and host-stat choices. Config and metrics stay on disk.
  restart
      Restart the running containers and print the URL.
  logs [args]
      docker compose logs. With no args, follow is not set; pass -f to follow.
  status
      Print the URL, the active config path, and container state.

  config new <name> [--ping ADDR[=NAME]] [--dns SPEC] [--http URL[=NAME]]
                    [--snmp ADDR:COMMUNITY[=NAME[/IFACE]]] [--host]
                    [--force] [--interactive]
      Build a config, validate it with barnacle check, save it under <name>,
      and make it the active config. Restarts the container when it is
      already up. A failed check leaves the active config unchanged.
      --dns SPEC is SERVER, SERVER=NAME, SERVER/QUERY, or SERVER=NAME/QUERY.
      The default DNS query is example.com. HTTPS checks set skipVerify.
      --snmp attaches to an existing target with the same name, or with the
      same address when NAME is omitted. The default interface is eth0.
      --host enables local stats at /host/proc and /host/sys (pair with
      up --host-stats). With no target flags on a terminal, new prompts.
  config list
  config save <name>
      Validate the active file and store a named copy. Overwrites that name.
  config restore <name>
      Validate the named file, make it active, and restart when up.
  config export <name> <file|->
  config import <name> <file> [--force]
      Validate <file> and store it under <name>. Does not activate it;
      config restore does.
  config check [file]
      Validate a file. The default is the active config.

Environment:
  BARNACLE_DEV_DIR          state directory
  BARNACLE_DEV_PORT         web port (default 8080)
  BARNACLE_DEV_BIND         web bind address (default 127.0.0.1)
  BARNACLE_DEV_GRAFANA=1    same as up --grafana
  BARNACLE_DEV_GRAFANA=0    Grafana off for this up
  BARNACLE_DEV_GRAFANA_PORT Grafana port (default 3000)
  BARNACLE_DEV_HOST_STATS=1 same as up --host-stats
  BARNACLE_DEV_HOST_STATS=0 host mounts off for this up
  BARNACLE_DEV_IMAGE        image tag (default barnacle:dev)
  BARNACLE_DEV_PROJECT      compose project (default barnacle-dev)
  BARNACLE_DEV_SKIP_BUILD=1 use an existing image
  BARNACLE_LISTEN           pin the process listen address for this up

Flags on up win over the environment. When both an on flag and its
--no- form are passed, the last one wins. A later up without --grafana
or --host-stats turns those off. down removes stack.env.

The container uses the host network and runs as barnacle (UID/GID 10001).
File capabilities plus NET_RAW and NET_BIND_SERVICE let fping send ICMP
and let the process bind 514 and 162. Production compose.yaml is not
modified.
EOF
}

die() {
  echo "dev.sh: $*" >&2
  exit 1
}

die2() {
  echo "dev.sh: $*" >&2
  exit 2
}

abs_path() {
  case $1 in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s\n' "${ORIG%/}/$1" ;;
  esac
}

# Split a name, address, and optional SNMP object separated by tabs.
# A tab inside a case pattern is a word separator, so this uses awk.
split_target() {
  line=$1
  n=$(printf '%s' "$line" | awk -F '\t' '{ print $1 }')
  a=$(printf '%s' "$line" | awk -F '\t' '{ print $2 }')
  s=$(printf '%s' "$line" | awk -F '\t' '{ print $3 }')
}

valid_port() {
  case $1 in
    [1-9]|[1-9][0-9]|[1-9][0-9][0-9]|[1-9][0-9][0-9][0-9]|[1-5][0-9][0-9][0-9][0-9]|6[0-4][0-9][0-9][0-9]|65[0-4][0-9][0-9]|655[0-2][0-9]|6553[0-5])
      return 0
      ;;
  esac
  return 1
}

valid_bind() {
  case $1 in
    ""|*" "*|*"	"*|*/*|*:*|*"["*)
      return 1
      ;;
  esac
  if [ "${#1}" -gt 253 ]; then
    return 1
  fi
  return 0
}

valid_config_name() {
  case $1 in
    ""|.*|*/*|*" "*|*"	"*)
      return 1
      ;;
  esac
  case $1 in
    *[!A-Za-z0-9._-]*)
      return 1
      ;;
  esac
  if [ "${#1}" -gt 64 ]; then
    return 1
  fi
  return 0
}

valid_target_name() {
  case $1 in
    ""|*[!A-Za-z0-9._-]*)
      return 1
      ;;
  esac
  if [ "${#1}" -gt 128 ]; then
    return 1
  fi
  return 0
}

reject_controls() {
  if printf '%s' "$1" | grep -q '[[:cntrl:]]'; then
    die2 "argument contains a control character"
  fi
}

read_stack() {
  file=$DEV_DIR/stack.env
  if [ ! -f "$file" ]; then
    return 0
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in
      ""|"#"*)
        continue
        ;;
      PORT=*)
        PORT=${line#PORT=}
        ;;
      BIND=*)
        BIND=${line#BIND=}
        ;;
      GRAFANA=*)
        GRAFANA=${line#GRAFANA=}
        ;;
      GRAFANA_PORT=*)
        GRAFANA_PORT=${line#GRAFANA_PORT=}
        ;;
      HOST_STATS=*)
        HOST_STATS=${line#HOST_STATS=}
        ;;
      LISTEN_OVERRIDE=*)
        LISTEN_OVERRIDE=${line#LISTEN_OVERRIDE=}
        ;;
    esac
  done < "$file"
}

apply_env_overrides() {
  if [ -n "${BARNACLE_DEV_PORT:-}" ]; then
    PORT=$BARNACLE_DEV_PORT
    PORT_FROM_ENV=1
  fi
  if [ -n "${BARNACLE_DEV_BIND:-}" ]; then
    BIND=$BARNACLE_DEV_BIND
    BIND_FROM_ENV=1
  fi
  if [ -n "${BARNACLE_DEV_GRAFANA_PORT:-}" ]; then
    GRAFANA_PORT=$BARNACLE_DEV_GRAFANA_PORT
  fi
  reject_bad_toggle_env
}

# 0 and 1 are the only accepted values. An empty variable means unset.
reject_bad_toggle_env() {
  case ${BARNACLE_DEV_GRAFANA-} in
    ""|0|1) ;;
    *) die "bad BARNACLE_DEV_GRAFANA ${BARNACLE_DEV_GRAFANA} (want 0 or 1)" ;;
  esac
  case ${BARNACLE_DEV_HOST_STATS-} in
    ""|0|1) ;;
    *) die "bad BARNACLE_DEV_HOST_STATS ${BARNACLE_DEV_HOST_STATS} (want 0 or 1)" ;;
  esac
}

# Grafana and host mounts are chosen by this up. A previous stack.env
# does not leave them on. 0 and 1 are accepted. Anything else is an error.
apply_toggle_env() {
  reject_bad_toggle_env
  case ${BARNACLE_DEV_GRAFANA-} in
    1) GRAFANA=1 ;;
    0) GRAFANA=0 ;;
  esac
  case ${BARNACLE_DEV_HOST_STATS-} in
    1) HOST_STATS=1 ;;
    0) HOST_STATS=0 ;;
  esac
}

# Address that should be exported as BARNACLE_LISTEN for this process.
# --bind and --port are not an env pin: they are written into the config.
# Prints nothing and returns 1 when the saved listen address should be used.
listen_override() {
  if [ "$LISTEN_FROM_FLAGS" = 1 ]; then
    return 1
  fi
  if [ "$BIND_FROM_ENV" = 1 ] || [ "$PORT_FROM_ENV" = 1 ]; then
    printf '%s\n' "${BIND}:${PORT}"
    return 0
  fi
  if [ -n "$USER_BARNACLE_LISTEN" ]; then
    printf '%s\n' "$USER_BARNACLE_LISTEN"
    return 0
  fi
  return 1
}

assign_listen_override() {
  LISTEN_OVERRIDE=$(listen_override || true)
  if [ -n "$LISTEN_OVERRIDE" ]; then
    reject_controls "$LISTEN_OVERRIDE"
  fi
}

clear_stack() {
  rm -f "$DEV_DIR/stack.env" "$DEV_DIR/stack.env.tmp"
}

# listen value from a pretty config, one field per line.
config_listen() {
  local addr
  if [ ! -f "$ACTIVE" ]; then
    return 1
  fi
  addr=$(awk -F '"' '$2 == "listen" { print $4; exit }' "$ACTIVE")
  if [ -z "$addr" ]; then
    return 1
  fi
  printf '%s\n' "$addr"
}

# LISTEN_HOST and LISTEN_PORT are the address the process is using.
# An env pin wins. Otherwise the saved listen field wins. BIND:PORT is
# the fallback before a config file exists.
resolve_listen() {
  local addr
  addr=
  if [ -n "$LISTEN_OVERRIDE" ]; then
    addr=$LISTEN_OVERRIDE
  else
    addr=$(config_listen || true)
  fi
  if [ -z "$addr" ]; then
    addr="${BIND}:${PORT}"
  fi
  case $addr in
    :*)
      LISTEN_HOST=
      LISTEN_PORT=${addr#:}
      ;;
    *)
      LISTEN_HOST=${addr%:*}
      LISTEN_PORT=${addr##*:}
      ;;
  esac
}

# --bind and --port rewrite the canonical listen line. The rest of the
# file is left as it was. A missing file is left for seed_config.
apply_flag_listen() {
  local addr tmp
  if [ "$LISTEN_FROM_FLAGS" != 1 ] || [ ! -f "$ACTIVE" ]; then
    return 0
  fi
  addr="${BIND}:${PORT}"
  case $addr in
    *\"*|*\\*)
      die "bad listen address ${addr}"
      ;;
  esac
  tmp=$DEV_DIR/config/.listen.json.tmp
  if ! awk -v addr="$addr" '
    BEGIN { found = 0 }
    /^  "listen": "/ {
      comma = ""
      if ($0 ~ /,$/) {
        comma = ","
      }
      print "  \"listen\": \"" addr "\"" comma
      found = 1
      next
    }
    { print }
    END { if (found == 0) exit 1 }
  ' "$ACTIVE" > "$tmp"; then
    rm -f "$tmp"
    die "could not update listen in ${ACTIVE}"
  fi
  chmod 600 "$tmp" || true
  if ! mv -f "$tmp" "$ACTIVE"; then
    rm -f "$tmp"
    die "could not update listen in ${ACTIVE}"
  fi
}

print_up_plan() {
  local shown override
  if [ "$LISTEN_FROM_FLAGS" = 1 ]; then
    shown="file:${BIND}:${PORT}"
  else
    shown=config
    override=$(listen_override || true)
    if [ -n "$override" ]; then
      shown="env:${override}"
    fi
  fi
  printf 'plan up grafana=%s host_stats=%s port=%s bind=%s listen=%s\n' \
    "$GRAFANA" "$HOST_STATS" "$PORT" "$BIND" "$shown"
}

validate_stack() {
  valid_port "$PORT" || die "bad port ${PORT}"
  valid_bind "$BIND" || die "bad bind address ${BIND}"
  valid_port "$GRAFANA_PORT" || die "bad grafana port ${GRAFANA_PORT}"
  case $GRAFANA in
    0|1) ;;
    *) die "bad GRAFANA ${GRAFANA} (want 0 or 1)" ;;
  esac
  case $HOST_STATS in
    0|1) ;;
    *) die "bad HOST_STATS ${HOST_STATS} (want 0 or 1)" ;;
  esac
}

write_stack() {
  local tmp
  ensure_dirs
  tmp=$DEV_DIR/stack.env.tmp
  cat > "$tmp" <<EOF
PORT=$PORT
BIND=$BIND
LISTEN_OVERRIDE=$LISTEN_OVERRIDE
GRAFANA=$GRAFANA
GRAFANA_PORT=$GRAFANA_PORT
HOST_STATS=$HOST_STATS
EOF
  chmod 600 "$tmp"
  mv -f "$tmp" "$DEV_DIR/stack.env"
}

set_url() {
  local host
  resolve_listen
  host=$LISTEN_HOST
  if [ -z "$host" ] || [ "$host" = "0.0.0.0" ]; then
    host=127.0.0.1
  fi
  URL="http://${host}:${LISTEN_PORT}/"
  GRAFANA_URL="http://127.0.0.1:${GRAFANA_PORT}/"
}

print_urls() {
  set_url
  echo "$URL"
  if [ "$GRAFANA" = 1 ]; then
    echo "grafana ${GRAFANA_URL} (anonymous viewer, admin/admin)"
  fi
  echo "config ${ACTIVE}"
  echo "dir ${DEV_DIR}"
}

ensure_dirs() {
  mkdir -p \
    "$DEV_DIR/config/keys" \
    "$DEV_DIR/data" \
    "$DEV_DIR/configs" \
    "$DEV_DIR/grafana/provisioning/datasources"
  chmod 700 "$DEV_DIR" "$DEV_DIR/config" "$DEV_DIR/config/keys" "$DEV_DIR/configs" "$DEV_DIR/data" || true
}

# The image runs as barnacle (UID/GID 10001). Bind mounts keep the host
# owner until this hands the runtime directories to that user. Host-side
# config writes reclaim ownership first, because those directories are 0700.
own_bind_mounts() {
  require_docker
  docker run --rm -v "$DEV_DIR":/d alpine:3.25 \
    chown -R 10001:10001 /d/config /d/configs /d/data
}

reclaim_bind_mounts() {
  uid=$(id -u)
  gid=$(id -g)
  if [ -d "$DEV_DIR/config" ]; then
    owner=$(stat -c %u "$DEV_DIR/config" 2>/dev/null || stat -f %u "$DEV_DIR/config")
    if [ "$owner" = "$uid" ]; then
      return 0
    fi
  else
    return 0
  fi
  require_docker
  docker run --rm -v "$DEV_DIR":/d alpine:3.25 \
    chown -R "${uid}:${gid}" /d/config /d/configs /d/data
}

require_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    die "docker is not installed"
  fi
  if ! docker info >/dev/null 2>&1; then
    die "cannot talk to the Docker daemon (is your user in the docker group?)"
  fi
  if ! docker compose version >/dev/null 2>&1; then
    die "docker compose v2 is required"
  fi
}

export_compose_env() {
  local override
  validate_stack
  BARNACLE_DEV_BIND=$BIND
  BARNACLE_DEV_PORT=$PORT
  BARNACLE_DEV_GRAFANA_PORT=$GRAFANA_PORT
  export BARNACLE_DEV_DIR BARNACLE_DEV_IMAGE
  export BARNACLE_DEV_BIND BARNACLE_DEV_PORT BARNACLE_DEV_GRAFANA_PORT
  override=$(listen_override || true)
  if [ -n "$override" ]; then
    BARNACLE_LISTEN=$override
    export BARNACLE_LISTEN
  else
    unset BARNACLE_LISTEN
  fi
}

compose() {
  local cmd f_host f_graf
  cmd=$1
  shift
  require_docker
  export_compose_env
  f_host=0
  f_graf=0
  if [ "$cmd" = down ] || [ "$HOST_STATS" = 1 ]; then
    f_host=1
  fi
  if [ "$cmd" = down ] || [ "$GRAFANA" = 1 ]; then
    f_graf=1
  fi
  if [ "$f_host" = 1 ] && [ "$f_graf" = 1 ]; then
    docker compose -p "$PROJECT" \
      -f "$ROOT/compose.dev.yaml" -f "$ROOT/compose.dev.host.yaml" \
      --profile grafana --project-directory "$ROOT" "$cmd" "$@"
    return
  fi
  if [ "$f_host" = 1 ]; then
    docker compose -p "$PROJECT" \
      -f "$ROOT/compose.dev.yaml" -f "$ROOT/compose.dev.host.yaml" \
      --project-directory "$ROOT" "$cmd" "$@"
    return
  fi
  if [ "$f_graf" = 1 ]; then
    docker compose -p "$PROJECT" \
      -f "$ROOT/compose.dev.yaml" --profile grafana \
      --project-directory "$ROOT" "$cmd" "$@"
    return
  fi
  docker compose -p "$PROJECT" \
    -f "$ROOT/compose.dev.yaml" --project-directory "$ROOT" "$cmd" "$@"
}

container_running() {
  svc=$1
  if ! command -v docker >/dev/null 2>&1; then
    return 1
  fi
  if ! docker info >/dev/null 2>&1; then
    return 1
  fi
  cid=$(compose ps -q "$svc" 2>/dev/null | awk 'NR == 1 { print; exit }' || true)
  if [ -z "$cid" ]; then
    return 1
  fi
  state=$(docker inspect -f '{{.State.Running}}' "$cid" 2>/dev/null || true)
  [ "$state" = "true" ]
}

build_image() {
  require_docker
  if ! docker buildx version >/dev/null 2>&1; then
    die "docker buildx is required"
  fi
  commit=none
  if command -v git >/dev/null 2>&1 && git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    commit=$(git -C "$ROOT" rev-parse HEAD)
  fi
  BARNACLE_DEV_VERSION=dev
  BARNACLE_DEV_COMMIT=$commit
  BARNACLE_DEV_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  export BARNACLE_DEV_VERSION BARNACLE_DEV_COMMIT BARNACLE_DEV_DATE
  if [ -n "${GITHUB_ACTIONS:-}" ] || [ ! -t 1 ]; then
    export BUILDKIT_PROGRESS=plain
  fi
  echo "dev.sh: building ${IMAGE}"
  compose build barnacle
}

require_image() {
  if [ "$SKIP_BUILD" = 1 ]; then
    require_docker
    if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
      die "image ${IMAGE} not found (build skipped)"
    fi
    return 0
  fi
  build_image
}

json_quote() {
  printf '%s' "$1" | awk '
    BEGIN { ORS = "" }
    {
      if (NR > 1) {
        printf "\\n"
      }
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/\t/, "\\t")
      gsub(/\r/, "\\r")
      printf "%s", $0
    }
  '
}

canonicalize() {
  local src dest dest_dir tmp
  src=$1
  dest=$2
  dest_dir=$(dirname "$dest")
  mkdir -p "$dest_dir"
  tmp=$(mktemp "$dest_dir/.tmp.XXXXXX")
  if ! docker run --rm --user 0 --network none \
    -v "${src}:/in/config.json:ro" \
    "$IMAGE" check --print /in/config.json > "$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  if [ ! -s "$tmp" ]; then
    rm -f "$tmp"
    echo "dev.sh: check printed an empty config" >&2
    return 1
  fi
  chmod 600 "$tmp"
  mv -f "$tmp" "$dest"
}

install_active() {
  local src tmp
  src=$1
  ensure_dirs
  tmp=$DEV_DIR/config/.config.json.tmp
  cp "$src" "$tmp"
  chmod 600 "$tmp"
  mv -f "$tmp" "$ACTIVE"
}

wait_url() {
  target=$1
  label=$2
  i=0
  while [ "$i" -lt 40 ]; do
    if curl -fs --max-time 2 -o /dev/null "$target" 2>/dev/null; then
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  echo "dev.sh: ${target} did not answer" >&2
  compose logs --tail 80 "$label" >&2 || true
  return 1
}

wait_http() {
  set_url
  if ! command -v curl >/dev/null 2>&1; then
    die "curl is required"
  fi
  wait_url "$URL" barnacle
}

reload_if_running() {
  if ! container_running barnacle; then
    return 0
  fi
  compose stop barnacle
  own_bind_mounts
  compose start barnacle
  wait_http
}

write_grafana_source() {
  ensure_dirs
  dir=$DEV_DIR/grafana/provisioning/datasources
  mkdir -p "$dir"
  chmod 755 "$DEV_DIR/grafana" "$DEV_DIR/grafana/provisioning" "$dir" || true
  resolve_listen
  host=$LISTEN_HOST
  if [ -z "$host" ] || [ "$host" = "0.0.0.0" ]; then
    host=127.0.0.1
  fi
  cat > "$dir/barnacle.yaml" <<EOF
apiVersion: 1

datasources:
  - name: Barnacle
    uid: barnacle
    type: prometheus
    access: proxy
    url: http://${host}:${LISTEN_PORT}
    isDefault: true
    editable: false
    # timeInterval matches config.DefaultInterval and
    # deploy/grafana/provisioning/datasources/barnacle.yaml.
    # For auth.mode local, add basicAuth, basicAuthUser, and
    # secureJsonData.basicAuthPassword. /api/v1/ expects HTTP Basic
    # auth and returns 401 instead of redirecting to /login.
    jsonData:
      timeInterval: 30s
      httpMethod: GET
EOF
  chmod 644 "$dir/barnacle.yaml" || true
}

seed_config() {
  ensure_dirs
  raw=$DEV_DIR/config/.seed.json
  # The file is the listen address. BARNACLE_LISTEN is not set for this
  # default, so a later edit of listen is what restart binds.
  printf '{"storagePath":"/data","listen":"%s:%s"}\n' "$BIND" "$PORT" > "$raw"
  if ! canonicalize "$raw" "$ACTIVE"; then
    rm -f "$raw"
    die "could not write the initial config"
  fi
  rm -f "$raw"
}

cmd_up() {
  # Each up chooses Grafana and host mounts itself. Omitting the flags
  # turns them off, including after a previous up that enabled them.
  GRAFANA=0
  HOST_STATS=0
  apply_toggle_env
  while [ $# -gt 0 ]; do
    case $1 in
      --port)
        shift
        [ $# -ge 1 ] || die2 "--port needs a value"
        PORT=$1
        LISTEN_FROM_FLAGS=1
        ;;
      --bind)
        shift
        [ $# -ge 1 ] || die2 "--bind needs a value"
        BIND=$1
        LISTEN_FROM_FLAGS=1
        ;;
      --grafana-port)
        shift
        [ $# -ge 1 ] || die2 "--grafana-port needs a value"
        GRAFANA_PORT=$1
        ;;
      --grafana)
        GRAFANA=1
        ;;
      --no-grafana)
        GRAFANA=0
        ;;
      --host-stats)
        HOST_STATS=1
        ;;
      --no-host-stats)
        HOST_STATS=0
        ;;
      --no-build)
        SKIP_BUILD=1
        ;;
      *)
        die2 "unknown flag $1"
        ;;
    esac
    shift
  done
  validate_stack
  assign_listen_override
  if [ "${BARNACLE_DEV_PLAN:-}" != 1 ]; then
    reclaim_bind_mounts
  fi
  ensure_dirs
  write_stack
  if [ "${BARNACLE_DEV_PLAN:-}" = 1 ]; then
    apply_flag_listen
    print_up_plan
    return 0
  fi
  require_image
  if [ ! -f "$ACTIVE" ]; then
    seed_config
  fi
  apply_flag_listen
  if [ "$GRAFANA" = 1 ]; then
    write_grafana_source
  fi
  if [ "$HOST_STATS" = 1 ] && [ -f "$ACTIVE" ]; then
    if ! grep -q '"proc": "/host/proc"' "$ACTIVE"; then
      echo "dev.sh: --host-stats mounts /proc and /sys. The active config still reads the container until host.enabled is true and host.proc is /host/proc. Use: scripts/dev.sh config new <name> --host" >&2
    fi
  fi
  graf_was=0
  if [ "$GRAFANA" = 1 ] && container_running grafana; then
    graf_was=1
  fi
  own_bind_mounts
  compose up -d --no-build --remove-orphans
  if [ "$graf_was" = 1 ]; then
    compose restart grafana
  fi
  wait_http
  if [ "$GRAFANA" = 1 ]; then
    set_url
    wait_url "${GRAFANA_URL}api/health" grafana
  fi
  print_urls
}

cmd_down() {
  if [ "${BARNACLE_DEV_PLAN:-}" = 1 ]; then
    printf 'plan down grafana=%s host_stats=%s\n' "$GRAFANA" "$HOST_STATS"
    clear_stack
    echo "stopped"
    echo "dir ${DEV_DIR}"
    return 0
  fi
  compose down --remove-orphans
  reclaim_bind_mounts
  clear_stack
  echo "stopped"
  echo "dir ${DEV_DIR}"
}

cmd_restart() {
  if [ "${BARNACLE_DEV_PLAN:-}" = 1 ]; then
    printf 'plan restart grafana=%s host_stats=%s port=%s bind=%s\n' \
      "$GRAFANA" "$HOST_STATS" "$PORT" "$BIND"
    return 0
  fi
  if [ "$GRAFANA" = 1 ]; then
    write_grafana_source
  fi
  compose restart
  wait_http
  if [ "$GRAFANA" = 1 ] && container_running grafana; then
    set_url
    wait_url "${GRAFANA_URL}api/health" grafana
  fi
  print_urls
}

cmd_logs() {
  if [ $# -eq 0 ]; then
    compose logs barnacle
  else
    compose logs "$@"
  fi
}

cmd_status() {
  print_urls
  if [ "${BARNACLE_DEV_PLAN:-}" = 1 ]; then
    return 0
  fi
  if [ -f "$DEV_DIR/active-name" ]; then
    marker=$(awk 'NR == 1 { print; exit }' "$DEV_DIR/active-name")
    echo "active-name ${marker}"
  fi
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    compose ps || true
  fi
}

remember_name() {
  printf '%s\n' "$1" > "$DEV_DIR/active-name"
  chmod 600 "$DEV_DIR/active-name"
}

config_list() {
  if [ $# -ne 0 ]; then
    die2 "config list takes no arguments"
  fi
  reclaim_bind_mounts
  echo "dir ${DEV_DIR}"
  marker=
  if [ -f "$DEV_DIR/active-name" ]; then
    marker=$(awk 'NR == 1 { print; exit }' "$DEV_DIR/active-name")
  fi
  if [ -n "$marker" ]; then
    echo "active-name ${marker}"
  fi
  found=0
  if [ -d "$DEV_DIR/configs" ]; then
    for f in "$DEV_DIR/configs"/*.json; do
      if [ ! -f "$f" ]; then
        continue
      fi
      found=1
      base=$(basename "$f" .json)
      note=
      if [ "$base" = "$marker" ]; then
        if [ -f "$ACTIVE" ] && cmp -s "$ACTIVE" "$f"; then
          note=" active"
        else
          note=" active-edited"
        fi
      fi
      printf '%s%s\n' "$base" "$note"
    done
  fi
  if [ "$found" = 0 ]; then
    echo "(no saved configs)"
  fi
}

config_save() {
  if [ $# -ne 1 ]; then
    die2 "config save needs one name"
  fi
  name=$1
  valid_config_name "$name" || die2 "invalid config name ${name}"
  reclaim_bind_mounts
  if [ ! -f "$ACTIVE" ]; then
    die "no active config at ${ACTIVE}"
  fi
  ensure_dirs
  require_image
  if ! canonicalize "$ACTIVE" "$DEV_DIR/configs/${name}.json"; then
    die "active config did not validate; nothing saved"
  fi
  remember_name "$name"
  if container_running barnacle; then
    own_bind_mounts
  fi
  echo "saved ${name}"
}

config_restore() {
  if [ $# -ne 1 ]; then
    die2 "config restore needs one name"
  fi
  name=$1
  valid_config_name "$name" || die2 "invalid config name ${name}"
  src=$DEV_DIR/configs/${name}.json
  reclaim_bind_mounts
  if [ ! -f "$src" ]; then
    die "no saved config ${name}"
  fi
  ensure_dirs
  require_image
  tmp=$DEV_DIR/configs/.restore.tmp
  if ! canonicalize "$src" "$tmp"; then
    die "saved config ${name} did not validate; active config unchanged"
  fi
  mv -f "$tmp" "$src"
  chmod 600 "$src"
  install_active "$src"
  remember_name "$name"
  reload_if_running
  echo "restored ${name}"
  if container_running barnacle; then
    print_urls
  fi
}

config_export() {
  if [ $# -ne 2 ]; then
    die2 "config export needs a name and a file"
  fi
  name=$1
  dest=$2
  valid_config_name "$name" || die2 "invalid config name ${name}"
  if [ "$dest" != "-" ]; then
    dest=$(abs_path "$dest")
  fi
  src=$DEV_DIR/configs/${name}.json
  reclaim_bind_mounts
  if [ ! -f "$src" ]; then
    die "no saved config ${name}"
  fi
  if [ "$dest" = "-" ]; then
    cat "$src"
    return 0
  fi
  dest_dir=$(dirname "$dest")
  if [ "$dest_dir" != . ] && [ ! -d "$dest_dir" ]; then
    die "directory ${dest_dir} does not exist"
  fi
  cp "$src" "$dest"
  chmod 600 "$dest" || true
  echo "exported ${name} ${dest}" >&2
}

config_import() {
  force=0
  name=
  file=
  while [ $# -gt 0 ]; do
    case $1 in
      --force)
        force=1
        ;;
      --)
        shift
        break
        ;;
      -*)
        die2 "unknown flag $1"
        ;;
      *)
        if [ -z "$name" ]; then
          name=$1
        elif [ -z "$file" ]; then
          file=$1
        else
          die2 "unexpected argument $1"
        fi
        ;;
    esac
    shift
  done
  while [ $# -gt 0 ]; do
    if [ -z "$name" ]; then
      name=$1
    elif [ -z "$file" ]; then
      file=$1
    else
      die2 "unexpected argument $1"
    fi
    shift
  done
  if [ -z "$name" ] || [ -z "$file" ]; then
    die2 "config import needs a name and a file"
  fi
  valid_config_name "$name" || die2 "invalid config name ${name}"
  file=$(abs_path "$file")
  if [ ! -f "$file" ]; then
    die "no file ${file}"
  fi
  dest=$DEV_DIR/configs/${name}.json
  reclaim_bind_mounts
  if [ -f "$dest" ] && [ "$force" != 1 ]; then
    die2 "config ${name} exists; use --force to replace it"
  fi
  ensure_dirs
  require_image
  if ! canonicalize "$file" "$dest"; then
    die "import did not validate; nothing stored"
  fi
  if container_running barnacle; then
    own_bind_mounts
  fi
  echo "imported ${name}"
}

config_check() {
  if [ $# -gt 1 ]; then
    die2 "config check takes one optional file"
  fi
  if [ $# -eq 1 ]; then
    file=$(abs_path "$1")
  else
    reclaim_bind_mounts
    file=$ACTIVE
  fi
  if [ ! -f "$file" ]; then
    die "no config file ${file}"
  fi
  require_image
  docker run --rm --user 0 --network none \
    -v "${file}:/in/config.json:ro" \
    "$IMAGE" check /in/config.json
}

name_taken() {
  if [ -f "$work/names" ] && grep -F -x -q -- "$1" "$work/names"; then
    return 0
  fi
  return 1
}

claim_name() {
  valid_target_name "$1" || die2 "invalid target name ${1}"
  if name_taken "$1"; then
    die2 "duplicate name ${1}"
  fi
  printf '%s\n' "$1" >> "$work/names"
}

unique_name() {
  local base n
  base=$1
  valid_target_name "$base" || die "cannot use ${base} as a target name"
  if ! name_taken "$base"; then
    printf '%s\n' "$base"
    return 0
  fi
  n=2
  while name_taken "${base}-${n}"; do
    n=$((n + 1))
    if [ "$n" -gt 99 ]; then
      die "could not allocate a name for ${base}"
    fi
  done
  printf '%s\n' "${base}-${n}"
}

add_target() {
  printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$work/targets"
}

set_snmp_on_name() {
  want=$1
  snmp=$2
  found=0
  tmp=$work/targets.next
  : > "$tmp"
  if [ -f "$work/targets" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      [ -n "$line" ] || continue
      split_target "$line"
      if [ "$n" = "$want" ]; then
        if [ -n "$s" ]; then
          die2 "target ${want} already has SNMP"
        fi
        s=$snmp
        found=1
      fi
      printf '%s\t%s\t%s\n' "$n" "$a" "$s" >> "$tmp"
    done < "$work/targets"
  fi
  mv "$tmp" "$work/targets"
  [ "$found" = 1 ]
}

set_snmp_on_address() {
  addr=$1
  snmp=$2
  found=0
  tmp=$work/targets.next
  : > "$tmp"
  if [ -f "$work/targets" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      [ -n "$line" ] || continue
      split_target "$line"
      if [ "$found" = 0 ] && [ "$a" = "$addr" ] && [ -z "$s" ]; then
        s=$snmp
        found=1
      fi
      printf '%s\t%s\t%s\n' "$n" "$a" "$s" >> "$tmp"
    done < "$work/targets"
  fi
  mv "$tmp" "$work/targets"
  [ "$found" = 1 ]
}

add_ping() {
  local spec value name
  spec=$1
  reject_controls "$spec"
  value=$spec
  name=
  case $spec in
    *=*)
      value=${spec%%=*}
      name=${spec#*=}
      ;;
  esac
  if [ -z "$value" ]; then
    die2 "--ping needs an address"
  fi
  if [ -z "$name" ]; then
    name=$(unique_name "$value")
  fi
  claim_name "$name"
  add_target "$name" "$value" ""
}

add_dns() {
  local spec query name server rest obj
  spec=$1
  reject_controls "$spec"
  query=example.com
  name=
  server=$spec
  case $spec in
    *=*)
      server=${spec%%=*}
      rest=${spec#*=}
      case $rest in
        */*)
          name=${rest%%/*}
          query=${rest#*/}
          ;;
        *)
          name=$rest
          ;;
      esac
      ;;
    */*)
      server=${spec%%/*}
      query=${spec#*/}
      ;;
  esac
  if [ -z "$server" ] || [ -z "$query" ]; then
    die2 "--dns needs a server and a query"
  fi
  if [ -z "$name" ]; then
    name=$(unique_name "dns-${server}")
  fi
  claim_name "$name"
  obj=$(printf '{"name":"%s","kind":"dns","server":"%s","query":"%s"}' \
    "$(json_quote "$name")" "$(json_quote "$server")" "$(json_quote "$query")")
  printf '%s\n' "$obj" >> "$work/checks"
}

http_host() {
  local rest
  rest=${1#*://}
  rest=${rest%%/*}
  rest=${rest%%\?*}
  case $rest in
    *@*) rest=${rest#*@} ;;
  esac
  case $rest in
    \[*)
      rest=${rest#\[}
      rest=${rest%%\]*}
      ;;
    *)
      rest=${rest%%:*}
      ;;
  esac
  printf '%s\n' "$rest"
}

add_http() {
  local spec url name suffix host skip obj
  spec=$1
  reject_controls "$spec"
  url=$spec
  name=
  case $spec in
    *\?*) ;;
    *=*)
      suffix=${spec##*=}
      case $suffix in
        ""|*[!A-Za-z0-9._-]*) ;;
        *)
          if [ "${#suffix}" -le 128 ]; then
            name=$suffix
            url=${spec%"=$suffix"}
          fi
          ;;
      esac
      ;;
  esac
  if [ -z "$url" ]; then
    die2 "--http needs a URL"
  fi
  if [ -z "$name" ]; then
    host=$(http_host "$url")
    if [ -z "$host" ]; then
      die2 "--http could not use a name from ${url}"
    fi
    name=$(unique_name "http-${host}")
  fi
  claim_name "$name"
  skip=
  case $url in
    https://*) skip=',"skipVerify":true' ;;
  esac
  obj=$(printf '{"name":"%s","kind":"http","url":"%s"%s}' \
    "$(json_quote "$name")" "$(json_quote "$url")" "$skip")
  printf '%s\n' "$obj" >> "$work/checks"
}

add_snmp() {
  local spec iface name left right addr community snmp
  spec=$1
  reject_controls "$spec"
  iface=eth0
  name=
  left=$spec
  case $spec in
    *=*)
      left=${spec%%=*}
      right=${spec#*=}
      case $right in
        */*)
          name=${right%%/*}
          iface=${right#*/}
          ;;
        *)
          name=$right
          ;;
      esac
      ;;
  esac
  case $left in
    *:*)
      addr=${left%%:*}
      community=${left#*:}
      ;;
    *)
      die2 "--snmp needs addr:community"
      ;;
  esac
  if [ -z "$addr" ] || [ -z "$community" ] || [ -z "$iface" ]; then
    die2 "--snmp needs addr:community"
  fi
  snmp=$(printf '{"version":"2c","community":"%s","interfaces":[{"name":"%s"}]}' \
    "$(json_quote "$community")" "$(json_quote "$iface")")
  if [ -n "$name" ]; then
    if set_snmp_on_name "$name" "$snmp"; then
      return 0
    fi
    claim_name "$name"
    add_target "$name" "$addr" "$snmp"
    return 0
  fi
  if set_snmp_on_address "$addr" "$snmp"; then
    return 0
  fi
  name=$(unique_name "$addr")
  claim_name "$name"
  add_target "$name" "$addr" "$snmp"
}

check_address() {
  # $1 is one compact check object. Prints the DNS server or HTTP host.
  printf '%s\n' "$1" | awk '
    {
      if (match($0, /"server":"[^"]*"/)) {
        s = substr($0, RSTART, RLENGTH)
        sub(/^"server":"/, "", s)
        sub(/"$/, "", s)
        print s
        exit
      }
      if (match($0, /"url":"[^"]*"/)) {
        s = substr($0, RSTART, RLENGTH)
        sub(/^"url":"/, "", s)
        sub(/"$/, "", s)
        sub(/^https?:\/\//, "", s)
        sub(/\/.*$/, "", s)
        sub(/\?.*$/, "", s)
        if (s ~ /^\[/) {
          sub(/^\[/, "", s)
          sub(/\].*$/, "", s)
        } else {
          sub(/:.*$/, "", s)
        }
        print s
      }
    }
  '
}

checks_for() {
  want=$1
  out=
  if [ -f "$work/checks" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      [ -n "$line" ] || continue
      addr=$(check_address "$line")
      if [ "$addr" = "$want" ]; then
        if [ -z "$out" ]; then
          out=$line
        else
          out="${out},${line}"
        fi
        printf '%s\n' "$line" >> "$work/checks.used"
      fi
    done < "$work/checks"
  fi
  printf '%s' "$out"
}

emit_targets() {
  out=
  : > "$work/checks.used"
  if [ -f "$work/targets" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      [ -n "$line" ] || continue
      split_target "$line"
      nested=$(checks_for "$a")
      if [ -n "$s" ]; then
        obj=$(printf '{"name":"%s","address":"%s","snmp":%s' \
          "$(json_quote "$n")" "$(json_quote "$a")" "$s")
      else
        obj=$(printf '{"name":"%s","address":"%s"' \
          "$(json_quote "$n")" "$(json_quote "$a")")
      fi
      if [ -n "$nested" ]; then
        obj=$(printf '%s,"checks":[%s]}' "$obj" "$nested")
      else
        obj="${obj}}"
      fi
      if [ -z "$out" ]; then
        out=$obj
      else
        out="${out},${obj}"
      fi
    done < "$work/targets"
  fi
  if [ -f "$work/checks" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      [ -n "$line" ] || continue
      if [ -f "$work/checks.used" ] && grep -F -x -q -- "$line" "$work/checks.used"; then
        continue
      fi
      addr=$(check_address "$line")
      extra=$(checks_for "$addr")
      obj=$(printf '{"address":"%s","ping":false,"checks":[%s]}' \
        "$(json_quote "$addr")" "$extra")
      if [ -z "$out" ]; then
        out=$obj
      else
        out="${out},${obj}"
      fi
    done < "$work/checks"
  fi
  printf '%s' "$out"
}

join_lines() {
  file=$1
  out=
  if [ -f "$file" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      [ -n "$line" ] || continue
      if [ -z "$out" ]; then
        out=$line
      else
        out="${out},${line}"
      fi
    done < "$file"
  fi
  printf '%s' "$out"
}

prompt_specs() {
  dest=$1
  label=$2
  printf '%s\n' "$label" >&2
  while IFS= read -r line; do
    if [ -z "$line" ]; then
      break
    fi
    printf '%s\n' "$line" >> "$dest"
  done
}

config_new() {
  name=
  force=0
  interactive=0
  with_host=0
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  : > "$work/spec-ping"
  : > "$work/spec-dns"
  : > "$work/spec-http"
  : > "$work/spec-snmp"
  : > "$work/names"
  while [ $# -gt 0 ]; do
    case $1 in
      --ping|--dns|--http|--snmp)
        flag=$1
        shift
        [ $# -ge 1 ] || die2 "${flag} needs a value"
        reject_controls "$1"
        case $flag in
          --ping) printf '%s\n' "$1" >> "$work/spec-ping" ;;
          --dns) printf '%s\n' "$1" >> "$work/spec-dns" ;;
          --http) printf '%s\n' "$1" >> "$work/spec-http" ;;
          --snmp) printf '%s\n' "$1" >> "$work/spec-snmp" ;;
        esac
        ;;
      --host)
        with_host=1
        ;;
      --force)
        force=1
        ;;
      --interactive)
        interactive=1
        ;;
      --)
        shift
        break
        ;;
      -*)
        die2 "unknown flag $1"
        ;;
      *)
        if [ -n "$name" ]; then
          die2 "unexpected argument $1"
        fi
        name=$1
        ;;
    esac
    shift
  done
  while [ $# -gt 0 ]; do
    if [ -n "$name" ]; then
      die2 "unexpected argument $1"
    fi
    name=$1
    shift
  done
  if [ -z "$name" ]; then
    die2 "config new needs a name"
  fi
  valid_config_name "$name" || die2 "invalid config name ${name}"
  cfg_name=$name
  has_spec=0
  if [ -s "$work/spec-ping" ] || [ -s "$work/spec-dns" ] || [ -s "$work/spec-http" ] || [ -s "$work/spec-snmp" ] || [ "$with_host" = 1 ]; then
    has_spec=1
  fi
  if [ "$interactive" = 0 ] && [ "$has_spec" = 0 ]; then
    if [ -t 0 ]; then
      interactive=1
    else
      die2 "config new needs --ping, --dns, --http, --snmp, --host, or --interactive"
    fi
  fi
  if [ "$interactive" = 1 ]; then
    prompt_specs "$work/spec-ping" "Ping targets (address or address=name, empty line to finish):"
    prompt_specs "$work/spec-dns" "DNS checks (server, server=name, server/query, or server=name/query, empty line to finish):"
    prompt_specs "$work/spec-http" "HTTP checks (url or url=name, empty line to finish):"
    prompt_specs "$work/spec-snmp" "SNMP targets (addr:community, addr:community=name, or addr:community=name/iface, empty line to finish):"
  fi
  dest=$DEV_DIR/configs/${cfg_name}.json
  reclaim_bind_mounts
  if [ -f "$dest" ] && [ "$force" != 1 ]; then
    die2 "config ${cfg_name} exists; use --force to replace it"
  fi
  while IFS= read -r spec || [ -n "$spec" ]; do
    [ -n "$spec" ] || continue
    add_ping "$spec"
  done < "$work/spec-ping"
  while IFS= read -r spec || [ -n "$spec" ]; do
    [ -n "$spec" ] || continue
    add_snmp "$spec"
  done < "$work/spec-snmp"
  while IFS= read -r spec || [ -n "$spec" ]; do
    [ -n "$spec" ] || continue
    add_dns "$spec"
  done < "$work/spec-dns"
  while IFS= read -r spec || [ -n "$spec" ]; do
    [ -n "$spec" ] || continue
    add_http "$spec"
  done < "$work/spec-http"
  host_frag=
  if [ "$with_host" = 1 ]; then
    host_frag='"host":{"enabled":true,"proc":"/host/proc","sys":"/host/sys"},'
  fi
  printf '{"storagePath":"/data",%s"targets":[%s]}\n' \
    "$host_frag" "$(emit_targets)" \
    > "$work/raw.json"
  ensure_dirs
  require_image
  staged=$DEV_DIR/configs/.new.tmp
  if ! canonicalize "$work/raw.json" "$staged"; then
    rm -f "$staged"
    die "config did not validate; active config unchanged"
  fi
  mv -f "$staged" "$dest"
  chmod 600 "$dest"
  install_active "$dest"
  remember_name "$cfg_name"
  reload_if_running
  echo "activated ${cfg_name}"
  if container_running barnacle; then
    print_urls
  else
    echo "config ${ACTIVE}"
    echo "saved ${dest}"
  fi
}

config_cmd() {
  sub=${1:-}
  if [ $# -gt 0 ]; then
    shift
  fi
  case $sub in
    new) config_new "$@" ;;
    list) config_list "$@" ;;
    save) config_save "$@" ;;
    restore) config_restore "$@" ;;
    export) config_export "$@" ;;
    import) config_import "$@" ;;
    check) config_check "$@" ;;
    ""|--help|-h|help)
      usage
      exit 0
      ;;
    *)
      die2 "unknown config command ${sub}"
      ;;
  esac
}

read_stack
apply_env_overrides

if [ $# -lt 1 ]; then
  usage >&2
  exit 2
fi

cmd=$1
shift
case $cmd in
  --help|-h|help)
    usage
    exit 0
    ;;
  up) cmd_up "$@" ;;
  down) cmd_down "$@" ;;
  restart) cmd_restart "$@" ;;
  logs) cmd_logs "$@" ;;
  status) cmd_status "$@" ;;
  config) config_cmd "$@" ;;
  *)
    echo "dev.sh: unknown command ${cmd}" >&2
    usage >&2
    exit 2
    ;;
esac
