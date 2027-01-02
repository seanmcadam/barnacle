#!/bin/sh
# Run Barnacle's CI checks on a machine that has Docker and not Go.
#
# Go is the golang image tagged with the version in go.mod. golangci-lint
# is the release named in scripts/tools.json. Module and build caches are
# the Docker volumes barnacle-go-mod and barnacle-go-build. Containers that
# mount this tree run as the invoking uid and gid.
#
# Usage: scripts/test.sh [--arch amd64|arm64] [lint|fmt|vet|unit|docker|integration|dev|all]

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

VOL_MOD=barnacle-go-mod
VOL_BUILD=barnacle-go-build
IMAGE_TAG=barnacle:ci
SMOKE_NAME=barnacle-sigterm

uid=$(id -u)
gid=$(id -g)
cache_ready=0
go_image_checked=0
current_stage=
stage_start=0
host_arch=
arch=
GO_IMAGE=
go_version=
lint_version=

usage() {
  cat <<'EOF'
Usage: scripts/test.sh [--arch amd64|arm64] [stage ...]

Stages, in this order when more than one is named (default: all):
  policy        scripts/policy working-rule checks
  lint          golangci-lint, version from scripts/tools.json, config .golangci.json
  fmt           gofmt -l
  vet           go vet ./...
  unit          scripts/stack.test.sh, scripts/approval-gate.test.sh, then CGO_ENABLED=1 go test -race -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...
  docker        buildx build for --arch (default: host), version and SIGTERM checks
  integration   integration/ping.sh, snmp.sh, service.sh, web.sh, ssh.sh, syslog.sh, editor.sh, upgrade.sh, then scripts/soak.sh --dry
  dev           scripts/dev-smoke.sh against the barnacle:ci image (not part of all)
  all           lint, fmt, vet, unit, docker, integration

Go stages always use the host CPU. --arch selects the image built and
smoked by the docker stage, and the image integration expects. A foreign
--arch needs buildx and binfmt that can run that architecture.

The run stops at the first failing stage.
EOF
}

on_exit() {
  status=$?
  if [ "$status" -ne 0 ]; then
    docker rm -f "$SMOKE_NAME" >/dev/null 2>&1 || true
    if [ -n "$current_stage" ]; then
      now=$(date +%s)
      echo "test.sh: FAILED stage ${current_stage} (exit ${status}) after $((now - stage_start))s" >&2
    fi
    exit "$status"
  fi
}
trap on_exit EXIT

host_platform() {
  case $(uname -m) in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *)
      echo "test.sh: unsupported host architecture: $(uname -m)" >&2
      exit 1
      ;;
  esac
}

json_string() {
  file=$1
  key=$2
  awk -v key="$key" '
    BEGIN { found = 0 }
    {
      pattern = "\"" key "\"[[:space:]]*:[[:space:]]*\""
      if (match($0, pattern)) {
        rest = substr($0, RSTART + RLENGTH)
        if (match(rest, /[^"]*/)) {
          print substr(rest, RSTART, RLENGTH)
          found = 1
          exit
        }
      }
    }
    END { if (!found) exit 1 }
  ' "$file"
}

read_pins() {
  tools=$ROOT/scripts/tools.json
  if [ ! -f "$tools" ]; then
    echo "test.sh: missing ${tools}" >&2
    exit 1
  fi
  if ! lint_version=$(json_string "$tools" golangciLint); then
    echo "test.sh: ${tools} has no string golangciLint" >&2
    exit 1
  fi
  case $lint_version in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *)
      echo "test.sh: golangciLint must look like v2.16.0, got ${lint_version}" >&2
      exit 1
      ;;
  esac
  go_version=$(awk '/^go [0-9]/ { print $2; exit }' "$ROOT/go.mod")
  case $go_version in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *)
      echo "test.sh: go.mod has no go version" >&2
      exit 1
      ;;
  esac
  GO_IMAGE="golang:${go_version}"
}

require_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "test.sh: docker is not installed" >&2
    exit 1
  fi
  if ! docker info >/dev/null; then
    echo "test.sh: cannot talk to the Docker daemon" >&2
    exit 1
  fi
}

check_go_image() {
  if [ "$go_image_checked" = 1 ]; then
    return 0
  fi
  got=$(docker run --rm \
    --user "${uid}:${gid}" \
    --env HOME=/tmp \
    --env GOCACHE=/tmp/go-build \
    --env GOMODCACHE=/tmp/go-mod \
    --env GOPATH=/tmp/gopath \
    --env GOTOOLCHAIN=local \
    "$GO_IMAGE" go env GOVERSION)
  case $got in
    "go${go_version}") ;;
    *)
      echo "test.sh: ${GO_IMAGE} reports ${got}, go.mod says ${go_version}" >&2
      exit 1
      ;;
  esac
  go_image_checked=1
}

cache_prep() {
  if [ "$cache_ready" = 1 ]; then
    return 0
  fi
  # The volume roots are root-owned when Docker creates them. chown only
  # those directories; later writes happen as the invoking user. This
  # container does not mount the source tree.
  docker run --rm \
    --volume "${VOL_MOD}:/mod" \
    --volume "${VOL_BUILD}:/cache" \
    "$GO_IMAGE" \
    sh -c "mkdir -p /mod /cache/build /cache/home /cache/gopath /cache/bin /cache/golangci && chown ${uid}:${gid} /mod /cache /cache/build /cache/home /cache/gopath /cache/bin /cache/golangci"
  cache_ready=1
}

docker_go() {
  check_go_image
  cache_prep
  docker run --rm \
    --user "${uid}:${gid}" \
    --env HOME=/cache/home \
    --env GOCACHE=/cache/build \
    --env GOMODCACHE=/mod \
    --env GOPATH=/cache/gopath \
    --env GOTOOLCHAIN=local \
    --env CGO_ENABLED=1 \
    --env GOLANGCI_LINT_CACHE=/cache/golangci \
    --env GITHUB_EVENT_NAME \
    --env GITHUB_EVENT_PATH \
    --env GITHUB_OUTPUT \
    --env GITHUB_REF_TYPE \
    --env GITHUB_REF_NAME \
    --env GITHUB_ACTIONS \
    --env POLICY_BASE \
    --env GIT_CONFIG_COUNT=1 \
    --env GIT_CONFIG_KEY_0=safe.directory \
    --env GIT_CONFIG_VALUE_0='*' \
    --volume "${ROOT}:/src" \
    --volume "${VOL_MOD}:/mod" \
    --volume "${VOL_BUILD}:/cache" \
    --workdir /src \
    "$GO_IMAGE" \
    "$@"
}

install_golangci() {
  check_go_image
  cache_prep
  ver_out=$(docker run --rm -i \
    --user "${uid}:${gid}" \
    --env HOME=/cache/home \
    --volume "${VOL_BUILD}:/cache" \
    "$GO_IMAGE" \
    sh -eu -s -- "$lint_version" <<'EOF'
want=${1#v}
stamp=/cache/bin/golangci-lint.version
if [ -x /cache/bin/golangci-lint ] && [ "$(cat "$stamp" 2>/dev/null || true)" = "$want" ]; then
  echo "golangci-lint ${want} cached" >&2
else
  echo "installing golangci-lint ${want}" >&2
  machine=$(uname -m)
  case $machine in
    x86_64) goarch=amd64 ;;
    aarch64|arm64) goarch=arm64 ;;
    *)
      echo "test.sh: cannot install golangci-lint for ${machine}" >&2
      exit 1
      ;;
  esac
  name="golangci-lint-${want}-linux-${goarch}.tar.gz"
  base="https://github.com/golangci/golangci-lint/releases/download/v${want}"
  tmp=$(mktemp -d)
  curl -fsSL --retry 5 --retry-delay 2 -o "${tmp}/${name}" "${base}/${name}"
  curl -fsSL --retry 5 --retry-delay 2 -o "${tmp}/checksums.txt" "${base}/golangci-lint-${want}-checksums.txt"
  awk -v name="$name" '$2 == name { print; found = 1 } END { if (!found) exit 1 }' "${tmp}/checksums.txt" > "${tmp}/one.sum"
  (
    cd "$tmp"
    sha256sum -c one.sum >&2
  )
  tar -C "$tmp" -xzf "${tmp}/${name}"
  mv "${tmp}/golangci-lint-${want}-linux-${goarch}/golangci-lint" /cache/bin/golangci-lint
  chmod 755 /cache/bin/golangci-lint
  printf '%s\n' "$want" > "$stamp"
  rm -rf "$tmp"
fi
/cache/bin/golangci-lint version
EOF
)
  printf '%s\n' "$ver_out"
  want=${lint_version#v}
  case $ver_out in
    *"$want"*) ;;
    *)
      echo "test.sh: golangci-lint version mismatch: want ${lint_version}, got: ${ver_out}" >&2
      exit 1
      ;;
  esac
}

stage_policy() {
  # The test job inherits pull_request event variables, but this stage does
  # not mount the event file. PR body, label, and branch checks stay in the
  # policy job. This stage checks the repository files.
  docker_go env -u GITHUB_EVENT_NAME -u GITHUB_EVENT_PATH -u GITHUB_OUTPUT -u GITHUB_ACTIONS go run ./scripts/policy
}

stage_lint() {
  install_golangci
  docker_go /cache/bin/golangci-lint run --config .golangci.json
}

stage_fmt() {
  # Single quotes: the container shell evaluates gofmt, not this script.
  # shellcheck disable=SC2016
  docker_go sh -c 'out=$(gofmt -l .); if [ -n "$out" ]; then echo "gofmt needed:"; printf "%s\n" "$out"; exit 1; fi'
}

stage_vet() {
  docker_go go vet ./...
}

stage_unit() {
  sh "${ROOT}/scripts/stack.test.sh"
  sh "${ROOT}/scripts/approval-gate.test.sh"
  if ! docker run --rm "$GO_IMAGE" sh -c 'command -v gcc >/dev/null'; then
    echo "test.sh: ${GO_IMAGE} has no gcc; go test -race needs CGO" >&2
    exit 1
  fi
  docker_go go test -race -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...
  docker_go go tool cover -func=coverage.out
}

image_identity() {
  version=dev
  if [ "${GITHUB_REF_TYPE:-}" = "tag" ]; then
    version=$GITHUB_REF_NAME
  fi
  if [ -n "${GITHUB_SHA:-}" ]; then
    commit=$GITHUB_SHA
  elif command -v git >/dev/null 2>&1 && git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    commit=$(git -C "$ROOT" rev-parse HEAD)
  else
    commit=none
  fi
  built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
}

build_image() {
  if ! docker buildx version >/dev/null 2>&1; then
    echo "test.sh: docker buildx is required for the docker stage" >&2
    exit 1
  fi
  progress=auto
  if [ -n "${GITHUB_ACTIONS:-}" ] || [ ! -t 1 ]; then
    progress=plain
  fi
  set -- \
    --file "${ROOT}/Dockerfile" \
    --load \
    --platform "linux/${arch}" \
    --provenance=false \
    --sbom=false \
    --progress "$progress" \
    --build-arg "VERSION=${version}" \
    --build-arg "COMMIT=${commit}" \
    --build-arg "DATE=${built}" \
    --tag "$IMAGE_TAG" \
    "$ROOT"
  if [ "$arch" != "$host_arch" ]; then
    if ! docker run --rm --platform "linux/${arch}" alpine:3.25 uname -m >/dev/null 2>&1; then
      echo "test.sh: --arch ${arch} needs buildx/binfmt that can run linux/${arch}" >&2
      echo "test.sh: this host runs ${host_arch}" >&2
      exit 1
    fi
    if ! docker buildx inspect barnacle-cross >/dev/null 2>&1; then
      docker buildx create --name barnacle-cross --driver docker-container >/dev/null
    fi
    docker buildx inspect --bootstrap barnacle-cross >/dev/null
    set -- --builder barnacle-cross "$@"
  fi
  docker buildx build "$@"
}

smoke_version() {
  out=$(docker run --rm "$IMAGE_TAG" version)
  printf '%s\n' "$out"
  if ! printf '%s\n' "$out" | grep -q -F "version=${version}"; then
    echo "test.sh: version output missing version=${version}" >&2
    return 1
  fi
  if ! printf '%s\n' "$out" | grep -q -F "commit=${commit}"; then
    echo "test.sh: version output missing commit=${commit}" >&2
    return 1
  fi
  if ! printf '%s\n' "$out" | grep -q -F "arch=${arch}"; then
    echo "test.sh: version output missing arch=${arch}" >&2
    return 1
  fi
}

smoke_sigterm() {
  docker rm -f "$SMOKE_NAME" >/dev/null 2>&1 || true
  docker run -d --name "$SMOKE_NAME" "$IMAGE_TAG" >/dev/null
  ready=0
  i=0
  while [ "$i" -lt 50 ]; do
    if docker logs "$SMOKE_NAME" 2>&1 | grep -q 'version='; then
      ready=1
      break
    fi
    i=$((i + 1))
    sleep 0.1
  done
  if [ "$ready" != 1 ]; then
    echo "test.sh: container did not log its version" >&2
    docker logs "$SMOKE_NAME" >&2 || true
    return 1
  fi
  docker stop --time 10 "$SMOKE_NAME" >/dev/null
  code=$(docker inspect -f '{{.State.ExitCode}}' "$SMOKE_NAME")
  echo "exit=${code}"
  if [ "$code" != 0 ]; then
    echo "test.sh: SIGTERM exit code ${code}, want 0" >&2
    docker logs "$SMOKE_NAME" >&2 || true
    return 1
  fi
  if ! docker logs "$SMOKE_NAME" 2>&1 | grep -q 'stopping'; then
    echo "test.sh: logs did not contain stopping" >&2
    docker logs "$SMOKE_NAME" >&2 || true
    return 1
  fi
  docker rm "$SMOKE_NAME" >/dev/null
}

stage_docker() {
  image_identity
  build_image
  smoke_version
  smoke_sigterm
}

stage_integration() {
  if ! docker compose version >/dev/null 2>&1; then
    echo "test.sh: docker compose v2 is required for integration" >&2
    exit 1
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "test.sh: integration scripts need curl" >&2
    exit 1
  fi
  if ! command -v awk >/dev/null 2>&1; then
    echo "test.sh: integration scripts need awk" >&2
    exit 1
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    echo "test.sh: integration scripts need python3" >&2
    exit 1
  fi
  if ! command -v bash >/dev/null 2>&1; then
    echo "test.sh: integration scripts need bash" >&2
    exit 1
  fi
  if ! docker image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
    echo "test.sh: integration needs image ${IMAGE_TAG}; run scripts/test.sh docker first" >&2
    exit 1
  fi
  img_arch=$(docker image inspect -f '{{.Architecture}}' "$IMAGE_TAG")
  if [ "$img_arch" != "$arch" ]; then
    echo "test.sh: ${IMAGE_TAG} architecture is ${img_arch}, want ${arch}" >&2
    echo "test.sh: run: scripts/test.sh --arch ${arch} docker" >&2
    exit 1
  fi
  for script in ping.sh snmp.sh service.sh web.sh ssh.sh syslog.sh editor.sh upgrade.sh; do
    if ! "${ROOT}/integration/${script}"; then
      echo "test.sh: integration/${script} failed" >&2
      exit 1
    fi
  done
  # --dry is about a minute of sampling plus two container starts.
  if ! "${ROOT}/scripts/soak.sh" --dry; then
    echo "test.sh: scripts/soak.sh --dry failed" >&2
    exit 1
  fi
}

stage_dev() {
  if ! docker compose version >/dev/null 2>&1; then
    echo "test.sh: docker compose v2 is required for dev" >&2
    exit 1
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "test.sh: dev smoke needs curl" >&2
    exit 1
  fi
  if ! docker image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
    echo "test.sh: dev needs image ${IMAGE_TAG}; run scripts/test.sh docker first" >&2
    exit 1
  fi
  img_arch=$(docker image inspect -f '{{.Architecture}}' "$IMAGE_TAG")
  if [ "$img_arch" != "$arch" ]; then
    echo "test.sh: ${IMAGE_TAG} architecture is ${img_arch}, want ${arch}" >&2
    echo "test.sh: run: scripts/test.sh --arch ${arch} docker" >&2
    exit 1
  fi
  BARNACLE_DEV_IMAGE=$IMAGE_TAG
  export BARNACLE_DEV_IMAGE
  sh "${ROOT}/scripts/dev-smoke.sh"
}

run_stage() {
  current_stage=$1
  stage_start=$(date +%s)
  echo "==> ${current_stage}"
  "stage_${1}"
  stage_end=$(date +%s)
  echo "ok: ${current_stage} ($((stage_end - stage_start))s)"
  current_stage=
}

parse_args() {
  stages=
  while [ $# -gt 0 ]; do
    case $1 in
      --help|-h)
        usage
        exit 0
        ;;
      --arch)
        shift
        if [ $# -lt 1 ]; then
          echo "test.sh: --arch needs amd64 or arm64" >&2
          exit 2
        fi
        arch=$1
        ;;
      --arch=*)
        arch=${1#--arch=}
        ;;
      policy|lint|fmt|vet|unit|docker|integration|dev|all)
        stages="${stages} $1"
        ;;
      *)
        echo "test.sh: unknown argument: $1" >&2
        usage >&2
        exit 2
        ;;
    esac
    shift
  done
  if [ -z "$stages" ]; then
    stages=all
  fi
  host_arch=$(host_platform)
  if [ -z "$arch" ]; then
    arch=$host_arch
  fi
  case $arch in
    amd64|arm64) ;;
    *)
      echo "test.sh: --arch must be amd64 or arm64 (got ${arch})" >&2
      exit 2
      ;;
  esac
  expanded=
  for stage in $stages; do
    if [ "$stage" = all ]; then
      expanded="${expanded} policy lint fmt vet unit docker integration"
    else
      expanded="${expanded} ${stage}"
    fi
  done
}

parse_args "$@"
read_pins
require_docker

echo "test.sh: go ${go_version} (${GO_IMAGE}), golangci-lint ${lint_version}, image arch ${arch}, uid ${uid}:${gid}"

ran=
run_start=$(date +%s)
for stage in $expanded; do
  run_stage "$stage"
  ran="${ran} ${stage}"
done
run_end=$(date +%s)
echo "test.sh: passed (${ran# }) in $((run_end - run_start))s"
