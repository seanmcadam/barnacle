#!/bin/bash
# Nightly fuzz and the arm64 append benchmark.
#
# This is not a pull-request check. .github/workflows/nightly.yml runs it
# on ubuntu-24.04-arm, on a schedule and from workflow_dispatch.
# `fuzz` gives each Fuzz function about two minutes. `bench` runs
# BenchmarkAppendSamples. Go is the image for the go line in go.mod.
# CGO_ENABLED is 0.
#
# Usage: scripts/nightly.sh fuzz|bench
set -euo pipefail

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

mode=${1:-}
case $mode in
  fuzz|bench) ;;
  *)
    echo "usage: scripts/nightly.sh fuzz|bench" >&2
    exit 2
    ;;
esac

if [ "${NIGHTLY_INNER:-}" != 1 ]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "nightly.sh: docker is not installed" >&2
    exit 1
  fi
  go_version=$(awk '/^go [0-9]/ { print $2; exit }' "$ROOT/go.mod")
  case $go_version in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *)
      echo "nightly.sh: go.mod has no go version" >&2
      exit 1
      ;;
  esac
  uid=$(id -u)
  gid=$(id -g)
  exec docker run --rm \
    --user "${uid}:${gid}" \
    --env NIGHTLY_INNER=1 \
    --env HOME=/tmp \
    --env GOCACHE=/tmp/go-build \
    --env GOMODCACHE=/tmp/go-mod \
    --env GOPATH=/tmp/gopath \
    --env GOTOOLCHAIN=local \
    --env CGO_ENABLED=0 \
    --volume "${ROOT}:/src" \
    --workdir /src \
    "golang:${go_version}" \
    /src/scripts/nightly.sh "$mode"
fi

run_fuzz() {
  found=0
  pkgs=$(go list ./...)
  # Package paths and Fuzz names have no spaces.
  # shellcheck disable=SC2086
  for pkg in $pkgs; do
    names=$(go test -list '^Fuzz' "$pkg" | awk '/^Fuzz/')
    # shellcheck disable=SC2086
    for name in $names; do
      found=$((found + 1))
      echo "nightly.sh: fuzz ${pkg} ${name}"
      go test -count=1 -run='^$' -fuzz="^${name}$" -fuzztime=2m "$pkg"
    done
  done
  if [ "$found" -lt 1 ]; then
    echo "nightly.sh: no Fuzz functions" >&2
    exit 1
  fi
  echo "nightly.sh: fuzzed ${found} functions"
}

run_bench() {
  echo "nightly.sh: BenchmarkAppendSamples"
  go test -count=1 -run='^$' -bench=BenchmarkAppendSamples -benchtime=1s ./internal/storage/pebble
}

case $mode in
  fuzz) run_fuzz ;;
  bench) run_bench ;;
esac
