#!/bin/sh
# Statement coverage for every package. Nothing is excluded.
#
# Usage: scripts/coverage.sh [--report] [--markdown]
#
# Default: run
#   CGO_ENABLED=1 go test -race -covermode=atomic -coverpkg=./... \
#     -coverprofile=coverage.out ./...
# then print go tool cover -func and a per-package table.
# Host Go is used when it matches the go line in go.mod. Otherwise the
# golang image for that version runs the same commands.
#
# --report reads an existing coverage.out and prints the tables. It does
# not run tests. --markdown writes GitHub-flavored Markdown. When
# GITHUB_STEP_SUMMARY is set, the Markdown is appended there as well.
#
# Packages with no statements (internal/auth, internal/notify,
# internal/storage) are listed as n/a. Generated
# internal/collect/starlink/devicepb is included.
#
# After the tables, the total from go tool cover -func is compared with
# COVERAGE_MIN (default 93.0). Coverage below that floor exits non-zero.

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

report=0
markdown=0
for arg in "$@"; do
  case $arg in
    --report) report=1 ;;
    --markdown) markdown=1 ;;
    --help|-h)
      cat <<'EOF'
Usage: scripts/coverage.sh [--report] [--markdown]

  (no args)    run race tests with atomic coverage for every package,
               write coverage.out, print function and package tables
  --report     print tables from an existing coverage.out
  --markdown   print GitHub Markdown (also appended to GITHUB_STEP_SUMMARY)

Environment:
  COVERAGE_MIN  minimum total coverage percent (default 93.0)
EOF
      exit 0
      ;;
    *)
      echo "coverage.sh: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

if [ "$markdown" = 1 ]; then
  report=1
fi

go_version() {
  awk '/^go [0-9]/ { print $2; exit }' "$ROOT/go.mod"
}

host_go_matches() {
  command -v go >/dev/null 2>&1 || return 1
  want=$(go_version)
  got=$(GOTOOLCHAIN=local go env GOVERSION 2>/dev/null) || return 1
  [ "$got" = "go${want}" ]
}

run_go() {
  if host_go_matches; then
    CGO_ENABLED=1 GOTOOLCHAIN=local "$@"
    return
  fi
  if ! command -v docker >/dev/null 2>&1; then
    echo "coverage.sh: need go or docker to run coverage" >&2
    exit 1
  fi
  ver=$(go_version)
  case $ver in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *)
      echo "coverage.sh: go.mod has no go version" >&2
      exit 1
      ;;
  esac
  uid=$(id -u)
  gid=$(id -g)
  docker run --rm \
    --user "${uid}:${gid}" \
    --env HOME=/tmp \
    --env GOCACHE=/tmp/go-build \
    --env GOMODCACHE=/tmp/go-mod \
    --env GOPATH=/tmp/gopath \
    --env GOTOOLCHAIN=local \
    --env CGO_ENABLED=1 \
    --volume "${ROOT}:/src" \
    --workdir /src \
    "golang:${ver}" \
    "$@"
}

if [ "$report" = 0 ]; then
  run_go go test -race -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...
  run_go go tool cover -func=coverage.out
fi

if [ ! -f coverage.out ]; then
  echo "coverage.sh: coverage.out is missing" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "coverage.sh: python3 is required to write the package table" >&2
  exit 1
fi

python3 - "$ROOT" "$markdown" <<'PY'
import os, sys

root = sys.argv[1]
markdown = sys.argv[2] == "1"
profile = os.path.join(root, "coverage.out")
mod = "github.com/seanmcadam/barnacle"

def module_path():
    with open(os.path.join(root, "go.mod")) as f:
        for line in f:
            if line.startswith("module "):
                return line.split()[1]
    return mod

module = module_path()

def source_packages():
    pkgs = []
    for base in ("cmd", "internal"):
        base_dir = os.path.join(root, base)
        if not os.path.isdir(base_dir):
            continue
        for dirpath, dirnames, filenames in os.walk(base_dir):
            dirnames[:] = [d for d in dirnames if d not in (".git", "testdata", "vendor")]
            if any(name.endswith(".go") and not name.endswith("_test.go") for name in filenames):
                rel = os.path.relpath(dirpath, root).replace(os.sep, "/")
                pkgs.append(module + "/" + rel)
    pkgs.sort()
    return pkgs

blocks = {}
with open(profile) as f:
    header = f.readline()
    if not header.startswith("mode:"):
        sys.stderr.write("coverage.sh: coverage.out is not a Go coverage profile\n")
        sys.exit(1)
    for line in f:
        line = line.strip()
        if not line:
            continue
        loc, stmts, count = line.rsplit(" ", 2)
        file_path, _span = loc.split(":", 1)
        key = loc
        stmts = int(stmts)
        count = int(count)
        prev = blocks.get(key)
        if prev is None:
            blocks[key] = (file_path, stmts, count)
        else:
            blocks[key] = (file_path, stmts, max(prev[2], count))

pkg_tot = {}
pkg_cov = {}
total = 0
covered = 0
for file_path, stmts, count in blocks.values():
    pkg = file_path.rsplit("/", 1)[0]
    pkg_tot[pkg] = pkg_tot.get(pkg, 0) + stmts
    total += stmts
    if count > 0:
        pkg_cov[pkg] = pkg_cov.get(pkg, 0) + stmts
        covered += stmts

listed = source_packages()
seen = set(listed)
for pkg in pkg_tot:
    if pkg not in seen:
        listed.append(pkg)
listed.sort()

def short(pkg):
    prefix = module + "/"
    if pkg.startswith(prefix):
        return pkg[len(prefix):]
    return pkg

def pct(cov, tot):
    if tot == 0:
        return "n/a"
    return "%.1f%%" % (100.0 * cov / tot)

total_pct = pct(covered, total)
notes = [
    "Every package is included. Nothing is excluded.",
    "Packages with no statements: internal/auth, internal/notify, internal/storage.",
    "Generated internal/collect/starlink/devicepb is included.",
    "internal/storage/storagetest is measured through -coverpkg=./... because mem and pebble import the suite.",
]

rows = []
for pkg in listed:
    tot = pkg_tot.get(pkg, 0)
    cov = pkg_cov.get(pkg, 0)
    rows.append((short(pkg), pct(cov, tot), cov, tot))

lines = []
if markdown:
    lines.append("## Coverage")
    lines.append("")
    lines.append("Total statement coverage: **%s** (%d/%d statements)." % (total_pct, covered, total))
    lines.append("")
    for note in notes:
        lines.append("- %s" % note)
    lines.append("")
    lines.append("| Package | Coverage | Statements |")
    lines.append("| --- | ---: | ---: |")
    for name, p, cov, tot in rows:
        stmt = "n/a" if tot == 0 else "%d/%d" % (cov, tot)
        lines.append("| `%s` | %s | %s |" % (name, p, stmt))
    lines.append("| **total** | **%s** | **%d/%d** |" % (total_pct, covered, total))
    lines.append("")
else:
    lines.append("coverage: %s (%d/%d statements)" % (total_pct, covered, total))
    for note in notes:
        lines.append(note)
    lines.append("")
    lines.append("%-42s %8s %12s" % ("package", "cover", "statements"))
    for name, p, cov, tot in rows:
        stmt = "n/a" if tot == 0 else "%d/%d" % (cov, tot)
        lines.append("%-42s %8s %12s" % (name, p, stmt))
    lines.append("%-42s %8s %12s" % ("total", total_pct, "%d/%d" % (covered, total)))
    lines.append("")

text = "\n".join(lines)
sys.stdout.write(text)
summary = os.environ.get("GITHUB_STEP_SUMMARY")
if markdown and summary:
    with open(summary, "a") as out:
        out.write(text)
PY

coverage_min=${COVERAGE_MIN:-93.0}
run_go go run ./scripts/covergate -profile coverage.out -min "$coverage_min"
