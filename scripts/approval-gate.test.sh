#!/bin/sh
# Fixture tests for scripts/approval-gate.sh.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
GATE="${ROOT}/scripts/approval-gate.sh"
FIX="${ROOT}/scripts/testdata/approval"

fail() {
  echo "approval-gate.test.sh: $*" >&2
  exit 1
}

expect_ok() {
  mode=$1
  file=$2
  if ! "$GATE" "$mode" <"$file"; then
    fail "expected ${mode} to pass for ${file}"
  fi
}

expect_fail() {
  mode=$1
  file=$2
  if "$GATE" "$mode" <"$file" 2>/tmp/approval-gate.err; then
    fail "expected ${mode} to fail for ${file}"
  fi
}

expect_ok reviewers "${FIX}/reviewer-correct.json"
expect_fail reviewers "${FIX}/reviewer-none.json"
expect_fail reviewers "${FIX}/reviewer-wrong.json"
expect_fail reviewers "${FIX}/reviewer-empty.json"
expect_fail reviewers "${FIX}/malformed.json"

expect_ok approvals "${FIX}/approval-correct.json"
expect_fail approvals "${FIX}/approval-wrong-user.json"
expect_fail approvals "${FIX}/approval-wrong-environment.json"
expect_fail approvals "${FIX}/approval-rejected.json"
expect_fail approvals "${FIX}/approval-empty.json"
expect_fail approvals "${FIX}/malformed.json"

if "$GATE" >/tmp/approval-gate.err 2>&1; then
  fail "missing mode should fail"
fi

echo "approval-gate.test.sh: ok"
