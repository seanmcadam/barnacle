#!/bin/sh
# Check owner-approval environment JSON and workflow-run approval JSON.
# The CI required job fetches the GitHub API responses and pipes them here.
#
# Usage:
#   scripts/approval-gate.sh reviewers < environment.json
#   scripts/approval-gate.sh approvals < approvals.json

set -eu

mode=${1:-}
case $mode in
reviewers)
  jq -e '
    [.protection_rules[]? | select(.type == "required_reviewers") | .reviewers[]? | .reviewer.login]
    | index("seanmcadam") != null
  ' >/dev/null || {
    echo "owner-approval environment does not require reviewer seanmcadam" >&2
    exit 1
  }
  ;;
approvals)
  jq -e '
    any(.[];
      .state == "approved"
      and .user.login == "seanmcadam"
      and any(.environments[]?; .name == "owner-approval")
    )
  ' >/dev/null || {
    echo "owner-approval has no approval from seanmcadam" >&2
    exit 1
  }
  ;;
*)
  echo "usage: scripts/approval-gate.sh reviewers|approvals" >&2
  exit 2
  ;;
esac
