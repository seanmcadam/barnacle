#!/bin/sh
# Barnacle placeholder entrypoint.
# Copyright (C) 2026 the Barnacle authors.
# SPDX-License-Identifier: GPL-2.0-only
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License, version 2, as
# published by the Free Software Foundation.
#
# Replace this script with the real monitor once an implementation
# language is chosen. See docs/adr/0001-choose-implementation-language.md.

set -u

interval="${BARNACLE_HEARTBEAT_INTERVAL:-60}"
case "$interval" in
  ''|*[!0-9]*) interval=60 ;;
esac

arch="$(uname -m)"
target_os="${BARNACLE_TARGETOS:-linux}"
target_arch="${BARNACLE_TARGETARCH:-unknown}"

echo "barnacle: placeholder heartbeat. Implementation language is TBD."
echo "barnacle: target=${target_os}/${target_arch} uname=${arch}"

shutdown() {
  echo "barnacle: stopping"
  exit 0
}
trap shutdown TERM INT

while true; do
  echo "barnacle: alive $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  sleep "$interval" &
  wait $!
done
