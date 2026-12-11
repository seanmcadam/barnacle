#!/bin/sh
# Fixture smartctl. Source: integration sshd, smartctl 7.4 JSON.
# --version and --scan-open answer preflight. Any other invocation prints
# the ATA sample, including `smartctl -j -a -n standby /dev/sda`.
set -eu

for arg in "$@"; do
  case "$arg" in
    --version)
      printf '%s\n' "smartctl 7.4 2023-08-01 r5530 [x86_64-linux-musl] (local build)"
      exit 0
      ;;
    --scan-open)
      printf '%s\n' '{"json_format_version":[1,0],"smartctl":{"exit_status":0},"devices":[{"name":"/dev/sda","info_name":"/dev/sda","type":"ata","protocol":"ATA"}]}'
      exit 0
      ;;
  esac
done

cat /opt/smart-ata.json
exit 0
