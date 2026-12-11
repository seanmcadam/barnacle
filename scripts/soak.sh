#!/bin/bash
# Sample Barnacle RSS, CPU, and bytes written to the storage volume.
#
# The production compose file is the stack under test. The script records
# the host it actually ran on (arch, OS, kernel, CPU model) and the image
# digest. It uses compose project barnacle-soak, so it does not replace a
# container already named barnacle. The default sample time is 30 minutes
# per store mode. --dry is the short run CI executes.
#
# Usage:
#   scripts/soak.sh
#   scripts/soak.sh --duration 30m
#   scripts/soak.sh --dry
set -euo pipefail

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

export LC_ALL=C

duration=0
dry=0
out_dir=
compose_file=$ROOT/compose.yaml
project=barnacle-soak
image=
interval=0

usage() {
  cat <<'EOF'
Usage: scripts/soak.sh [--duration DUR] [--dry] [options]

  --duration DUR   sample each store mode for DUR (default 30m; 30s, 30m, 6h)
  --dry            20s per mode and write the report under $TMPDIR
  --image IMAGE    image to run (dry default: barnacle:ci when it exists)
  --compose FILE   production compose file (default: compose.yaml)
  --project NAME   compose project (default: barnacle-soak)
  --out DIR        report directory (default: docs/soak, or a temp dir when --dry)
  --interval SEC   seconds between samples

Both ephemeral and on-disk storage are measured. The report is
<date>-<digest-short>.md: a Markdown table and the JSON result, including
host arch, OS, kernel, CPU model, and image digest.
EOF
}

die() {
  echo "soak.sh: $*" >&2
  exit 1
}

parse_duration() {
  value=$1
  case $value in
    *h)
      n=${value%h}
      printf '%s\n' $((n * 3600))
      ;;
    *m)
      n=${value%m}
      printf '%s\n' $((n * 60))
      ;;
    *s)
      n=${value%s}
      printf '%s\n' $((n))
      ;;
    *[!0-9]*|'')
      die "bad duration ${value}"
      ;;
    *)
      printf '%s\n' "$value"
      ;;
  esac
}

while [ $# -gt 0 ]; do
  case $1 in
    --help|-h)
      usage
      exit 0
      ;;
    --duration)
      shift
      [ $# -ge 1 ] || die "--duration needs a value"
      duration=$(parse_duration "$1")
      ;;
    --dry)
      dry=1
      ;;
    --image)
      shift
      [ $# -ge 1 ] || die "--image needs a value"
      image=$1
      ;;
    --compose)
      shift
      [ $# -ge 1 ] || die "--compose needs a file"
      compose_file=$1
      ;;
    --project)
      shift
      [ $# -ge 1 ] || die "--project needs a name"
      project=$1
      ;;
    --out)
      shift
      [ $# -ge 1 ] || die "--out needs a directory"
      out_dir=$1
      ;;
    --interval)
      shift
      [ $# -ge 1 ] || die "--interval needs seconds"
      interval=$1
      ;;
    *)
      die "unknown argument $1"
      ;;
  esac
  shift
done

if [ "$dry" = 1 ] && [ "$duration" -eq 0 ]; then
  duration=20
fi
if [ "$duration" -eq 0 ]; then
  duration=1800
fi
if [ "$duration" -lt 5 ]; then
  die "duration must be at least 5 seconds"
fi
if [ "$interval" -eq 0 ]; then
  if [ "$duration" -ge 120 ]; then
    interval=30
  else
    interval=5
  fi
fi
case $interval in
  ''|*[!0-9]*)
    die "bad interval"
    ;;
esac
if [ ! -f "$compose_file" ]; then
  die "no compose file ${compose_file}"
fi
case $compose_file in
  /*) ;;
  *) compose_file=$ROOT/$compose_file ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  die "docker is not installed"
fi
if ! docker info >/dev/null 2>&1; then
  die "cannot talk to the Docker daemon"
fi
if ! docker compose version >/dev/null 2>&1; then
  die "docker compose v2 is required"
fi

compose_image=$(awk '/^    image:/ { print $2; exit }' "$compose_file")
if [ -z "$compose_image" ]; then
  die "${compose_file} has no image"
fi
if [ -z "$image" ]; then
  if [ "$dry" = 1 ] && docker image inspect barnacle:ci >/dev/null 2>&1; then
    image=barnacle:ci
  else
    image=$compose_image
  fi
fi

work=$(mktemp -d)
config_dir=$work/config
data_dir=$work/data
mkdir -p "$config_dir" "$data_dir"
chmod 700 "$work" "$config_dir" "$data_dir"

cleanup() {
  status=$?
  docker compose -p "$project" -f "$compose_file" -f "$work/override.yml" down --remove-orphans >/dev/null 2>&1 || true
  if [ -d "$work" ]; then
    docker run --rm -v "$work":/w alpine:3.25 chmod -R a+rwx /w >/dev/null 2>&1 || true
    rm -rf "$work"
  fi
  exit "$status"
}
trap cleanup EXIT

write_config() {
  mode=$1
  path_value=""
  if [ "$mode" = disk ]; then
    path_value="/data"
  fi
  cat > "$config_dir/config.json" <<EOF
{
  "storagePath": "${path_value}",
  "interval": "1s",
  "host": {
    "enabled": true
  },
  "syslog": {
    "enabled": false
  },
  "traps": {
    "enabled": false
  }
}
EOF
}

write_override() {
  cat > "$work/override.yml" <<EOF
services:
  barnacle:
    image: ${image}
    container_name: barnacle-soak
    ports: !override []
    volumes: !override
      - ${config_dir}:/config
      - ${data_dir}:/data
EOF
}

compose() {
  docker compose -p "$project" -f "$compose_file" -f "$work/override.yml" "$@"
}

if ! write_override; then
  die "could not write the compose override"
fi
if ! compose config >/dev/null 2>"$work/compose.err"; then
  echo "soak.sh: compose override was rejected, using a copy of ${compose_file}" >&2
  cat "$work/compose.err" >&2 || true
  awk -v image="$image" -v config="$config_dir" -v data="$data_dir" '
    /^    ports:/ { skip = 1; next }
    skip && /^      - / { next }
    skip { skip = 0 }
    /^    image:/ { print "    image: " image; next }
    /^    container_name:/ { print "    container_name: barnacle-soak"; next }
    /^      - barnacle-config:\/config/ {
      print "      - " config ":/config"
      print "      - " data ":/data"
      next
    }
    { print }
  ' "$compose_file" > "$work/copy.yml"
  compose_file=$work/copy.yml
  printf 'services: {}\n' > "$work/override.yml"
  compose config >/dev/null
fi

parse_mem() {
  printf '%s\n' "$1" | awk '
    {
      token = $1
      if (match(token, /^[0-9.]+/)) {
        n = substr(token, RSTART, RLENGTH) + 0
        u = substr(token, RSTART + RLENGTH)
      } else {
        n = 0
        u = ""
      }
      if (u ~ /^(GiB|GB)/) n *= 1024 * 1024 * 1024
      else if (u ~ /^(MiB|MB)/) n *= 1024 * 1024
      else if (u ~ /^(KiB|KB|kB)/) n *= 1024
      printf "%.0f\n", n
    }
  '
}

read_io() {
  pid=$1
  if [ -r "/proc/${pid}/io" ]; then
    bytes=$(awk '/^write_bytes:/ { print $2; found = 1 } END { if (!found) exit 1 }' "/proc/${pid}/io") || true
    if [ -n "${bytes:-}" ]; then
      printf 'proc %s\n' "$bytes"
      return 0
    fi
  fi
  cg=""
  if [ -r "/proc/${pid}/cgroup" ]; then
    cg=$(awk -F: '$1 == "0" { print $3; exit }' "/proc/${pid}/cgroup" || true)
  fi
  stat=""
  if [ -n "$cg" ] && [ -r "/sys/fs/cgroup${cg}/io.stat" ]; then
    stat="/sys/fs/cgroup${cg}/io.stat"
  fi
  if [ -n "$stat" ]; then
    bytes=$(awk '
      {
        for (i = 1; i <= NF; i++) {
          if ($i ~ /^wbytes=/) {
            split($i, a, "=")
            s += a[2]
          }
        }
      }
      END { printf "%.0f\n", s + 0 }
    ' "$stat")
    printf 'cgroup %s\n' "$bytes"
    return 0
  fi
  printf 'none 0\n'
}

volume_bytes() {
  # BusyBox du has no -b. -k is 1 KiB blocks; the byte count is that times 1024.
  kb=$(docker run --rm -v "$data_dir":/data:ro alpine:3.25 du -sk /data | awk '{ print $1; exit }')
  printf '%s\n' $((kb * 1024))
}

run_mode() {
  mode=$1
  write_config "$mode"
  if [ -d "$data_dir" ]; then
    docker run --rm -v "$data_dir":/data alpine:3.25 sh -c 'rm -rf /data/* /data/.[!.]* /data/..?*' >/dev/null 2>&1 || true
  fi
  echo "soak.sh: docker compose up -d (${mode})"
  compose up -d --force-recreate --no-deps barnacle
  ready=0
  i=0
  want="storage ephemeral"
  if [ "$mode" = disk ]; then
    want="storage path /data"
  fi
  while [ "$i" -lt 45 ]; do
    if docker inspect -f '{{.State.Running}}' barnacle-soak 2>/dev/null | grep -q true; then
      if docker logs barnacle-soak 2>&1 | grep -q "$want"; then
        ready=1
        break
      fi
    fi
    i=$((i + 1))
    sleep 1
  done
  if [ "$ready" != 1 ]; then
    echo "soak.sh: ${mode} container did not log ${want}" >&2
    docker logs barnacle-soak >&2 || true
    exit 1
  fi
  vol0=$(volume_bytes)
  deadline=$(($(date +%s) + duration))
  samples=$work/${mode}.samples
  : > "$samples"
  io_source=""
  while :; do
    now=$(date +%s)
    line=$(docker stats --no-stream --format '{{.MemUsage}}|{{.CPUPerc}}|{{.BlockIO}}' barnacle-soak)
    mem=${line%%|*}
    rest=${line#*|}
    cpu=${rest%%|*}
    rss=$(parse_mem "${mem%% *}")
    cpu_n=$(printf '%s\n' "$cpu" | tr -d '% ')
    pid=$(docker inspect -f '{{.State.Pid}}' barnacle-soak)
    io_line=$(read_io "$pid")
    io_source=${io_line%% *}
    io_bytes=${io_line#* }
    if [ "$io_source" = none ]; then
      write_side=${rest#*|}
      write_side=${write_side##* }
      io_bytes=$(parse_mem "$write_side")
      io_source=docker-stats
    fi
    vol=$(volume_bytes)
    printf '%s %s %s %s\n' "$rss" "$cpu_n" "$io_bytes" "$vol" >> "$samples"
    if [ "$now" -ge "$deadline" ]; then
      break
    fi
    sleep "$interval"
  done
  count=$(awk 'END { print NR }' "$samples")
  if [ "$count" -lt 2 ]; then
    die "${mode} recorded ${count} samples"
  fi
  rss_max=$(awk 'NR == 1 || $1 > max { max = $1 } END { printf "%.0f\n", max }' "$samples")
  cpu_max=$(awk 'NR == 1 || $2 > max { max = $2 } END { printf "%.2f\n", max }' "$samples")
  io_first=$(awk 'NR == 1 { print $3; exit }' "$samples")
  io_last=$(awk 'END { print $3 }' "$samples")
  io_delta=$((io_last - io_first))
  if [ "$io_delta" -lt 0 ]; then
    io_delta=$io_last
  fi
  vol1=$(awk 'END { print $4 }' "$samples")
  vol_delta=$((vol1 - vol0))
  if [ "$vol_delta" -lt 0 ]; then
    vol_delta=0
  fi
  if [ "$rss_max" -le 0 ]; then
    die "${mode} RSS was 0"
  fi
  printf '%s\n' "$mode $count $rss_max $cpu_max $io_delta $io_source $vol0 $vol1 $vol_delta" > "$work/${mode}.summary"
  echo "soak.sh: ${mode} rss_max=${rss_max} cpu_max=${cpu_max} io_delta=${io_delta} volume_delta=${vol_delta}"
}

run_mode ephemeral
run_mode disk

digest=$(docker image inspect -f '{{.Id}}' "$image")
repos=$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$image" | awk 'NF { print; exit }')
if [ -n "$repos" ]; then
  digest=$repos
fi
short=$(printf '%s\n' "$digest" | sed 's/.*sha256://' | cut -c1-12)
if [ -z "$short" ]; then
  die "image ${image} has no digest"
fi
date_stamp=$(date -u +%Y-%m-%d)
if [ -z "$out_dir" ]; then
  if [ "$dry" = 1 ]; then
    out_dir=$(mktemp -d)
    # The report is the thing CI checks. Leave it outside the work dir,
    # which the exit trap removes.
  else
    out_dir=$ROOT/docs/soak
  fi
fi
mkdir -p "$out_dir"
report="${out_dir}/${date_stamp}-${short}.md"

host_arch=$(uname -m)
host_kernel=$(uname -r)
host_os=$(awk -F= '$1 == "PRETTY_NAME" { gsub(/^"|"$/, "", $2); print $2; exit }' /etc/os-release 2>/dev/null || true)
if [ -z "$host_os" ]; then
  host_os=$(uname -s)
fi
host_cpu=$(awk -F: '/^model name/ { sub(/^[[:space:]]+/, "", $2); print $2; exit }' /proc/cpuinfo 2>/dev/null || true)
if [ -z "$host_cpu" ]; then
  host_cpu=unknown
fi
json_escape() {
  printf '%s' "$1" | awk '
    BEGIN { ORS = "" }
    {
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      printf "%s", $0
    }
  '
}
os_json=$(json_escape "$host_os")
cpu_json=$(json_escape "$host_cpu")
kernel_json=$(json_escape "$host_kernel")
arch_json=$(json_escape "$host_arch")
image_json=$(json_escape "$image")
digest_json=$(json_escape "$digest")

read -r e_mode e_n e_rss e_cpu e_io e_src e_v0 e_v1 e_vd < "$work/ephemeral.summary"
read -r d_mode d_n d_rss d_cpu d_io d_src d_v0 d_v1 d_vd < "$work/disk.summary"

cat > "$report" <<EOF
# Soak ${date_stamp}

| | |
| --- | --- |
| Image | \`${image}\` |
| Digest | \`${digest}\` |
| Digest short | \`${short}\` |
| Arch | ${host_arch} |
| OS | ${host_os} |
| Kernel | ${host_kernel} |
| CPU | ${host_cpu} |
| Duration per mode | ${duration}s |
| Sample interval | ${interval}s |
| Dry run | ${dry} |

| mode | samples | rss_max_bytes | cpu_max_percent | io_write_delta_bytes | io_source | volume_start_bytes | volume_end_bytes | volume_delta_bytes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ${e_mode} | ${e_n} | ${e_rss} | ${e_cpu} | ${e_io} | ${e_src} | ${e_v0} | ${e_v1} | ${e_vd} |
| ${d_mode} | ${d_n} | ${d_rss} | ${d_cpu} | ${d_io} | ${d_src} | ${d_v0} | ${d_v1} | ${d_vd} |

\`\`\`json
{
  "image": "${image_json}",
  "digest": "${digest_json}",
  "digest_short": "${short}",
  "arch": "${arch_json}",
  "os": "${os_json}",
  "kernel": "${kernel_json}",
  "cpu": "${cpu_json}",
  "duration_seconds": ${duration},
  "interval_seconds": ${interval},
  "dry": $([ "$dry" = 1 ] && printf true || printf false),
  "modes": [
    {
      "mode": "${e_mode}",
      "samples": ${e_n},
      "rss_max_bytes": ${e_rss},
      "cpu_max_percent": ${e_cpu},
      "io_write_delta_bytes": ${e_io},
      "io_source": "${e_src}",
      "volume_start_bytes": ${e_v0},
      "volume_end_bytes": ${e_v1},
      "volume_delta_bytes": ${e_vd}
    },
    {
      "mode": "${d_mode}",
      "samples": ${d_n},
      "rss_max_bytes": ${d_rss},
      "cpu_max_percent": ${d_cpu},
      "io_write_delta_bytes": ${d_io},
      "io_source": "${d_src}",
      "volume_start_bytes": ${d_v0},
      "volume_end_bytes": ${d_v1},
      "volume_delta_bytes": ${d_vd}
    }
  ]
}
\`\`\`
EOF

for needle in ephemeral disk rss_max_bytes volume_delta_bytes '"arch"' "$short" "$host_kernel"; do
  if ! grep -F -q -- "$needle" "$report"; then
    die "report ${report} is missing ${needle}"
  fi
done
echo "soak.sh: wrote ${report}"
