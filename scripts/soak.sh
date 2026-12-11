#!/bin/bash
# Sample Barnacle RSS, CPU, and bytes written to the storage volume.
#
# The production compose file is the stack under test. The script records
# the host it actually ran on (arch, OS, kernel, CPU model) and the image
# digest. It uses compose project barnacle-soak, so it does not replace a
# container already named barnacle. The default sample time is 30 minutes
# per store mode. --dry is the short run CI executes.
#
# The container runs as root. A save replaces config.json by rename, so
# the new file is not writable by the host user. Each phase stops the
# stack and resets the work directory from a throwaway Alpine container
# before writing the next config. A failed phase still writes the report
# and the script exits non-zero. Later modes are not started.
#
# Usage:
#   scripts/soak.sh
#   scripts/soak.sh --duration 30m
#   scripts/soak.sh --modes disk --duration 30m
#   scripts/soak.sh --dry
set -Eeuo pipefail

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
modes_arg=ephemeral,disk
modes=()
modes_text=
phases_started=0
report_written=0
report=
mode=
work=
uid=$(id -u)
gid=$(id -g)

usage() {
  cat <<'EOF'
Usage: scripts/soak.sh [--duration DUR] [--dry] [--modes LIST] [options]

  --duration DUR   sample each store mode for DUR (default 30m; 30s, 30m, 6h)
  --dry            20s per mode and write the report under $TMPDIR
  --modes LIST     comma-separated modes: ephemeral, disk (default: ephemeral,disk)
  --image IMAGE    image to run (dry default: barnacle:ci when it exists)
  --compose FILE   production compose file (default: compose.yaml)
  --project NAME   compose project (default: barnacle-soak)
  --out DIR        report directory (default: docs/soak, or a temp dir when --dry)
  --interval SEC   seconds between samples

ephemeral uses an empty storagePath. disk sets storagePath to /data.
--modes disk runs that mode only.

The report is <date>-<digest-short>.md: a Markdown table and the JSON
result, including host arch, OS, kernel, CPU model, and image digest.
The container runs as root and can replace config.json with a file the
host user cannot truncate. Before each phase the stack is stopped and
the work directory is made writable again. If a phase fails, the report
still records that failure and the script exits non-zero.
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
      printf '%s\n' "$((n * 3600))"
      ;;
    *m)
      n=${value%m}
      printf '%s\n' "$((n * 60))"
      ;;
    *s)
      n=${value%s}
      printf '%s\n' "$((n))"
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
    --modes)
      shift
      [ $# -ge 1 ] || die "--modes needs a comma-separated list"
      modes_arg=$1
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

parse_modes() {
  modes=()
  seen=" "
  rest=$modes_arg
  if [ -z "$rest" ]; then
    die "--modes needs a comma-separated list"
  fi
  case $rest in
    ,*|*,|*,,*)
      die "--modes has an empty entry"
      ;;
  esac
  while [ -n "$rest" ]; do
    item=${rest%%,*}
    if [ "$item" = "$rest" ]; then
      rest=
    else
      rest=${rest#*,}
    fi
    item=$(printf '%s' "$item" | tr -d '[:space:]')
    if [ -z "$item" ]; then
      die "--modes has an empty entry"
    fi
    case $item in
      ephemeral|disk) ;;
      *)
        die "unknown mode ${item} (want ephemeral or disk)"
        ;;
    esac
    case $seen in
      *" ${item} "*)
        die "duplicate mode ${item}"
        ;;
    esac
    seen="${seen}${item} "
    modes+=("$item")
  done
  modes_text=""
  for item in "${modes[@]}"; do
    if [ -z "$modes_text" ]; then
      modes_text=$item
    else
      modes_text="${modes_text}, ${item}"
    fi
  done
}
parse_modes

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

# phase_fail records why a phase stopped, prints it, and exits.
# The EXIT trap still writes the report. exit does not return.
phase_fail() {
  printf '%s\n' "$2" > "$work/${1}.error" || true
  rm -f "$work/${1}.summary" || true
  echo "soak.sh: ${1}: ${2}" >&2
  echo "soak.sh: phase ${1} failed" >&2
  exit 1
}

# set -E runs this inside run_mode when a command fails outside an if.
# Explicit phase_fail paths exit before this and already wrote the error.
on_err() {
  if [ "$phases_started" != 1 ] || [ -z "$mode" ] || [ -z "$work" ]; then
    return 0
  fi
  if [ ! -e "$work/${mode}.error" ]; then
    printf '%s\n' "phase failed" > "$work/${mode}.error" || true
    echo "soak.sh: phase ${mode} failed" >&2
  fi
}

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

write_report() {
  mode=
  if [ "$report_written" = 1 ]; then
    return 0
  fi
  if [ -z "$out_dir" ]; then
    if [ "$dry" = 1 ]; then
      out_dir=$(mktemp -d)
    else
      out_dir=$ROOT/docs/soak
    fi
  fi
  mkdir -p "$out_dir" || return 1

  digest=$(docker image inspect -f '{{.Id}}' "$image" 2>/dev/null || true)
  repos=$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$image" 2>/dev/null | awk 'NF { print; exit }' || true)
  if [ -n "$repos" ]; then
    digest=$repos
  fi
  if [ -z "$digest" ]; then
    digest=unknown
  fi
  short=$(printf '%s\n' "$digest" | sed 's/.*sha256://' | cut -c1-12)
  if [ -z "$short" ]; then
    short=unknown
  fi
  date_stamp=$(date -u +%Y-%m-%d)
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
  os_json=$(json_escape "$host_os")
  cpu_json=$(json_escape "$host_cpu")
  kernel_json=$(json_escape "$host_kernel")
  arch_json=$(json_escape "$host_arch")
  image_json=$(json_escape "$image")
  digest_json=$(json_escape "$digest")
  if [ "$dry" = 1 ]; then
    dry_json=true
  else
    dry_json=false
  fi

  rows_file=$work/report.rows
  fail_file=$work/report.fail
  json_file=$work/report.modes
  : > "$rows_file"
  : > "$fail_file"
  : > "$json_file"
  result=ok
  append_json() {
    if [ -s "$json_file" ]; then
      printf ',\n' >> "$json_file"
    fi
    printf '%s' "$1" >> "$json_file"
  }
  for phase in "${modes[@]}"; do
    if [ -f "$work/${phase}.summary" ]; then
      fields=$(awk '{ print NF; exit }' "$work/${phase}.summary")
      if [ "$fields" != 9 ]; then
        echo "soak.sh: bad summary for ${phase}" >&2
        return 1
      fi
      read -r m_mode m_n m_rss m_cpu m_io m_src m_v0 m_v1 m_vd < "$work/${phase}.summary"
      printf '| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n' \
        "$m_mode" "$m_n" "$m_rss" "$m_cpu" "$m_io" "$m_src" "$m_v0" "$m_v1" "$m_vd" >> "$rows_file"
      src_json=$(json_escape "$m_src")
      mode_json=$(json_escape "$m_mode")
      append_json "$(cat <<EOF
    {
      "mode": "${mode_json}",
      "samples": ${m_n},
      "rss_max_bytes": ${m_rss},
      "cpu_max_percent": ${m_cpu},
      "io_write_delta_bytes": ${m_io},
      "io_source": "${src_json}",
      "volume_start_bytes": ${m_v0},
      "volume_end_bytes": ${m_v1},
      "volume_delta_bytes": ${m_vd}
    }
EOF
)"
    else
      result=failed
      if [ -f "$work/${phase}.error" ]; then
        err=$(head -n 1 "$work/${phase}.error")
      else
        err="not run"
      fi
      md_err=$(printf '%s' "$err" | tr '\n|' '  ')
      printf '| %s | %s |\n' "$phase" "$md_err" >> "$fail_file"
      err_json=$(json_escape "$err")
      mode_json=$(json_escape "$phase")
      append_json "$(cat <<EOF
    {
      "mode": "${mode_json}",
      "error": "${err_json}"
    }
EOF
)"
    fi
  done
  if [ "$result" = ok ]; then
    ok_json=true
  else
    ok_json=false
  fi

  fail_section=""
  if [ -s "$fail_file" ]; then
    fail_section=$(cat <<EOF

| mode | error |
| --- | --- |
$(cat "$fail_file")
EOF
)
  fi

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
| Modes | ${modes_text} |
| Result | ${result} |

| mode | samples | rss_max_bytes | cpu_max_percent | io_write_delta_bytes | io_source | volume_start_bytes | volume_end_bytes | volume_delta_bytes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
$(cat "$rows_file")
${fail_section}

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
  "dry": ${dry_json},
  "ok": ${ok_json},
  "modes": [
$(cat "$json_file")
  ]
}
\`\`\`
EOF

  report_written=1
  echo "soak.sh: wrote ${report}"

  for phase in "${modes[@]}"; do
    if ! grep -F -q -- "$phase" "$report"; then
      echo "soak.sh: report ${report} is missing ${phase}" >&2
      return 1
    fi
    if [ -f "$work/${phase}.error" ]; then
      err=$(head -n 1 "$work/${phase}.error")
      if ! grep -F -q -- "$err" "$report"; then
        echo "soak.sh: report ${report} is missing the ${phase} error" >&2
        return 1
      fi
    fi
  done
  for needle in rss_max_bytes volume_delta_bytes '"arch"' '"ok"' "$short" "$host_kernel"; do
    if ! grep -F -q -- "$needle" "$report"; then
      echo "soak.sh: report ${report} is missing ${needle}" >&2
      return 1
    fi
  done
  if [ "$result" = ok ] && [ "$short" = unknown ]; then
    echo "soak.sh: image ${image} has no digest" >&2
    return 1
  fi
  return 0
}

cleanup() {
  status=$?
  set +e
  if [ "$phases_started" = 1 ] && [ "$report_written" != 1 ]; then
    if ! write_report; then
      if [ "$report_written" != 1 ]; then
        echo "soak.sh: could not write a report after a phase failure" >&2
      fi
    fi
  fi
  if [ "$status" -ne 0 ] && [ -n "$report" ] && [ -f "$report" ]; then
    echo "soak.sh: failed; report is ${report}" >&2
  fi
  if [ -n "$work" ] && [ -f "$work/override.yml" ]; then
    docker compose -p "$project" -f "$compose_file" -f "$work/override.yml" down --remove-orphans >/dev/null 2>&1 || true
  fi
  if [ -n "$work" ] && [ -d "$work" ]; then
    docker run --rm -v "$work":/w alpine:3.25 chmod -R a+rwx /w >/dev/null 2>&1 || true
    rm -rf "$work"
  fi
  exit "$status"
}

work=$(mktemp -d)
config_dir=$work/config
data_dir=$work/data
mkdir -p "$config_dir" "$data_dir"
chmod 700 "$work" "$config_dir" "$data_dir"
trap on_err ERR
trap cleanup EXIT

# Barnacle runs as root (the image has no USER). Saving config replaces
# config.json by rename, and the key directory is created mode 0700, so
# the host user cannot truncate the file for the next phase. The exit
# trap uses the same Alpine chmod so it can delete that tree. Do this
# after compose down, before the next write, while nothing is recreating
# the files. chown restores the invoking user; chmod is the fallback the
# trap already relies on.
relax_work() {
  if docker run --rm -v "$work":/w alpine:3.25 \
    sh -c 'chown -R "$1:$2" /w && chmod -R a+rwx /w' sh "$uid" "$gid"; then
    return 0
  fi
  echo "soak.sh: could not chown ${work} to ${uid}:${gid}; trying chmod a+rwx" >&2
  docker run --rm -v "$work":/w alpine:3.25 chmod -R a+rwx /w
}

# Replace config.json by rename. Truncating the existing inode fails when
# the container left it owned by root. The directory must be writable;
# relax_work provides that.
write_config() {
  config_mode=$1
  path_value=""
  if [ "$config_mode" = disk ]; then
    path_value="/data"
  fi
  tmp=$(mktemp "$config_dir/.config.XXXXXX") || return 1
  if ! cat > "$tmp" <<EOF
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
  then
    rm -f "$tmp"
    return 1
  fi
  if ! mv -f "$tmp" "$config_dir/config.json"; then
    rm -f "$tmp"
    return 1
  fi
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

stop_stack() {
  if [ ! -f "$work/override.yml" ]; then
    return 0
  fi
  compose down --remove-orphans
}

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
  kb=$(docker run --rm -v "$data_dir":/data:ro alpine:3.25 du -sk /data | awk '{ print $1; exit }') || return 1
  case $kb in
    ''|*[!0-9]*)
      return 1
      ;;
  esac
  printf '%s\n' "$((kb * 1024))"
}

run_mode() {
  mode=$1
  if ! stop_stack >/dev/null; then
    phase_fail "$mode" "docker compose down failed"
  fi
  if ! relax_work; then
    phase_fail "$mode" "could not reset permissions on ${work}"
  fi
  if ! write_config "$mode"; then
    ls -ld "$config_dir" "${config_dir}/config.json" >&2 || true
    phase_fail "$mode" "could not write ${config_dir}/config.json"
  fi
  if [ -d "$data_dir" ]; then
    docker run --rm -v "$data_dir":/data alpine:3.25 sh -c 'rm -rf /data/* /data/.[!.]* /data/..?*' >/dev/null 2>&1 || true
  fi
  echo "soak.sh: docker compose up -d (${mode})"
  if ! compose up -d --force-recreate --no-deps barnacle; then
    phase_fail "$mode" "docker compose up failed"
  fi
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
    phase_fail "$mode" "container did not log ${want}"
  fi
  if ! vol0=$(volume_bytes); then
    phase_fail "$mode" "could not measure ${data_dir}"
  fi
  deadline=$(($(date +%s) + duration))
  samples=$work/${mode}.samples
  : > "$samples"
  io_source=""
  while :; do
    now=$(date +%s)
    if ! line=$(docker stats --no-stream --format '{{.MemUsage}}|{{.CPUPerc}}|{{.BlockIO}}' barnacle-soak); then
      phase_fail "$mode" "docker stats failed"
    fi
    mem=${line%%|*}
    rest=${line#*|}
    cpu=${rest%%|*}
    rss=$(parse_mem "${mem%% *}")
    cpu_n=$(printf '%s\n' "$cpu" | tr -d '% ')
    if ! pid=$(docker inspect -f '{{.State.Pid}}' barnacle-soak); then
      phase_fail "$mode" "could not inspect the container"
    fi
    io_line=$(read_io "$pid")
    io_source=${io_line%% *}
    io_bytes=${io_line#* }
    if [ "$io_source" = none ]; then
      write_side=${rest#*|}
      write_side=${write_side##* }
      io_bytes=$(parse_mem "$write_side")
      io_source=docker-stats
    fi
    if ! vol=$(volume_bytes); then
      phase_fail "$mode" "could not measure ${data_dir}"
    fi
    printf '%s %s %s %s\n' "$rss" "$cpu_n" "$io_bytes" "$vol" >> "$samples"
    if [ "$now" -ge "$deadline" ]; then
      break
    fi
    sleep "$interval"
  done
  count=$(awk 'END { print NR }' "$samples")
  if [ "$count" -lt 2 ]; then
    phase_fail "$mode" "recorded ${count} samples"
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
    phase_fail "$mode" "RSS was 0"
  fi
  rm -f "$work/${mode}.error"
  printf '%s\n' "$mode $count $rss_max $cpu_max $io_delta $io_source $vol0 $vol1 $vol_delta" > "$work/${mode}.summary"
  echo "soak.sh: ${mode} rss_max=${rss_max} cpu_max=${cpu_max} io_delta=${io_delta} volume_delta=${vol_delta}"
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

phases_started=1
for mode in "${modes[@]}"; do
  echo "soak.sh: phase ${mode}"
  run_mode "$mode"
done
mode=
write_report || exit 1
