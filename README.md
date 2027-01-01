# Barnacle

Barnacle is a lightweight monitoring system that runs inside a Docker image.
It is aimed at small always-on hosts: a Raspberry Pi running Raspberry Pi OS
Lite 64-bit, and ordinary x86_64 Linux machines. Images are published to
GitHub Container Registry as [`ghcr.io/seanmcadam/barnacle`](https://ghcr.io/seanmcadam/barnacle).

## Goals

- Small footprint, so it stays quiet on a Raspberry Pi
- Multi-arch images for `linux/amd64` and `linux/arm64`
- Runs in Docker
- Easy deploy by pulling `ghcr.io/seanmcadam/barnacle`

## Status

The implementation language is Go
([ADR 0001](docs/adr/0001-choose-implementation-language.md)).
With no arguments the process loads the config, opens the store, runs
the scheduler and the HTTP server, and stays running, so Compose
leaves the container up. The first boot writes a blank
`/config/config.json`. The next boot reuses that file. Metric storage
is ephemeral until the config sets `storagePath`. A set path is a
Pebble directory created on boot and kept across restarts. Samples
are Gorilla-compressed chunks with 5-minute and 1-hour rollups.
Retention defaults to `90d` of metrics and `30d` of logs, traps, and
alerts. A store directory whose schema marker is missing or is not
`v0.3.0-checks` is refused.

Every web UI page starts with the same header: the status line, the
menu, and the linked `tug-banner` logo. The first status item is the
date, time, and version as plain text. Alert count, storage mode, and
collector health link to `/status`. The shell favicon is served at
`/favicon.ico` and `/static/favicon.png`. The home page then draws
one traffic light per target, in `targets` array order. Dragging a
light posts the new order to `POST /targets/order` and rewrites that
array in pretty-printed `config.json`. Each light has a Disable
checkbox. Host stats and Starlink dishes stay tiles under the
heading Barnacle Host and Starlink(s). With no `homeGraphs` groups,
each target with uplink or interface series gets its own latency
and bandwidth graphs. Each of those cards shows the target IP under
the title. A page-level range picker sets 6h, 1d, 7d, 30d, or 1y for
every graph; each card also has its own picker, stored as
`r.<graph-id>` in the query. Drag a graph box to rearrange those
graphs; the browser posts `POST /home-graphs/order` with a CSRF
token, and the new order is saved as `homeGraphOrder` in
pretty-printed `config.json`. A Disable checkbox on each of those
graphs writes `homeUplink` or `homeBandwidth` to `config.json`.
With groups configured, the selected group replaces them. A visit
can choose another group with `?group=`. Native charts keep series
names in the uPlot legend. Each legend marker is a checkbox filled
with that series' stroke color, so a hidden series stays readable.
`/graph/uplink` and `/graph/bandwidth` choose which metrics feed
those graphs. A light opens `/device/<canonical-ip>`. Each
configured SNMP interface on that page opens
`/device/<canonical-ip>/interface/<name>`, which graphs stored
bandwidth and errors for 6h, 1d, 7d, 30d, or 1y. The web UI shows an
interface `label` when one is set; URLs and series still use `name`.
A new device is a Status target until `display` is `graph`.
`barnacle version` prints the version and exits. `barnacle check`
loads the config and exits. The file format is [docs/config.md](docs/config.md).
`barnacle dump` prints devices, outages,
alerts, syslog, traps, and the latest samples. Dump does not create a
missing config, key directory, or metric store, and it does not take
a path argument: it uses `BARNACLE_CONFIG` or `/config/config.json`.
DNS and HTTP samples
carry a `check` label beside the canonical IP. Ping, SNMP, SSH, and
host samples keep the labels they already had. SNMP also writes
`snmp_ok` per configured interface. A reachable target with a current
SNMP failure is yellow. Interface state is up, down, not answering,
or no data. `barnacle dump` judges that freshness against the newest
sample in the store, so a stopped store does not print every
interface as no data. Syslog listens on 514/udp
and 514/tcp. SNMP traps listen on 162/udp. `linkDown` and `linkUp` update
the matching interface. Log and trap rules live in the config; none are
built in. The Logs page lists what was received. `/config` edits
every section behind CSRF tokens, keeps a short history of the file,
renames a target in place, runs SNMP Discover on a target's
interfaces, and round-trips pretty JSON. Discover and a target scan
rewrite an `ifName` or `ifDescr` that is not a safe identifier into a
single-token `name`, keep the original device string as `label`, and
store the real `ifIndex`. `/probe` suggests monitors
for a host. A target scan at `/device/<ip>/scan` uses the same
confirmation. A `starlink` config entry collects dish gRPC stats,
including `address`, optional `sourceIp`, and the obstruction map;
see [docs/starlink.md](docs/starlink.md).
Install key on `/preflight` posts to `/preflight/install`, uses a
one-time password, and, over plain HTTP, accepts it only from
localhost. If the key is installed and only the SMART sudoers
drop-in fails, the key stays and the page warns with the line to add
by hand.

## Uplinks

An uplink is an ordinary target with its own home latency graph. Add
the gateway, `8.8.8.8`, or the Starlink dish, set Display to `graph`,
and pick min, avg, max, or loss. With no metric checked, the editor
saves avg and loss. Metrics kept on a Status target are drawn only
when Display is graph. Choosing graph for a probe suggestion,
including the dish, saves those same defaults. Dish gRPC series are
collected when the dish is listed under `starlink`. A ping target for
the dish stays an ordinary uplink check.

## Docs

- [Requirements](docs/requirements.md)
- [Config file](docs/config.md)
- [Development plan](docs/development-plan.md)
- [Post-v0.2.0 objectives](docs/objectives.md)
- [Local development](docs/development.md)
- [Starlink dish collector](docs/starlink.md)
- [Art](art/README.md)
- [v0.1.0 release checklist](docs/release-checklist.md)
- [v0.1.0 release notes](docs/release-notes/v0.1.0.md)
- [Soak reports](docs/soak/README.md)
- [ADR 0001: implementation language](docs/adr/0001-choose-implementation-language.md)
- [ADR 0002: architecture](docs/adr/0002-architecture.md)

## What it monitors

Host stats, network and uplink, services, logs, and agentless PCs over SSH.
The numbered list is the [requirements](docs/requirements.md). Docker
container metrics are out of scope for now (requirement 5.6).

## Quickstart

Docker Compose pulls the published image and restarts it unless you stop it:

```bash
docker compose pull
docker compose up -d
docker compose logs -f barnacle
```

The process logs its version, whether it created or loaded the config,
`storage ephemeral` unless `storagePath` is set, and the clock as
`yyyy mm dd (Day)` in 24-hour form unless `clock` is `12`. A set
`storagePath` is a Pebble directory, created when it does not exist.
It then polls the ping targets in the config, polls SNMP agents when a
target has an `snmp` block, runs each DNS and HTTP check, and, when
`host.enabled` is true, reads local CPU, load, memory, disk, network,
and temperature. Nested DNS and HTTP checks share that target's
light. `liveness` on a check feeds a failure into up/down. The detail
page has a section for the check. It serves the home page. Interface rates
are octets per second from `ifHCInOctets` and `ifHCOutOctets`, plus
`ifInErrors` and `ifOutErrors`. Discard counters are not collected.
`notifier` defaults to `null`, which keeps the alerts in the store and
does not send them anywhere. `auth` defaults to `none`. `listen`
defaults to `:8080`. `BARNACLE_LISTEN` overrides that address. Open
`http://127.0.0.1:8080/` for the status bar, the traffic lights, and
the graphs. The native uPlot charts read `/api/v1/query`,
`/api/v1/query_range`, `/api/v1/labels`, `/api/v1/label/{name}/values`,
`/api/v1/series`, and `/api/v1/status/buildinfo`. An external scraper
can use the same Prometheus-compatible API. Set `auth.mode` to
`local` and add bcrypt `passwordHash` values before exposing the port
beyond localhost. Pages with no session redirect to `/login`. Requests
under `/api/`, including the Prometheus API, do not: they return
`401 Unauthorized` and `WWW-Authenticate: Basic` unless the caller
sends the session cookie or HTTP Basic credentials for a configured
user. The API is not left open when `auth.mode` is `local`. `docker stop` sends
SIGTERM; the
HTTP server shuts down, the scheduler stops, the store closes, the
process logs `stopping`, and exits.

The image runs as `barnacle` (UID/GID `10001`). `compose.yaml` adds
`NET_RAW` so fping can send ICMP, and `NET_BIND_SERVICE` so the process
can bind 514 and 162. File capabilities on the binary and on `fping`
use those container capabilities without running as root. Named volumes
created by Compose inherit that ownership from the image. A host bind
mount that is still owned by root, or by another user, needs a one-time
`chown -R 10001:10001` on the host directories for `/config`, `/configs`,
and `/data`. It publishes
`514/udp`, `514/tcp`, and `162/udp`. On a Raspberry Pi, stop host
`rsyslog` if it already owns 514. `scripts/dev.sh` starts
`compose.dev.yaml` on the host network, with the same capabilities, so
514 and 162 are on the workstation. The image installs
`fping`. Inspect a running store after a clean stop with `barnacle dump`
against the same config and `storagePath`.

`compose.yaml` mounts named volumes at `/config`, `/data`, and
`/configs`. `/config` holds `config.json` and `keys/`. Mount the
directory, not `config.json` by itself. A save replaces the file by
rename, which a single-file bind mount rejects, so key generation and
host-key pinning would fail. `/data` is the metric store when
`storagePath` is `/data` (`deploy/examples/lan.json`). `/configs` holds
named configs, the directory beside the config file. Those volumes
survive `docker compose pull && docker compose up -d`. An empty
`storagePath` still keeps samples in memory. `BARNACLE_CONFIG`
overrides the config file path; the default is `/config/config.json`.

`/keys` generates an ed25519 login key and shows the public key with a
`command=` `authorized_keys` line. The private key stays in the key store.
`/preflight` checks an SSH host before the monitor is saved: connectivity,
the pinned host key, each profile command, and `sudo -n smartctl` when
SMART is on. A failed check is not saved. A warning, such as a root login,
is saved only after it is acknowledged. Install key posts to
`/preflight/install`, asks for a login user and a password, uses them
for one SSH session, and does not store the password. Over plain HTTP
that request is accepted only from localhost. If the key is written and
only the SMART sudoers drop-in fails, the key stays installed, preflight
still runs, and the page warns with the sudoers line to add by hand.
Use HTTPS before using Install key when the UI is not on localhost.

Print the version without leaving the process running:

```bash
docker run --rm ghcr.io/seanmcadam/barnacle:latest version
```

To build the same tag locally instead of pulling:

```bash
docker build -t ghcr.io/seanmcadam/barnacle:latest .
docker compose up -d
```

`compose.yaml` includes commented, optional mounts for `/proc`, `/sys`, and
`/var/run/docker.sock` (read-only). Host stats use the container's own
`/proc` and `/sys` until those mounts are uncommented and `host.proc` /
`host.sys` point at `/host/proc` and `/host/sys`. Disk paths in
`host.disks` are measured with statfs inside the container. The Docker
socket is sensitive even read-only, and container metrics are out of scope.

## Raspberry Pi

On Raspberry Pi OS Lite 64-bit, install Docker and the Docker Compose plugin.
Copy `compose.yaml` onto the Pi, for example to `/opt/barnacle/compose.yaml`.
The Compose file caps json-file logs at two 1 MB files so container logs
cannot fill the SD card.

A cron job pulls updates and recreates the container:

```bash
docker compose pull && docker compose up -d
```

Example crontab, from the directory that holds `compose.yaml` (daily at 04:15):

```cron
15 4 * * * cd /opt/barnacle && docker compose pull && docker compose up -d
```

After the first GitHub Actions publish, set the `ghcr.io/seanmcadam/barnacle`
package to public if it was created private, so the Pi can pull without a
registry login.

## Build the image

The Dockerfile cross-compiles on the builder (`FROM --platform=$BUILDPLATFORM`)
with `CGO_ENABLED=0` and `GOARCH=$TARGETARCH`, then copies the static binary
into `alpine:3.25`. The runtime image creates user `barnacle` UID/GID
`10001`, sets `cap_net_bind_service` on the binary and `cap_net_raw` on
`fping`, and starts as that user.

```bash
docker buildx build --platform linux/amd64,linux/arm64 .
```

Version, commit, and build time are Docker build args, injected with
`-ldflags`:

```bash
docker build \
  --build-arg VERSION=dev \
  --build-arg COMMIT=none \
  --build-arg DATE=unknown \
  -t ghcr.io/seanmcadam/barnacle:latest .
```

[`.github/workflows/docker.yml`](.github/workflows/docker.yml) builds
`linux/amd64` and `linux/arm64` on pull requests (no push). On a push to
`main` it pushes `:latest`. On a `v*` tag it pushes semver tags (`1.2.3`,
`1.2`, and `1`). `scripts/test.sh docker` loads the host-arch image, runs
`barnacle version`, and checks that SIGTERM exits 0.

Build the binary without Docker when the host Go matches the `go` line in
`go.mod` (defaults are `version=dev`, `commit=none`, `built=unknown`):

```bash
go build -o bin/barnacle ./cmd/barnacle
./bin/barnacle version
```

## Test

A workstation needs Docker Engine, Compose v2, and buildx. It does not need
a matching Go toolchain. [`scripts/test.sh`](scripts/test.sh) runs the CI
checks in containers. The Go image is the `go` line in `go.mod`.
`golangci-lint` is the release in [`scripts/tools.json`](scripts/tools.json),
using [`.golangci.json`](.golangci.json). `make test` calls the same script.

```bash
scripts/test.sh
scripts/test.sh lint
scripts/test.sh fmt vet unit
scripts/test.sh docker
scripts/test.sh integration
```

`all` is the default: `lint`, `fmt`, `vet`, `unit`, `docker`, and
`integration`. The run stops at the first failure and names that stage.
`unit` is `CGO_ENABLED=1 go test -race -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...`.
`make coverage` runs [`scripts/coverage.sh`](scripts/coverage.sh), which uses that same command and prints `go tool cover -func` plus a per-package table. Every package is included.

CI fails when total statement coverage is below 90.5%. The floor is `COVERAGE_MIN` (default `90.5`); raise it by increasing that default in [`scripts/coverage.sh`](scripts/coverage.sh) and the `COVERAGE_MIN` value on the amd64 coverage job in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

Go module and build caches are the Docker volumes `barnacle-go-mod` and
`barnacle-go-build`. Containers that mount the tree run as your uid and gid.

`docker` is a buildx build of the host architecture, loaded as
`barnacle:ci`, then the version and SIGTERM checks. `integration` runs
[`integration/ping.sh`](integration/ping.sh),
[`integration/snmp.sh`](integration/snmp.sh),
[`integration/service.sh`](integration/service.sh),
[`integration/web.sh`](integration/web.sh),
[`integration/ssh.sh`](integration/ssh.sh),
[`integration/syslog.sh`](integration/syslog.sh),
[`integration/editor.sh`](integration/editor.sh), and
[`integration/upgrade.sh`](integration/upgrade.sh) against that image,
then [`scripts/soak.sh --dry`](scripts/soak.sh). The upgrade test
rebuilds a second image and checks that config, on-disk samples, and
`/config/keys` survive `docker compose up -d`. `barnacle capture`
writes a redacted real-device golden file. Nightly fuzz and
`BenchmarkAppendSamples` run on `ubuntu-24.04-arm` from
[`.github/workflows/nightly.yml`](.github/workflows/nightly.yml), not
on pull requests. The workstation soak, the real-device captures, and
the `v0.1.0` tag are listed in
[`docs/release-checklist.md`](docs/release-checklist.md).
`scripts/test.sh dev` runs the local-dev smoke in
[`scripts/dev-smoke.sh`](scripts/dev-smoke.sh) against that same image.
It is not part of `all`. The amd64 GitHub Actions job runs
`scripts/test.sh all dev`.
`--arch arm64` (or `amd64`) selects the image architecture when buildx and
binfmt can run it. Unit tests stay on the host architecture because `-race`
needs a native C toolchain.

GitHub Actions on `ubuntu-24.04` runs `scripts/test.sh all dev`. The arm
runner runs `scripts/test.sh lint fmt vet unit`. The amd64 job writes a
per-package coverage table to the job summary, uploads `coverage.out`, and
fails when total coverage is below `COVERAGE_MIN` (90.5%).

Golden files live in `testdata/` next to the package. The first line of an
input file is `# source: <where it came from>`. `-update` rewrites the
expected file. CI does not pass it. The image tag below is the `go` line
in `go.mod`.

```bash
go_version=$(awk '/^go / { print $2; exit }' go.mod)
docker run --rm -u "$(id -u):$(id -g)" \
  -e HOME=/tmp -e GOTOOLCHAIN=local \
  -e GOPATH=/tmp/gopath -e GOCACHE=/tmp/go-build -e GOMODCACHE=/tmp/go-mod \
  -v "$PWD":/src -w /src \
  "golang:${go_version}" \
  go test ./internal/testutil -update
```

Fakes live in the package that owns the interface (`mem`, `recording`).

## Local development

[`scripts/dev.sh`](scripts/dev.sh) builds this tree and serves the UI on
the workstation, using the host network so collectors can reach LAN
addresses. State lives in `~/.local/share/barnacle-dev` (or
`$XDG_DATA_HOME/barnacle-dev`), not in the checkout.
[Local development](docs/development.md) has the full reference.
Addresses below are documentation ranges. Use your own LAN addresses.

```bash
scripts/dev.sh up
scripts/dev.sh config new lan \
  --ping 192.0.2.1=gateway \
  --ping 198.51.100.20=nas \
  --dns 192.0.2.1=resolver \
  --http https://203.0.113.5=router \
  --snmp 192.0.2.1:public=gateway/eth0
scripts/dev.sh config save lan
scripts/dev.sh config restore lan
scripts/dev.sh down
```

`config new` validates with `barnacle check` before it replaces the
active file. `restore` restarts the container when it is up. The same
files can be edited at `/config` in the browser, including a probe at
`/probe`, without a restart for targets and checks. The URL
printed by `up` is `http://127.0.0.1:8080/` for a new dev directory.
`--port` and the config's `listen` field change it.

## License

Barnacle is released under the GNU General Public License, version 2.0 only.
The SPDX identifier is `GPL-2.0-only`. The license grant is version 2.0 by
itself. The full, unmodified license text is in [LICENSE](LICENSE).
