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
Milestone M6 is in the tree: model types, a clock, date and time
formatting, JSON config, SSH key storage, a Pebble metric store, an
fping collector, SNMP interface rates, DNS and HTTP/HTTPS checks, local
host stats, the up/down state machine, warn and critical alerts, the
null notifier, the web home page, both graph renderers, and a Prometheus
query API for Grafana. With no arguments
the process loads the config, opens the store, runs the scheduler and
the HTTP server, and stays running, so Compose leaves the container up.
The first boot writes a blank `/config/config.json`. The next boot
reuses that file. Metric storage is ephemeral until the config sets
`storagePath`. A set path is created on boot and kept across restarts.
The home page is one status line, the uplink and bandwidth graphs, and
a device bingo board. `graphRenderer` is `native` unless it is
`grafana`. A new device is a Status tile until `display` is `graph`.
`barnacle version` prints the version and exits. `barnacle dump`
prints devices, outages, alerts, and the latest samples.

## Docs

- [Requirements](docs/requirements.md)
- [Development plan](docs/development-plan.md)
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
and temperature. Each check is its own bingo tile. `liveness` on a
check feeds a failure into up/down. The detail page has a section for
the check. It serves the home page. Interface rates
are octets per second from `ifHCInOctets` and `ifHCOutOctets`, plus
`ifInErrors` and `ifOutErrors`. Discard counters are not collected.
`notifier` defaults to `null`, which keeps the alerts in the store and
does not send them anywhere. `auth` defaults to `none`. `listen`
defaults to `:8080`. `BARNACLE_LISTEN` overrides that address. Open
`http://127.0.0.1:8080/` for the status bar, the graphs, and the device
board. Grafana can use `http://127.0.0.1:8080` as a Prometheus data
source (`/api/v1/query_range` and `/api/v1/labels`). The native charts
read that same API. `deploy/grafana` provisions a traffic dashboard
for 1 day, 7 days, 30 days, and 1 year. Set
`auth.mode` to `local` and add bcrypt `passwordHash` values before
exposing the port beyond localhost. `docker stop` sends SIGTERM; the
HTTP server shuts down, the scheduler stops, the store closes, the
process logs `stopping`, and exits.

`compose.yaml` adds `NET_RAW` so fping can send ICMP. The image installs
`fping`. Inspect a running store after a clean stop with `barnacle dump`
against the same config and `storagePath`.

`compose.yaml` mounts a volume at `/config`. That directory holds
`config.json` and `keys/`. `BARNACLE_CONFIG` overrides the config file
path; the default is `/config/config.json`.

Print the version without leaving the process running:

```bash
docker run --rm ghcr.io/seanmcadam/barnacle:latest version
```

Until the first image is on the registry, build the same tag locally:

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
into `alpine:3.25`.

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
`1.2`, and `1`). The amd64 image built in that workflow runs `barnacle version`
and must exit 0 on SIGTERM.

Build the binary without Docker (defaults are `version=dev`, `commit=none`,
`built=unknown`):

```bash
go build -o bin/barnacle ./cmd/barnacle
./bin/barnacle version
```

## Test

CI runs `golangci-lint`, `go vet`, and `go test -race` on `ubuntu-24.04` and
`ubuntu-24.04-arm`. The amd64 job uploads a coverage profile. There is no
coverage percentage gate.

```bash
golangci-lint run
go vet ./...
go test -race -coverprofile=coverage.out ./...
```

Golden files live in `testdata/` next to the package. The first line of an
input file is `# source: <where it came from>`. `-update` rewrites the
expected file. CI does not pass it.

```bash
go test ./internal/testutil -update
```

Fakes live in the package that owns the interface (`mem`, `recording`).
`internal/example/recording` is the sample of that shape.

## License

Barnacle is released under the GNU General Public License, version 2.0 only.
The SPDX identifier is `GPL-2.0-only`. The license grant is version 2.0 by
itself. The full, unmodified license text is in [LICENSE](LICENSE).
