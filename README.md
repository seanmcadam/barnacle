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

Go is the implementation language
([ADR 0001](docs/adr/0001-choose-implementation-language.md)).
The process is not written yet. This repository still builds a placeholder
image that prints a heartbeat, so the Dockerfile, Compose file, and publish
workflow can be exercised before that process lands.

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

The placeholder logs a line about once a minute. `BARNACLE_HEARTBEAT_INTERVAL`
is that period in seconds.

Until the first image is on the registry, build the same tag locally:

```bash
docker build -t ghcr.io/seanmcadam/barnacle:latest .
docker compose up -d
```

`compose.yaml` includes commented, optional mounts for `/proc`, `/sys`, and
`/var/run/docker.sock` (read-only). Enable a mount when a collector needs it.
The Docker socket is sensitive even read-only.

## Raspberry Pi

On Raspberry Pi OS Lite 64-bit, install Docker and the Docker Compose plugin.
Copy `compose.yaml` onto the Pi, for example to `/opt/barnacle/compose.yaml`.
The Compose file caps json-file logs at two 1 MB files so the placeholder
heartbeat cannot fill the SD card.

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

```bash
docker buildx build --platform linux/amd64,linux/arm64 .
```

The Dockerfile is still the placeholder. Comments in it show where the Go
build stage will cross-compile with `FROM --platform=$BUILDPLATFORM` and
`ARG TARGETARCH`. That stage is milestone M0 in the
[development plan](docs/development-plan.md).

[`.github/workflows/docker.yml`](.github/workflows/docker.yml) builds
`linux/amd64` and `linux/arm64` on pull requests (no push). On a push to
`main` it pushes `:latest`. On a `v*` tag it pushes semver tags (`1.2.3`,
`1.2`, and `1`).

## License

Barnacle is released under the GNU General Public License, version 2.0 only.
The SPDX identifier is `GPL-2.0-only`. The license grant is version 2.0 by
itself. The full, unmodified license text is in [LICENSE](LICENSE).
