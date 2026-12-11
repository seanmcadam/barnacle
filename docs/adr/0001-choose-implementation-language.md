# ADR 0001: Choose the implementation language

- Status: Accepted (2026-12-11)
- Date: 2026-12-10

## Context

Barnacle is a lightweight monitoring process packaged as a Docker image and
published to `ghcr.io/seanmcadam/barnacle`. The image must run on Raspberry Pi
OS Lite 64-bit (`linux/arm64`) and on x86_64 Linux (`linux/amd64`). Hosts pull
it with Docker Compose. A cron job on the Pi runs
`docker compose pull && docker compose up -d`.

Go is the implementation language. The comparison of Rust, Go, Python,
and C++ below is kept as context for that choice. The Dockerfile is still
a placeholder Alpine image, and the workflow already publishes
`linux/amd64` and `linux/arm64`. The Go build stage replaces the
placeholder when implementation starts
([ADR 0002](0002-architecture.md),
[development plan](../development-plan.md)).

## Decision drivers

- Binary size and runtime footprint on a Raspberry Pi that is also running
  other containers.
- Cross-compilation to `amd64` and `arm64` from a GitHub-hosted builder, using
  `FROM --platform=$BUILDPLATFORM` and `ARG TARGETARCH`, with as little QEMU
  emulation as possible.
- Libraries for host stats, container inspection, and metrics exposition.
- Time to a small, reliable first version.

## Considered options

Rust, Go, Python, and C++.

| | Pi footprint | Cross-compilation | Metrics ecosystem | Dev speed |
| --- | --- | --- | --- | --- |
| Rust | Small static binary, low and predictable RSS | Good, with a target triple and occasional C sysroot | Strong crates, fewer ready-made collectors | Slower start, fast once the crate set is stable |
| Go | Static binary, modest GC overhead, comfortable on a Pi 4/5 | Direct `GOARCH=$TARGETARCH` with cgo off | Deepest match: node_exporter, cAdvisor, Docker client | Fast iteration and simple deploys |
| Python | Interpreter plus wheels; largest image and RSS | Multi-arch base images, weak true cross-builds | psutil and the Docker SDK cover a prototype quickly | Fastest to a first check |
| C++ | Can be very small, easy to bloat, leaks live for months | Mature toolchains, the most setup | Thin: HTTP and `/proc`, little container-metrics code to reuse | Slowest path to a safe agent |

### Rust

A stripped musl binary for a small agent is often a few megabytes, commonly
under 10 MB once unused crates are cut. There is no garbage collector, so RSS
stays predictable. That fits a Pi.

Cross-compilation targets `aarch64-unknown-linux-musl` and
`x86_64-unknown-linux-musl` are first-class. In Docker, compile on
`FROM --platform=$BUILDPLATFORM` and map `TARGETARCH` to a triple. Pure-Rust
crates cross-compile cleanly. Crates that link C need a sysroot and slow the
image build down. `cargo-zigbuild` or `cross` are the usual helpers.

`sysinfo` and `procfs` cover host stats, `bollard` speaks the Docker API, and
Prometheus crates cover exposition. The reference agents in this space
(node_exporter, cAdvisor) are Go, so some collectors get rewritten rather than
imported.

The language catches a lot of mistakes before a long-running, host-adjacent
process ships. The first weeks are slower: ownership, compile times, and the
cross linker.

### Go

A `CGO_ENABLED=0` binary for this kind of agent commonly lands in the 10–25 MB
range. The garbage collector adds RAM under load and is still comfortable on a
Pi 4 or Pi 5. node_exporter ships in this size class.

This is the most direct cross-compile of the four.
`GOOS=$TARGETOS GOARCH=$TARGETARCH CGO_ENABLED=0` from a
`FROM --platform=$BUILDPLATFORM` stage produces both images with no QEMU and
no C toolchain. `TARGETARCH` values `amd64` and `arm64` are already Go
architecture names.

The metrics and container ecosystem is Go's home ground: `client_golang`, the
node_exporter collectors, `gopsutil`, the moby client, and cAdvisor's
libraries. Host and container stats are a well-worn shape.

Builds are fast and the deploy artifact is one static file. There is less
control over memory layout than in Rust or C++, which rarely matters for a
poller.

### Python

There is no single small binary. The image carries CPython and wheels. A slim
base is tens of megabytes of interpreter before dependencies, and RSS sits
above a static Go or Rust agent. A Pi can run that. It is the largest
footprint of the four relative to the small-footprint goal.

Multi-arch publishing usually means the official `python` image for each
platform, built under QEMU, or wheels already built for that architecture. C
extensions such as `psutil` make a true cross-build fragile.
`FROM --platform=$BUILDPLATFORM` helps packaging only when the code is pure
Python.

`psutil`, the Docker SDK, and ordinary HTTP clients are enough to prototype
host stats, container lists, and an uplink check such as a Starlink status
page. Virtualenvs, native wheels, and image size are the ongoing cost.

This is the shortest path to a first useful check and the weakest fit for one
static artifact with predictable CPU use on a small board.

### C++

A program that stays close to libc can be the smallest artifact here, in the
same range as a careful Rust binary. Unused libraries inflate it quickly.
Memory is manual. A leak in a process that stays up for months is the main
footprint risk on a Pi.

GCC and Clang cross toolchains and CMake toolchain files are mature, and they
are the most ceremony. `TARGETARCH` has to be mapped to a triple
(`x86_64-linux-gnu`, `aarch64-linux-gnu`) and a sysroot. vcpkg or Conan adds
another layer to the image build. QEMU is the fallback when that toolchain is
not in place.

`prometheus-cpp` and libcurl exist. There is no widely vendored equivalent of
cAdvisor. Container metrics mean speaking the Docker HTTP API directly.
Fewer ready-made collectors than Go.

This is the slowest path to a safe, portable agent. It earns its place if a
later hot path needs that control, and it is a weak default for a monitoring
daemon whose work is polling and I/O.

## Decision

Accepted. Go is the implementation language.

Reasons:

- Pure-Go cross-compilation to `linux/arm64` and `linux/amd64` with
  `CGO_ENABLED=0` and no cgo. The image build uses no QEMU and no C
  toolchain. `GOARCH` takes the Docker `TARGETARCH` values `amd64` and
  `arm64` directly.
- The deploy artifact is one static binary.
- `gosnmp` and `golang.org/x/crypto/ssh` cover SNMP and agentless SSH.
- Pebble (`github.com/cockroachdb/pebble`) is pure Go. The schema is
  [ADR 0002](0002-architecture.md).

Rust, Python, and C++ stay documented above. They were not selected.

## Consequences

- Collectors, storage, the web UI, and `cmd/barnacle` are Go, built with
  `CGO_ENABLED=0`.
- The Dockerfile in the tree is still the placeholder Alpine image and
  the commented build stage. The Go stage lands with the first
  implementation milestone, not with this decision.
- Compose, GHCR, and the publish workflow already match the image names
  this language will publish. The build stage and the entrypoint change
  when the binary exists.
- Dependencies that need cgo are out of bounds for the image.
  `gosnmp`, `golang.org/x/crypto/ssh`, and Pebble fit.
