# Development plan

Build order for the [requirements](requirements.md) and
[ADR 0002](adr/0002-architecture.md). Each milestone is a shippable
increment on the previous one. Milestone sizes are the package list,
not a calendar. The M0–M10 text below is the `v0.1.0` build record.
The home page on `main` is defined in requirements 8.10 and supersedes
the M4/M5 bingo-board wording, including per-target latency and
bandwidth cards, the target IP subtitle, page and card time-range
pickers, graph reordering, and Disable controls. Work after `v0.2.0` is listed in
[post-v0.2.0 objectives](objectives.md), including the
[PR breakdown](objectives.md#development-plan-pr-breakdown).

The suggested order is kept. Placements that are easy to put in the
wrong milestone:

- Host stats (5.1) land in M6, with the other non-ping collectors. M3
  stays a single collector, `fping`, so the first home page does not
  wait on `/proc` parsers.
- SNMP discards stay an [open decision](requirements.md#open-decisions).
  M5 still implements counter rates and wrap handling for the counters
  that are required (6.2, 6.3). The same function can take discard
  counters once that decision is accepted. M5 leaves discards off
  until then.
- Home graphs ship both renderers in M5 (8.12). M4 still lays the two
  graph bands out under the status bar, empty of series. M3's alert
  function returns warn and critical so M4 can color the bingo board.

M9 stays late on purpose. M1 already loads and saves pretty JSON, so
M3 and M4 run from a file the operator edits. Pulling a partial config
UI into M4 would be replaced by the editor in M9.

## Summary

| Milestone | Goal | Requirements |
| --- | --- | --- |
| M0 | Module, CI, image builds a static binary | 1.1, 1.2, 1.6, 2.3, 2.4 |
| M1 | Model, clock, time, config, keystore | 1.5, 4.3–4.6, 5.5.3, 8.5 |
| M2 | Store, Pebble, conformance | 3.1–3.5, 10.4 |
| M3 | fping, up/down, alerts, null notifier | 2.2, 6.1, 7.2, 10, 11 |
| M4 | Auth, status bar, bingo board | 2.5, 4.6, 8.1–8.3, 8.5, 8.8–8.11, 10.3, 10.5 |
| M5 | SNMP, Prometheus API, both home graph renderers | 6.2, 6.3, 7.1, 8.4, 8.6, 8.7, 8.10, 8.12 |
| M6 | Host stats, DNS, HTTP/HTTPS | 5.1, 5.3, 6.4, 7.3, 7.5 |
| M7 | SSH, preflight, keys UI, SMART | 5.5–5.5.3, 6.5, 7.4 |
| M8 | Syslog and SNMP traps | 5.4, 12 |
| M9 | Config editor and probe | 4.1, 4.2, 9 |
| M10 | Soak, upgrade, tag v0.1.0 | 1.3, 1.4 |

## M0 Foundations

**Goal.** A Go module that cross-compiles, with CI that runs tests on
native amd64 and arm64. Conventions for golden files and fakes exist
before the first parser.

**Deliverables.**

- Module `github.com/seanmcadam/barnacle`. The default process stays
  running after it prints a version, so Compose leaves the container
  up. `barnacle version` prints the version and exits. Later milestones
  start the scheduler and the HTTP server in that same process.
- `golangci-lint` (govet, staticcheck, errcheck) and `go vet`.
- `go test -race` on GitHub-hosted `ubuntu-24.04` and `ubuntu-24.04-arm`.
  Coverage profile uploaded from the amd64 job. Total coverage below 91.5% fails the job.
- Dockerfile: `FROM --platform=$BUILDPLATFORM` Go stage,
  `CGO_ENABLED=0`, `GOARCH=$TARGETARCH`, static binary copied into the
  runtime image. Publish rules stay as they are (1.2). The heartbeat
  entrypoint is replaced by this binary.
- `internal/testutil` golden helper. Fakes live in the package that owns
  the interface (`mem`, `recording`).
- README quickstart updated to the binary that this milestone actually
  runs.

**Unit tests.**

- `golden: helper fails on a mismatch and does not rewrite the file unless -update is set`

**Integration tests.** `docker buildx` for `linux/amd64` and
`linux/arm64`. The amd64 image runs `barnacle version`.

**Exit.**

- [ ] Both architectures build with `CGO_ENABLED=0`
- [ ] Lint, vet, and `go test -race` are green on amd64 and arm64
- [ ] A coverage artifact is uploaded
- [ ] The published image is this binary, under the existing tag rules

## M1 Core libraries

**Goal.** Types, time, config, and key storage, with no collectors.

**Packages.** `internal/model`, `internal/clock`, `internal/timefmt`,
`internal/config`, `internal/keystore` (`fs`, `mem`).

**Unit tests.**

- `timefmt: 2026-12-10 17:16:05 in a fixed zone renders "2026 12 10 (Thu) 17:16:05"`
- `timefmt: 12-hour mode renders "2026 12 10 (Thu) 5:16:05 PM"`
- `timefmt: empty zone uses the host zone`
- `clock: fake Now stays put until Advance`
- `config: missing file writes the blank default; a second open keeps it`
- `config: save, load, save is byte-for-byte the same pretty JSON`
- `config: two-space indent and a single trailing newline`
- `config: struct field order matches the golden file`
- `config: unknown JSON field fails validation`
- `config: fake mountinfo that is not a mount reports /config not persistent`
- `keystore: fs writes the key file mode 0600 and the directory mode 0700`
- `keystore: a normal export contains no private key bytes`
- `keystore: include-keys export restores only with the right passphrase`
- `keystore: wrong passphrase writes no key files`
- `keystore: inline export is flagged so the download warning can be shown`

**Integration tests.** None. Temp directories and a fake mount reader
cover this milestone.

**Exit.**

- [ ] Blank default appears on first boot and survives a second boot
- [ ] Pretty JSON matches 4.5, including a download-shaped buffer
- [ ] Private keys round-trip through `fs` and through an encrypted export
- [ ] Keys are addressed by id from config and are not written to the
      metric store (the metric store does not exist yet; the keystore
      API has no `Store` parameter)

## M2 Storage

**Goal.** One `Store`, two Pebble open modes, one conformance suite.

**Packages.** `internal/storage`, `internal/storage/pebble`,
`internal/storage/mem`.

**Unit tests.** The suite runs against mem and on-disk:

- `store: identical labels return the same series id; different labels do not`
- `store: a Gorilla chunk round-trips its samples`
- `store: a 5-minute bucket stores that bucket's min, avg, and max`
- `store: a 1-hour bucket stores that bucket's min, avg, and max`
- `store: DeleteRange removes samples older than the horizon and keeps newer ones`
- `store: a log is fetched by host and severity`
- `store: an outage with start, end, and duration is listed for its target`
- `store: mem is empty after close and a new OpenMem`
- `store: on-disk Open of an existing directory returns the previous samples`
- `store: Open of an empty directory creates the database`
- `store: close without a clean shutdown, then Open, returns the last synced batch`

`BenchmarkAppendSamples` is in the package. The long arm64 run is
nightly (see [Testing](#testing)).

**Integration tests.** The crash/restart case above is the recovery
test. It uses a temp directory, not Compose.

**Exit.**

- [ ] Both backends pass the same suite
- [ ] Ephemeral data is gone after process exit; on-disk data is not
- [ ] Boot creates a store when none exists
- [ ] A killed process reopens without a manual repair step

## M3 First vertical slice

**Goal.** Ping targets in a JSON file become up/down state, alerts, and
outages. No web UI yet. Inspect with a small dump subcommand or the
store tests.

**Packages.** `internal/collect` (interface and scheduler),
`internal/collect/ping`, `internal/parse` (fping), `internal/updown`,
`internal/alert`, `internal/notify` (`null`, `recording`). The runtime
image installs the `fping` binary. SNMP, HTTP, SSH, syslog, and traps
are Go code in that same binary.

**Unit tests.**

- `fping parse: a -C burst golden yields min, avg, max, and loss`
- `updown: N failures -> Down event with start time`
- `updown: N-1 failures stays Up and writes no outage`
- `updown: one success inside a failure streak resets the streak`
- `updown: M successes after Down -> Up, with end time and duration`
- `updown: timestamps come from the fake clock`
- `alert: latency between warn and critical emits a warning Alert`
- `alert: latency at or above critical emits a critical Alert`
- `alert: the next sample inside the warn bound emits a recovered Alert`
- `alert: packet loss above the critical level fires critical; between warn and critical fires warning`
- `notify: null returns nil; recording keeps the Alert`
- `scheduler: collector results are written to the store`
- `scheduler: the alert is in the store when Notify returns an error`

**Integration tests.** Compose: Barnacle with `NET_RAW` (ICMP), one
target that answers, one that does not. After N intervals the down
target has an outage row. This job starts here and grows through M8.

**Exit.**

- [ ] A hand-written config of two ping targets produces one up device
      and one outage
- [ ] Home-page storage is enough for M4 to render without another
      collector
- [ ] The null notifier is the default and the outage is stored anyway

## M4 Web MVP

**Goal.** A browser shows the home page shape from 8.10: the one-line
status bar and the device bingo board, plus detail pages and the
downtime report. Auth is `none` or local users. Configuration is still
the JSON file from M1. The two graph bands are on the page, in order,
and link to detail pages. They do not draw series yet. Series rendering
waits on M5 and on the open choice of iframe versus native charts.

Warn and critical come from the M3 alert function (8.11). M4 maps
those levels onto tile color and does not keep a second copy of the
thresholds.

**Packages.** `internal/auth/none`, `internal/auth/local`,
`internal/web` (home, detail, report, login).

**Unit tests.** `httptest` throughout.

- `auth none: GET / returns 200 with no cookie`
- `auth local: GET / with no session redirects to login`
- `auth local: a bcrypt password sets a session cookie and then / returns 200`
- `auth local: a wrong password stays on the login form`
- `home: the first region is one status line with the 8.5 clock, alert count, storage mode, and collector health`
- `home: the status line is a list, and an extra item stays on that line`
- `home: regions follow status bar, uplink graph, bandwidth graph, bingo board`
- `home: an up device inside both thresholds is a green tile with name and time in state`
- `home: warn, degraded, or flapping is a yellow tile; down or critical is a red tile`
- `home: the status bar, each graph region, and each tile link to a detail URL`
- `home: a non-persistent /config shows on the status line`
- `home: a device with no display mode is a tile only (Status)`
- `detail: the outage list shows start, end, and duration`
- `report: a day with a one-hour outage reports 23/24 uptime`

**Integration tests.** Compose curls `/` and expects 200 from the
`none` auth config used in CI.

**Exit.**

- [ ] The ping slice from M3 is a bingo-board tile and a detail page
- [ ] A down device is a red tile and counts on the status line
- [ ] Alerts render with the null notifier configured
- [ ] Local auth rejects a missing session
- [ ] Targets in the demo come from the M1 JSON file
- [ ] Graph bands are present and empty of series

## M5 SNMP, Prometheus, Grafana

**Goal.** Interface bandwidth and errors, queryable by Grafana, and the
two home graphs filled with the series chosen in config (8.6, 8.7,
8.10, 8.12). The uplink graph can use the M3 fping samples. The
bandwidth graph uses the new SNMP rates. Both renderers ship:
`native` charts in the page, and Grafana `d-solo` iframes. The saved
default is `native`. Dashboard JSON for deep-dive Grafana (8.4) is in
this milestone as well.

**Packages.** `internal/collect/snmp`, `internal/parse` for SNMP
values if any text needs it, Prometheus handlers in `internal/web`,
`deploy/grafana/` provisioning (datasource plus the traffic dashboard).
Grafana is not added to the Barnacle image.

**Unit tests.**

- `snmp: two ifHCInOctets samples become an inbound octet rate`
- `snmp: a counter that wraps from MaxUint64 to a small value stays a non-negative rate`
- `snmp: ifInErrors and ifOutErrors use the same rate function`
- `snmp: bandwidth uses ifHCInOctets and ifHCOutOctets`
- `prom: query_range over a day returns the rollup points`
- `prom: labels returns the label names for a series`
- `home: the uplink graph lists the uplinks selected in config`
- `home: the bandwidth graph lists the selected interfaces, in and out`
- `home: each graph's time range is the range the page was given`
- `home: a graph selection survives a pretty-JSON round trip`
- `renderer: native and grafana receive the same series list`
- `renderer: a missing graphRenderer field loads as native`
- `renderer: graphRenderer native and grafana round-trip through pretty JSON`
- `home: the session toggle renders grafana while the saved graphRenderer stays native`
- `home: save-as-default writes the session choice into graphRenderer`
- `detail: the graph detail page uses the same session renderer as the home page`
- `home: Grafana unreachable falls back to native and the status bar carries a short note`
- `home: embedding not configured falls back the same way`
- `grafana file: ranges are 6h, 1d, 7d, 30d, and 1y; inbound is an area; outbound is a line; legend has max, avg, and current`

Discard counters are not in this list until the open decision accepts
them. The rate function is the one they would call.

**Integration tests.** Compose adds `snmpsim` with an IF-MIB walk.
Barnacle polls it. `query_range` returns bandwidth. A Grafana container
loads the provisioning files. The provisioning load and `query_range`
assertion run on every PR. The browser click-through of that dashboard
is not built.

**Exit.**

- [ ] 64-bit in and out rates and error rates are stored
- [ ] Grafana's Prometheus data source can issue `query_range` and
      `labels` against Barnacle
- [ ] The dashboard JSON matches 8.4
- [ ] A target set to Graph contributes the metrics saved in config to
      the matching home graph, and a new target is still a Status tile
- [ ] `native` is the default, the session toggle does not rewrite
      config, and save-as-default does
- [ ] An unreachable Grafana, and Grafana without embedding, both fall
      back to `native` with a status-bar note

Embedded Grafana support from this milestone was later removed. Native
uPlot charts and the Prometheus HTTP API remain. Older config files
that still contain `graphRenderer` and `grafana` load, and a save
drops those keys.

## M6 DNS, HTTP, host stats

**Goal.** Service checks and local host stats on the same scheduler.

**Packages.** `internal/collect/dns`, `internal/collect/http`,
`internal/collect/hoststat`, parsers in `internal/parse`.

**Unit tests.**

- `dns: a fake resolver NXDOMAIN fails the check; an A answer passes`
- `http: status 200 against expected codes passes, and httptrace spans are recorded`
- `http: a content regex miss fails`
- `http: redirects are followed only when the check asks`
- `http: certificate days remaining at or under N fires an alert`
- `http: skip-verify reaches a self-signed fake transport`
- `http: a failing liveness check is passed to updown as a failure`
- `http: total time above the slow threshold fires`
- `hoststat: /proc/stat and /proc/meminfo goldens produce CPU and memory samples`
- `hoststat: a temperature golden produces a sample`

**Integration tests.** Compose adds a small HTTP server with a TLS
certificate whose expiry is known to the test. Barnacle's HTTP check
records status, timings, and days remaining. DNS uses a resolver the
compose network can reach (the HTTP container's name).

**Exit.**

- [ ] A URL check stores 6.4 and alerts on failure, slowness, and expiry
- [ ] Marking that check as liveness moves up/down
- [ ] The Pi host's own CPU, memory, disk, and temperature appear as
      series when the mounts are enabled

## M7 SSH, preflight, SMART

**Goal.** Agentless PCs, checked before they are saved, with SMART
where the operator turns it on. Key generation UI on top of the M1
keystore.

**Packages.** `internal/collect/ssh`, `internal/collect/smart`,
`internal/preflight`, `internal/parse` (Linux, macOS, Windows, df,
smartctl), key generation handlers in `internal/web`.

**Unit tests.**

- `ssh: a new host key is returned as a pin; a different key on the next call fails and the pin is unchanged`
- `parse: Linux /proc/net/dev golden -> interface counters`
- `parse: df -P golden -> filesystem free and used`
- `parse: macOS netstat -ib golden -> interface counters`
- `parse: Windows Get-CimInstance golden -> CPU, memory, and disks`
- `preflight: parser failure on a profile command is a fail and save is refused`
- `preflight: root login is a warn; save works after acknowledgement and is refused before it`
- `preflight: shell wider than the monitoring command is info and does not block`
- `preflight: smartctl version below 7 is a fail`
- `preflight: sudo -n smartctl --version with no password is a pass when SMART is on`
- `smart: ATA golden maps attributes 5, 187, 188, 197, 198, and 199`
- `smart: NVMe golden maps critical_warning, media_errors, num_err_log_entries, percentage_used, and available_spare`
- `smart: Reallocated_Sector_Ct higher than the previous sample fires`
- `smart: critical_warning nonzero fires; available_spare under threshold fires; failed self-test fires`
- `smart: the argv includes -n standby and -j`
- `keys: the HTTP body has the public key and a command= line, and no private key`
- `keys: include-keys download decrypts with the export passphrase`

**Integration tests.** Compose adds an `sshd` container whose
`authorized_keys` uses the generated public key and `command=`, with
fake `/proc` and a `smartctl` script that prints the ATA golden JSON.
Preflight passes. One poll stores load and a SMART sample. A second
host key in that container fails preflight.

**Exit.**

- [ ] Linux, macOS, and Windows profiles each have a golden parser test
- [ ] A fail cannot be saved; a warn can, after acknowledgement
- [ ] SMART alerts fire from counter movement and from
      `critical_warning`
- [ ] The private key is absent from the UI response

## M8 Inbound syslog and traps

**Goal.** Port 514 and UDP 162 become log and trap events, with config
rules and `linkDown` / `linkUp` attached to up/down.

**Packages.** `internal/collect/syslog`, `internal/collect/trap`,
parsers in `internal/parse`.

**Unit tests.**

- `syslog: an RFC 3164 golden stores host, facility, severity, timestamp, and message`
- `syslog: an RFC 5424 golden stores the same fields`
- `trap: a v1 coldStart golden keeps the numeric OID and the name coldStart`
- `trap: a v2c linkDown golden carries the interface index`
- `rules: a message regex match fires an alert and the recording notifier receives it`
- `rules: a lower severity than the rule does not fire`
- `updown: linkDown for a known interface -> Down; linkUp -> recovery with duration`
- `listener: a fake packet connection delivers one datagram and the test does not bind port 514`

**Integration tests.** Compose grants `NET_BIND_SERVICE` (12.6). A
syslog sender writes one RFC 5424 message to `514/tcp`. An `snmptrap`
sender writes a `linkDown` to `162/udp`. Both are stored. The interface
that matches the trap goes Down. The job does not assume the runner's
host syslog is free; it publishes container ports only.

**Exit.**

- [ ] 514/udp, 514/tcp, and 162/udp are published and receive one event
      each in CI
- [ ] A matching rule produces a home page alert and a notifier call
- [ ] `linkDown` / `linkUp` update the interface state machine
- [ ] OIDs are stored as numbers; the five standard names resolve

## M9 Config editor and probe

**Goal.** The web UI replaces hand-edited JSON for every section that
exists, and the probe can add monitors from a host or IP.

**Packages.** `internal/probe`, `internal/web` config editor and
download/upload. Preflight from M7 is called, not rewritten.

**Unit tests.**

- `editor: each config section rejects an invalid form and accepts a minimal valid one`
- `editor: download matches MarshalIndent of the saved config, including the trailing newline`
- `editor: upload of that download round-trips`
- `editor: a normal download contains no private key; an inline-key download sets the warning`
- `editor: include-keys asks for a passphrase and the restore path prompts`
- `editor: a graph target round-trips chosen uplink metrics and uplinkSeries yields them`
- `editor: a graph target with no metrics saves avg and loss`
- `editor: status keeps stored uplink metrics and uplinkSeries yields nothing`
- `editor: the targets list shows display and metrics, and edit pre-checks them`
- `editor: choosing graph on a probe suggestion saves avg and loss`
- `probe: closed ports do not suggest SSH or SNMP`
- `probe: an open 161 suggests SNMP and a starting threshold checkbox`
- `probe: checked suggestions merge into config`
- `probe: an SSH suggestion includes the 5.5.2 preflight result`
- `probe: a second probe inside the rate-limit window is refused`
- `probe: the Starlink step against a stub gRPC server finishes and records that a dish answered`
- `probe: the Starlink step times out cleanly when nothing listens`
- `probe: graph on a ping or starlink suggestion saves avg and loss`

Which Starlink series to store is still an open decision. The probe
step runs either way. The suggestion is "Starlink device present" until
the metric list is decided.

**Integration tests.** One probe in Compose against `snmpsim`, the
sshd fixture, and the HTTP target. The suggestion list matches those
services. The operator path is httptest plus this one live probe, not
a browser recording.

**Exit.**

- [ ] A device added only through the UI is polled on the next interval
- [ ] Download, edit, upload preserves pretty JSON
- [ ] Probe suggestions that are checked show up on the home page
- [ ] SSH suggestions show preflight, and a preflight fail is not saved

## M10 Hardening and v0.1.0

**Goal.** Enough evidence to tag `v0.1.0` on the publish workflow that
already pushes semver tags (1.2).

**Deliverables.**

- Soak notes: RSS, CPU, and bytes written to the storage volume, for
  ephemeral and on-disk, on the host that actually runs the compose
  file. Record that host's arch, OS, kernel, CPU model, and the image
  digest. The default duration is 30 minutes per store mode. No numeric
  budget is set here; the numbers are part of the release notes so the
  owner can judge them. For v0.1.0 that host is the owner's amd64 Linux
  workstation. The Raspberry Pi soak in requirement 1.3 is a post-0.1.0
  follow-up, deferred by the owner for this tag.
- Upgrade test: replace the image, `docker compose up -d`, config,
  on-disk store, and `/config/keys` still present. An ephemeral store
  is empty after the new process starts, which is the 3.2 behavior.
- README, this plan's exit boxes for the tag, and the license file
  still GPL-2.0-only.
- Real-device golden files checked in for SMART, at least one SSH OS
  profile, and one syslog message, each with a source note and no
  secrets. Simulator goldens cover SNMP.

**Unit tests.** No new package. The fuzz seed corpus from
[Testing](#testing) is checked in and `go test` runs it.

**Integration tests.** The upgrade test is `integration/upgrade.sh` on
Compose. The v0.1.0 soak is `scripts/soak.sh` on the owner's amd64
workstation, once, before the tag. It is not a GitHub-hosted runner.
`--dry` is the short run wired into `scripts/test.sh integration`.
The Raspberry Pi soak is a post-0.1.0 follow-up.

**Exit.**

- [x] Soak numbers are written down with the host arch, OS, kernel, CPU
      model, and image digest they came from
- [ ] The Raspberry Pi soak (requirement 1.3) is recorded as a post-0.1.0
      follow-up, deferred by the owner for this tag
      (still open: the hardware run has not happened)
- [x] Upgrade keeps config, on-disk samples, and keys
- [x] `v0.1.0` is the tag the owner pushes, and GHCR receives the semver
      tags from the existing workflow
- [x] Open decisions still listed in the requirements are either still
      open in the release notes or have been accepted and implemented

## Testing

### Fuzz

Every parser has a `Fuzz` function: fping output, RFC 3164, RFC 5424,
trap PDUs, smartctl JSON (ATA and NVMe), `/proc` files the host
collector reads, `df -P`, `netstat -ib`, and CIM text.

Seeds are the golden files. `go test` runs the seed corpus on every
pull request, which is what fails the build when a seed crashes.
`go test -fuzz` with a time box (about two minutes per parser) is
nightly. A crash becomes a new seed in the corpus.

### Golden files

Inputs live in `testdata/` next to the parser. Expected output is a
sibling file. A one-line header names the source (device and OS, or
`snmpsim` / the sshd fixture) and must not contain secrets or hostnames
that are not already public in this repo. `-update` rewrites expected
output only when the developer passes it. CI does not pass it.

Real-device captures are required before the v0.1.0 tag for SMART, one
SSH profile, and one syslog message (M10). Earlier milestones may use
a labeled fixture so the parser tests exist before that hardware is
on the bench.

### Compose integration environment

One Compose project, extended as milestones land. It is not the
production compose file.

| Service | Arrives | Role |
| --- | --- | --- |
| Barnacle under test | M3 | the image from this repo |
| Ping target and a blackhole | M3 | up/down |
| `snmpsim` | M5 | IF-MIB walk |
| Grafana | M5 | load provisioning |
| HTTP target with TLS | M6 | status, timings, certificate expiry |
| `sshd` plus fake `/proc` and a smartctl script | M7 | preflight and one poll |
| syslog sender | M8 | RFC 5424 to 514 |
| `snmptrap` sender | M8 | `linkDown` to 162 |

The Barnacle service in this stack gets `NET_RAW` for `fping` and
`NET_BIND_SERVICE` for 514 and 162. Production Compose gains the
published ports in M8 (12.6), with a note to check the Pi host's
`rsyslog`.

### Every pull request

`scripts/test.sh` is the check set. A workstation with Docker Engine,
Compose v2, and buildx runs it the same way; the host Go toolchain is not
used. The Go image tag is the `go` line in `go.mod`. `golangci-lint` is
[`scripts/tools.json`](../scripts/tools.json).

- `scripts/test.sh all` on `ubuntu-24.04`: `golangci-lint`, `gofmt`,
  `go vet`, `go test -race`, the host-arch image build, the version and
  SIGTERM checks, and the Compose integration scripts
- `scripts/test.sh lint fmt vet unit` on `ubuntu-24.04-arm`
- coverage artifact from the amd64 job; total coverage below 91.5% fails the job
- fuzz seed corpus (part of `go test`)

### Nightly, and once before the tag

- `go test -fuzz` time box per parser
  (`.github/workflows/nightly.yml`, `scripts/nightly.sh fuzz`)
- `BenchmarkAppendSamples` on the arm64 runner
  (`scripts/nightly.sh bench` in that same workflow)
- The v0.1.0 soak is one workstation run before the tag (M10), not a
  nightly GitHub job. The Raspberry Pi soak is a post-0.1.0 follow-up

## Open decisions and milestones

Nothing in this table is scheduled as its own milestone.

| Decision | Effect on the plan |
| --- | --- |
| SNMP discards | M5 ships octet and error rates. Discard series are a small follow-up on the same rate function when accepted. |
| Email, push, or webhook | M3's null notifier is the default through v0.1.0. A backend is a new `internal/notify` package and does not change alert tests. |
| Local journald or files, and the first log/trap rules | M8 ships the receivers and the rule engine with no built-in rules. `internal/collect/logs/` stays empty. The first rules are config, chosen when this is decided. |
| Which SNMP devices, and which Starlink metrics | M5 polls IF-MIB generically. M9 runs the dish probe step and suggests "device present". Series names wait. |
| Date-format details | M1 implements the 8.5 assumption (spaces, three-letter day, 12-hour and 24-hour). A change is a `timefmt` test update. |
| NTP offset | Not scheduled. It is not accepted. |
| `smartctl` on the Pi's own disks | Not scheduled. M7 is SSH SMART for other PCs. |
| `/config` path | M1 uses `/config`. Key files are `<config>/keys`. Moving the root is one config constant plus the mount check. |
| Full MIB loading | M8 stores numeric OIDs and the five standard names (12.2). MIB files are a later option with no milestone. |
| OIDC / LDAP | Allowed by 2.5. `none` and `local` are the v0.1.0 auth. A later backend is another `internal/auth` package. |

Full MIB loading (12.2) and OIDC/LDAP (2.5) are later options already
written into the requirements. They are listed above so they are not
taken as v0.1.0 work. The other rows are the [open decisions](requirements.md#open-decisions).
