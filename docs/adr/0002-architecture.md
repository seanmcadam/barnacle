# ADR 0002: Layered architecture

- Status: Accepted
- Date: 2026-12-11
- Later: embedded Grafana support was removed on 2026-12-28. Native
  uPlot charts and the Prometheus HTTP API remain.

## Context

[ADR 0001](0001-choose-implementation-language.md) selects Go. The
numbered behavior is [the requirements](../requirements.md). This record
is the package layout, the storage schema, the test seams, and where
secrets live. The [development plan](../development-plan.md) is the
order those packages are built.

Barnacle is one process in a container. It polls devices, receives
syslog and SNMP traps, stores samples and events, and serves a small
web UI plus a Prometheus query subset for Grafana.

## Decision drivers

- Collectors and the web UI must not share a back channel. Storage is
  the only path from a sample to a page (requirements 2.1, 2.2).
- A storage backend can be replaced by passing one conformance suite
  (3.4).
- Network, OS, and time are fakes in unit tests (2.4).
- Private keys and the config survive a restart even when metric storage
  is ephemeral (3.2, 4.6, 5.5.3).
- Alert rules, up/down, and parsers stay pure functions so they can be
  tested without sockets.

## Decision

Accepted. One Go module, `github.com/seanmcadam/barnacle`, built with
`CGO_ENABLED=0`. Packages below `internal/` are not imported by other
modules. `cmd/barnacle` wires them and contains no policy.

### Layers

```mermaid
flowchart TB
  subgraph display ["Web display"]
    web["handlers and pages"]
  end
  subgraph collection ["Collection"]
    collectors["collectors"]
    evaluate["alert and updown"]
  end
  subgraph base ["Storage"]
    store["Store"]
  end
  config["Config"]
  auth["Auth"]
  notify["Notifier"]
  keys["Key store"]

  collectors -->|"samples, logs, events"| store
  evaluate -->|"alerts and outages"| store
  web -->|"read"| store
  evaluate -->|"events"| notify
  config --- collectors
  config --- web
  auth --- web
  keys --- config
```

The scheduler in collection is the writer. It calls pure functions in
`internal/alert` and `internal/updown`, then writes their results.
Those functions take values in and return values. Collectors write
samples, logs, and events. Pages read the store.

### Packages

```text
cmd/barnacle/                 wiring only
internal/model/               Sample, Series, LogEvent, TrapEvent,
                              Alert, Outage; no imports of other
                              Barnacle packages
internal/clock/               Clock interface, real and fake
internal/timefmt/             date and time formatting (8.5)
internal/config/              JSON load, save, validate, defaults
internal/keystore/            KeyStore interface
internal/keystore/fs/         files under the config root, mode 0600
internal/keystore/mem/        in-memory fake for tests
internal/storage/             Store interface and conformance suite
internal/storage/pebble/      Pebble engine and key schema
internal/storage/mem/         ephemeral Store: Pebble on vfs.NewMem()
internal/collect/             Collector interface and scheduler
internal/collect/ping/
internal/collect/snmp/
internal/collect/dns/
internal/collect/http/
internal/collect/ssh/
internal/collect/smart/
internal/collect/hoststat/
internal/collect/syslog/
internal/collect/trap/
internal/collect/starlink/
internal/parse/               pure parsers and golden files
internal/alert/               pure warn/critical and rule evaluation
internal/updown/              pure state machine
internal/probe/               probe steps and pure suggestion engine
internal/preflight/           SSH check steps
internal/notify/              Notifier interface
internal/notify/null/         default backend
internal/notify/recording/    test fake that retains alerts
internal/auth/                Authenticator interface
internal/auth/none/
internal/auth/local/
internal/web/                 handlers, templates, home page, config editor
```

Inbound syslog and traps are `syslog/` and `trap/`.

SMART JSON is parsed in `internal/parse`, next to the other parsers.
`internal/collect/smart/` only runs `smartctl` over SSH and hands the
bytes to that parser. The same split is used for fping, `/proc`, `df`,
`netstat`, CIM, syslog, and trap PDUs. `internal/preflight` is its own
package, not a child of `internal/probe`, because saving a device and a
collector permission error both run it. The probe calls it (9.4).

### Storage

`Store` is the only API the scheduler and the web handlers use. `mem`
and `pebble` both open Pebble. `mem` passes `vfs.NewMem()`. `pebble`
passes the on-disk VFS when config sets a path. The key layout lives in
`internal/storage/pebble` so the two backends cannot drift. Boot creates
the store when it is missing (3.3). No path means ephemeral (3.2).

Pebble is BSD-3-Clause. Barnacle stays GPL-2.0-only. The dependency is
linked in; it does not change the project license.

A new store writes schema marker `v0.3.0-checks`. Open refuses a
directory whose marker is missing or different, so a pre-v0.3.0 data
directory is not read as the IP-keyed layout. The key map lives in
`internal/storage/pebble`.

Keys, as strings:

- series index: canonical labels (name and value, sorted) to a series id
- samples: `series_id|chunk_start` to a Gorilla XOR chunk
- rollups: 5-minute and 1-hour buckets of min, avg, and max
- retention: `DeleteRange` on the time prefix older than the configured
  horizons (metrics, and logs/traps/alerts)
- logs: `ts|seq`, plus a host/severity index
- traps: source, numeric OID, varbinds, and the small name map from
  requirement 12.2 (`TrapEvent` on `internal/model`)
- outages and alerts: the `Outage` and `Alert` values from `internal/model`
- target metadata and a trap-source index, keyed by canonical IP

Chunk duration is an internal constant. The conformance tests fix what
a chunk contains. They do not hard-code a product setting. A window
splits into another chunk before the 65536-point Gorilla count would
overflow.

The Prometheus subset (`query`, `query_range`, `labels`,
`label/<name>/values`, `series`, and `status/buildinfo`) is an HTTP
handler in `internal/web`. It only reads `Store`. Grafana uses its
built-in Prometheus data source against that handler. Grafana is not
part of the Barnacle image. Dashboard JSON is provisioned beside it
(requirement 8.4).

Long-range min and max are the rollup min and max: the min and max of
the samples that fell in the bucket (6.1).

### Web

`internal/web` reads `Store` and renders the pages (8.10). Every HTML
page starts with the same header: the status bar (clock from
`internal/timefmt` and the build version as plain text, then alert
count, ephemeral or persistent storage, collector health, and spare
room on that line), the menu, and the linked tug banner. Status items
other than the date and version link to `/status`. The home page then
draws one traffic light per target, host and Starlink tiles, and the
homepage graphs. With no `homeGraphs` groups those graphs are one
uplink latency card and one interface bandwidth card per target that
has those series. Each card shows the target IP under the title.
Light colors follow requirement 8.10. Warn and critical stay on the
detail page and in alerts (8.11). A light, a tile, and each graph
title link to a detail page.

Which series the home graphs show is config written by the same
handlers (8.6, 8.7). Drawing goes through a `Renderer` (8.12).
`native` builds charts in the page (for example uPlot) from the
Prometheus handler, which reads `Store`. Each uPlot legend marker is
a checkbox filled with that series' stroke color. `grafana` emits
`d-solo` iframe URLs. The browser
loads those from Grafana, and Grafana reads the same Prometheus
handler. Collectors still only write to `Store`. Grafana's own
dashboards (8.4) stay as well.

`graphRenderer` in the JSON config is `native` (the default) or
`grafana`. A toggle on the home page and on the graph detail pages
picks the other renderer for the browser session, stored in the
session and not in the config file. Saving that choice as the default
writes `graphRenderer`. If the selected Grafana cannot be reached, or
embedding is not configured, the page uses `native` and adds a short
status-bar item.

### Secrets

Metric storage may be ephemeral. The config directory may not.

`KeyStore` has two implementations. `fs` is the default: one file per
key at `<config>/keys/<key-id>`, directory mode `0700`, file mode
`0600`, config stores the id. `mem` is a map for tests and is not a
config option. Inline mode stores the private key in a config field.
Validation rejects that mode unless the acknowledgement flag is set.

A normal download is the pretty-printed config with key ids and no
private key bytes. "Include keys" is one pretty-printed JSON document
(4.5): that same config, plus a `keys` object holding a versioned
envelope (argon2id parameters and salt, AES-256-GCM nonce, ciphertext)
from `golang.org/x/crypto`. Restore prompts for the passphrase. A wrong
passphrase fails and writes no key files. The on-disk config stores key
ids. It holds ciphertext only inside an include-keys export, and it
holds plaintext only in `inline` mode. The UI never renders a private
key. An inline download is still pretty JSON, and the handler attaches
the warning from 5.5.3.

Keys are ed25519 from `crypto/ed25519`. The shown `authorized_keys`
line sets `command=` to the profile's batched monitoring command, and
may set `from=` when the operator asks for it.

`/config` persistence is "this path is a mount" from
`/proc/self/mountinfo`, behind an interface. The home page warns when
it is not (4.6).

### Authentication

`Authenticator` wraps HTTP handlers.

- `none` accepts the request.
- `local` stores bcrypt hashes in the config and a session cookie
  (`HttpOnly`, `SameSite=Lax`, `Secure` when the request is HTTPS).
  A page with no session redirects to `/login`. A path under `/api/`
  accepts that cookie or HTTP Basic auth for the same users, and
  otherwise returns 401, so Grafana's Prometheus data source is not
  sent to the login form.

OIDC and LDAP would be further implementations. No milestone schedules
them. Handlers do not import a concrete backend.

### Notifications

```text
type Notifier interface {
    Notify(ctx context.Context, alert Alert) error
}
```

`null` returns nil and, at debug log level, logs the alert. It is the
default when config omits a backend (11.2). `recording` appends alerts
for tests and is not a config value. The scheduler writes the alert,
then calls `Notify`. A notifier error is logged and the stored alert
stays (11.3). Email, push, and webhook would be new packages under
`internal/notify/` when that open decision is made.

### Collection seams

Interfaces, each with a fake:

| Seam | Used by |
| --- | --- |
| `Pinger` | fping collector, probe, up/down input |
| `SNMPClient` | SNMP polling and the probe |
| `Resolver` | DNS checks and reverse DNS |
| `SSHRunner` | SSH collector, SMART, preflight |
| `CommandRunner` | local host stats |
| `http.RoundTripper` | HTTP checks |
| listener | syslog and trap receivers |
| `Clock` | up/down, retention, the page clock |

Preflight is a list of steps. Each step takes an `SSHRunner` and the
pinned host key and returns pass, warn, or fail plus a fix hint. It
reuses `internal/parse`. A fail blocks save. A warn saves only after
acknowledgement. Info does not block (5.5.2).

### Testing

Unit tests are table-driven. Parsers use golden files under
`testdata/` next to the parser: an input file and an expected output
file, with a one-line note of the source device or OS and no secrets.
Fuzz tests (`go test -fuzz`) cover every parser: fping, syslog, trap
PDU, smartctl JSON, `/proc`, `df`, `netstat`, and CIM. Seed corpora
come from those golden files.

`internal/updown` tests advance a fake clock. `internal/storage`'s
conformance suite runs against `mem` and `pebble`. HTTP handlers use
`httptest`.

CI runs `go vet` and `go test -race` on
native amd64 and arm64 runners, and a separate Compose integration job.
The development plan splits that job between every pull request and
nightly runs. This record does not add the workflow.

## Consequences

- New collectors implement `Collector`, write through `Store`, and parse
  in `internal/parse`.
- A new storage engine implements `Store` and passes the conformance
  suite. It does not change collectors or pages.
- A new notifier or authenticator is a new package. Alert logic and
  handlers stay as they are.
- Ephemeral storage drops samples, logs, traps, and outage history on
  restart. Config and private keys stay, and the home page warns if
  `/config` is not a mount.
- Full MIB loading, notification backends, and local `smartctl` on the
  Pi wait on the open decisions. They have no package behavior until
  then.
- Embedded Grafana (`graphRenderer`, `grafana`, d-solo iframes, and
  `deploy/grafana` provisioning) was removed after this record. The
  Prometheus query subset stays for the native charts and for optional
  external scrapers.
