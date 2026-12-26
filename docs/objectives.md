# Post-v0.2.0 objectives

Sean's three objectives for the next two Barnacle releases after
`v0.2.0`. They sit beside the numbered [requirements](requirements.md)
until a later note accepts them. Items under [Open items](#open-items)
are undecided.

On `main`, a target is one monitored unit keyed by address. Ping,
SNMP, SSH, and nested DNS and HTTP checks live on that `targets`
entry. The local host and each Starlink dish stay top-level. Series
carry `target="<canonical-ip>"`. DNS and HTTP series also carry
`check`. `/device/<canonical-ip>` is the canonical page;
`/device/<name>` still opens it. Every web page starts with the
shared header: the status bar, the menu, and the linked tug banner.
The date and version on that status bar are plain text. The home
page then draws one traffic light per target, host and
Starlink tiles under Barnacle Host and Starlink(s), and the homepage
graphs (requirement 8.10). Lights follow `targets` order and can be
rearranged by drag and drop. With no `homeGraphs` groups those graphs
are one uplink latency graph and one interface bandwidth graph per
target that has those series. Each card shows the target IP under
the title, and each card and the page itself have a 6h/1d/7d/30d/1y
range picker. Those graph boxes can be rearranged
by drag and drop, and each has a Disable checkbox. Light colors follow the rules
settled in O2-3. Detail pages and alerts still use warn and critical
(8.11).

The `v0.2.0` baseline this document started from keyed monitors by
name, kept DNS and HTTP checks in a top-level `checks` array, and
labeled series `target="<name>"`. That layout still loads. The next
save writes the per-target shape.

Which of the three objectives lands in which of the two releases is
an [open item](#open-items). A proposed PR split is under
[Development plan (PR breakdown)](#development-plan-pr-breakdown).
Much of that split is already on `main`; the remaining text is the
design record.

## Objective 1 — Reorganize targets as a single monitored unit

A target is one monitored unit. Data for that unit is stored by the
target IP address. The operator may also give the target a
user-defined name. That name may be DNS-based.

One target unit can hold:

- ping data from `fping`: latency, packet loss, and reachability
- SNMP data collected from that target
- SNMP traps associated with that target

The primary display is a red, green, or yellow traffic-light status
indicator per target on the main page. Exact traffic-light parameters
are TBD. The default status input is reachability. Latency above a
threshold can move the target to warning (yellow).

`v0.2.0` already pings named targets, polls SNMP when a target has an
`snmp` block, and stores inbound traps. `linkDown` and `linkUp` match
a configured interface by trap source address. How those pieces join
one IP-keyed unit, including trap association beyond the current
interface match, is listed under [Open items](#open-items).

Objective 1 also defines two levels of reachability gating.

1. **Device-to-device hierarchy.** A target can depend on an
   upstream device, for example a gateway, router, or switch in
   front of it. If that required upstream device is not up, checks
   on the downstream device or devices behind it are skipped.
2. **Within-target service hierarchy.** Services on one target run
   in a defined order. Ping is the root gate when the target is
   pinged. If the device cannot be pinged because it is unavailable,
   downstream checks that need network connectivity to it are
   skipped: SNMP, SSH, HTTP/HTTPS, and the other checks on that IP.

In both cases the poll records the gate failure and moves on,
without waiting on timeouts for checks that have no path, and
without raising a cascade of failures from those skipped checks.

`v0.2.0` already joins ping with later collectors on one device
name. Ping supplies the up/down `Success` bit, and SNMP or SSH still
run on that same poll even when ping failed. There is no parent
reference between targets. The new hierarchy uses the upstream
device state, then the ping result, to gate later work. Targets that
block ICMP, or that opt out of ping as the root gate, are an
[open item](#open-items). Whether a skipped check or a gated
downstream device records a distinct skipped state or writes no
sample is also open. Cycle detection, multiple upstream parents, and
how gated devices render on the traffic-light page are open as well.

The optional parent reference lives on the per-IP config entry.
The illustrative field is under
[Objective 2](#objective-2--reorganize-how-target-data-is-displayed-on-the-homepage-and-subpages).

A current named target, for comparison with the IP-keyed unit above,
looks like this in pretty-printed JSON:

```json
{
  "name": "gateway",
  "address": "192.0.2.1",
  "display": "status",
  "downAfter": 3,
  "upAfter": 2,
  "uplinkMetrics": [],
  "snmp": {
    "port": 161,
    "version": "2c",
    "community": "public",
    "timeout": "2s",
    "retries": 1,
    "interfaces": [
      {
        "name": "eth0",
        "metrics": []
      }
    ]
  }
}
```

That object is an older named-target sketch. The current example
file is [`deploy/examples/lan.json`](../deploy/examples/lan.json),
which nests DNS and HTTP checks on the target. The field reference
is [config.md](config.md). The simplified per-IP config is under
[Objective 2](#objective-2--reorganize-how-target-data-is-displayed-on-the-homepage-and-subpages).

## Objective 2 — Reorganize how target data is displayed on the homepage and subpages

The homepage and the target subpages follow the unified IP-keyed
target model from objective 1. That reorganization covers both the
webpage display and the configuration files that lead to it.

Webpage display:

The homepage starts with a header: the status bar, the menu on the
line below it, and the tug banner. The date and version on that
status bar are plain text. The banner links to the GitHub
repository. One traffic light per target follows. Host stats
and Starlink dishes stay tiles. When `homeGraphs` has no groups,
each target with uplink or interface series gets its own latency
and bandwidth graphs below the lights. Each card shows the target
IP under the title. A page-level range picker and a per-card picker
choose 6h, 1d, 7d, 30d, or 1y. When groups are configured,
the selected group replaces those graphs.

Graph configuration lives in the pretty-printed JSON config file:
which graphs and groups exist, which target series and metrics they
plot, and titles and ordering.

- Each target subpage drills into that target's collected data.
- Those pages are driven directly by each target's configured
  capabilities. A target with ping and SNMP shows those sections. A
  target that also has SSH, web checks, or device-specific checks
  shows those as well.

Configuration:

Once an IP is identified as a target, every sub-configuration for
the data collected on that IP lives under that single target entry.
That includes `fping` ping, latency, and loss; SNMP polling and
interfaces; SSH; HTTP/HTTPS and alternate-port web checks;
device-specific checks; display or traffic-light overrides; and an
optional parent or depends-on IP for the device-to-device hierarchy.
Those settings stay on the target entry. Trap reception stays the
global listener in `traps`.
In `v0.2.0` the same kinds of settings live in separate top-level
blocks such as `targets` and `checks`.

Lights link to `/device/<canonical-ip>` when the entry has an IP.
Existing `/device/<name>` URLs still open. The subpage redesign is
O2-4. Host stats, Starlink, syslog, retention, and the global trap
listener stay top-level.

Settled per-IP target config. Existing field names stay. `name` is
optional and is omitted when unset. `dependsOn` is one canonical IP
and is omitted when unset. A unit that is pinged omits `ping`. A
unit that only has DNS or HTTP checks stores `"ping": false` so the
next save does not start pinging it. DNS and HTTP checks keep their
`v0.2.0` fields and sit in `checks` on the entry. Display,
thresholds, `uplinkMetrics`, `snmp`, and `ssh` stay on the entry
with the names they already had. A `v0.2.0` file with a top-level
`checks` array still loads. Load does not rewrite the file. The next
save writes this shape. Host stats, Starlink, syslog, retention, and
the global trap listener stay top-level. There is no per-target trap
block yet: trap association is still the source-IP match. Field
defaults and validation are in [config.md](config.md).

```json
{
  "name": "gateway",
  "address": "192.0.2.1",
  "dependsOn": "192.0.2.9",
  "display": "status",
  "downAfter": 3,
  "upAfter": 2,
  "uplinkMetrics": [],
  "snmp": {
    "port": 161,
    "version": "2c",
    "community": "public",
    "timeout": "2s",
    "retries": 1,
    "interfaces": [
      {
        "name": "eth0",
        "metrics": []
      }
    ]
  },
  "checks": [
    {
      "name": "resolver",
      "kind": "dns",
      "display": "status",
      "liveness": false,
      "downAfter": 3,
      "upAfter": 2,
      "timeout": "5s",
      "server": "192.0.2.1",
      "query": "example.com",
      "type": "A"
    }
  ]
}
```

The illustrative sketch that this schema replaced, kept so the
earlier wording stays readable:

```json
{
  "address": "192.0.2.1",
  "name": "gateway.example",
  "dependsOn": null,
  "display": {
    "trafficLight": {
      "reachability": true,
      "latencyWarnMs": null
    }
  },
  "ping": {
    "enabled": true
  },
  "snmp": {
    "enabled": true,
    "interfaces": [
      {
        "name": "eth0"
      }
    ]
  },
  "traps": {
    "associate": true
  },
  "ssh": {
    "enabled": false
  },
  "web": [
    {
      "url": "https://192.0.2.1",
      "port": 443
    },
    {
      "url": "http://192.0.2.1:8080",
      "port": 8080
    }
  ],
  "deviceChecks": []
}
```

The sketch below is the earlier illustration. The settled file does
not use `dependsOn: null`, nested traffic-light objects, or a
per-target `traps` block. `dependsOn` is one canonical IP and is
omitted when there is no parent. A saved file uses the
pretty-printed JSON rules in requirement 4.5.

Settled homepage graph-group config. The field reference is
[config.md](config.md). An absent `homeGraphs` block is
valid. Group `id` values are unique. `selectedGroup`, when set, names
an existing group and is the saved default. A series `target` is a
configured target's name, address, or canonical IP. `interface` is
omitted when the series is not an interface series. `check` selects
one DNS or HTTP check and is omitted otherwise. When `check` is
omitted and the target has exactly one matching check, that check is
used. `selectedGroup` is the saved default. A visit may choose another
group in the URL query `group`. That pick is not written to config or
the store.

```json
{
  "homeGraphs": {
    "selectedGroup": "uplinks",
    "groups": [
      {
        "id": "uplinks",
        "title": "Uplink latency",
        "order": 1,
        "graphs": [
          {
            "title": "Gateway latency",
            "series": [
              {
                "target": "192.0.2.1",
                "metric": "ping_rtt_avg_ms"
              },
              {
                "target": "192.0.2.1",
                "metric": "http_total_ms",
                "check": "admin"
              }
            ]
          }
        ]
      }
    ]
  }
}
```

The illustrative sketch that this block replaced:

```json
{
  "homeGraphs": {
    "selectedGroup": "uplinks",
    "groups": [
      {
        "id": "uplinks",
        "title": "Uplink latency",
        "order": 1,
        "graphs": [
          {
            "title": "Gateway latency",
            "series": [
              {
                "target": "192.0.2.1",
                "metric": "ping_rtt_avg_ms"
              }
            ]
          }
        ]
      },
      {
        "id": "interfaces",
        "title": "Interface bandwidth",
        "order": 2,
        "graphs": [
          {
            "title": "Gateway eth0",
            "series": [
              {
                "target": "192.0.2.1",
                "metric": "if_in_octets_per_second",
                "interface": "eth0"
              },
              {
                "target": "192.0.2.1",
                "metric": "if_out_octets_per_second",
                "interface": "eth0"
              }
            ]
          }
        ]
      }
    ]
  }
}
```

The sketch above is the earlier illustration. The settled block uses
the same names. `selectedGroup` is the saved default. A visit chooses
another group with `?group=<id>` and does not rewrite config.

## Objective 3 — Query targets on demand (with per-interface graphing)

The operator can query a target on demand. The query is a scan of
that device for every potential way it can be monitored. A router
with several interfaces is the example. The scan covers:

- SNMP and interface monitoring, including per-interface bandwidth
  usage and per-interface errors
- SSH
- web checks over HTTP and HTTPS
- web checks on alternate ports
- device identification when that is possible, for example vendor,
  model, and device type

General results include per-interface bandwidth and error samples,
graphed on a subpage off the target page. Once a device is
identified, the query can also offer or perform device-specific
checks for that vendor, model, or device type.

`v0.2.0` already has an on-demand probe at `/probe` (requirement 9).
That probe walks `fping`, a fixed port list, SNMP identity and
interface tables, SSH banner and OS detection, HTTP/HTTPS, DNS, and
Starlink, then offers suggested monitors as checkboxes. Scheduled
SNMP polling stores `ifHCInOctets`, `ifHCOutOctets`, `ifInErrors`,
and `ifOutErrors` as rates, and `snmp_ok` for each configured
interface (requirements 6.2, 6.3, 6.3.1, 7.1). Objective 3
puts that scan on the target unit, records the discovered
capabilities on that IP's config entry, and graphs per-interface
bandwidth and errors on a target subpage. Scan scope, the port list,
fingerprinting, and how discovered capabilities are saved into the
target config are [open items](#open-items).

## Storage substructure rework

Objective 1 stores a target by IP. In `v0.2.0` the Pebble store
identifies that same target by config name. Sean's decision for
this objective: no backwards compatibility or migration of existing
`v0.2.0` stored data is required. The next store is a new IP-keyed
schema. A schema-version marker detects a pre-`v0.3.0` data
directory and refuses to open it as the new layout.

The `v0.2.0` layout below is the baseline the new schema replaces.
Choices that are still open are marked as such and repeated under
[Open items](#open-items). Config-file migration is a separate
open item under Objective 2.

### Current storage layout (`v0.2.0` baseline)

`internal/storage/pebble` stores one kind byte, then fixed-width
big-endian integers or length-prefixed strings. `mem` uses the same
keys on `vfs.NewMem()`. The series id is assigned from the metric
name plus the canonical labels, and it stays fixed for the life of
the store.

| Prefix | Key | Value |
| --- | --- | --- |
| `0x01` meta | counter name | next series id or event sequence |
| `0x02` series index | metric name and canonical labels | series id |
| `0x03` series reverse | series id | metric name and labels |
| `0x04` samples | series id and chunk start | Gorilla XOR chunk |
| `0x05` / `0x06` rollups | series id and bucket start | min, max, sum, count |
| `0x07` logs | timestamp and sequence | host, facility, severity, message |
| `0x08` log index | host, severity, timestamp, sequence | same log value |
| `0x09` outages | target string and start | end time, or open |
| `0x0a` alerts | timestamp and sequence | target, name, state, message |
| `0x0b` traps | timestamp and sequence | source, OID, name, varbinds |
| `0x0c` blobs | target, kind, timestamp | payload bytes |

A sample window is two hours. A window that would pass 65536 points
splits into another Gorilla chunk. `0x04`, `0x05`, and `0x06` sort by
series id, then time, so a range read walks one series. Logs, alerts,
and traps sort by time. Outages sort by target string, then start.
Blobs sort by target, kind, then time.

Targets show up in those keys as follows:

- Collectors write `LabelTarget` (`target`) as the config name.
  Ping series are `ping_rtt_min_ms`, `ping_rtt_avg_ms`,
  `ping_rtt_max_ms`, `ping_loss_percent`, and `ping_unreachable`
  with `{target="<name>"}`. SNMP rates add `interface`. The ping
  collector also writes `target_ip` with `{target="<name>", ip="<addr>"}`
  so the UI can show the address last used. A hostname `address` is
  resolved at poll time; the series identity stays the name.
- `ListOutages` takes that same name. A `linkDown` / `linkUp` outage
  uses `model.LinkTarget`, which is `<name>/<iface>`.
- Alert values store `Target` as the monitor name. A trap-rule alert
  stores the trap source address. Trap values store `Source` as the
  UDP sender IP (`ip.String()`). There is no trap index by source.
- Starlink blobs use the dish name as the blob target.
- Syslog stays keyed by the message host. Attaching syslog to a
  target unit is unstated in these objectives.

Reads follow the name. The home page calls `LatestSample` for
`{target="<name>"}`, `ListOutages(name)`, and a full `QueryAlerts`
scan. The detail page lists every series whose `target` label equals
the path name. Prometheus `query_range` lists series and matches
selectors such as `ping_rtt_avg_ms{target="gateway"}`.

`Retain` deletes samples and rollups older than the metrics horizon
by walking every series id, then `DeleteRange` on that id's time
prefix, then rewriting the chunk or bucket that straddles the
horizon. Logs, alerts, and traps use one `DeleteRange` on the
time-ordered prefix. The log index is deleted in batches because
those keys sort by host. Closed outages and blobs are scanned and
deleted one key at a time. An open outage stays. Series index rows
are kept after their samples expire.

### Proposed IP-keyed target unit in Pebble

The canonical target key is the IP address in one canonical text
form. IPv4 stays dotted decimal. IPv6 uses one compressed lowercase
form. Collectors, outage keys, blob keys, and alert `Target` values
all use that same string. The exact IPv6 spelling, IPv4-mapped
addresses, and zone identifiers are open.

The optional user-defined name, including a DNS-based name, is
mutable metadata on that IP. It is stored off the series label set,
so a rename updates the metadata row and leaves historical series
ids unchanged. Config remains the operator-facing source of the
name; the store keeps a copy so a page can render a target from
storage alone. Whether that copy lives under a new prefix or under
`0x01` meta is open.

Series identity uses the IP as the `target` label value:

- `fping`: `ping_rtt_min_ms`, `ping_rtt_avg_ms`, `ping_rtt_max_ms`,
  `ping_loss_percent`, and `ping_unreachable` with
  `{target="192.0.2.1"}`.
- DNS and HTTP checks add `check="<name>"`. The name is required.
  Two checks on one IP therefore keep separate series, outages, and alerts.
- SNMP poll and on-demand query: the existing rate names
  (`if_in_octets_per_second`, `if_out_octets_per_second`,
  `if_in_errors_per_second`, `if_out_errors_per_second`) and
  `snmp_ok` with `{target="192.0.2.1", interface="eth0"}`.
  `snmp_ok` is 1 when that interface was read and 0 when it was not. On-demand interface
  samples use those same series unless a later decision gives them
  their own metric names. Samples from SSH, HTTP/HTTPS, and
  device-specific checks discovered by the scan use the same
  IP-keyed `target` label once those collectors write series.
- Device outage key: `0x09` plus the canonical IP plus start.
  Interface outages need a key that cannot collide with an IPv6
  address. Two length-prefixed fields, IP then interface, are the
  working shape.
- Traps keep the time-ordered `0x0b` primary key and the source IP
  in the value. Association with a target is source IP equal to the
  canonical target key. Settled in O2-4: a source index, `0x0e`
  `source|ts|seq`, lets a target page read that IP's traps without
  scanning the whole trap history. Retention deletes those index
  rows with the traps. The schema marker stays `v0.3.0`. A writable
  open of an earlier `v0.3.0` development directory rebuilds the
  index from the stored traps.
- Alerts keep `0x0a`. `Target` on a target-scoped alert becomes the
  canonical IP. Display uses metadata for the name.
- Blobs, if a later mapping puts Starlink or another payload on an
  IP-keyed unit, use the canonical IP as the blob target.

`target_ip` exists today because the series key is the name and the
address can change. Once the series key is the IP, that series is
redundant for identity. Keeping it as a history of resolved
addresses is open.

A hostname that resolves to a new address is a new target key under
this model. Whether the old IP keeps its history, and whether the
display name moves with the new address, is open.

The store key after canonicalization is the IP. The optional
display name is metadata beside that key. The illustrative config
block is under [Objective 2](#objective-2--reorganize-how-target-data-is-displayed-on-the-homepage-and-subpages).

Sample chunks and rollups stay keyed by series id. After the series
index records `{target="<canonical-ip>"}`, writes and reads of
`0x04`, `0x05`, and `0x06` follow the current code path.

### Query, display, and retention impact

Homepage traffic lights load each configured target by canonical IP:
`LatestSample` on the ping series for that IP, `ListOutages` for that
IP, and the display name from metadata. Reachability stays the
default status input. Latency uses `ping_rtt_avg_ms` for that same
IP. The page reads the configured canonical IP for that target.

A target subpage lists series whose `target` label is the canonical
IP, lists outages for that IP, and selects traps whose source
matches that IP. Alerts for the page are the rows whose `Target` is
that IP. A per-interface subpage reads the SNMP series for that IP
and interface, including samples written by an on-demand scan.

Prometheus keeps listing series and matching labels. The `target`
label value is the canonical IP. `/api/v1/labels` reports IP
values for `target`. Queries use those IP labels.

Retention keeps the current horizons and the current `DeleteRange`
shape. Sample and rollup deletion still walks series ids, so an
IP-labeled series expires the same way a name-labeled series does.
Log, alert, and trap `DeleteRange` calls stay time-ordered and do
not depend on the target key. Outage and blob scans still walk their
prefixes; only the target string inside those keys changes. Display
name metadata stays until the target is removed.
Removing a target from config, and whether its series ids are
deleted then or left for retention, is open.

### Clean-slate IP-keyed schema

Settled: `v0.3.0` writes a new store. Existing `v0.2.0` samples,
outages, alerts, traps, logs, and blobs are not rewritten, dual-read,
or kept as a compatibility layer. Development directories written
while DNS and HTTP series were keyed only by IP used schema marker
`v0.3.0`. Those shared series must not mix with the per-check
layout, so the marker is now `v0.3.0-checks` and there is no
migration.

On create, the store writes a schema-version marker. `0x01` meta
already holds named counters (`series`, `log`, `alert`, `trap`). The
new marker can sit beside those names, for example `schema`. The
exact key and value are open. Open of an on-disk directory reads
that marker first:

- A missing directory, or an empty directory, becomes a new
  IP-keyed store and writes the marker.
- A directory whose marker matches the current schema opens
  normally.
- A directory with no marker, or with a different marker, is a
  pre-`v0.3.0` or otherwise incompatible store. Boot stops with a
  clear error before any `v0.2.0` key is read as the new layout.

Ephemeral storage starts empty on each boot, so it always creates
the new schema. An operator who wants a persistent store after the
upgrade points `storagePath` at a new directory, or replaces the old
directory after the version check has refused it.

The new schema uses the IP-keyed layout in the previous subsection:
series labels, outage keys, blob keys, alert `Target` values, and
display-name metadata. Sample chunks, rollups, and time-ordered
event keys keep the current Gorilla and `DeleteRange` shapes.

## Development plan (PR breakdown)

Build order for the three objectives. Each item is one pull request:
a shippable increment on the previous one. Sizes are the package
list. The [v0.1.0 development plan](development-plan.md) stays the
record of M0 to M10.

A PR that needs an [open item](#open-items) waits until that item is
settled. Later PRs in the same objective depend on the earlier ones
unless the Depends line says otherwise. Objective 2 display work
waits on Objective 1 identity. O1-6 waits on O2-1 for the parent
field. Objective 3 waits on the per-IP config entry from Objective 2
and on IP-keyed series from Objective 1.

The release split at the end of this section is a proposal for Sean
to confirm.

### Objective 1 — IP-keyed unified target unit and storage rework

#### O1-1 Canonical IP identity

**Goal.** One function turns an address into the canonical target
key. IPv4, IPv6, mapped addresses, and zone identifiers follow the
accepted text form.

**Packages.** `internal/model`. Callers in later PRs use that
function. Collectors and the store stay on the `v0.2.0` name labels.

**Depends on.** Canonical IP text form, including IPv6 compression,
IPv4-mapped addresses, and zone identifiers. Whether two target
units may share an IP.

**Verification.**

- `canonical: 192.0.2.1 stays 192.0.2.1`
- `canonical: two spellings of one IPv6 address return the same key`
- `canonical: a hostname is rejected as a store key`
- `go test` on `internal/model`

#### O1-2 Clean IP-keyed Pebble schema

**Goal.** Implement the new store: IP-keyed series labels, outage
keys, blob keys, alert `Target` values, and display-name metadata,
plus the schema-version marker. A pre-`v0.3.0` data directory is
refused. The new schema starts empty.

**Packages.** `internal/storage`, `internal/storage/pebble`,
`internal/storage/mem`, `internal/storage/storagetest`,
`internal/model` (`LinkTarget`), `cmd/barnacle` boot.

**Depends on.** O1-1. Where display-name metadata lives in Pebble.
Interface outage key encoding. Whether traps gain a source-IP index.
The schema-version key and value.

**Verification.**

- conformance: a new store writes the schema marker and accepts
  IP-labeled series
- `open: a v0.2.0 data directory fails the schema check with a clear error`
- `open: an empty directory creates the new schema`
- conformance: rename of display-name metadata leaves series ids
  unchanged
- `outage: ListOutages on a canonical IP returns that IP's rows`
- `trap index: a source lookup returns traps for that IP` when the
  index is accepted
- `Retain` still keeps an open outage and still `DeleteRange`s
  time-ordered logs, alerts, and traps

#### O1-3 Collectors, outages, and alerts write IP identity

**Goal.** Ping, SNMP, SSH, HTTP, DNS, host, and Starlink collectors
write `{target="<canonical-ip>"}`. Outages and target-scoped alerts
use that same IP. The optional display name stays off the series
label set.

**Packages.** `internal/collect/ping`, `internal/collect/snmp`,
`internal/collect/ssh`, `internal/collect/http`,
`internal/collect/dns`, `internal/collect/hoststat`,
`internal/collect/starlink`, `internal/collect/smart`,
`internal/collect/scheduler.go`, `internal/updown`,
`internal/alert`, `internal/collect/trap`, `cmd/barnacle/wire.go`.

**Depends on.** O1-1, O1-2. Whether every target unit is pinged.
How inbound traps associate with a target. How DNS, HTTP, SSH,
SMART, host stats, and Starlink map onto the unified unit. Whether
`target_ip` stays.

**Verification.**

- `ping: series labels use the canonical IP`
- `snmp: interface rates use the canonical IP and the interface name`
- `updown: outage target is the canonical IP`
- `trap: linkDown matches the target IP`
- `integration/ping.sh` and `integration/snmp.sh` against the
  updated labels

#### O1-4 Read paths, dump, and Prometheus labels

**Goal.** Home, detail, dump, and the Prometheus API read series,
outages, and alerts by canonical IP.

**Packages.** `internal/web/home.go`, `internal/web/pages.go`,
`internal/web/metrics.go`, `internal/web/prom.go`,
`internal/web/logs.go`, `cmd/barnacle/dump.go`.

**Depends on.** O1-3. Target subpage URLs once identity is the IP.

**Verification.**

- `home: LatestSample uses {target="192.0.2.1"}`
- `prom: query_range returns the IP label`
- `dump: devices and samples print the canonical IP`

#### O1-5 Within-target service hierarchy

**Goal.** On each target, run checks in the defined order. When ping
fails because the device is unavailable, skip that target's
downstream network checks.

**Packages.** `internal/collect/scheduler.go`, `cmd/barnacle/wire.go`
(`joined`), `internal/collect/ping`, `internal/updown`.

**Depends on.** O1-3. Whether every target unit is pinged. Targets
that block ICMP or opt out of ping as the root gate. Whether a
skipped downstream check records a distinct skipped state or writes
no sample. The order of downstream checks after ping succeeds.

**Verification.**

- `joined: a failed ping skips SNMP, SSH, and HTTP on that target`
- `joined: a failed ping finishes without waiting on the SNMP or SSH timeout`
- `joined: a successful ping still runs the configured downstream checks`
- `joined: a skipped check follows the accepted skipped-state rule`
- `integration/ping.sh` with a down target that also has an SNMP
  block: the poll finishes without an SNMP timeout

#### O1-6 Device-to-device reachability hierarchy

**Goal.** A target can name an upstream device by IP. When that
required upstream device is not up, skip checking the downstream
targets behind it.

**Packages.** `internal/config`, `internal/collect/scheduler.go`,
`cmd/barnacle/wire.go`, `internal/updown`, `internal/web/home.go`.

**Depends on.** O1-5, O2-1. The parent field name and whether a
target may list more than one upstream parent. Cycle detection.
How a gated downstream device renders on the traffic-light page,
and whether it opens an outage or alert.

**Verification.**

- `config: a parent IP that is not a configured target fails validation`
- `config: a parent cycle is rejected`
- `scheduler: a down gateway skips ping and later checks on devices that depend on it`
- `scheduler: an up gateway still polls the downstream devices`
- `home: a gated downstream device follows the accepted traffic-light rule`

### Objective 2 — Homepage, subpages, and simplified per-IP config

#### O2-1 Per-IP config schema and homepage graph groups

**Goal.** Config loads, validates, and saves one pretty-printed
entry per target IP, plus the homepage graph-group block. A
`v0.2.0` file with `targets` and `checks` still loads, through the
accepted migration.

**Packages.** `internal/config`, `internal/config/testdata`,
`cmd/barnacle/check.go`, `deploy/examples/lan.json`.

**Depends on.** O1-1. Settled here: `name` is optional, `dependsOn`
stays one canonical IP and is omitted when unset, checks move under
the matching address, host stats, Starlink, syslog, retention, and
the global trap listener stay top-level, and `homeGraphs` uses `id`,
`title`, `order`, and `series`.

**Verification.**

- `config: save, load, save is byte-for-byte the same pretty JSON`
- `config: a v0.2.0 file loads and writes the per-IP shape`
- `config: two entries with the same canonical IP fail validation`
  when shared IPs are rejected
- `config: a homepage graph group round-trips title, order, and series`
- `barnacle check` on `deploy/examples/lan.json`

#### O2-2 Editor, named configs, and probe merge

**Goal.** `/config`, named configs, and probe apply write the
per-IP entry. A save still round-trips pretty JSON.

**Packages.** `internal/web/editor.go`, `internal/web/editor_form.go`,
`internal/web/edit.go`, `internal/probe/merge.go`,
`internal/config/named.go`, `scripts/dev.sh`, `integration/editor.sh`.

**Depends on.** O2-1. Settled here: `/config` edits one entry per
address, including check-only and unnamed entries. `dependsOn` is a
form field and can be cleared. `homeGraphs` stays JSON on the config
page, and also round-trips through download, named configs, and
upload. Probe apply merges into the existing address and does not
overwrite settings already saved. A named `v0.2.0` file loads and is
not rewritten until an explicit save.

**Verification.**

- `editor: download matches MarshalIndent of the saved config`
- `editor: a ping, SNMP, SSH, and web check on one IP stay on that entry`
- `editor: homepage graph groups round-trip through save and download`
- `editor: check-only units are listed and ping can be turned on`
- `editor: unnamed entries can be edited and deleted`
- `editor: dependsOn can be set and cleared`
- `editor: deleting a referenced entry names the references`
- `probe: applying the same suggestions twice does not duplicate or overwrite`
- `named: a v0.2.0 file loads and is not rewritten until save`
- `integration/editor.sh` and `scripts/dev.sh config new`

#### O2-3 Homepage traffic-light overview

**Goal.** The top of the main page shows one traffic light per
target entry. Default status is reachability. Latency at or above
that target's own warn threshold moves a reachable target to yellow.
The display name comes from config. An unnamed entry uses the
address.

**Packages.** `internal/web/home.go`, `internal/web/light.go`,
`internal/web/templates/home.html`, `internal/web/static/barnacle.css`.

**Depends on.** O1-4, O1-5, O1-6, O2-1.

Settled for this slice:

- The status bar sits in the top header, above the lights.
- Red is the ping downAfter/upAfter state. A single missed poll is
  yellow, not red.
- Yellow is latency at or above that target's warn bound, a failing
  web, DNS, or SNMP check on a reachable target, or another existing
  warn condition. No latency threshold means latency never yellows
  the light. Latency critical stays yellow on the light.
- A gated target keeps the neutral gated look and the upstream
  reason.
- No data or stale is neutral, never green.
- A check-only entry is green when every check passes, yellow when
  some fail, and red when every check fails.
- Host stats and Starlink dishes stay tiles below the lights.
- Nested checks are not separate lights. The reason is visible text.
- Lights follow config order. The link uses the canonical IP when
  the entry has one. `/device/<name>` still works. An unnamed
  check-only entry with one named check uses that check name.
- Collection, thresholds, alerting, and outages are unchanged. HTTP
  and DNS checks stay ungated by ping. Rendering `homeGraphs` is
  O2-6.

**Verification.**

- `home: the top header holds status, menu, and the tug banner`
- `home: a reachable target inside the latency bound is green`
- `home: latency above the warn threshold is yellow`
- `home: an unreachable target is red`
- `home: the tile label is the display name, and the link uses the IP`
- `home: no threshold set, latency never turns the light yellow`
- `home: a failing web, DNS, or SNMP check on a reachable target is yellow`
- `home: a failed SNMP poll on a reachable target is yellow on both pages`
- `home: gated stays neutral with the upstream reason`
- `home: no data or stale is never green`
- `home: a check-only entry uses its checks`
- `home: unnamed entries use the address`
- `home: a target below its downAfter count is not red`
- `integration/web.sh` fetches `/` and checks the lights

#### O2-4 Capability-driven target subpage

**Goal.** The target subpage shows the sections that IP's config
enables: ping, SNMP, traps, SSH, web checks, and device-specific
checks when those keys are present.

**Packages.** `internal/web/pages.go`, `internal/web/target.go`,
`internal/web/sections.go`, `internal/web/metrics.go`,
`internal/web/templates/target.html`, `internal/web/server.go`,
`internal/storage`.

**Depends on.** O2-3.

Settled for this slice:

- `/device/<canonical-ip>` is the canonical URL. `/device/<name>`
  and a nested check name open the same page.
- The header uses the homepage light decision, so the two pages
  cannot disagree. The display name is the address when unnamed.
- Config chooses sections. A configured section with no samples
  says so. An unconfigured section is absent, even if older series
  remain. `"ping": false` has no ping section.
- Ping failure skips SNMP, SSH, and SMART on the page and hides
  older values. An upstream-down gate skips ping and those later
  sections. HTTP and DNS checks stay ungated.
- Traps show when the global listener is on and the target has
  SNMP or stored traps from its IP. The source index is `0x0e`.
- Downtime, outages, alerts, and interface state stay on the page.
  Interface state follows `snmp_ok`: fresh 1 is up, fresh 0 is not
  answering, and a stale or missing result is no data. An open link
  outage is down unless SNMP is currently failing. When SNMP is
  skipped, Interfaces shows the same skip message and does not
  present stored interface state as current. Host stats and
  Starlink pages are unchanged. Per-interface graphs are O2-5.
  `homeGraphs` rendering is O2-6.

**Verification.**

- `detail: a ping-only target shows ping series and hides SNMP`
- `detail: a target with SNMP and traps shows both sections`
- `detail: GET` of the accepted IP URL returns 200
- `detail: a check-only entry has no ping section`
- `detail: unnamed target uses the address`
- `detail: configured section with no samples says so`
- `detail: leftover series stay hidden when the capability is gone`
- `detail: ping failure skips SNMP and hides old values`
- `detail: a gated target says so and keeps check results`
- `detail: traps from another IP do not appear`
- `integration/web.sh` fetches a target page and checks its sections

#### O2-5 Interface subpage for already-polled series

**Goal.** A subpage off the target page graphs the SNMP interface
bandwidth and error series the scheduler already stores.

**Packages.** `internal/web/server.go`, `internal/web/graph.go`,
`internal/web/templates`, `internal/web/static/graph.js`.

**Depends on.** O2-4.

Settled for this slice:

- Time ranges are the existing 6h / 1d / 7d / 30d / 1y choices, default 1d.
- The page uses the native renderer only. Grafana, provisioning, and
  the renderer toggle stay off this page.
- The homepage bandwidth graph is unchanged. Homepage graph groups
  are O2-6.
- Canonical URL is `/device/<canonical-ip>/interface/<name>`.
  `/device/<name>/interface/<name>` opens the same page. Slash-
  separated pieces of the interface name are path-escaped.
- Bandwidth and errors are two charts. Units follow the stored
  series: octets/s and errors/s.
- Configured SNMP interfaces have pages. Unknown targets and
  unconfigured interfaces return 404. Display mode and homepage
  metric picks do not hide the page.
- When SNMP is skipped, the page shows the skip message, still
  draws history, and leaves the gap visible. The target Interfaces
  section keeps the links and does not show stored interface state.

**Verification.**

- `graph: the interface subpage queries if_in_octets_per_second for that IP and interface`
- `graph: inbound errors and outbound errors are on the same page`
- native renderer draws the series from `/api/v1/query_range`

#### O2-6 Homepage selectable graph groups

**Goal.** Below the traffic lights, the homepage shows the selected
graph group from config: titles, order, and the target series each
graph plots.

**Packages.** `internal/web/home.go`, `internal/web/graph.go`,
`internal/web/templates/home.html`, `internal/web/static/graph.js`,
`internal/config`.

**Depends on.** O2-1, O2-3.

Settled for this slice:

- `selectedGroup` is the saved default. A visit chooses another
  group with `?group=<id>`. That pick is not written to config or
  the store. Changing the group keeps the time range, and changing
  the range keeps the group.
- Each configured graph is one panel. Its series overlay, and the
  legend names the target display name (the address when unnamed),
  the interface when the series has one, and the metric. One panel
  per target is done by configuring separate graphs.
- Time ranges are 6h, 1d, 7d, 30d, and 1y, default 1d, the same choices
  as the interface page.
- These graphs use the native renderer only and read
  `/api/v1/query_range`. Grafana is not used for them.
- With no groups configured, the homepage keeps the existing uplink
  and interface graphs. With groups configured, the selected group
  replaces them.
- Graphs sit below the traffic lights. The status bar stays in the
  top header. Host and Starlink tiles stay as they are. Groups follow `order`,
  then file order. Graphs follow file order. Titles come from config.
- An unknown `group` query falls back to the default group and says
  so. An unset `selectedGroup` uses the first ordered group. A graph
  with no samples in the range says so. A series with no data does
  not hide the others in its panel.
- Series with different units are drawn as separate charts in the
  same panel, each with its own unit label. They are not overlaid
  on one axis.
- Each series in a panel gets one stroke style on the server. The
  legend and the drawn line use that same style, including after a
  mixed-unit split. Styles stay distinct for at least eight series.
- Titles and names are escaped. The page works at phone width.
  Series are named in the legend and marked with a stroke style, so
  they do not depend on color alone.
- If every `query_range` call for a chart fails, the chart says it
  could not load. If some calls fail, the others still draw and the
  failed series are named in text. Successful empty results still
  say there are no samples in the range.

**Verification.**

- `home: graphs render below the traffic lights`
- `home: the selected group plots the series named in config`
- `home: graph titles and order match the config`
- `home: changing the group follows the accepted selection rule`
- native renderer draws those series from `/api/v1/query_range`

### Objective 3 — On-demand device scan and per-interface graphing

#### O3-1 Per-target scan entry

**Goal.** The operator can start an on-demand scan from a target.
The first slice reuses the `v0.2.0` probe steps, timeout, and rate
limit, keyed by that target IP.

**Packages.** `internal/probe`, `internal/web/probe_http.go`,
`internal/web/server.go`, `internal/web/templates/probe.html`.

**Depends on.** O2-1, O2-4. How the operator starts the scan,
timeout, and rate limit. How `/probe` relates to this per-target
scan.

Settled for this slice:

- The target page has a Scan link. The canonical scan URL is
  `/device/<canonical-ip>/scan`. `/device/<name>/scan` opens the same
  page. Host and Starlink pages have no scan entry.
- The scan is locked to that target's canonical IP. Saved SNMP
  community/version and SSH user/port/key are used as defaults and
  are not written into HTML or the URL. The walk reuses the `v0.2.0`
  probe steps and the 15s timeout.
- The existing per-host limiter is keyed by that canonical IP. A
  second scan of the same IP inside the 10s window returns 429. The
  limiter clock is injectable, so tests advance time instead of
  sleeping.
- The latest report is kept in memory on that IP. The scan view and
  the target page can show it. `/probe` stays the ad-hoc tool for an
  arbitrary address. Scan scope, fingerprinting, saving capabilities,
  and on-demand SNMP rates stay later PRs. The Pebble schema is
  unchanged.

**Verification.**

- `probe: a second scan of the same IP inside the rate-limit window is refused`
- `probe: the scan report is attached to the target IP`
- httptest of the target scan URL

#### O3-2 Scan scope: SNMP, SSH, web, alternate ports

**Goal.** The scan covers SNMP and interfaces, SSH, HTTP/HTTPS, and
web on the accepted alternate-port list.

**Packages.** `internal/probe/probe.go`, `internal/probe/live.go`,
`internal/collect/snmp`, `internal/preflight`,
`internal/collect/http`.

**Depends on.** O3-1. Scan scope and port list. Whether every
discovered interface is walked.

Settled for this slice:

- TCP ports: `22`, `53`, `80`, `443`, `3000`, `5000`, `8000`, `8006`,
  `8080`, `8081`, `8443`, `8888`, `9000`, `9090`, `9100`, `9200`,
  `9443`. UDP stays `161` and `53`. Connects run concurrently with
  the existing short timeout so closed ports stay inside the 15s
  probe budget.
- Alternate web ports beyond 80/443 are `3000`, `5000`, `8000`,
  `8006`, `8080`, `8081`, `8443`, `8888`, `9000`, `9090`, and
  `9443`. TLS-typical ports `443`, `8443`, `8006`, and `9443` try
  HTTPS first, then HTTP. The other web ports try HTTP first, then
  HTTPS. An open port is reported with status, server header, title,
  and TLS certificate days when HTTPS answers.
- SNMP walks `ifXTable` `ifName` and `ifTable` `ifDescr`, keeps
  real names such as `GigabitEthernet1/0/1`, and lists every
  discovered interface up to 64. The scan step records the count
  and names. `SNMPFacts` stores `sysObjectID` with `sysDescr` and
  `sysName`.
- When port 22, or the target's saved SSH port, answers, the SSH
  banner step records the identification line even if no key is
  configured or key auth fails.

**Verification.**

- `probe: an open alternate web port is reported`
- `probe: SNMP ifTable walk lists discovered interfaces`
- `probe: SSH banner step runs when port 22 answers`
- Compose probe against `snmpsim`, the sshd fixture, and the HTTP
  target, as in the M9 integration job

#### O3-3 Device identification

**Goal.** The scan records vendor, model, and device type when the
accepted heuristics match. An incomplete match stays unidentified.

**Packages.** `internal/probe`, `internal/parse`.

**Depends on.** O3-2. Device-fingerprinting heuristics and
signatures. Where vendor, model, and device type live.

Settled for this slice:

- Identity lives in memory on `probe.Report` as `Identity`
  (`Vendor`, `Model`, `Type`, `Source`). The Pebble schema and
  config JSON are unchanged. Persistence is a later decision.
- A field is filled only when a signature matches. SNMP
  `sysObjectID` enterprise prefixes (`1.3.6.1.4.1.<pen>`) and
  `sysDescr` patterns cover Cisco, Juniper, MikroTik, Ubiquiti,
  Synology, QNAP, APC, HP, Aruba, Netgear, TP-Link, Fortinet,
  Palo Alto, Net-SNMP/Linux, FreeBSD, pfSense, OPNsense, and
  OpenWrt. HTTP `Server` / `<title>`, SSH banners, and Starlink
  gRPC fill empty fields when SNMP is absent or incomplete.
  Starlink identity applies only when the scanned host is the dish.
- An unmatched or partial match leaves unmatched fields empty. The
  scan still returns every general step and suggestion. The scan
  report and the target `Last scan` section show the matched fields
  or `Device unidentified`.

**Verification.**

- golden: an SNMP `sysDescr` / `sysObjectID` fixture yields the
  expected vendor and model
- `probe: an unmatched device stays unidentified and still returns general results`

#### O3-4 Save discovered capabilities on the IP entry

**Goal.** Checked or confirmed scan results write ping, SNMP, SSH,
web, and trap association onto that IP's single config entry.

**Packages.** `internal/probe/merge.go`, `internal/config`,
`internal/web/probe_http.go`, `internal/web/scan_http.go`,
`internal/web/editor.go`.

**Depends on.** O2-2, O3-2. How discovered capabilities are saved:
automatic write, operator confirmation, or a suggestion list.

Settled for this slice:

- Saving stays operator-confirmed. A scan never writes config.
  `/device/<canonical-ip>/scan` lists the held report as checkboxes,
  matching `/probe`. `POST /device/<id>/scan/apply` is CSRF-protected
  and locked to that target's canonical IP and held scan report.
- Checked ping, SNMP, SSH, HTTP, and DNS suggestions merge onto that
  IP's single target entry. Canonical IP matching updates the existing
  entry and does not create a second target for the same IP. HTTP and
  DNS checks land on that entry's nested `checks`. Existing name,
  `dependsOn`, thresholds, SNMP credentials, and checks stay. A second
  apply does not duplicate interfaces or checks.
- Trap association stays the global listener plus source-IP match.
  Applying SNMP on the IP entry is what lets that target's traps
  show. The top-level `traps` block is left unchanged.
- Save uses the existing config editor path: validation, history,
  reload, and pretty-printed JSON. Saved SNMP and SSH secrets are
  not written into HTML or URLs. `/probe` and `/probe/apply` keep
  working and use the same canonical-IP merge.

**Verification.**

- `merge: a checked SNMP suggestion lands on the existing IP entry`
- `merge: a second capability on the same IP does not create a second target`
- pretty-JSON round trip after apply

#### O3-5 Device-specific checks

**Goal.** After identification, the scan can offer or run the
accepted checks for that vendor, model, or device type, beside the
general checks.

**Packages.** `internal/probe`, `internal/collect`, `internal/config`.

**Depends on.** O3-3, O3-4. Which device-specific checks exist, and
which general checks always run.

Settled for this slice:

- After `IdentifyDevice`, the scan runs read-only family checks and
  stores them in memory on `probe.Report.DeviceChecks`. Config JSON
  and the Pebble schema are unchanged. Device-specific items are not
  written onto the IP entry in this slice.
- An unidentified device runs no device-specific checks. General
  steps and suggestions stay. A failed, unsupported, or timed-out
  check records status on that check only.
- Starlink uses one read-only gRPC `get_status` (software, hardware,
  state, obstruction) when the scanned host is the dish. SNMP
  families use the credentials that already answered: Linux/Net-SNMP,
  Cisco, MikroTik, Ubiquiti, Synology, APC, pfSense/OPNsense, and a
  generic SNMP set for other identified agents. Web families
  (Proxmox, Pi-hole, Synology, pfSense/OPNsense, Ubiquiti) summarize
  observed HTTP facts and try unauthenticated read-only endpoints.
- The scan page lists check name, family, status, and facts. The
  target `Last scan` section shows a short summary. SNMP communities,
  v3 passwords, and SSH keys stay out of HTML and URLs.

**Verification.**

- `probe: an identified fixture offers that device's checks`
- `probe: an unidentified device offers only the general checks`
- httptest of `scan.html` rendering device-specific checks

#### O3-6 On-demand interface bandwidth and error samples

**Goal.** A scan of a multi-interface device records per-interface
bandwidth and error samples under the canonical IP.

**Packages.** `internal/collect/snmp`, `internal/probe`,
`internal/collect/scheduler.go`, `internal/model`.

**Depends on.** O1-3, O3-2. Whether scheduled SNMP polling continues
beside the scan. Whether on-demand samples share the existing rate
metric names.

Settled for this slice:

- A successful SNMP walk on `/device/<id>/scan` reads counters for
  every discovered interface, including names such as
  `GigabitEthernet1/0/1`. A name that fails `config.ValidIface` is
  stored as a sanitized single-token identifier, with the original
  device string kept as `label`, and is polled by `ifIndex`.
  Bandwidth prefers 64-bit `ifHCInOctets` / `ifHCOutOctets` and falls
  back to 32-bit `ifInOctets` / `ifOutOctets`. Errors use 32-bit
  `ifInErrors` / `ifOutErrors`. Rates use the existing `CounterRate`
  wrap math.
- The first scan of an IP takes two counter reads one second apart
  inside the scan write budget. A later scan of the same canonical IP
  forms a delta against the snapshot held from the previous scan when
  that snapshot is less than two minutes old; otherwise it takes two
  reads again. A wrap stays non-negative. A reboot reset, a width
  change, or a non-positive interval writes no rate for that counter.
- Samples use the existing series
  `if_in_octets_per_second`, `if_out_octets_per_second`,
  `if_in_errors_per_second`, and `if_out_errors_per_second` labeled
  `{target="<canonical-ip>", interface="<name>"}`. The Pebble schema
  marker stays `v0.3.0-checks`. Scheduled SNMP polling is unchanged
  and writes the same series. `/probe` of an arbitrary address does
  not write these samples. The in-memory scan report lists sampled
  interface names and rates and does not include SNMP secrets.

**Verification.**

- `snmp: an on-demand walk stores ifHC octet rates and error rates for each discovered interface`
- `snmp: the series labels are the canonical IP and the interface name`
- `integration/snmp.sh` after an on-demand scan

#### O3-7 Per-interface graphs of scan samples

**Goal.** The interface subpage graphs the on-demand bandwidth and
error samples together with any scheduled samples for that IP and
interface.

**Packages.** `internal/web/graph.go`, `internal/web/pages.go`,
`internal/web/prom.go`, `internal/web/templates`.

**Depends on.** O2-5, O3-6. Time range, native versus Grafana
renderer, and whether those series also feed the home bandwidth
graph.

Settled for this slice:

- `/device/<id>` lists configured SNMP interfaces plus any
  interface that has a stored `if_in_octets_per_second`,
  `if_out_octets_per_second`, `if_in_errors_per_second`, or
  `if_out_errors_per_second` series for that canonical IP.
  Configured names stay in config order; extra recorded names
  follow, sorted. Names that fail `config.ValidIface` are omitted.
- `/device/<canonical-ip>/interface/<name>` opens for a configured
  interface or for a recorded scan-only name, including
  `GigabitEthernet1/0/1`. Unknown targets, invalid names, and
  interfaces that are neither configured nor recorded return 404.
- The page keeps the O2-5 native charts, 6h / 1d / 7d / 30d / 1y range,
  and bandwidth plus error series. Scan samples and scheduled
  samples share those series, so both appear on the same graphs.
  The page links back to the target and to `/device/<id>/scan`.
- Homepage bandwidth graphs stay limited to configured interfaces.
  Config JSON and the Pebble schema marker stay unchanged. SNMP
  and SSH secrets stay out of HTML and URLs.

**Verification.**

- `graph: the interface subpage includes samples written by the scan`
- `query_range` returns those points for
  `{target="192.0.2.1", interface="eth0"}`
- `integration/snmp.sh` opens the target page and a scanned
  interface subpage

### Proposed release split

This split is a proposal for Sean to confirm before the first of
those PRs starts.

| Release | Pull requests | Outcome |
| --- | --- | --- |
| `v0.3.0` | O1-1 through O1-6, O2-1 through O2-6 | IP-keyed store and identity, within-target and device-to-device gating, per-IP config, traffic lights above selectable homepage graphs, capability-driven target pages, interface graphs of scheduled SNMP series |
| `v0.4.0` | O3-1 through O3-7 | On-demand scan, identification, saved capabilities, device-specific checks, on-demand interface samples and graphs |

Objective 1 lands first because series labels, outage keys, and
config identity all move to the IP. Objective 2 follows on that
identity. Objective 3 writes scan results onto the per-IP entry and
graphs interface samples that Objective 1 already keys by IP.

## Open items

These are undecided. Later work can settle them from this list.

- Exact traffic-light thresholds. Settled in O2-3: each target uses
  its own latency warn bound; with none set, latency never yellows
  the light. Other reachable warn conditions are yellow. Only down
  is red for a pinged target.
- Canonical IP text form, including IPv6 compression, IPv4-mapped
  addresses, and zone identifiers.
- Where mutable display-name metadata is stored in Pebble, and
  whether the store copy is required when config already holds the
  name.
- Schema-version marker key and value on the new store.
- Interface outage key encoding once the device key is an IP.
- Whether traps gain a source-IP index for target subpages. Settled
  in O2-4: the store keeps `0x0e` `source|ts|seq`. Retention deletes
  those rows. A writable open of an earlier `v0.3.0` development
  directory rebuilds the index.
- Whether `target_ip` stays after series identity is the IP.
- Whether removing a target from config deletes its series ids or
  leaves them for retention.
- How the optional user-defined name works when it is DNS-based:
  the store key is the resolved IP, and a later change of that
  resolved address needs a rule for the old IP's history and for
  the display name.
- Whether two target units may share an IP, and how IPv6 addresses
  are stored and displayed. Settled for config: two entries with the
  same canonical literal IP fail validation. Hostnames are not
  resolved at load. How IPv6 is displayed is still open.
- Whether every target unit is pinged, including a unit that exists
  mainly for SNMP or traps.
- Check hierarchy: targets that block ICMP, or that opt out of ping
  as the root gate, and which check becomes the gate in that case.
- Whether a skipped downstream check records a distinct skipped
  state or writes no sample.
- The order of downstream checks after the root gate succeeds.
- Whether an on-demand scan (Objective 3) uses the same ping gate
  before SNMP, SSH, and web checks.
- Device-to-device parent field name, and whether a target may list
  more than one upstream parent or redundant path.
- Cycle detection in parent references.
- How a gated or suppressed downstream device renders in the
  traffic-light UI. Settled in O2-3: the light stays the neutral
  gated look with the upstream reason, and it is not red. Whether a
  gated device opens an outage or alert is unchanged from O1-6: the
  skip writes neither.
- Whether a gated downstream device records a distinct skipped
  state or writes no sample.
- How inbound SNMP traps are associated with a target, including
  traps whose source matches no target and traps other than
  `linkDown` and `linkUp`. Syslog association with a target is
  unstated in these objectives.
- How other existing probe types map onto the unified target unit:
  DNS checks, HTTP/HTTPS checks, agentless SSH and SMART, local host
  stats, and Starlink dish collectors. Each of those is its own
  named monitor in `v0.2.0`.
- The pretty-printed JSON schema for an IP-keyed target. Settled in
  O2-1: existing field names, optional `name`, `dependsOn` omitted
  when unset, and DNS and HTTP checks nested under `checks` on the
  entry. See the settled schema under Objective 2.
- Migration of `v0.2.0` config files from split top-level blocks
  (`targets`, `checks`, `starlink`, and the rest) into one entry
  per target IP. Settled in O2-1 for `targets` and `checks`: a check
  folds onto the entry with the same literal address, a check with
  no match becomes its own unit and is not pinged, and a conflict
  that would drop a setting fails with both names. Starlink stays
  top-level. Stored metric and event data from `v0.2.0` is not
  migrated.
- Where host stats, Starlink dishes, syslog, and the global trap
  listener live after per-IP target entries hold ping, SNMP, traps,
  SSH, web checks, device-specific checks, and display overrides.
  Settled in O2-1: those stay top-level. Per-target trap association
  still has no config field.
- Whether the current status bar stays above the homepage traffic
  lights. Settled: the status bar sits in the top header, above the
  lights.
- Homepage graph-group field names, including group id, title,
  order, and series selectors. Settled in O2-1: `homeGraphs`,
  `selectedGroup`, `groups`, `id`, `title`, `order`, `graphs`,
  `series`, `target`, `metric`, and optional `interface`.
- Whether homepage graph-group selection is per-visit UI state or
  a saved default in config. Settled in O2-6: `selectedGroup` is
  the saved default. A visit chooses another group with `?group=`
  and does not rewrite config.
- Whether a homepage graph overlays several targets or draws one
  panel per target. Settled in O2-6: each configured graph is one
  panel with its series overlaid. One panel per target is a config
  choice.
- Homepage graph time-window selector, and the default range.
  Settled in O2-6: 6h, 1d, 7d, 30d, and 1y, default 1d.
- How homepage and subpage sections are chosen from each target's
  configured capabilities. Settled for the target page in O2-4:
  config keys choose ping, SNMP, traps, SSH, SMART, and each named
  check. Homepage graphs are O2-6: configured `homeGraphs` groups
  replace the per-target uplink and interface graphs; with no groups,
  those per-target graphs stay.
- Target subpage URLs once identity is the IP, and which collected
  series, traps, outages, and alerts appear on that page. Settled
  in O2-4: `/device/<canonical-ip>` is canonical, `/device/<name>`
  still opens, and the page shows the configured sections plus
  downtime, outages, alerts, and interface state. Interface pages
  are O2-5: `/device/<canonical-ip>/interface/<name>`.
- On-demand query: how the operator starts it, timeout and rate
  limit, and whether scheduled SNMP polling of configured
  interfaces continues beside the scan. Settled in O3-1: the
  operator starts a scan from the target page. The scan reuses the
  `v0.2.0` 15s timeout and 10s per-IP rate limit. Whether scheduled
  SNMP polling continues beside the scan is still open.
- Scan scope and port list: which TCP and UDP ports the on-demand
  query tries, including alternate web ports beyond the `v0.2.0`
  probe list in requirement 9.2, and whether every discovered
  interface is walked or only a chosen set. Settled in O3-2: the
  scan tries the TCP list in that slice, walks every discovered
  interface up to 64, and probes the alternate web ports named
  there.
- Device-fingerprinting heuristics and signatures: which SNMP,
  SSH, HTTP, and other facts identify vendor, model, and device
  type, and what happens when identification is incomplete.
  Settled in O3-3: SNMP `sysObjectID` / `sysDescr` are the primary
  signatures, HTTP, SSH, and Starlink fill gaps, unmatched fields
  stay empty, and identity stays on the in-memory scan report.
- Device-specific checks offered after identification, and which
  general checks always run.
- How discovered capabilities are saved into that IP's single
  target config entry: automatic write, operator confirmation, or a
  suggestion list like the current `/probe` apply path
  (requirement 9.3). Settled in O3-4: the operator confirms
  checkboxes on `/device/<ip>/scan`. Apply writes the checked ping,
  SNMP, SSH, HTTP, and DNS capabilities onto that IP's single
  entry. A scan does not save on its own.
- How the `v0.2.0` `/probe` tool relates to this per-target scan.
  Settled in O3-1: `/probe` stays the ad-hoc probe of an arbitrary
  address. The target scan is the per-IP entry and keeps the latest
  report on that IP.
- Graphing of on-demand per-interface bandwidth and errors: time
  range, native versus Grafana renderer (8.12), and whether those
  series also feed a homepage graph group. Settled in O3-7: the
  interface page keeps the O2-5 native renderer and 6h / 1d / 7d / 30d /
  1y ranges. Homepage bandwidth graphs stay limited to configured
  interfaces.
- Where identified vendor, model, device type, and the capability
  list live: config, a Pebble blob keyed by the target IP, or both.
  Settled for O3-3: vendor, model, and device type stay on the
  in-memory `probe.Report`. Config and Pebble are unchanged. Settled
  in O3-4: checked capabilities are written onto that IP's config
  entry. Identity stays on the in-memory report.
- Which of the three objectives ships in the first post-`v0.2.0`
  release, and which ships in the second. The
  [proposed release split](#proposed-release-split) is waiting on
  Sean's confirmation.
