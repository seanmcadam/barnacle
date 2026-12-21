# Post-v0.2.0 objectives

Sean's three objectives for the next two Barnacle releases after
`v0.2.0`. They sit beside the numbered [requirements](requirements.md)
until a later note accepts them. Items under [Open items](#open-items)
are undecided.

The current product keys monitors by name. Ping targets live in
`targets`. DNS and HTTP checks live in `checks`. The local host and
each Starlink dish have their own entries. Config uniqueness, series
labels, outages, and `/device/<name>` pages all use that name. A
target's `address` may already be an IP or a hostname. Series still
carry `target="<name>"`. The home page is the status bar, the uplink
graph, the interface bandwidth graph, and the device bingo board
(requirement 8.10). Each tile is already green, yellow, or red from
up/down state and the warn and critical levels (8.11).

Which of the three objectives lands in which of the two releases is
an [open item](#open-items).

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

That object is the `v0.2.0` shape from
[`deploy/examples/lan.json`](../deploy/examples/lan.json). The
simplified per-IP config is under
[Objective 2](#objective-2--reorganize-how-target-data-is-displayed-on-the-homepage-and-subpages).
Exact field names stay open.

## Objective 2 — Reorganize how target data is displayed on the homepage and subpages

The homepage and the target subpages follow the unified IP-keyed
target model from objective 1. That reorganization covers both the
webpage display and the configuration files that lead to it.

Webpage display:

- The main page shows a per-target traffic-light status overview.
- Each target subpage drills into that target's collected data.
- Those pages are driven directly by each target's configured
  capabilities. A target with ping and SNMP shows those sections. A
  target that also has SSH, web checks, or device-specific checks
  shows those as well.

Configuration:

Once an IP is identified as a target, every sub-configuration for
the data collected on that IP lives under that single target entry.
That includes `fping` ping, latency, and loss; SNMP polling and
interfaces; SNMP traps associated with the target; SSH; HTTP/HTTPS
and alternate-port web checks; device-specific checks; and display
or traffic-light overrides. Those settings stay on the target entry.
In `v0.2.0` the same kinds of settings live in separate top-level
blocks such as `targets` and `checks`.

`v0.2.0` already links each bingo tile to `/device/<name>`, and that
detail page shows downtime, outages, interface state, and metric
sections. Ping targets, DNS and HTTP checks, Starlink dishes, and
the local host currently occupy separate config lists, and each
named monitor is its own tile. How the current status bar, uplink
graph, bandwidth graph, bingo board, Status versus Graph display,
and `/device/<name>` URLs map onto the new layout is an
[open item](#open-items). Where host stats, Starlink, and global
receivers such as syslog and the trap listener sit after the
per-IP merge is also open.

Illustrative per-IP target config. Field names, nesting, and which
keys are required are TBD:

```json
{
  "address": "192.0.2.1",
  "name": "gateway.example",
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

`address` is the target identity after canonicalization. `name` is
the optional display name. The nested objects stand for the
capabilities collected on that IP. A saved file would use the
pretty-printed JSON rules in requirement 4.5.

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
and `ifOutErrors` as rates (requirements 6.2, 6.3, 7.1). Objective 3
puts that scan on the target unit, records the discovered
capabilities on that IP's config entry, and graphs per-interface
bandwidth and errors on a target subpage. Scan scope, the port list,
fingerprinting, and how discovered capabilities are saved into the
target config are [open items](#open-items).

## Storage substructure rework

Objective 1 stores a target by IP. In `v0.2.0` the Pebble store
identifies that same target by config name. Changing the identity
rewrites series labels, outage keys, blob keys, and the `Target`
field on stored alerts. Sample chunks, rollups, and time-ordered
event keys can stay on their current layout once the identity they
point at is the IP.

The layout below is a working outline. Choices that are still open
are marked as such and repeated under [Open items](#open-items).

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
- SNMP poll and on-demand query: the existing rate names
  (`if_in_octets_per_second`, `if_out_octets_per_second`,
  `if_in_errors_per_second`, `if_out_errors_per_second`) with
  `{target="192.0.2.1", interface="eth0"}`. On-demand interface
  samples use those same series unless a later decision gives them
  their own metric names. Samples from SSH, HTTP/HTTPS, and
  device-specific checks discovered by the scan use the same
  IP-keyed `target` label once those collectors write series.
- Device outage key: `0x09` plus the canonical IP plus start.
  Interface outages need a key that cannot collide with an IPv6
  address. Two length-prefixed fields, IP then interface, are the
  working shape. The `v0.2.0` `<name>/<iface>` string stays a
  migration input.
- Traps keep the time-ordered `0x0b` primary key and the source IP
  in the value. Association with a target is source IP equal to the
  canonical target key. A source index, `source|ts|seq`, would make
  a target subpage read traps the way logs already read by host.
  Whether to add that index is open.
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
label value becomes the canonical IP, so a query written against
`v0.2.0` names such as `{target="gateway"}` needs a compatibility
rule. That rule is open. `/api/v1/labels` would then report IP
values for `target`.

Retention keeps the current horizons and the current `DeleteRange`
shape. Sample and rollup deletion still walks series ids, so an
IP-labeled series expires the same way a name-labeled series does.
Log, alert, and trap `DeleteRange` calls stay time-ordered and do
not depend on the target key. Outage and blob scans still walk their
prefixes; only the target string inside those keys changes. Display
name metadata stays until the target is removed.
Removing a target from config, and whether its series ids are
deleted then or left for retention, is open.

### Migration and cutover options

`v0.2.0` history is name-keyed. Two current targets may share an
address, a target `address` may be a hostname, and `target_ip`
records the last address a ping used. Ephemeral storage starts empty
on each boot, so a cutover there is a fresh store.

Practical paths:

1. **Rewrite on startup.** Build a name-to-IP map from config, using
   a literal address when it is already an IP and the latest
   `target_ip` sample when the address is a hostname. Rewrite series
   index and reverse rows so `target` holds the canonical IP, keeping
   the existing series id when one name maps to one IP. Rewrite
   outage keys, blob keys, and alert `Target` values the same way.
   Sample chunks and rollups stay on their series ids. A hostname
   with no stored IP, and two names that share one IP, need a
   documented merge or skip rule.
2. **Dual-read.** New samples write IP-labeled series. Pages and the
   Prometheus API read the IP series and fall back to the old
   name-labeled series for the same config target. History stays
   split across two series ids until a later rewrite or until
   retention drops the old samples.
3. **Clean cutover.** Open a new store for IP-keyed writes. Keep the
   `v0.2.0` directory read-only for a stated window, or leave it
   unused and start empty. `OpenReadOnly` already exists for a
   read-only Pebble open.

Which path ships, how long dual-read or a legacy directory lasts,
and how Grafana queries are translated during that window are open.

## Open items

These are undecided. Later work can settle them from this list.

- Exact traffic-light thresholds, including the latency value that
  moves a reachable target to yellow, and which other samples can
  move a target to yellow or red.
- Migration from the current name-keyed config, series labels,
  outages, alerts, Prometheus `target` label, and `/device/<name>`
  pages to IP-keyed targets. `v0.2.0` stores `LabelTarget` as the
  config name. Duplicate names are rejected. Two targets may share
  an address. The Pebble rewrite, dual-read, and clean-cutover paths
  are in [Storage substructure rework](#storage-substructure-rework).
- Canonical IP text form, including IPv6 compression, IPv4-mapped
  addresses, and zone identifiers.
- Where mutable display-name metadata is stored in Pebble, and
  whether the store copy is required when config already holds the
  name.
- Interface outage key encoding once the device key is an IP.
- Whether traps gain a source-IP index for target subpages.
- Whether `target_ip` stays after series identity is the IP.
- Prometheus and Grafana compatibility while `target` label values
  change from config names to canonical IPs.
- Startup rewrite rules when a hostname has no stored IP, and when
  two `v0.2.0` names share one address.
- Whether removing a target from config deletes its series ids or
  leaves them for retention.
- Which migration path ships, and how long dual-read or a legacy
  read-only store lasts.
- How the optional user-defined name works when it is DNS-based:
  the store key is the resolved IP, and a later change of that
  resolved address needs a rule for the old IP's history and for
  the display name.
- Whether two target units may share an IP, and how IPv6 addresses
  are stored and displayed.
- Whether every target unit is pinged, including a unit that exists
  mainly for SNMP or traps.
- How inbound SNMP traps are associated with a target, including
  traps whose source matches no target and traps other than
  `linkDown` and `linkUp`. Syslog association with a target is
  unstated in these objectives.
- How other existing probe types map onto the unified target unit:
  DNS checks, HTTP/HTTPS checks, agentless SSH and SMART, local host
  stats, and Starlink dish collectors. Each of those is its own
  named monitor in `v0.2.0`.
- The pretty-printed JSON schema for an IP-keyed target. The
  Objective 2 example is illustrative. Exact field names, nesting,
  required keys, and whether `name` stays required are TBD.
- Migration of `v0.2.0` config from split top-level blocks
  (`targets`, `checks`, `starlink`, and the rest) into one entry
  per target IP.
- Where host stats, Starlink dishes, syslog, and the global trap
  listener live after per-IP target entries hold ping, SNMP, traps,
  SSH, web checks, device-specific checks, and display overrides.
- How the current home layout (requirement 8.10) maps onto the
  traffic-light overview: status bar, uplink graph, bandwidth graph,
  bingo board, and Status versus Graph.
- How homepage and subpage sections are chosen from each target's
  configured capabilities.
- Target subpage URLs once identity is the IP, and which collected
  series, traps, outages, and alerts appear on that page.
- On-demand query: how the operator starts it, timeout and rate
  limit, and whether scheduled SNMP polling of configured
  interfaces continues beside the scan.
- Scan scope and port list: which TCP and UDP ports the on-demand
  query tries, including alternate web ports beyond the `v0.2.0`
  probe list in requirement 9.2, and whether every discovered
  interface is walked or only a chosen set.
- Device-fingerprinting heuristics and signatures: which SNMP,
  SSH, HTTP, and other facts identify vendor, model, and device
  type, and what happens when identification is incomplete.
- Device-specific checks offered after identification, and which
  general checks always run.
- How discovered capabilities are saved into that IP's single
  target config entry: automatic write, operator confirmation, or a
  suggestion list like the current `/probe` apply path
  (requirement 9.3).
- How the `v0.2.0` `/probe` tool relates to this per-target scan.
- Graphing of on-demand per-interface bandwidth and errors: time
  range, native versus Grafana renderer (8.12), and whether those
  series also feed the home bandwidth graph.
- Where identified vendor, model, device type, and the capability
  list live: config, a Pebble blob keyed by the target IP, or both.
- Which of the three objectives ships in the first post-`v0.2.0`
  release, and which ships in the second.
