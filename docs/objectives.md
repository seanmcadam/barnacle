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
IP-keyed config schema for the unified unit is still open.

## Objective 2 — Reorganize how target data is displayed on the homepage and subpages

The homepage and the target subpages follow the unified target model
from objective 1.

- The main page shows a per-target traffic-light status overview.
- Each target subpage drills into that target's collected data.

`v0.2.0` already links each bingo tile to `/device/<name>`, and that
detail page shows downtime, outages, interface state, and metric
sections. The reorganization is around one unit per target: overview
on the main page, collected data on the subpage. How the current
status bar, uplink graph, bandwidth graph, bingo board, Status versus
Graph display, and `/device/<name>` URLs map onto that layout is an
[open item](#open-items).

## Objective 3 — Query targets on demand (with per-interface graphing)

The operator can query a target on demand. A router with several
interfaces is the example. The query records:

- per-interface bandwidth usage
- per-interface errors

That data is graphed on a subpage off the target page.

`v0.2.0` already polls configured SNMP interfaces on the scheduler
interval and stores `ifHCInOctets`, `ifHCOutOctets`, `ifInErrors`, and
`ifOutErrors` as rates (requirements 6.2, 6.3, 7.1). Selected
interfaces can feed the home bandwidth graph. Objective 3 adds an
on-demand query of a target and a graph of those per-interface
samples on a subpage of that target. Whether the on-demand path
stands beside the scheduled poll, which interfaces a query walks, and
how the subpage graphs are drawn are [open items](#open-items).

## Open items

These are undecided. Later work can settle them from this list.

- Exact traffic-light thresholds, including the latency value that
  moves a reachable target to yellow, and which other samples can
  move a target to yellow or red.
- Migration from the current name-keyed config, series labels,
  outages, alerts, Prometheus `target` label, and `/device/<name>`
  pages to IP-keyed targets. `v0.2.0` stores `LabelTarget` as the
  config name. Duplicate names are rejected. Two targets may share
  an address.
- How the optional user-defined name works when it is DNS-based:
  whether the stored key is the resolved IP, and what happens when
  that name later resolves to a different address.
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
- The pretty-printed JSON schema for an IP-keyed target, including
  field names and whether `name` stays required.
- How the current home layout (requirement 8.10) maps onto the
  traffic-light overview: status bar, uplink graph, bandwidth graph,
  bingo board, and Status versus Graph.
- Target subpage URLs once identity is the IP, and which collected
  series, traps, outages, and alerts appear on that page.
- On-demand query: how the operator starts it, timeout and rate
  limit, whether every interface on the device is walked or only a
  chosen set, and whether scheduled SNMP polling of configured
  interfaces continues.
- Graphing of on-demand per-interface bandwidth and errors: time
  range, native versus Grafana renderer (8.12), and whether those
  series also feed the home bandwidth graph.
- Which of the three objectives ships in the first post-`v0.2.0`
  release, and which ships in the second.
