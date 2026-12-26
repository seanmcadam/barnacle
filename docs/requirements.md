# Requirements

Numbered requirements for Barnacle. The numbers stay put so later notes
can cite them (for example 6.2 or 10.6). Items under
[Open decisions](#open-decisions) are not requirements yet.

The language is Go ([ADR 0001](adr/0001-choose-implementation-language.md)).
The package layout is [ADR 0002](adr/0002-architecture.md). The build order
is the [development plan](development-plan.md). Sean's objectives for the
next two releases after `v0.2.0` are
[post-v0.2.0 objectives](objectives.md). Those objectives stay outside
this numbered list until a later note accepts them.

## 1. Platform and delivery

**1.1** Docker images run on `linux/amd64` and `linux/arm64`.

**1.2** Images publish to `ghcr.io/seanmcadam/barnacle` from GitHub Actions
with buildx. `main` pushes `:latest`. Tags matching `v*` push semver tags.
Pull requests build and do not push.

**1.3** The Raspberry Pi target is Raspberry Pi OS Lite 64-bit, with
unattended-upgrades, Docker, and the Compose plugin. A cron job runs
`docker compose pull && docker compose up -d`.

The v0.1.0 soak runs on the owner's amd64 workstation. Confirming this
requirement on a Raspberry Pi is a post-0.1.0 follow-up. The requirement
text above is unchanged.

**1.4** The license is GPL-2.0-only. The repository is public.

**1.5** Where Barnacle has a choice of file format, configuration is JSON.
Compose files and GitHub Actions workflows stay YAML. Every JSON config
Barnacle writes is pretty-printed (4.5), including downloads and exports.

**1.6** The repository contains the Dockerfile and the tooling that build
and publish the image.

## 2. Architecture

**2.1** Three layers. Storage is the base. Collection sits on top and
writes to storage. The web display reads from storage. Config and auth
are separate modules.

**2.2** Collectors only write to storage. The display only reads from
storage.

**2.3** All components are Go. Collectors are written in this
repository.

**2.4** Components stay small and unit-testable on their own. Network,
OS, and clock access sit behind interfaces.

**2.5** Authentication is modular. The first backend is local users with
bcrypt password hashes and session cookies. A deployment can run with no
authentication. Later backends (OIDC, LDAP) plug in behind the same
interface.

## 3. Storage

**3.1** Storage is either ephemeral or long-term.

**3.2** Storage is ephemeral unless the config sets a storage location.

**3.3** If no store exists at boot, Barnacle creates one.

**3.4** Every backend implements one `Store` interface. A shared
conformance suite is the test a replacement backend has to pass.

**3.5** The first backend is Pebble (`github.com/cockroachdb/pebble`,
BSD-3-Clause). Ephemeral mode uses `vfs.NewMem()`. A configured path uses
the on-disk VFS. The schema is:

- a series index from canonical labels to a series id
- chunked Gorilla-compressed samples, keyed `series_id|chunk_start`
- 5-minute and 1-hour rollups of min, avg, and max, so a long-range query
  still has the true min and max of the samples in each bucket (6.1)
- retention by `DeleteRange`: raw metrics default to 90 days, logs,
  traps, and alerts default to 30 days, both configurable in the JSON
  config
- logs keyed `ts|seq`, with an index by host and severity
- a schema marker `v0.3.0-checks` written when the store is created; a
  directory whose marker is missing or different is refused
- a Prometheus HTTP API subset (`query`, `query_range`, `labels`,
  `label/<name>/values`, `series`, and `status/buildinfo`) so Grafana's
  built-in Prometheus data source can read Barnacle

With ephemeral storage, samples, logs, and outage history are gone after
a restart (10.6). Config and SSH private keys are not stored here (4.6,
5.5.3).

## 4. Configuration

**4.1** The operator configures Barnacle through a web page.

**4.2** The config can be saved (download) and restored (upload).

**4.3** The config is reused across reboots. If none exists at boot,
Barnacle writes a blank default.

**4.4** Config lives at a fixed `/config` location, separate from metric
storage. That path is an assumption and can change (see
[Open decisions](#open-decisions)). SSH key files live under the same
config root (5.5.3).

**4.5** JSON config is pretty-printed so it diffs cleanly and can be
edited by hand. The field reference is [config.md](config.md):

- two-space indentation, from `json.MarshalIndent`
- field order taken from the Go struct definitions (config types are
  structs, so the order does not depend on map iteration)
- a single trailing newline
- downloads and exports use that same format

**4.6** `/config` is a mounted persistent volume. Barnacle shows a home
page warning when `/config` is not persistent. Detection reads mount
information through an interface, not by guessing from free space.

## 5. What it monitors

**5.1** Host stats: CPU, memory, disk, and temperature.

**5.2** Network and uplink, including Starlink.

**5.3** Services: reachability, DNS checks, and HTTP/HTTPS checks for
configured URLs.

An HTTP check has a method, one or more expected status codes, a timeout,
optional redirect following, and an optional content match (substring or
regular expression). HTTPS checks record certificate expiry and validity,
and can skip verification for a self-signed device. Alerts fire on check
failure, on response time above a threshold, and when a certificate
expires within N days. If the check is marked as the device's liveness
check, a failure also counts toward up/down state (10). Metrics are 6.4.
Collection is 7.5.

**5.4** Logs. Inbound syslog and SNMP traps are 12. Other local sources
are an open decision.

**5.5** PCs over SSH, with no agent on the PC. Each poll collects health,
disk space, load, and network usage over one persistent connection, as
one batched command, with key authentication and a dedicated read-only
user.

- Linux: `/proc` and `df -P`
- macOS: `sysctl`, `vm_stat`, `df`, and `netstat -ib`
- Windows OpenSSH: PowerShell `Get-CimInstance`

**5.5.1** SMART disk health for those PCs, over the same SSH access.
smartmontools must be installed. The period is configurable and defaults
to hourly. Discovery is `smartctl --scan-open -j`. Each drive is then
`smartctl -j -a -n standby <dev>` (smartctl 7 or newer, JSON output).
`-n standby` leaves a sleeping disk spun down.

`smartctl` needs root. The read-only user gets a sudoers entry limited
to that binary, for example:

```
<user> ALL=(root) NOPASSWD: /usr/sbin/smartctl
```

On Linux and macOS that sudoers line is how the privilege is granted.
On Windows the same user must be able to run smartctl non-interactively.
Preflight (5.5.2) checks the binary and the non-interactive run on every
OS. Metrics and alerts are 6.5. The JSON parser is a pure function with
ATA and NVMe golden files.

Reading the Pi's own disks with `smartctl` inside the Barnacle container
is optional and later (see [Open decisions](#open-decisions)).

**5.5.2** SSH permissions preflight. Before an SSH monitor is saved,
Barnacle runs a preflight against the target with the chosen credentials
and collector profile (Linux, macOS, or Windows, with or without SMART).

Checks:

- key login works with no prompts
- the host key fingerprint is shown on first use and stored only after
  the operator confirms it; a later mismatch blocks the connection and
  does not overwrite the pin
- OS detection matches the selected profile
- each command the profile will run executes, and its output parses with
  the same parser the collector uses (`/proc`, `df -P`, `netstat`,
  `Get-CimInstance`, and the SMART parser when SMART is enabled)
- required binaries are present (`smartctl` version 7 or newer when SMART
  is enabled, because the collector needs JSON)
- when SMART is enabled, `sudo -n smartctl --version` succeeds with no
  password prompt
- the account is not root (warn)
- the account has no shell beyond the monitoring commands (info only)

Each check is pass, warn, or fail, with a fix hint. Hints include the
sudoers line, a missing package name, and an `authorized_keys` `command=`
restriction. Any fail blocks the save. A warn can be acknowledged and
then saved. Info does not block. The operator can re-run preflight from
the device's config page. Preflight also runs on its own when a collector
starts getting permission errors.

The probe tool uses this same preflight when it suggests SSH monitoring
(9.4).

`/preflight` also offers Install key, which posts to
`/preflight/install`. The operator types a login user and a password.
Those values are used for one SSH session and are not stored. Over
plain HTTP the request is accepted only from a loopback address.
HTTPS is allowed from any address that can reach the UI. The password
can install the monitoring key for a different account with `sudo -S`,
and the smartctl sudoers drop-in when SMART is selected. If the key
is written and only that sudoers drop-in fails, the key stays
installed and preflight still runs, with a warning that includes the
sudoers line to add by hand. Windows targets are not supported.

**5.5.3** SSH keys for PC logins. Barnacle generates ed25519 keypairs
from the web UI. The UI shows the public key and a ready-to-paste
`authorized_keys` line. That line is restricted with `command=` to the
monitoring commands for the profile, and can optionally add `from=`.
The private key is never shown in the UI.

Key storage is a config setting, per key or global. The default is
`keystore`:

1. **keystore** (default). Private keys are files at
   `/config/keys/<key-id>` with mode `0600`, and the config stores the
   key id. A normal config download leaves the keys out. An "include
   keys" export bundles them encrypted with a passphrase typed at export
   time. Restore asks for that passphrase.
2. **inline**. The private key is plaintext inside the config JSON.
   Turning this on requires an explicit acknowledgement stored with the
   config. Every download of a config that holds an inline key warns that
   the file contains a working login key.

Private keys are never written to ephemeral metric storage. `/config`
must be a mounted persistent volume (4.6).

**5.6** Docker container metrics are out of scope for now.

## 6. Metrics

**6.1** Uplink latency and packet loss. Each interval records min, avg,
and max from an `fping -C` burst, plus loss. Long-range queries report
the true min and max over the range, from the rollup min and max (3.5).

**6.2** SNMP interface bandwidth in and out, from the 64-bit counters
`ifHCInOctets` and `ifHCOutOctets`.

**6.3** SNMP interface errors in and out.

**6.3.1** Each attempted SNMP poll records `snmp_ok` per configured
interface, labeled `{target="<canonical-ip>", interface="<name>"}`.
The value is 1 when that interface was read and 0 when it was not.
A dial, timeout, authentication, or address-resolve failure writes 0
for every configured interface when a canonical identity is known.
The last good IP is kept, as the other collectors do. An interface
name that does not resolve, or a failed read for one interface,
writes 0 for that interface only. The first successful counter read
writes 1 even though it emits no rate. Context cancellation writes
nothing. A poll timeout is a failure, not a cancellation. SNMP
failure does not change ping liveness, target outages, or dependency
gating.

**6.4** HTTP/HTTPS check metrics: total response time; the DNS, connect,
TLS, and time-to-first-byte breakdown from `net/http/httptrace`; status
code; pass or fail. HTTPS also records days of certificate life remaining
and whether the certificate is currently valid.

**6.5** SMART metrics, from the smartctl JSON in 5.5.1:

- overall health, pass or fail
- temperature
- power-on hours
- ATA attributes 5 Reallocated_Sector_Ct, 187 Reported_Uncorrect,
  188 Command_Timeout, 197 Current_Pending_Sector,
  198 Offline_Uncorrectable, and 199 UDMA_CRC_Error_Count
- NVMe `critical_warning`, `media_errors`, `num_err_log_entries`,
  `percentage_used`, and `available_spare` against its threshold
- the most recent self-test result, and the error log count

Alerts: health check failed; any of those error counters increased since
the previous reading; NVMe `critical_warning` nonzero; `available_spare`
below its threshold; temperature above a threshold; a failed self-test.

## 7. Collection methods

**7.1** SNMP polling.

**7.2** `fping`.

**7.3** DNS lookups.

**7.4** SSH command collection (5.5, 5.5.1).

**7.5** HTTP and HTTPS requests to configured URLs (5.3, 6.4). The
transport sits behind an interface satisfied by `http.RoundTripper`, so
unit tests use a fake transport.

## 8. Display

**8.1** The display is a web interface.

**8.2** A top-level home page summarizes every monitored item. The
sections and their order are 8.10. Each target light and each remaining
tile links to its detail page.

**8.3** The home page alerts when any metric is out of bounds: packet
loss, high latency, high bandwidth, unreachable links, and the other
alert conditions in these requirements. Thresholds are per target, in
the config. Each metric has a warn level and a critical level (8.11).

**8.4** Grafana dashboards, including MRTG-style traffic graphs for 6 hours,
1 day, 7 days, 30 days, and 1 year. Inbound traffic is a filled area, outbound
is a line, and the legend shows max, avg, and current. The graphs are
drawn in Grafana. MRTG is dropped.

**8.5** The page shows the current date and time. The date form is
`yyyy mm dd (Day)`, for example `2026 12 10 (Thu) 17:16:05`. The day is
a three-letter English abbreviation, and the fields are separated by
spaces. A 24-hour clock is optional; with it off, the time is 12-hour
with an AM/PM marker (`2026 12 10 (Thu) 5:16:05 PM`). The timezone comes
from config and defaults to the host timezone. The same clock, followed
by the build version, is the first item on the home status bar (8.10).
That item is plain text. Remaining date-format details
are an open decision; this shape is the working assumption.

**8.6** Every target has a traffic light on the home page (8.10). Host
stats and Starlink dishes keep a tile. Separately,
an item can feed the home graphs. When `homeGraphs` has no groups,
Graph means that item's chosen metrics are drawn on that target's
own uplink latency graph or interface bandwidth graph. Status means
the item is a tile only. New
devices default to Status (8.9). When `homeGraphs` has groups, those
groups choose the homepage series.

**8.7** The operator chooses which items and metrics feed the home
graphs in the web UI. `/graph/uplink` and `/graph/bandwidth` list
those choices as series checkboxes. The choice is stored in the JSON
config. Homepage graph groups live in `homeGraphs` in that same file.

**8.8** Every home item links to a detail page with the metrics that
item's config enables, plus history, outages, and alerts. The target
page is 8.13. Each home graph title is a link too (8.10). The date
and version on the status bar are plain text. The other status items
link to `/status`. Host stats and Starlink dishes keep their own
detail pages.

**8.9** Alerts show on the home page in either display mode, including
the status-bar count (8.10, 8.11). A target light uses the rules in
8.10. Host and Starlink tiles still use warn and critical colors. A
new device defaults to Status.

### Home page layout

**8.10** The home page is one page, top to bottom:

1. Header. The system status bar, the menu (Logs and traps, Config,
   Probe) on the line below that status bar, and the tug banner on the
   far right. The banner links to
   `https://github.com/seanmcadam/barnacle`. Every HTML page uses this
   same header. The shell favicon is `/favicon.ico` and
   `/static/favicon.png`. The status bar is one
   line. It shows the date and time (8.5, 12-hour or 24-hour) and the
   build version as plain text, then the overall Barnacle status:
   alert count, storage mode (ephemeral or persistent), and collector
   health. Those later items link to `/status`. The line is an ordered
   list of status items, and it keeps room for later items on that
   same line.
2. Target traffic lights. One light per target entry, in config order.
   Dragging a light posts the new order to `POST /targets/order` and
   rewrites `targets` in the pretty-printed config. Each light has a
   Disable checkbox that writes `"disabled": true`.
   The label is the display name, or the address when the entry has no
   name. An unnamed check-only entry with one named check uses that
   check name. Nested DNS and HTTP checks are not separate lights. The light
   links to `/device/<canonical-ip>` when the entry has an IP, and
   `/device/<name>` still opens the same page. Each light shows a
   shape, a state word, and the reason in text, so the state does not
   depend on color or hover.
3. Host stats and Starlink dishes, when configured, as tiles under the
   heading Barnacle Host and Starlink(s).
4. Homepage graphs. With no `homeGraphs` groups, each target with
   uplink or interface series gets its own uplink latency graph and
   interface bandwidth graph. A target whose `homeUplink` or
   `homeBandwidth` is false omits that graph. Each of those cards has
   a Disable checkbox that writes the matching flag. Dragging a graph
   box posts the new order to `POST /home-graphs/order` and writes
   `homeGraphOrder` in the pretty-printed config. One page-level
   range picker sets 6h, 1d, 7d, 30d, or 1y for every graph box.
   Each card puts the title, the target IP address on the line below
   that title, its own 6h/1d/7d/30d/1y range picker, the renderer
   buttons, and the Disable checkbox in a narrow left column, with
   the chart and its legend directly to the right. The selected range
   is highlighted in that picker. A card picker changes only that
   graph and is stored as `r.<graph-id>` in the query. The page
   picker sets every graph, and a card can still be changed
   afterwards. Series names stay in the chart legend. Each uPlot
   legend marker is a checkbox filled with that series' stroke color.
   Clicking a marker hides or shows that series. The uplink graph
   is a time-series of latency for that target, with a configurable
   time range. A min/avg/max band and a loss overlay fit this graph.
   Which metrics appear is 8.6 and 8.7. The interface graph is a
   time-series of bandwidth for that target's selected interfaces, in
   and out, with a configurable time range. Which interfaces appear
   is 8.6 and 8.7.
5. When `homeGraphs` has groups, item 4 is the selected group
   instead. Groups follow `order`, then file order. Each configured
   graph is one panel. Its series overlay. The legend names the
   target display name, or the address when the entry has no name,
   plus the interface when the series has one, the check name when
   the series is a DNS or HTTP metric, and the metric. The
   saved default is `selectedGroup`. When that field is unset, the
   first ordered group is used. A visit chooses another group with
   `?group=<id>`. That pick is not written to config. An unknown
   group falls back to the default and says so. The time range is
   6h, 1d, 7d, 30d, or 1y, default 1d. One page-level picker sets
   every graph in the group. Each graph also has its own picker,
   which changes only that graph. Changing the page range keeps the
   group, and changing the group keeps the page range. A graph with no
   samples in the range says so. A series with no data does not hide
   the others. Series with different units are drawn as separate
   charts in the same panel. The legend stroke matches the drawn
   line, and each legend marker is filled with that stroke. If every
   query for a chart fails, the chart says it could
   not load. If some queries fail, the others still draw and the
   failed series are named. These graphs use the native renderer
   and read `/api/v1/query_range`.

Light rules for a pinged target:

- Red: the target is down, using its downAfter/upAfter state, not a
  single missed poll. A down target stays red even if a check is also
  failing.
- Yellow: the target is reachable and its latency is at or above that
  target's own latency warn threshold. With no latency threshold,
  latency never turns the light yellow. Latency at or above critical
  is still yellow on the light.
- Yellow: the target is reachable and a web, DNS, or SNMP check is
  failing. A current failed SNMP result names the interface or says
  SNMP is not answering. SNMP that is configured and has never
  succeeded does not leave the target green once a poll has failed.
  Before any SNMP poll has completed, a reachable pinged target stays
  green, matching a DNS or HTTP check with no sample yet. Skipped
  SNMP, from a failed ping or a down upstream, does not change the
  light.
- Yellow: any other existing warn condition on a reachable target,
  including a missed ping that has not reached downAfter, packet loss,
  flapping, SSH, SMART, or interface errors.
- Green: reachable, inside the latency bound when one is set, and
  nothing failing.
- Gated: a target skipped because its upstream is down keeps the
  neutral gated look and the upstream reason. It is not red.
- No data or stale: neutral, never green.

A check-only entry (`"ping": false`) has no reachability. Its light is
green when every check passes, yellow when some fail, and red when
every check fails.

The detail page and alerts keep the warn and critical levels in 8.11.
Those levels are not collapsed into the three light colors.

How those graphs are drawn is 8.12. With no graph groups, the page
order is the same for both renderers. Configured homepage graph
groups use the native renderer only.

```text
+--------------------------------------------------------------------------------+
| 2026 12 10 (Thu) 17:16:05  v0.7.1 | alerts 2 | storage persistent | ... | ..   |
| Logs and traps   Config   Probe                                    [tug banner] |
+--------------------------------------------------------------------------------+
| Targets                                                                        |
| (green) router     (yellow) pi              (red) nas                          |
| up                 latency 80 ms, warn 50 ms down                              |
+--------------------------------------------------------------------------------+
| Barnacle Host and Starlink(s)                                                  |
+--------------------------------------------------------------------------------+
| All graphs: 6h  1d  7d  30d  1y                                                |
+--------------------------------------------------------------------------------+
| router uplink latency                                                          |
| 192.0.2.1                                                                      |
| 6h  1d  7d  30d  1y                                                            |
| min/avg/max band, loss overlay                                                 |
| ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~                         |
+--------------------------------------------------------------------------------+
| router interface bandwidth                                                     |
| 192.0.2.1                                                                      |
| 6h  1d  7d  30d  1y                                                            |
| in / out                                                                       |
| ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~                         |
+--------------------------------------------------------------------------------+
```

The `..` on the status bar is reserved space for a later status item,
including the fallback note in 8.12. The date and version stay plain
text. With no graph groups, each graph header also carries the session
renderer toggle (8.12) and a Disable checkbox. Each light, each graph
title, and each remaining tile is a link to a detail page. The diagram
above is the page with no graph groups. With groups configured, the
selected group replaces the per-target uplink and interface graphs.

### Target page

**8.13** A target page is `/device/<canonical-ip>`. `/device/<name>`
and a nested check name open the same page. The header shows the
display name, or the address when the entry has no name, then the
address, and the same light state and reason the homepage shows.
The page reads stored samples. It does not wait on DNS or run a
live probe.

Config chooses the sections. A pinged entry shows ping. `"ping":
false` omits ping and still shows that entry's checks. SNMP, SSH,
and SMART appear when those keys are present. SMART also needs SSH.
Each named DNS or HTTP check is its own section, with its own state
and latest values. Those values are the series labeled with that
check's identity. A configured section with no samples says so. A
section that is not configured is absent, even if older series for
that IP are still stored. Credentials such as an SNMP community or
an SSH secret are not rendered.

The trap listener is global. The trap section appears when that
listener is enabled and either the target has SNMP configured or
traps from its canonical IP are stored. The list is that IP's traps,
newest first, and bounded. Device-supplied trap and SNMP text is
escaped.

When ping fails, SNMP, SSH, and SMART say they were skipped and do
not show older values as current. When the target is skipped because
its upstream is down, ping and those later sections say so. HTTP and
DNS checks are not gated by ping or upstream state.

Downtime, outages, and alerts for that IP stay on the page. Those
lists are newest first and bounded. Interface state stays on the
page when SNMP is configured and SNMP is not skipped. The target
page, interface page, logs page, and `barnacle dump` use one rule:
a fresh `snmp_ok` of 0 is "not answering"; otherwise an open link
outage is down; a fresh `snmp_ok` of 1 is up; a stale or missing
result is no data. Old octet or error samples are not evidence of
up. Freshness is the same three-interval window the lights use.
`linkDown` and `linkUp` traps still open and close link outages.
An open outage recorded before SNMP stopped answering is not shown
as confirmed down while `snmp_ok` is a fresh 0. When SNMP is skipped,
Interfaces shows the same skipped message and does not present stored
interface state as current. Each configured interface
still links to its page. Stored traps and outage or alert history
still show. The page works at phone width: long trap or interface
text wraps, and the state does not depend on color alone.

**8.14** An interface page is
`/device/<canonical-ip>/interface/<name>`. `/device/<name>/interface/<name>`
opens the same page. Each slash-separated piece of the interface
name is path-escaped, so a name such as `GigabitEthernet1/0/1` stays
readable and a space cannot break the path. The heading uses the
interface `label` when one is set. The page graphs the
scheduled SNMP series for that IP and interface: inbound and
outbound bandwidth (`if_in_octets_per_second`,
`if_out_octets_per_second`, labeled octets/s) and inbound and
outbound errors (`if_in_errors_per_second`,
`if_out_errors_per_second`, labeled errors/s), as two charts. The
time range is 6h, 1d, 7d, 30d, or 1y, default 1d. One page-level
picker sets both charts. Each chart also has its own picker, which
changes only that chart. The native renderer
reads `/api/v1/query_range`. Grafana is not used on this page. The
header shows the same light and reason as the target page, and the
page links back to that target. When SNMP is not skipped, the page
also shows that interface's state with the same rule as the target
page: not answering, down, up, or no data. An unknown target returns
404. An interface that is neither configured nor recorded from a scan
returns 404. The
page does not depend on the target display setting or the homepage
graph metrics. No samples in the chosen range says so. When SNMP is
skipped, the page shows the same skip message, still draws stored
history, and leaves the gap visible. The page works at phone width.
If every chart query fails, the page says the chart could not load.
If some queries fail, the others still draw and the failed series
are named.

**8.11** Every metric threshold is two levels, warn and critical, set
per target in the config. Evaluation is a pure function of the sample
and those two levels: inside both bounds, warn crossed, or critical
crossed. Warn and critical stay those two levels on the detail page
and in alerts. The homepage light uses the rules in 8.10: a reachable
target over its latency warn bound is yellow, including when latency
is critical, and a down target is red. Recovery clears the level when
the sample is back inside the warn bound.

**8.12** Home graphs and graph detail pages have two renderers behind
one `Renderer` interface. Both draw the same series from the same
store. The series are the ones chosen in 8.6 and 8.7. Homepage graph
groups (8.10) use the native renderer only.

- `native` draws the charts in Barnacle's own page (for example
  uPlot) by reading Barnacle's Prometheus API subset (3.5). The
  legend lists each series. Each legend marker is a checkbox filled
  with that series' stroke color, so a hidden series stays readable.
  A chart whose queries all fail says it could not load. If some
  queries fail, the others still draw and the failed series are named
  in text. Successful empty results say there are no samples.
- `grafana` embeds Grafana `d-solo` panels. That needs a Grafana
  instance with `allow_embedding`, and anonymous or proxied auth.
  Grafana's deep-dive dashboards (8.4) stay in addition to these
  panels.

The JSON config has a `graphRenderer` field, `native` or `grafana`.
The default is `native`. The field is saved and restored with the rest
of the config (4.2, 4.5).

The home page and the graph detail pages have a toggle. It switches
the renderer for the current browser session and leaves the saved
default alone. A separate action saves the current choice as the new
default.

If `grafana` is selected and Grafana is unreachable, or embedding is
not configured, the graphs fall back to `native`. The status bar shows
a short note on the same line (8.10).

## 9. Probe tool

**9.1** The operator starts a probe from the web UI against a host or IP.
A target page can start the same scan at `/device/<ip>/scan`.
Probes are rate-limited, time out, and run only when requested.

**9.2** Steps, in order:

- `fping` reachability and reverse DNS
- common ports: TCP 22, 53, 80, 443, 3000, 5000, 8000, 8006, 8080, 8081,
  8443, 8888, 9000, 9090, 9100, 9200, and 9443; UDP 161 and 53
- SNMP v2c with the configured communities, then v3: `sysDescr`,
  `sysObjectID`, `sysName`, a walk of `ifTable` and `ifXTable`, and a
  HOST-RESOURCES-MIB check
- SSH banner and OS detection, using configured credentials
- HTTP and HTTPS: status, title, server header, TLS certificate expiry,
  and known endpoints such as `/metrics`
- a DNS resolver check
- Starlink dish gRPC at `192.168.100.1:9200`

**9.3** The probe produces suggested monitors and starting thresholds as
checkboxes. Checked items are added to the config.

**9.4** When the probe suggests SSH monitoring, it runs the 5.5.2
preflight and shows that result with the suggestion.

## 10. Up/down monitoring

**10.1** Each interval, `fping` pings every configured device.

**10.2** Each device has a state machine. N consecutive failures mark it
down. M consecutive successes mark it up. N and M are configurable.
That is the flap protection.

**10.3** Down is a home page alert immediately. The alert clears on
recovery. The recovery stays visible in recent history.

**10.4** Each outage is an event with start, end, and duration.

**10.5** A downtime report shows uptime percent per day, week, month, and
custom range, and lists outages per device. The detail page shows the
full outage history.

**10.6** The state step is a pure function: probe results plus current
state produce the new state and any events. Tests drive it with a fake
clock. The scheduler loads the current state, calls the function, and
writes the result. With ephemeral storage (3.2), outage history is lost
on reboot.

An HTTP liveness check (5.3) and a `linkDown` / `linkUp` trap (12.4) are
further inputs to the same function.

## 11. Notifications

**11.1** Notifications are a separate module behind a `Notifier`
interface, `Notify(ctx, Alert) error`, selected in the JSON config.
A recovery is an `Alert` with a recovered state, so it uses the same
method.

**11.2** The first backend, and the default, is a null notifier. It
accepts alerts and discards them. It can debug-log them. It is the
backend for tests and for deployments that have no external notifier yet.

**11.3** Alert evaluation (`internal/alert` and `internal/updown`) emits
alert and recovery events to the notifier. The scheduler writes the
alert to storage first, then notifies. A notifier error is logged and
does not remove the stored alert. Home page alerts work with the null
notifier and when a later backend fails.

**11.4** Later backends (email, push, webhook) implement `Notifier`
without changes to alert or up/down logic.

## 12. Inbound logs and traps

**12.1** A syslog receiver listens on port 514, UDP and TCP, and parses
RFC 3164 and RFC 5424. Each message is stored as a log event: host,
facility, severity, timestamp, and message.

**12.2** An SNMP trap receiver listens on UDP 162. It accepts v1 and
v2c, and v3 when the config holds credentials. A trap is stored as an
event with source, OID, and varbinds. Numeric OIDs are stored as received.
A small built-in map names the standard traps `coldStart`, `warmStart`,
`linkDown`, `linkUp`, and `authenticationFailure`. Loading full MIB files
is a later option.

**12.3** Log and trap alert rules live in the JSON config. A rule can
match host, severity, facility, OID, and a regular expression on the
message text. A match raises a home page alert and is passed to the
notifier (11).

**12.4** `linkDown` and `linkUp` traps can feed up/down state for the
matching interface (10.6).

**12.5** The receivers are collectors: they write to storage and do not
read it (2.2). Syslog framing and trap PDUs are parsed by pure functions
with golden inputs. The network listener sits behind an interface.

**12.6** Deployment. Ports below 1024 need `NET_BIND_SERVICE` on the
container, or root. Compose publishes `514/udp`, `514/tcp`, and
`162/udp`. On the Pi, check that the host `rsyslog` is not already bound
to 514.

## Open decisions

These are not requirements. The development plan names the milestones
they affect.

- SNMP discards (`ifInDiscards` and `ifOutDiscards`) alongside interface
  errors (6.3).
- Which real notification backend or backends to add later: email, push,
  webhook. Until then the null notifier is the default (11.2).
- Whether to also read local journald or files beyond inbound syslog, and
  the initial set of log and trap alert rules (12).
- Which SNMP devices to target first, and which Starlink metrics to
  collect. The probe still contacts the dish (9.2).
- Date-format details beyond the working assumption in 8.5 (spaces, a
  three-letter day, and the 12-hour form with an AM/PM marker).
- NTP offset. This is a suggested extra and is not accepted. HTTP
  response and content checks, and TLS certificate expiry, are in scope
  (5.3, 6.4, 7.5).
- The Pi's own disks via `smartctl` inside the container. That needs
  device access and is optional. SMART over SSH to other PCs is in scope
  (5.5.1).
- The config directory path. 4.4 assumes `/config`, separate from metric
  storage. Key files are under that directory (5.5.3).
