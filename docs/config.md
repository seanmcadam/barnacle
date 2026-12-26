# Config file

This is the reference for Barnacle's JSON config file. Field names,
defaults, and validation rules come from the loader in `internal/config`
and from `barnacle check`. The reader is expected to write or edit the
file by hand.

Addresses in the examples are documentation ranges (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`). Credentials are
placeholders.

## File location and lifetime

The default path is `/config/config.json`. `BARNACLE_CONFIG` replaces
that path for the process, for `barnacle dump`, and for `barnacle check`
when no path argument is given. `barnacle dump` does not take a path
argument.

On process start, a missing file is written as the blank default and
then loaded. An existing file is loaded and left unchanged. `barnacle
check` and `barnacle dump` do not create a missing file.

`BARNACLE_LISTEN`, when non-empty, overrides the HTTP bind address.
The saved `listen` field is left as it is.

`BARNACLE_CONFIGS`, when set, is the directory of named configs.
Otherwise that directory is `configs` beside the parent of the config
file (`/configs` when the active file is `/config/config.json`).

SSH private keys in keystore mode live in `keys/` next to the config
file (`/config/keys/<id>`). Previous copies of the active file live in
`history/` next to the config file. Twenty revisions are kept.

The process reads the file at start. Editing the file by hand does not
change a running process until restart. A save from `/config` writes
the file and applies collectors, checks, host stats, ping settings,
the poll interval, retention, alert rules, and trap credentials on the
next poll or the next packet. These saved fields stay on the sockets
and stores opened at start until restart:

- `listen`
- `storagePath`
- `auth`
- `syslog` enabled flag and listen addresses
- `traps` enabled flag and listen address

`/config` save (and named-config save, upload, and history restore)
runs the same strict validation as `barnacle check`, writes
pretty-printed JSON, and keeps the previous bytes under `history/`
when they differ. A `v0.2.0` file is rewritten into the current
per-target shape only on that explicit save. Load does not rewrite
the file.

Save replaces the file by writing a temporary file in the same
directory and renaming it. Mount the config directory, not
`config.json` alone. The written file mode is `0600`, and the config,
history, and named-config directories are `0700`. The loader does
not inspect the existing mode.

## `barnacle check`

```text
barnacle check [--print] [path]
```

The command reads one file, runs load decoding, then strict
validation. It does not create the file, open the metric store, or
start collectors.

Without `--print`, success writes `config ok` and a newline to stdout.
With `--print`, success writes the canonical pretty JSON (defaults
filled, two-space indent, one trailing newline) and does not rewrite
the input file.

| Result | Exit code |
| --- | --- |
| Valid file | 0 |
| `-h` or `--help` | 0 |
| Missing file, unreadable file, decode error, or validation error | 1 |
| Unknown flag, or more than one path | 2 |

`--print` may appear before or after the path.

## General rules

The document is one JSON object. A second JSON value after that object
is rejected. The top-level value `null`, an array, or an empty file is
rejected.

Unknown fields are rejected at every object, including nested objects.
A `v0.2.0` top-level `checks` array is the one extra field the decoder
accepts; see [Older v0.2.0 layout](#older-v020-layout).

Comments and trailing commas are rejected. Duplicate keys in one
object are accepted; the last value wins.

`null` for a field is the same as omitting it: strings become empty,
numbers become 0, booleans become false, pointers and slices become
unset. Several numeric and string fields treat that empty or zero
value as "use the default" (listed per field below). Boolean fields
that are not pointers treat omitted and `false` the same.

Omitted slices become empty slices after load, except where a field
documents a different default (`host.disks`, HTTP `status`, graph
`uplinkMetrics`, graph interface `metrics`).

Pretty-printed output uses two-space indentation, struct field order,
and one trailing newline. Empty `omitempty` fields are left out.

### Durations

Most duration fields use Go duration syntax: a sequence of decimal
numbers with unit suffixes `ns`, `us` (or `µs`), `ms`, `s`, `m`, `h`.
Examples: `30s`, `200ms`, `1m30s`. A bare number is rejected. Day
units are not accepted on these fields.

`retention.metrics` and `retention.events` also accept a positive
integer followed by `d`, meaning that many 24-hour days. `90d` is
ninety days. `90D`, `1d12h`, and `0d` are rejected. A Go duration
such as `48h` is also accepted on retention fields.

### IP addresses

A literal IP used as a target key is canonicalized: IPv4 stays dotted
decimal, IPv6 uses compressed lowercase, and an IPv4-mapped IPv6
address unmaps to IPv4, so `::ffff:192.0.2.1` and `192.0.2.1` are the
same key. A zone stays on an IPv6 key (`fe80::1%eth0`).

Load does not rewrite `targets[].address`. Duplicate detection,
`dependsOn` matching, and series identity use the canonical form.
`dependsOn` is rewritten to the canonical IP on load and on save.

Hostnames are not looked up while the file is loaded. Two hostname
targets may share the same spelling; the duplicate-address check
applies only to literal IPs.

A host that is not a literal IP must be an RFC 1123 hostname: labels of
1–63 letters, digits, or hyphens, labels must not start or end with
`-`, and an all-numeric last label or dotted-numeric form that is not a
valid IP is rejected. Invalid IP-shaped strings such as `999.1.1.1`,
`1.2.3`, `1.2.3.4.5`, and `::gggg` are rejected even where a hostname
is allowed.

### Names

Target names, check names, Starlink dish names, rule names, and local
user names are 1 to 128 characters from `A–Z`, `a–z`, `0–9`, `-`,
`_`, and `.`.

Key ids use the same alphabet, 1 to 128 characters, and must not be
`.` or `..` or start with `.`.

Home graph group ids, Grafana dashboard UIDs, and SNMP and trap user
names use that same alphabet with the length limits listed on those
fields.

Interface names are 1 to 64 characters from `A–Z`, `a–z`, `0–9`,
`.`, `_`, `-`, `/`, `:`, `@`, and `+`. A name must not start or end
with `/`, must not contain `//`, and must not contain a `.` or `..`
path segment. Spaces, quotes, `=`, `,`, `{`, `}`, `\`, `?`, `#`, `%`,
and control characters are rejected so the name stays one token in
`barnacle dump` and a safe URL path. Examples that pass:
`GigabitEthernet1/0/1`, `ge-0/0/0.0`, `vlan:10`, `eth0.100`,
`Port-channel1`.

SNMP Discover and a target scan keep those identifier rules. When the
agent reports an `ifName` or `ifDescr` that fails them, such as
`WAN - VLAN11 - Primary Starlink` or `Cellular (T-Mobile)`, Barnacle
stores a deterministic single-token `name` (`WAN-VLAN11-Primary-Starlink`,
`Cellular-T-Mobile`) and keeps the original device string in the
optional `label`. The real `ifIndex` is stored so polling still uses
the index, including interfaces that are down. A later Discover
matches an existing row by `name`, then by `index`, and keeps metrics,
thresholds, and a saved `label`. The web UI shows `label` when it is
set.

## Top-level object

```json
{
  "storagePath": "",
  "timezone": "",
  "clock": "24",
  "keyStore": { "mode": "keystore", "inlineAck": false, "keys": [] },
  "notifier": "null",
  "auth": { "mode": "none", "users": [] },
  "listen": ":8080",
  "interval": "30s",
  "retention": { "metrics": "90d", "events": "30d" },
  "ping": { "count": 5, "period": "200ms", "timeout": "500ms" },
  "graphRenderer": "native",
  "grafana": { "url": "", "orgId": 1, "dashboardUid": "barnacle", "allowEmbedding": false },
  "host": { "enabled": false, "proc": "/proc", "sys": "/sys", "disks": ["/"], "skipNet": false },
  "targets": [],
  "starlink": [],
  "syslog": { "enabled": true, "udp": ":514", "tcp": ":514" },
  "traps": { "enabled": false, "listen": ":162" },
  "rules": [],
  "homeGraphs": { "groups": [] }
}
```

`homeGraphs` may be omitted. `homeGraphOrder` may be omitted.
`secureCookies` is omitted when false.
`probe` is omitted when `allowCidrs` is empty. Other top-level fields
are written on save.

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `storagePath` | string | default `""` | empty, or an absolute cleaned path under `/data`, `/var/lib/barnacle`, `/tmp`, or the process temp directory; `BARNACLE_ALLOW_UNSAFE_PATHS=1` lifts the prefix list | Pebble directory for samples and events. Empty means ephemeral. A set path is created on boot. |
| `timezone` | string | default `""` | empty, or an IANA zone name of at most 128 bytes with no NUL | Display zone. Empty uses the host zone. |
| `clock` | string | default `"24"` | `"24"` or `"12"` | Home-page clock. |
| `keyStore` | object | default keystore mode, empty keys | see [keyStore](#keystore) | How SSH private keys are stored. |
| `notifier` | string | default `"null"` | `"null"` | Notification backend. `null` keeps alerts in the store and sends nothing. |
| `auth` | object | default mode `"none"`, empty users | see [auth](#auth) | UI and API authentication. |
| `listen` | string | default `":8080"` | `host:port`, port 1–65535, at most 256 bytes; host empty, a literal IP, or an RFC 1123 hostname | HTTP bind address. |
| `secureCookies` | boolean | default `false` | `true` or `false` | Mark CSRF, session, and graph cookies `Secure` when TLS ends at a reverse proxy. Direct HTTPS already sets `Secure`. |
| `interval` | string | default `"30s"` | Go duration from 1s through 24h | Scheduler poll period. |
| `retention` | object | metrics `"90d"`, events `"30d"` | see [retention](#retention) | How long samples and events stay. |
| `ping` | object | count 5, period `"200ms"`, timeout `"500ms"` | see [ping](#ping) | fping burst used for every pinged target. |
| `graphRenderer` | string | default `"native"` | `"native"` or `"grafana"` | Chart renderer. |
| `grafana` | object | orgId 1, dashboardUid `"barnacle"` | see [grafana](#grafana) | Grafana d-solo embed target. |
| `host` | object | disabled; proc `/proc`; sys `/sys`; disks `["/"]` | see [host](#host) | Local host stats. |
| `targets` | array | default `[]` | see [targets](#targets) | One monitored unit per entry. |
| `starlink` | array | default `[]` | see [starlink](#starlink) | Dish gRPC collectors. |
| `syslog` | object | enabled true; udp `":514"`; tcp `":514"` | see [syslog](#syslog) | Inbound syslog receiver. |
| `traps` | object | enabled false; listen `":162"` | see [traps](#traps) | Inbound SNMP trap receiver. |
| `rules` | array | default `[]` | see [rules](#rules) | Log and trap alert rules. None are built in. |
| `homeGraphs` | object | omitted is valid | see [homeGraphs](#homegraphs) | Homepage graph groups. |
| `homeGraphOrder` | array of strings | omitted | unique `uplink-<schedule>` or `bandwidth-<schedule>` ids | Homepage latency and bandwidth graph order. Omitted keeps `targets` order, uplink then bandwidth for each target. Dragging a graph on `/` writes this list. Unknown ids are ignored when the page is drawn. A graph missing from the list is drawn after the saved ids. |
| `probe` | object | omitted | see [probe](#probe) | Optional allow-list for probe, scan, preflight, and install. |

## keyStore

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `mode` | string | default `"keystore"` | `"keystore"` or `"inline"` | `keystore` stores private keys as files and keeps only ids here. `inline` stores private keys in this JSON. |
| `inlineAck` | boolean | default `false` | must be `true` when `mode` is `"inline"` | Acknowledgement that inline keys are stored in plaintext in the config. |
| `keys` | array | default `[]` | unique `id` values | SSH keys available to targets. |

### keyStore.keys[]

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `id` | string | required | valid key id; unique in the file | Key name. In keystore mode this is the file name under `keys/`. |
| `privateKey` | string | omitted unless inline | must be empty unless `mode` is `"inline"`; when set, a PEM ed25519 private key | Private key material. Encrypted PEM is accepted as PEM; loading still needs the passphrase at use. |
| `profile` | string | omitted means linux for a legacy key | `""`, `"linux"`, `"macos"`, or `"windows"` | Profile chosen when the key was generated, used to rebuild the `authorized_keys` line. |
| `from` | string | omitted | empty, or comma-separated `authorized_keys` `from=` patterns | Optional source restriction. Each token is a valid IP, a valid CIDR, or a wildcard/hostname pattern. Malformed IP or CIDR tokens such as `999.1.1.1` or `192.0.2.0/99` are rejected. The whole value is at most 256 bytes. |
| `smart` | boolean | omitted means SMART included for a legacy key | `true` or `false` | Whether the generated `authorized_keys` line includes SMART. |

## auth

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `mode` | string | default `"none"` | `"none"` or `"local"` | `none` accepts every request. `local` uses bcrypt passwords and a session cookie. |
| `users` | array | default `[]` | at least one user when mode is `local`; unique names | Local accounts. |

### auth.users[]

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `name` | string | required | valid user name; unique | Login name. |
| `passwordHash` | string | required | bcrypt hash whose cost is between the bcrypt minimum and 14 | Password hash. A plaintext password is rejected. The `/config` form requires 8–128 characters when setting or changing a password; a blank password keeps the stored hash. |

## retention

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `metrics` | string | default `"90d"` | duration from 1h through 3650d | Lifetime of raw samples and rollups. |
| `events` | string | default `"30d"` | duration from 1h through 3650d | Lifetime of logs, traps, and alerts. |

## ping

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `count` | integer | default `5` (`0` is treated as omitted) | 1–100 | Probes in one fping burst. |
| `period` | string | default `"200ms"` | Go duration from 1ms through 1m | Gap between probes in one burst. |
| `timeout` | string | default `"500ms"` | Go duration from 1ms through 1m | Per-probe fping timeout. |

## grafana

Embedding is configured only when `url` is set and `allowEmbedding` is
true. Grafana is not part of the Barnacle image.

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `url` | string | default `""` | empty, or `http`/`https` URL whose host is a literal IP or RFC 1123 hostname, no userinfo, query, or fragment, at most 256 bytes | Grafana base URL. |
| `orgId` | integer | default `1` (`0` is treated as omitted) | 1–10000 | Grafana organization. |
| `dashboardUid` | string | default `"barnacle"` | token, at most 64 characters | Dashboard UID. |
| `allowEmbedding` | boolean | default `false` | `true` or `false` | Whether Barnacle may embed d-solo panels. |

## host

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `enabled` | boolean | default `false` | `true` or `false` | Collect local CPU, load, memory, disk, network, and temperature. When true, the name `host` is reserved. |
| `proc` | string | default `"/proc"` | `/proc` or `/host/proc`, or a subpath; `BARNACLE_ALLOW_UNSAFE_PATHS=1` lifts the prefix list | `/proc` root. In a container with host mounts, this is typically `/host/proc`. |
| `sys` | string | default `"/sys"` | `/sys` or `/host/sys`, or a subpath; `BARNACLE_ALLOW_UNSAFE_PATHS=1` lifts the prefix list | `/sys` root. In a container with host mounts, this is typically `/host/sys`. |
| `disks` | array of strings | default `["/"]` when omitted or `null` | unique absolute cleaned paths under `/`, `/data`, `/mnt`, `/media`, `/home`, `/host`, `/var`, `/opt`, `/usr`, `/srv`, or temp | Filesystems measured with statfs. An empty array measures none. |
| `skipNet` | boolean | default `false` | `true` or `false` | When true, `/proc/net/dev` is left unread. |

## targets

Each entry is one monitored unit, identified by `address`. Ping, SNMP,
SSH, and the DNS and HTTP checks collected on that address live on the
entry. The home page draws one traffic light per entry, in this array's
order. Dragging a light on `/` rewrites that order and leaves every
other target field unchanged.

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `name` | string | omitted | valid target name when set | Display name. When omitted, the address is the name used by `/device` URLs, the scheduler, and logs. |
| `address` | string | required | literal IP, or RFC 1123 hostname such as `switch250` or `router.local`; at most 253 bytes | Host or IP of the unit. Not rewritten to canonical form. Invalid IP-shaped strings such as `999.1.1.1` are rejected. |
| `dependsOn` | string | omitted | empty, or a literal IP of another pinged target | Upstream parent. Canonicalized on load. While that parent is down, this target is not checked. A disabled parent is skipped and the next enabled ancestor is used. |
| `display` | string | default `"status"` | `"status"` or `"graph"` | `status` is a traffic light only. `graph` also draws saved metrics on that target's own home graphs when no `homeGraphs` groups exist. |
| `downAfter` | integer | default `3` (`0` is treated as omitted) | 1–100 | Consecutive failures before the target is down. |
| `upAfter` | integer | default `2` (`0` is treated as omitted) | 1–100 | Consecutive successes before the target is up. |
| `latency` | object | omitted means no latency alert | see [threshold](#threshold) | Higher-is-worse threshold on average ping RTT, in milliseconds. |
| `loss` | object | omitted means no loss alert | see [threshold](#threshold) | Higher-is-worse threshold on ping loss percent. |
| `unreachable` | object | omitted means no unreachable alert | see [threshold](#threshold) | Higher-is-worse threshold on the unreachable sample (`0` answered, `1` did not). |
| `uplinkMetrics` | array of strings | default `[]`; load fills `["min","avg","max","loss"]` when `display` is `graph`, SNMP is omitted, and this field is omitted or `null` | unique values from `min`, `avg`, `max`, `loss` | Series drawn on that target's uplink latency graph when `display` is `graph`. A `/config` save or probe apply with Display graph and no metric checked writes `["avg","loss"]`. |
| `homeUplink` | boolean | omitted or `null` means on | `true` or `false` | When false, the homepage hides this target's uplink latency graph. Omitted on existing files, which keeps the graph on. `/` and `/config` write `false` to hide it and omit the field to show it. |
| `homeBandwidth` | boolean | omitted or `null` means on | `true` or `false` | When false, the homepage hides this target's interface bandwidth graph. Omitted on existing files, which keeps the graph on. `/` and `/config` write `false` to hide it and omit the field to show it. |
| `snmp` | object | omitted means no SNMP | see [snmp](#snmp) | SNMP agent on this address. |
| `ssh` | object | omitted means no SSH | see [ssh](#ssh) | Agentless SSH collection for this PC. |
| `ping` | boolean | omitted or `null` means ping | `true` or `false` | Whether fping runs. `false` stores a unit that is not pinged, including a DNS or HTTP check with no ping target. |
| `disabled` | boolean | default `false` (omitted) | `true` or `false` | When true, ping, SNMP, SSH, SMART, and the nested DNS and HTTP checks are not run. The target stays on the home page, greyed out, and does not open new outages or collector alerts. A child whose `dependsOn` names a disabled parent uses the next enabled ancestor. |
| `checks` | array | omitted | see [checks](#checks) | DNS and HTTP probes collected on this address. |

A pinged target's schedule name (the stored name, or the address when
unnamed) must be unique among pinged targets, check names, Starlink
names, and `host` when host collection is enabled. A unit that is not
pinged is not a monitor; its schedule name may match a check name.

Two entries must not share the same canonical literal IP.

A unit with `"ping": false` must still collect something: SNMP, SSH,
or at least one check.

When ping runs, it stays the liveness check for SNMP and SSH. HTTP
and DNS checks are separate collectors and are not gated by that ping.

### threshold

Used by `latency`, `loss`, `unreachable`, interface `bandwidth` and
`errors`, check `slow`, and SMART `temperature`. Higher values are
worse. `warn` must be less than or equal to `critical`. Both must be
finite and at least 0. Each field also has a maximum: latency and
`slow` 60000 ms, loss 100, unreachable 1, bandwidth 1.25e10 octets/s,
errors 1e6 errors/s, and SMART temperature 150 °C. A sample at or above
`critical` is critical. A sample at or above `warn` and below `critical`
is a warning.

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `warn` | number | required when the object is present | finite, `>= 0`, `<= critical` | Warning bound. |
| `critical` | number | required when the object is present | finite, `>= 0`, `>= warn` | Critical bound. |

### snmp

SNMP requires at least one interface. Version `"1"` is rejected.

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `port` | integer | default `161` (`0` is treated as omitted) | 1–65535 | Agent port. |
| `version` | string | default `"2c"` | `"2c"` or `"3"` | SNMP version. |
| `community` | string | required for `"2c"` | 1–128 printable ASCII bytes (`0x21`–`0x7e`) | Community string for v2c. |
| `user` | string | required for `"3"` | token, at most 32 characters | SNMPv3 user. |
| `authProtocol` | string | omitted means no authentication | `""`, `"MD5"`, `"SHA"`, or `"SHA256"` | SNMPv3 authentication protocol. New agents should use `"SHA256"`. `"MD5"` is deprecated and still accepted. |
| `authPass` | string | required when `authProtocol` is set | 8–128 bytes | SNMPv3 authentication passphrase. Requires `authProtocol`. |
| `privProtocol` | string | omitted means no privacy | `""`, `"DES"`, or `"AES"` | SNMPv3 privacy protocol. Requires authentication. New agents should use `"AES"`. `"DES"` is deprecated and still accepted. |
| `privPass` | string | required when `privProtocol` is set | 8–128 bytes | SNMPv3 privacy passphrase. Requires `privProtocol`. |
| `timeout` | string | default `"2s"` | Go duration from 100ms through 30s | One request timeout. |
| `retries` | integer | default `1` (`0` is treated as omitted) | 1–5 | Retry count. |
| `interfaces` | array | required, at least one | unique names; unique non-zero indexes | Interfaces to poll. The `/config` edit screen can run SNMP Discover to replace this list with the names the agent reports, keeping metrics, thresholds, and labels on interfaces that still exist. Names with spaces or parentheses are stored as a single-token identifier with the original device name in `label`. After a target scan, the same screen can enable or disable discovered names. |

v2c rejects `user`, `authProtocol`, `authPass`, `privProtocol`, and
`privPass`. v3 does not use `community` for authentication.

#### snmp.interfaces[]

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `name` | string | required | interface name, at most 64 characters; unique on the agent | Interface identifier. See [Names](#names). Index 0 is resolved from `ifName`, then `ifDescr`. Used in config keys, URL paths, metric series, and `barnacle dump`. |
| `label` | string | omitted when empty or the same as `name` | at most 255 characters; spaces, parentheses, and other printable characters allowed; control characters and newlines rejected | Display name shown in the web UI, including target, interface, logs, and graph pages. Discover sets this to the original `ifName` or `ifDescr` when that string differs from `name`. URLs, metric series, and `barnacle dump` still use `name`. |
| `index` | integer | default `0` (omitted on save) | 0–2147483647; non-zero values unique on the agent | `ifIndex`. `0` means resolve from the name. |
| `metrics` | array of strings | default `[]`; on a graph target, omitted or `null` becomes `["in","out"]` | unique values from `in`, `out` | Directions drawn for this interface. An empty list draws neither. |
| `bandwidth` | object | omitted means no bandwidth alert | see [threshold](#threshold) | Higher-is-worse threshold on inbound and outbound octets per second. A 100 Mbit/s interface is 12500000 octets/s. |
| `errors` | object | omitted means no error-rate alert | see [threshold](#threshold) | Higher-is-worse threshold on inbound and outbound errors per second. |

### ssh

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `user` | string | required | 1–64 characters; letters, digits, `- _ . @ \`; must not contain `..` | Login user. |
| `port` | integer | default `22` (`0` is treated as omitted) | 1–65535 | SSH port. |
| `keyId` | string | required | valid key id that exists in `keyStore.keys` | Key used for this login. |
| `profile` | string | required after defaults; empty is rejected | `"linux"`, `"macos"`, or `"windows"` | Command profile. |
| `hostKey` | string | empty until pinned | empty, or `SHA256:` plus 43 characters from `A–Z a–z 0–9 + /` | Pinned host-key fingerprint. Preflight shows the presented fingerprint and stores it only after it is confirmed. |
| `timeout` | string | default `"10s"` | Go duration from 1s through 2m | Dial and command budget. |
| `from` | string | omitted | same rules as key `from` | Optional `authorized_keys` `from=` restriction recorded for this target. |
| `warnAck` | boolean | default `false` | `true` or `false` | Operator accepted preflight warnings such as a root login. |
| `smart` | object | omitted means no SMART | see [smart](#smart) | Disk health over the same SSH login. |

### smart

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `enabled` | boolean | default `false` | `true` or `false` | Whether SMART polls run. |
| `interval` | string | default `"1h"` | Go duration from 1m through 24h | SMART poll period. |
| `temperature` | object | omitted means no temperature alert | see [threshold](#threshold) | Higher-is-worse disk temperature in Celsius. |

## checks

Each DNS or HTTP check lives on a target. `name` is required.

A DNS check must not set HTTP fields. An HTTP check must not set DNS
fields. Check `display` must be `"status"`.

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `name` | string | required | valid target name; unique across pinged target names, other check names, Starlink names, and `host` when enabled | Series `check` label, `/device` name, scheduler name, and logs. |
| `kind` | string | required | `"dns"` or `"http"` | Probe kind. |
| `display` | string | default `"status"` | `"status"` | Check tile display. `"graph"` is rejected. |
| `liveness` | boolean | default `false` | `true` or `false` | When true, a failure feeds up/down. When false, a failure still stores `probe_fail` and alerts, and the tile stays up. |
| `downAfter` | integer | default `3` (`0` is treated as omitted) | 1–100 | Consecutive failures before the check is down. |
| `upAfter` | integer | default `2` (`0` is treated as omitted) | 1–100 | Consecutive successes before the check is up. |
| `timeout` | string | default `"5s"` | Go duration from 100ms through 1m | Probe timeout. |
| `server` | string | required for DNS | DNS server: literal IP or RFC 1123 hostname, with optional `:port` 1–65535; at most 253 bytes | DNS server to query. Invalid IP-shaped strings are rejected. |
| `query` | string | required for DNS | DNS name, or an IP when `type` is `PTR` | Name or address to look up. |
| `type` | string | default `"A"` for DNS | `"A"`, `"AAAA"`, `"CNAME"`, `"MX"`, `"TXT"`, `"NS"`, `"PTR"` | Record type. |
| `expected` | string | omitted | at most 1024 bytes; no CR, LF, or NUL | Expected answer. Empty accepts any successful answer. |
| `url` | string | required for HTTP | `http` or `https` URL whose host is a literal IP or RFC 1123 hostname, no userinfo or fragment, at most 2048 bytes | URL to request. A query string is allowed. |
| `method` | string | default `"GET"` for HTTP | `"GET"`, `"HEAD"`, or `"POST"` | HTTP method. `HEAD` cannot use `match`. |
| `status` | array of integers | default `[200]` for HTTP when omitted or `null` | 1–8 unique codes, each 100–599 | Accepted status codes. An empty array is rejected. |
| `followRedirects` | boolean | default `false` | `true` or `false` | Follow redirects. |
| `match` | object | omitted | see [match](#match) | Optional body check. |
| `skipVerify` | boolean | default `false` | `true` or `false`; requires `https` | Skip TLS verification. |
| `slow` | object | omitted | see [threshold](#threshold) | Higher-is-worse threshold on total response time, in milliseconds. |
| `certDays` | object | omitted | see [certDays](#certdays); requires `https` | Days of certificate life remaining. |

A DNS name is at most 253 bytes, labels at most 63 bytes, characters
letters, digits, `-`, and `_`, with an optional trailing dot.

### match

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `kind` | string | required | `"substring"` or `"regex"` | `substring` passes when the body contains `expr`. `regex` uses RE2. |
| `expr` | string | required | 1–512 bytes, no NUL; regex must compile | Expression. |

### certDays

Lower values are worse. `warn` must be greater than or equal to
`critical`. Remaining life at or below `critical` is critical. At or
below `warn` and above `critical` is a warning.

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `warn` | number | required when the object is present | finite, `0`–`3650`, `>= critical` | Warning bound, in days. |
| `critical` | number | required when the object is present | finite, `0`–`3650`, `<= warn` | Critical bound, in days. |

## starlink

Each dish is its own named collector. See also
[starlink.md](starlink.md).

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `name` | string | required | valid target name; unique among monitors | Dish name. |
| `address` | string | default `"192.168.100.1:9200"` | `host:port`, port 1–65535, at most 256 bytes; host is a literal IP or RFC 1123 hostname | Dish gRPC endpoint. Behind NAT, use the forwarded `host:port`. |
| `sourceIp` | string | omitted | empty, or a literal IP of the same family as the dish address when that address is an IP | Local bind address for the outbound dialer. |
| `display` | string | default `"status"` | `"status"` or `"graph"` | Tile or graph display. |
| `downAfter` | integer | default `3` (`0` is treated as omitted) | 1–100 | Consecutive failures before the dish is down. |
| `upAfter` | integer | default `2` (`0` is treated as omitted) | 1–100 | Consecutive successes before the dish is up. |
| `timeout` | string | default `"5s"` | Go duration from 100ms through 1m | One Handle RPC budget. |
| `statusInterval` | string | default `"15s"` | Go duration from 1s through 24h | `get_status` poll period. |
| `historyInterval` | string | default `"5m"` | Go duration from 1s through 24h | `get_history` poll period. |
| `mapInterval` | string | default `"1h"` | Go duration from 1s through 24h | Obstruction-map poll period. |

A hostname in `address` is an RFC 1123 name: labels of letters, digits,
and hyphens, at most 63 bytes each, and at most 253 bytes overall.

## syslog

A missing `enabled` flag means on.

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `enabled` | boolean | default `true` | `true` or `false` | Bind the receiver. |
| `udp` | string | default `":514"` | listen address, same rules as `listen` | UDP bind address. |
| `tcp` | string | default `":514"` | listen address, same rules as `listen` | TCP bind address. |

## traps

This is the global trap listener. It is not a per-target trap block.
A missing `enabled` flag means off. When traps are enabled, `community`
or `user` is required. An empty `community` rejects v1 and v2c traps.
Setting `user` enables v3. Existing files that enabled traps with an
empty community must set a community or user, or set `enabled` to false.

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `enabled` | boolean | default `false` | `true` or `false` | Bind the receiver. |
| `listen` | string | default `":162"` | listen address, same rules as `listen` | UDP bind address. |
| `community` | string | omitted | empty, or 1–128 printable ASCII bytes | Expected v1/v2c community. Required when traps are enabled and `user` is empty. |
| `user` | string | omitted | empty, or token at most 32 characters | SNMPv3 user. Required if any v3 field is set. |
| `authProtocol` | string | omitted | same as SNMP `authProtocol` | SNMPv3 authentication protocol. |
| `authPass` | string | omitted | same as SNMP `authPass` | SNMPv3 authentication passphrase. |
| `privProtocol` | string | omitted | same as SNMP `privProtocol` | SNMPv3 privacy protocol. |
| `privPass` | string | omitted | same as SNMP `privPass` | SNMPv3 privacy passphrase. |
| `engineId` | string | omitted | empty, or 1–64 printable ASCII bytes | SNMPv3 engine id. |

## probe

`probe.allowCidrs` is omitted or empty by default, so LAN discovery
keeps working. When the list is non-empty, probe, scan, preflight, and
install targets must fall in those CIDRs. Cloud metadata addresses and
Barnacle's own listen address are refused either way.

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `allowCidrs` | array of strings | omitted | CIDR prefixes or IP literals | Restrict outbound discovery targets. |

## rules

A rule matches a stored log or trap and raises an alert. Empty match
fields are wildcards. A rule with every match field empty is rejected.

A set `severity` is the least-severe syslog level that still matches:
a higher number is less severe and does not fire.

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `name` | string | required | valid target name; unique among rules | Rule name. |
| `host` | string | omitted | empty, a literal IP, or an RFC 1123 hostname | Host match. |
| `severity` | integer | omitted | 0–7 | Least-severe syslog severity that still matches. |
| `facility` | integer | omitted | 0–23 | Syslog facility. |
| `oid` | string | omitted | empty, or a numeric OID of at most 128 bytes, optional leading `.` | Exact trap OID. |
| `message` | string | omitted | empty, or a RE2 expression of at most 256 bytes | Message match. |

## homeGraphs

An absent block is valid. With no groups, the homepage draws one
uplink latency graph and one interface bandwidth graph per target
that has those series and has not turned that graph off. Each of
those cards shows the target IP under the title. A page-level range
picker and a per-card picker choose 6h, 1d, 7d, 30d, or 1y. Those
boxes follow `homeGraphOrder` when that list is set. Dragging a
box on `/` rewrites `homeGraphOrder` and leaves every other field
unchanged. With groups, the selected group replaces those graphs.

Groups are ordered by `order`, then file order for ties. `order` does
not have to be unique. Empty `selectedGroup` means the first group
after that ordering. A visit may choose another group with
`?group=<id>`; that choice is not written to the file.

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `selectedGroup` | string | omitted | empty, or an existing group `id` | Saved default group. |
| `groups` | array | default `[]` when the block is present | unique `id` values | Selectable groups. |

### homeGraphs.groups[]

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `id` | string | required | token, at most 64 characters; unique | Group id used in `selectedGroup` and `?group=`. |
| `title` | string | required | 1–128 characters; no CR, LF, or NUL | Label in the group picker. |
| `order` | integer | default `0` | -1000–1000 | Sort key. |
| `graphs` | array | default `[]` | | Panels in the group. |

### homeGraphs.groups[].graphs[]

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `title` | string | required | 1–128 characters; no CR, LF, or NUL | Panel title. |
| `series` | array | default `[]` | | Lines on the panel. |

### homeGraphs.groups[].graphs[].series[]

| Field | Type | Required or default | Allowed values and limits | Meaning |
| --- | --- | --- | --- | --- |
| `target` | string | required | a configured target's name, address, or canonical IP | Which target's samples to plot. Host stats and Starlink dishes are not targets unless a `targets` entry uses that name or address. |
| `metric` | string | required | 1–128 bytes; no space, CR, LF, or NUL | Metric name. The loader does not restrict the name to the collector list. |
| `interface` | string | omitted | empty, or a valid interface name | Interface identifier for an interface series. This is `snmp.interfaces[].name`, not the optional display `label`. See [Names](#names). |
| `check` | string | omitted | empty, or a matching check name on that target | Selects one DNS or HTTP check. Required on save and in `barnacle check` when the target has more than one matching check, or when the named check is missing. |

`metric` values that start with `dns_` match DNS checks. Values that
start with `http_` match HTTP checks. `probe_fail` matches any check
on the target. Any other metric must omit `check`.

When `check` is omitted and the target has exactly one matching check,
that check is used.

## Cross-field rules

- Check names are required and unique across the file, including
  against pinged target names, Starlink names, and `host` when host
  collection is enabled.
- No two `targets` entries may share the same canonical literal IP.
- `dependsOn` must be a literal IP (canonicalized), must name a
  pinged target, must not name more than one target, and must not
  form a cycle, including a target that depends on itself. A hostname,
  a check-only (`"ping": false`) parent, or an unknown IP is rejected.
- `"ping": false` marks a check-only (or SNMP/SSH-only) entry. The
  entry still needs something to collect.
- `homeGraphs` series `target` must match a configured target.
  Groups are ordered by `order`. `selectedGroup` must name a group.
- Load accepts a `homeGraphs` DNS or HTTP series that omits `check`
  while several checks match, or that names no matching check, so a
  file that already booted still boots. The homepage then shows a
  note on that series. `Validate`, save, and `barnacle check` reject
  those series.

## Secrets and permissions

Sensitive fields stored in the JSON:

- `auth.users[].passwordHash`
- `keyStore.keys[].privateKey` in inline mode
- `targets[].snmp.community`, `authPass`, `privPass`
- `traps.community`, `authPass`, `privPass`

In keystore mode the private key is a file under `keys/<id>` with
mode `0600`. The directory mode is `0700`. The config stores the id.

The config file itself is written with mode `0600`. The loader does
not refuse a world-readable file that already exists.

A normal download is the config object. An include-keys download is
that object plus a `keys` envelope (`version`, `kdf`, `time`,
`memory`, `threads`, `salt`, `nonce`, `ciphertext`). That envelope is
not part of the on-disk config.

## Older v0.2.0 layout

A `v0.2.0` file still loads. It keeps ping targets in `targets` and
puts DNS and HTTP checks in a top-level `checks` array. Each check
used the same fields as a nested check today, and named its host in
`server` (DNS) or in the host of `url` (HTTP).

On load, each top-level check is folded onto the target with the same
literal address. An IP is matched in canonical form, including
IPv4-mapped IPv6. A hostname is matched as text, case-insensitively,
without a DNS lookup. A check with no matching target becomes its own
entry with `"ping": false`. Two targets that share the address are an
error. Load does not rewrite the file. The next explicit save writes
the nested per-target shape and drops the top-level `checks` array.

Config compatibility is separate from stored-data compatibility. A
`v0.2.0` data directory is refused by the store; loading an old
config file does not convert old samples.

## Metric names

Collectors write the names below. `homeGraphs` accepts any metric
string that meets the length and character limits; the homepage then
queries that name. Threshold alerts evaluate the metrics listed in
the last column.

Labels: every series carries `target` (canonical IP). DNS and HTTP
series also carry `check`. Interface series carry `interface`. Host
and SSH disk series carry `mount`. Host temperature carries `zone`.
SMART series carry `disk`. `homeGraphs` can add only `interface` and
`check`.

| Metric | Labels | Meaning | Config alert |
| --- | --- | --- | --- |
| `ping_rtt_min_ms` | `target` | Minimum RTT of one burst, ms | |
| `ping_rtt_avg_ms` | `target` | Average RTT of one burst, ms | `targets[].latency` |
| `ping_rtt_max_ms` | `target` | Maximum RTT of one burst, ms | |
| `ping_loss_percent` | `target` | Percent of the burst that did not answer | `targets[].loss` |
| `ping_unreachable` | `target` | `0` answered, `1` otherwise | `targets[].unreachable` |
| `if_in_octets_per_second` | `target`, `interface` | Inbound bandwidth | `snmp.interfaces[].bandwidth` |
| `if_out_octets_per_second` | `target`, `interface` | Outbound bandwidth | `snmp.interfaces[].bandwidth` |
| `if_in_errors_per_second` | `target`, `interface` | Inbound errors per second | `snmp.interfaces[].errors` |
| `if_out_errors_per_second` | `target`, `interface` | Outbound errors per second | `snmp.interfaces[].errors` |
| `snmp_ok` | `target`, `interface` | `1` interface read, `0` otherwise | |
| `dns_lookup_ms` | `target`, `check` | DNS resolution time, ms | |
| `dns_ok` | `target`, `check` | `1` expected answer, else `0` | |
| `http_total_ms` | `target`, `check` | Total HTTP time, ms | `checks[].slow` |
| `http_dns_ms` | `target`, `check` | DNS portion, ms | |
| `http_connect_ms` | `target`, `check` | Connect portion, ms | |
| `http_tls_ms` | `target`, `check` | TLS handshake, ms | |
| `http_ttfb_ms` | `target`, `check` | Time to first byte, ms | |
| `http_status_code` | `target`, `check` | Status code, or `0` with no response | |
| `http_ok` | `target`, `check` | `1` passed, `0` failed | |
| `http_cert_days` | `target`, `check` | Leaf certificate days remaining | `checks[].certDays` |
| `http_cert_valid` | `target`, `check` | `1` when the leaf window contains the sample time | |
| `probe_fail` | `target`, `check` | `0` poll succeeded, `1` failed | non-liveness check failure |
| `load1`, `load5`, `load15` | `target` | SSH load averages | |
| `cpu_percent` | `target` | SSH CPU busy percent | |
| `mem_total_bytes`, `mem_used_bytes` | `target` | SSH memory | |
| `disk_used_bytes`, `disk_free_bytes` | `target`, `mount` | SSH filesystem space | |
| `net_rx_bytes`, `net_tx_bytes` | `target`, `interface` | SSH interface counters | |
| `net_rx_bytes_per_second`, `net_tx_bytes_per_second` | `target`, `interface` | SSH interface rates | |
| `smart_health_ok` | `target`, `disk` | `1` SMART health passed | |
| `smart_temperature_celsius` | `target`, `disk` | Disk temperature, Celsius | `ssh.smart.temperature` |
| `smart_power_on_hours` | `target`, `disk` | Power-on hours | |
| `smart_reallocated_sectors` | `target`, `disk` | ATA attribute 5 | |
| `smart_reported_uncorrect` | `target`, `disk` | ATA attribute 187 | |
| `smart_command_timeout` | `target`, `disk` | ATA attribute 188 | |
| `smart_pending_sectors` | `target`, `disk` | ATA attribute 197 | |
| `smart_offline_uncorrectable` | `target`, `disk` | ATA attribute 198 | |
| `smart_udma_crc` | `target`, `disk` | ATA attribute 199 | |
| `smart_critical_warning` | `target`, `disk` | NVMe critical warning bits | |
| `smart_media_errors` | `target`, `disk` | NVMe media errors | |
| `smart_num_err_log_entries` | `target`, `disk` | NVMe error log entries | |
| `smart_percentage_used` | `target`, `disk` | NVMe percentage used | |
| `smart_available_spare` | `target`, `disk` | NVMe available spare percent | |
| `smart_available_spare_threshold` | `target`, `disk` | NVMe spare threshold percent | |
| `smart_self_test_ok` | `target`, `disk` | `1` newest self-test passed | |
| `smart_error_log_count` | `target`, `disk` | ATA summary error log count | |
| `host_cpu_percent` | `target` (`127.0.0.1`) | Host CPU busy percent | |
| `host_load1`, `host_load5`, `host_load15` | `target` | Host load averages | |
| `host_mem_total_bytes`, `host_mem_available_bytes`, `host_mem_used_bytes`, `host_mem_used_percent` | `target` | Host memory | |
| `host_disk_total_bytes`, `host_disk_used_bytes`, `host_disk_avail_bytes`, `host_disk_used_percent` | `target`, `mount` | Host filesystem space | |
| `host_net_in_bytes_per_second`, `host_net_out_bytes_per_second` | `target`, `interface` | Host network rates | |
| `host_temp_celsius` | `target`, `zone` | Host thermal zone | |
| `starlink_pop_ping_latency_ms` | `target` | Dish POP ping latency, ms | |
| `starlink_pop_ping_drop_rate` | `target` | Dish POP ping drop rate | |
| `starlink_downlink_bps`, `starlink_uplink_bps` | `target` | Dish throughput | |
| `starlink_uptime_s` | `target` | Dish uptime, seconds | |
| `starlink_fraction_obstructed` | `target` | Fraction obstructed | |
| `starlink_currently_obstructed` | `target` | Currently obstructed | |
| `starlink_obstruction_valid_s` | `target` | Valid obstruction time | |
| `starlink_obstruction_duration_s` | `target` | Average prolonged obstruction duration | |
| `starlink_obstruction_interval_s` | `target` | Average prolonged obstruction interval | |
| `starlink_boresight_azimuth_deg`, `starlink_boresight_elevation_deg` | `target` | Boresight angles | |
| `starlink_tilt_angle_deg` | `target` | Tilt angle | |
| `starlink_gps_valid`, `starlink_gps_sats`, `starlink_inhibit_gps` | `target` | GPS state | |
| `starlink_eth_speed_mbps` | `target` | Ethernet speed | |
| `starlink_snr_above_noise_floor`, `starlink_snr_persistently_low` | `target` | SNR flags | |
| `starlink_software_update_state` | `target` | Software update state | |
| `starlink_reboot_ready` | `target` | Reboot ready | |
| `starlink_power_in` | `target` | Input power | |
| `starlink_alert` | `target`, and `alert` on some samples | Dish alert flags | |
| `starlink_state` | `target` | Dish state | |
| `target_ip` | `target`, `ip` | Address the last check used; the sample value is unused | |

Log and trap `rules` do not name metrics. They match `host`,
`severity`, `facility`, `oid`, and `message`.

## Minimal config

<!-- complete-config -->
```json
{
  "targets": [
    {
      "address": "192.0.2.1"
    }
  ]
}
```

Omitted fields take the defaults in this document. Save writes those
defaults out.

## Complete example

The local user hash is bcrypt of the placeholder password
`example-password`. Replace every credential before use.

<!-- complete-config -->
```json
{
  "storagePath": "/data",
  "timezone": "UTC",
  "clock": "24",
  "keyStore": {
    "mode": "keystore",
    "inlineAck": false,
    "keys": [
      {
        "id": "edge",
        "profile": "linux",
        "from": "192.0.2.10",
        "smart": true
      }
    ]
  },
  "notifier": "null",
  "auth": {
    "mode": "local",
    "users": [
      {
        "name": "ops",
        "passwordHash": "$2a$10$t9n1uBV7qSyG/ACh4egxm.LTXbcaapBmnDknUFkJAS4.CPAERQ0ry"
      }
    ]
  },
  "listen": ":8080",
  "interval": "30s",
  "retention": {
    "metrics": "90d",
    "events": "30d"
  },
  "ping": {
    "count": 5,
    "period": "200ms",
    "timeout": "500ms"
  },
  "graphRenderer": "native",
  "grafana": {
    "url": "",
    "orgId": 1,
    "dashboardUid": "barnacle",
    "allowEmbedding": false
  },
  "host": {
    "enabled": true,
    "proc": "/proc",
    "sys": "/sys",
    "disks": [
      "/"
    ],
    "skipNet": false
  },
  "targets": [
    {
      "name": "upstream",
      "address": "192.0.2.9",
      "display": "status",
      "downAfter": 3,
      "upAfter": 2,
      "uplinkMetrics": []
    },
    {
      "name": "gateway",
      "address": "192.0.2.1",
      "dependsOn": "192.0.2.9",
      "display": "graph",
      "downAfter": 3,
      "upAfter": 2,
      "latency": {
        "warn": 50,
        "critical": 100
      },
      "loss": {
        "warn": 5,
        "critical": 20
      },
      "unreachable": {
        "warn": 1,
        "critical": 1
      },
      "uplinkMetrics": [
        "avg",
        "loss"
      ],
      "snmp": {
        "port": 161,
        "version": "2c",
        "community": "example-community",
        "timeout": "2s",
        "retries": 1,
        "interfaces": [
          {
            "name": "eth0",
            "label": "WAN uplink",
            "metrics": [
              "in",
              "out"
            ],
            "bandwidth": {
              "warn": 8000000,
              "critical": 12000000
            },
            "errors": {
              "warn": 1,
              "critical": 10
            }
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
          "type": "A",
          "expected": "192.0.2.1"
        },
        {
          "name": "admin",
          "kind": "http",
          "display": "status",
          "liveness": true,
          "downAfter": 3,
          "upAfter": 2,
          "timeout": "5s",
          "url": "https://192.0.2.1/admin",
          "method": "GET",
          "status": [
            200
          ],
          "followRedirects": false,
          "match": {
            "kind": "substring",
            "expr": "ok"
          },
          "skipVerify": true,
          "slow": {
            "warn": 500,
            "critical": 2000
          },
          "certDays": {
            "warn": 21,
            "critical": 7
          }
        }
      ]
    },
    {
      "name": "fileserver",
      "address": "198.51.100.20",
      "display": "status",
      "downAfter": 3,
      "upAfter": 2,
      "uplinkMetrics": [],
      "ssh": {
        "user": "barnacle",
        "port": 22,
        "keyId": "edge",
        "profile": "linux",
        "hostKey": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "timeout": "10s",
        "from": "192.0.2.10",
        "warnAck": false,
        "smart": {
          "enabled": true,
          "interval": "1h",
          "temperature": {
            "warn": 50,
            "critical": 60
          }
        }
      }
    },
    {
      "address": "203.0.113.5",
      "display": "status",
      "downAfter": 3,
      "upAfter": 2,
      "uplinkMetrics": [],
      "ping": false,
      "checks": [
        {
          "name": "router",
          "kind": "http",
          "display": "status",
          "liveness": false,
          "downAfter": 3,
          "upAfter": 2,
          "timeout": "5s",
          "url": "https://203.0.113.5/",
          "method": "GET",
          "status": [
            200
          ],
          "skipVerify": true
        }
      ]
    },
    {
      "name": "switch",
      "address": "2001:db8::10",
      "display": "status",
      "downAfter": 3,
      "upAfter": 2,
      "uplinkMetrics": [],
      "snmp": {
        "port": 161,
        "version": "3",
        "user": "ops",
        "authProtocol": "SHA",
        "authPass": "example-auth",
        "privProtocol": "AES",
        "privPass": "example-priv",
        "timeout": "2s",
        "retries": 1,
        "interfaces": [
          {
            "name": "eth0",
            "index": 1,
            "metrics": []
          }
        ]
      }
    }
  ],
  "starlink": [
    {
      "name": "dish",
      "address": "192.168.100.1:9200",
      "sourceIp": "192.0.2.10",
      "display": "status",
      "downAfter": 3,
      "upAfter": 2,
      "timeout": "5s",
      "statusInterval": "15s",
      "historyInterval": "5m",
      "mapInterval": "1h"
    }
  ],
  "syslog": {
    "enabled": true,
    "udp": ":514",
    "tcp": ":514"
  },
  "traps": {
    "enabled": true,
    "listen": ":162",
    "community": "example-trap",
    "user": "trapops",
    "authProtocol": "SHA256",
    "authPass": "example-auth",
    "privProtocol": "AES",
    "privPass": "example-priv",
    "engineId": "barnacle"
  },
  "rules": [
    {
      "name": "disk-full",
      "host": "nas",
      "severity": 3,
      "facility": 16,
      "message": "disk full"
    },
    {
      "name": "link-down",
      "oid": "1.3.6.1.6.3.1.1.5.3"
    }
  ],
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
                "target": "gateway",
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
                "target": "gateway",
                "metric": "if_in_octets_per_second",
                "interface": "eth0"
              },
              {
                "target": "gateway",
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

## v0.2.0 example

This file still loads. Load does not rewrite it. The next save nests
the checks on the matching targets.

<!-- complete-config -->
```json
{
  "targets": [
    {
      "name": "gateway",
      "address": "192.0.2.1"
    }
  ],
  "checks": [
    {
      "name": "resolver",
      "kind": "dns",
      "server": "192.0.2.1",
      "query": "example.com",
      "type": "A"
    },
    {
      "name": "router",
      "kind": "http",
      "url": "https://203.0.113.5/",
      "skipVerify": true
    }
  ]
}
```
