# Local development

Run this checkout on a Linux workstation and point it at devices on the
LAN. The production Compose file is unchanged. `scripts/dev.sh` builds
an image from the working tree and starts a separate Compose project.

The workstation this was written for has Docker Engine with Compose v2
and buildx, an amd64 CPU, and a user in the `docker` group. The script
also runs on arm64 when the daemon can build that architecture. Go is
not required.

State is kept outside the checkout so a tree under Dropbox does not sync
LAN addresses:

```text
${XDG_DATA_HOME:-$HOME/.local/share}/barnacle-dev/
  config/config.json    active config, mounted at /config/config.json
  config/history/       previous active files, kept by the editor
  config/keys/          key store, mounted at /config/keys
  data/                 metric store when storagePath is /data
  configs/<name>.json   named configs, mounted at /configs
  stack.env             port, bind, listen pin, Grafana, host mounts
```

`BARNACLE_DEV_DIR` moves that directory. `local/` inside the checkout is
gitignored if you point the variable there. Do not commit files from it.
Saved configs are pretty JSON, the same bytes `barnacle check --print`
writes. The field reference is [config.md](config.md). The config
editor at `/config` reads and writes the active file
and `configs/<name>.json` directly, so a name saved in the browser is
the same file `scripts/dev.sh config list` prints, and a name created
with `config new` shows up in the editor. `scripts/dev.sh config restore`
still restarts the container. A save from the editor does not: targets,
checks, host stats, ping settings, rules, and trap credentials are polled
on the next interval. The HTTP listen address, storage path, authentication,
and the syslog and trap sockets stay as they were until restart. Previous
copies of the active file are kept in `config/history/` (twenty files).
Restore one from the editor. `dev.sh restart` still reloads the process
after you replace the active file by hand.

Each target is one entry, keyed by its address. Ping, SNMP, SSH, and
the DNS and HTTP checks for that address live on the entry. `name` is
optional; when it is missing, the address is the name used by
`/device` URLs, the scheduler, and logs. A check `name` is required.
DNS and HTTP series use `{target="<canonical-ip>", check="<name>"}`.
Check names are unique in the file. Ping, SNMP, SSH, and host series keep `{target="<canonical-ip>"}`
and the labels they already had. SNMP interface series also carry
`interface`. Each attempted SNMP poll writes `snmp_ok` with those
labels: 1 when that interface was read, 0 when it was not. `dependsOn` is one canonical
IP and is omitted when there is no parent. A disabled parent is skipped
and the child uses the next enabled ancestor. A unit that is not pinged
stores `"ping": false`. `"disabled": true` stops that target's ping,
SNMP, SSH, SMART, and nested DNS and HTTP checks. Homepage graph groups live in `homeGraphs`.
A DNS or HTTP series may set `check`. When `check` is omitted and the
target has exactly one matching check, that check is used.
Host stats, Starlink, syslog, retention, and the trap listener stay
top-level. A `v0.2.0` file with separate `targets` and `checks` still
loads. Loading does not rewrite the file. The next save writes the
per-IP shape. Two entries with the same canonical IP are rejected.
Hostnames are not looked up while the file is loaded.

Every web UI page starts with the same header: the status bar, the menu
on the line below it, and the tug banner on the right. The first status
item is the date, time, and version as plain text. Alert count, storage
mode, and collector health link to `/status`. The banner links
to the Barnacle GitHub repository. The shell favicon is `/favicon.ico`
and `/static/favicon.png`. One traffic light per target entry
follows, in `targets` array order. Drag a light to rearrange those
boxes; the browser posts `POST /targets/order` with a CSRF token, and
the new order is saved to pretty-printed `config.json`. Each light has a
Disable checkbox. Checking it writes
`"disabled": true` and greys that light. The same checkbox is on
`/device/<ip>`. A pinged target is red only when
it is down. Latency at or above that target's warn threshold, a
failing nested check, or another warn condition on a reachable
target is yellow. A current SNMP failure yellows a reachable target
and names the interface or says SNMP is not answering. Host stats and Starlink dishes stay tiles under the heading
Barnacle Host and Starlink(s). A
light opens the target page. Each configured SNMP interface on that
page links to its bandwidth and error graphs. The web UI shows an
interface `label` when one is set. With no `homeGraphs`
groups, the homepage draws a separate uplink latency graph and a
separate interface bandwidth graph for each target that has those
series. Each of those cards shows the target IP under the title. A
page-level range picker sets 6h, 1d, 7d, 30d, or 1y for every graph;
each card also has its own picker. Drag a graph box to rearrange those
graphs; the browser
posts `POST /home-graphs/order` with a CSRF token, and the new
order is saved as `homeGraphOrder` in pretty-printed `config.json`.
Each of those graphs has a Disable checkbox that writes
`homeUplink` or `homeBandwidth` to pretty-printed `config.json`.
`/config` has the same enable controls under that target. Native
charts keep series names in the uPlot legend. Each legend marker is a
checkbox filled with that series' stroke color. `/graph/uplink` and
`/graph/bandwidth` choose which metrics feed those graphs. With groups
configured, the selected group replaces those graphs.
`selectedGroup` is the default. A visit can open `/?group=<id>`
without rewriting the file. The settled block is the `homeGraphs`
example under Objective 2 in [objectives.md](objectives.md).

`barnacle check` validates one file and does not create it, open the
store, or start collectors. `scripts/dev.sh` runs that command in the
image built from this tree, so the check matches the binary that will
serve the UI. A failed check does not replace the active file. Field
names, defaults, and validation are in [config.md](config.md).

The container uses the host network so fping, DNS, HTTP, and SNMP can
reach LAN addresses. It runs as barnacle (UID/GID 10001). ICMP needs
`NET_RAW`, and 514/162 need `NET_BIND_SERVICE`. Bind mounts are chowned
to 10001. A
new dev directory is seeded with listen `127.0.0.1:8080`, so the UI is
not published on the LAN until that field changes. `--bind` and
`--port` write a new listen address into the active config. Stop a
production container that already publishes port 8080, or pass `--port`.

Addresses below are the RFC 5737 documentation ranges
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Put your LAN
addresses in those positions. The committed example,
[`deploy/examples/lan.json`](../deploy/examples/lan.json), uses only
those ranges.

## First start

From the checkout:

```bash
scripts/dev.sh up
```

The script builds `barnacle:dev`, writes a config with `storagePath`
`/data` when none exists, and prints:

```text
http://127.0.0.1:8080/
```

Open that URL. `--no-build` reuses the image. `scripts/dev.sh status`,
`logs`, and `logs -f` inspect it.

## Create a config

```bash
scripts/dev.sh config new lan \
  --ping 192.0.2.1=gateway \
  --ping 198.51.100.20=nas \
  --dns 192.0.2.1=resolver \
  --http https://203.0.113.5=router \
  --snmp 192.0.2.1:public=gateway/eth0
```

Each flag can be repeated.

- `--ping ADDR` or `--ping ADDR=NAME`
- `--dns SERVER`, `SERVER=NAME`, `SERVER/QUERY`, or `SERVER=NAME/QUERY`.
  The query defaults to `example.com`.
- `--http URL` or `--http URL=NAME`. An `=NAME` suffix is not taken when
  the URL contains `?`. HTTPS checks set `skipVerify`.
- `--snmp ADDR:COMMUNITY`, `ADDR:COMMUNITY=NAME`, or
  `ADDR:COMMUNITY=NAME/IFACE`. The interface defaults to `eth0`. A NAME
  that already exists gets the SNMP block. With no NAME, the block is
  attached to the first ping target with that address. IPv4 only.
- `--host` turns on local stats and sets `host.proc` and `host.sys` to
  `/host/proc` and `/host/sys`.

On a terminal, `scripts/dev.sh config new lan` with no target flags
prompts for the same values. `--interactive` prompts even when flags
are present. `--force` replaces a saved name.

The command validates, writes `configs/lan.json`, copies it to the
active file, and restarts the container when it is already up. The
generated file's `listen` is `:8080`, the same as the example. Restart
binds that address. Set `listen` back to `127.0.0.1:8080` when the UI
should stay on localhost.

## Save, restore, export, import

```bash
scripts/dev.sh config list
scripts/dev.sh config save lan
scripts/dev.sh config restore lan
scripts/dev.sh config export lan lan.json
scripts/dev.sh config import lan-backup lan.json
```

`save` stores the active file under that name and overwrites it.
`restore` validates the named file, makes it active, and restarts when
the container is up. A named `v0.2.0` file still loads. Listing or
restoring a name does not rewrite that named file. The next save of
the active config, or `config save`, writes the per-IP shape. `import`
only stores a named file. `export` writes one JSON file, or `-` for
stdout. `config check` validates the active file, or a path you pass.
`config new` writes one entry per address, with DNS and HTTP checks
nested on the matching target. A check whose address is not a ping
target becomes its own entry with `"ping": false`.

## Config editor

Open `http://127.0.0.1:8080/config` (the same listen address as the rest
of the UI). The page shows one section at a time. The menu links use
`?section=` so a reload or a save stays on that section. `/config`
opens General. The Targets section lists one entry per address,
including units that are not pinged and entries with no name. Editing
an entry shows the optional name, address, parent (`dependsOn`), ping
on or off, display, thresholds, SNMP and interfaces, SSH, and the DNS
and HTTP checks on that address. Saving an edited target, check, or
Starlink dish posts `orig_name` so a rename stays on that entry
instead of appending a second one. After a target scan identifies SNMP
interfaces, `/config?section=targets&edit=<name>` lists those
interfaces in a table. Enable or Disable on a row writes that
interface onto the target, or removes it, then returns to the same
edit screen. The last monitored interface cannot be disabled, because
SNMP requires at least one. SNMP Discover on the same edit screen
walks the agent with the form credentials, or with the saved community
or passwords when those fields are left blank, and replaces the
interface list with the names the agent reports. Names with spaces or
parentheses are stored as a single-token identifier, and the original
device name is kept as `label`. The target form also has a Label field
for each interface. Metrics, thresholds, and labels stay
on interfaces that still exist. A failed discovery leaves
the saved config unchanged. Manual interface fields on the target form
still work, and saving other target fields keeps the current interface
list. An unnamed entry is edited and deleted
by its address. Forms send a CSRF token. JSON and `/api/` writes send
`X-Barnacle-Request: 1`. Homepage graphs can be turned on or off for a chosen
target, or edited as JSON. A save still writes pretty-printed JSON. Deleting or re-addressing an entry that
another target depends on, or that a `homeGraphs` series names, is
refused and the error names those references. Save uses the same
validation as `barnacle check`, then replaces the active file
by writing a temporary file in the config directory and renaming it. A
bind mount of the file alone, rather than the directory, still fails
with the directory-mount error. Each different save keeps the previous
bytes in `config/history/`. The page lists those revisions and can make
one active again. Twenty revisions are kept.

"Save active as name" writes `configs/<name>.json` in the per-IP shape.
That is the directory `scripts/dev.sh config list` reads, mounted at
`/configs` in the dev container. Restoring a name from the editor loads
a current or `v0.2.0` file, makes it the active file, and applies it
without restarting the container. The named file itself is left as it
was until it is saved again. `dev.sh config restore` still restarts.

Targets, checks, host stats, the ping burst, the poll interval, alert
rules, and trap credentials apply on the next poll or the next packet.
Changing `listen`, `storagePath`, `auth`, or the syslog and trap socket
addresses is saved and takes effect after a restart. The dev stack does
not set `BARNACLE_LISTEN` for a normal `up`, so the saved `listen` is
the address `restart` binds. `--bind` and `--port` write that field and
do not pin the environment. `BARNACLE_DEV_BIND`, `BARNACLE_DEV_PORT`,
and `BARNACLE_LISTEN` do pin the container, and the pin stays until the
next `up` that does not set one. The process keeps serving the editor
on the address it already bound. New SSH monitors
need a host-key pin from `/preflight` before they can be saved. A
preflight failure is not saved.

`/probe` runs the discovery steps against a host or IP before anything
is written. Checked suggestions are merged into the existing entry for
that address, or into one new entry when none exists. A target scan at
`/device/<ip>/scan` uses the same confirmation: checked ping, SNMP,
SSH, HTTP, and DNS suggestions are saved onto that IP's single entry
by `POST /device/<ip>/scan/apply`. A scan does not write config until
the operator applies. Settings already saved on that entry are kept,
and applying the same suggestions again does not duplicate them. A
second probe of the same host inside ten seconds is refused. A target
suggestion, including Starlink, has a Display choice. Graph saves avg
and loss on that target.

On the preflight page, Install key posts to `/preflight/install` and
asks for a login user and a password.
Those fields start empty. The password is used for one SSH session and
is not written to the config, the metric store, or the log. Over plain
HTTP the request is accepted only from a loopback address. Use HTTPS
before sending a password to a Barnacle that listens beyond localhost.
The password can install the monitoring key for a different account
with `sudo -S`, and the smartctl sudoers drop-in when SMART is selected.
If the key is written and only that sudoers drop-in fails, the key stays
installed and preflight still runs, with a warning that includes the
sudoers line to add by hand. Windows targets are not supported yet.

## Uplinks

Add a target such as the gateway, `8.8.8.8`, or the Starlink dish, set
Display to graph, and pick min, avg, max, or loss. Those boxes are the
Uplink graph fieldset on the target form. With no metric checked, a
graph target is saved as avg and loss. A Status target keeps the
metrics it already has; they are drawn only when Display is graph.

## Stop

```bash
scripts/dev.sh down
```

Containers are removed. `stack.env` is removed, so the next `up` starts
from the default port, bind, and switches. The dev directory, including
config and metrics, is kept.

## Grafana and host stats

```bash
scripts/dev.sh up --grafana
scripts/dev.sh up --host-stats
scripts/dev.sh up --no-grafana --no-host-stats
scripts/dev.sh config new workstation --host --ping 192.0.2.1=gateway
```

`scripts/dev.sh up` without those flags turns Grafana and the host
mounts off, including when an earlier `up` had turned them on.
`--no-grafana` and `--no-host-stats` do that when
`BARNACLE_DEV_GRAFANA` or `BARNACLE_DEV_HOST_STATS` is still `1`. When
both an on flag and its `--no-` form are present, the last one wins.
`down` forgets the choice, so the next `up` starts with both off.

Grafana listens on `http://127.0.0.1:3000/` (anonymous viewer, or
`admin` / `admin`). It uses the provisioned Barnacle dashboard. The
datasource URL is the dev UI, and its `timeInterval` is `30s`, the
default poll interval. To embed panels in Barnacle, set
`graphRenderer` to `grafana` and `grafana.url` to `http://127.0.0.1:3000`
in the config, with `allowEmbedding` true. With `auth.mode` set to
`local`, give that datasource HTTP Basic credentials for a configured
user. The Prometheus API answers 401, not a redirect to `/login`, when
those credentials are missing.

`--host-stats` adds `compose.dev.host.yaml`, which bind-mounts the
host's `/proc` and `/sys` read-only at `/host/proc` and `/host/sys`.
Stats stay on the container until the config sets `host.enabled` and
those paths. `--host` writes those fields.

## Useful overrides

| Variable | Default |
| --- | --- |
| `BARNACLE_DEV_DIR` | `$XDG_DATA_HOME/barnacle-dev` or `~/.local/share/barnacle-dev` |
| `BARNACLE_DEV_PORT` | `8080`; set, it pins `BARNACLE_LISTEN` |
| `BARNACLE_DEV_BIND` | `127.0.0.1`; set, it pins `BARNACLE_LISTEN` |
| `BARNACLE_DEV_GRAFANA` | unset off; `1` on; `0` off |
| `BARNACLE_DEV_GRAFANA_PORT` | `3000` |
| `BARNACLE_DEV_HOST_STATS` | unset off; `1` on; `0` off |
| `BARNACLE_DEV_IMAGE` | `barnacle:dev` |
| `BARNACLE_DEV_PROJECT` | `barnacle-dev` |
| `BARNACLE_DEV_SKIP_BUILD` | unset; `1` reuses the image |
| `BARNACLE_LISTEN` | unset; set, it pins the process listen address |
| `BARNACLE_DEBUG` | unset; `1` or `true` logs each dropped alert from the null notifier |

`up` records the port, bind address, any listen pin, Grafana port, and
the Grafana and host-stat switches in `stack.env`. `restart`, `logs`,
and `status` read that file so they follow the stack that is up.
`down` deletes it. Flags on `up` win over the environment.

Grafana and the host mounts are decided by each `up`. They are off
unless this invocation asks for them. `restart` does not turn them on
or off by itself.

The process binds `listen` from the active config. `--bind` and
`--port` rewrite that field. `BARNACLE_DEV_BIND`, `BARNACLE_DEV_PORT`,
and `BARNACLE_LISTEN` export `BARNACLE_LISTEN` for containers created
by that `up` and leave the file alone. `restart` reloads the process
in the existing container, so a saved listen address is used when no
pin was set, and an env pin stays until the next `up` without one.

## Golden captures

Real-device parser inputs are written with `barnacle capture` from the
repository root. The command redacts hostnames, IP addresses, serial
numbers, MAC addresses, and usernames, then writes a file under
`internal/parse/testdata/` whose first line is `# source: ...`. It
refuses to write if a secret-looking string is still present (a private
key, a password, a token, or an access key). Pass `--hostname` for each
single-label hostname and `--username` for each account name besides
the SSH user. `--source` is one public line naming the device and OS.
Dotted names other than `localhost` and `*.example` are rewritten.
Existing files are kept unless `--force` is set.

```bash
barnacle capture profile \
  --address 127.0.0.1 --user "$USER" --key "$HOME/.ssh/barnacle" \
  --profile linux --hostname "$(hostname)" --name workstation \
  --source "Linux Mint workstation" --dir internal/parse/testdata

barnacle capture smart \
  --address 127.0.0.1 --user "$USER" --key "$HOME/.ssh/barnacle" \
  --profile linux --device /dev/sda --hostname "$(hostname)" \
  --name workstation --source "Linux Mint workstation disk" \
  --dir internal/parse/testdata

logger -n 127.0.0.1 -P 514 "barnacle-capture"
barnacle capture syslog \
  --from http://127.0.0.1:8080 --hostname "$(hostname)" \
  --name workstation --source "Linux Mint workstation, logger" \
  --dir internal/parse/testdata
```

Profile and SMART open SSH to this workstation (localhost or its LAN
address). `logger` sends one line to the Barnacle that is already
publishing port 514, and `--from` reads that received row back from
`/logs`. Profile output is split into one input per section
(`loadavg-workstation.input`, `proc-stat-workstation.input`, and the
rest of that poll). SMART lands in `smart-ata-workstation.input` or
`smart-nvme-workstation.input`. Syslog lands in
`syslog-workstation.input`. Those names match the fuzz seed globs, so
`go test` runs them. `--file` and `--listen` still accept a raw
datagram when Barnacle is not the receiver. The exact image commands
are in [the release checklist](release-checklist.md).

## Soak

`scripts/soak.sh` samples RSS, CPU, and bytes written to the storage
volume for an ephemeral store and an on-disk store. It uses
`compose.yaml` as project `barnacle-soak`, so it does not replace a
live container named `barnacle`. The report records the host arch, OS,
kernel, CPU model, and image digest. The default is 30 minutes per
mode. The file is `docs/soak/<date>-<digest-short>.md`.

```bash
scripts/soak.sh --duration 30m
scripts/soak.sh --modes disk --duration 30m
scripts/soak.sh --dry
```

`--modes` is a comma-separated list, `ephemeral`, `disk`, or both
(the default), so one store mode can be repeated on its own. The
container runs as UID 10001 and replaces `config.json` by rename. Before
each phase the script stops the stack and resets ownership of the
temporary work directory, or the next write fails with permission
denied. A failed phase still writes the report and the script exits
non-zero. Later modes are not started.

`--dry` samples for 20 seconds per mode and writes the report under
`$TMPDIR`. `scripts/test.sh integration` runs that dry mode. For
v0.1.0 the long run is the owner's amd64 workstation. The Raspberry Pi
soak is a post-0.1.0 follow-up. The tag steps are in
[the release checklist](release-checklist.md).

## CI

`scripts/dev-smoke.sh` brings the stack up with a generated config whose
ping target is an Alpine container, fetches the home page, and
round-trips save, restore, export, and import. It also checks that an
invalid config is refused and that
[`deploy/examples/lan.json`](../deploy/examples/lan.json) matches
`config new` for the documentation addresses.

The smoke is `scripts/test.sh dev`. It is not part of `all`, so a
default `scripts/test.sh` does not run it. The amd64 GitHub Actions job
runs `scripts/test.sh all dev` after the `barnacle:ci` image exists.
`scripts/stack.test.sh` checks the production volume mounts and the
dev-script toggle and listen decisions without starting the stack.
`scripts/test.sh unit` runs it before `go test`.
