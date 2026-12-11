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
  config/keys/          key store, mounted at /config/keys
  data/                 metric store when storagePath is /data
  configs/<name>.json   named configs
  stack.env             port, bind address, Grafana, host-stat mounts
```

`BARNACLE_DEV_DIR` moves that directory. `local/` inside the checkout is
gitignored if you point the variable there. Do not commit files from it.
Saved configs are pretty JSON, the same bytes `barnacle check --print`
writes. A later config editor can read and write `config/config.json` and
`configs/<name>.json` directly. Restart the process after replacing the
active file. `scripts/dev.sh restart` does that.

`barnacle check` validates one file and does not create it, open the
store, or start collectors. `scripts/dev.sh` runs that command in the
image built from this tree, so the check matches the binary that will
serve the UI. A failed check does not replace the active file.

The container uses the host network so fping, DNS, HTTP, and SNMP can
reach LAN addresses. It runs as root because ICMP needs `NET_RAW`. The
UI binds `127.0.0.1:8080` unless you change it, so it is not published
on the LAN. `--bind 0.0.0.0` listens on every interface. Stop a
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
active file, and restarts the container when it is already up.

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
the container is up. `import` only stores a named file. `export` writes
one JSON file, or `-` for stdout. `config check` validates the active
file, or a path you pass.

## Stop

```bash
scripts/dev.sh down
```

Containers are removed. The dev directory is kept.

## Grafana and host stats

```bash
scripts/dev.sh up --grafana
scripts/dev.sh up --host-stats
scripts/dev.sh config new workstation --host --ping 192.0.2.1=gateway
```

Grafana listens on `http://127.0.0.1:3000/` (anonymous viewer, or
`admin` / `admin`). It uses the provisioned Barnacle dashboard. The
datasource URL is the dev UI. To embed panels in Barnacle, set
`graphRenderer` to `grafana` and `grafana.url` to `http://127.0.0.1:3000`
in the config, with `allowEmbedding` true.

`--host-stats` bind-mounts the host's `/proc` and `/sys` read-only.
Stats stay on the container until the config sets `host.enabled` and
the `/host/proc` and `/host/sys` paths. `--host` writes those fields.

## Useful overrides

| Variable | Default |
| --- | --- |
| `BARNACLE_DEV_DIR` | `$XDG_DATA_HOME/barnacle-dev` or `~/.local/share/barnacle-dev` |
| `BARNACLE_DEV_PORT` | `8080` |
| `BARNACLE_DEV_BIND` | `127.0.0.1` |
| `BARNACLE_DEV_GRAFANA_PORT` | `3000` |
| `BARNACLE_DEV_IMAGE` | `barnacle:dev` |
| `BARNACLE_DEV_PROJECT` | `barnacle-dev` |
| `BARNACLE_DEV_SKIP_BUILD` | unset; `1` reuses the image |

`up` records the port, bind address, Grafana switch, and host-stat
switch in `stack.env`. Later commands read that file. Environment
variables override it. Flags on `up` win and are saved.

Port changes need `scripts/dev.sh up`. `restart` keeps the previous
container settings and reloads the process.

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
