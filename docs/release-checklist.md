# v0.1.0 checklist

The upgrade test, the dry soak, the capture command, fuzz seeds, and the
nightly workflow are in the tree. These are the remaining steps, run on
the owner's amd64 Linux Mint workstation (Docker 29, Compose v2). Do not
tag until the soak report and the real-device captures are committed and
the placeholders in `docs/release-notes/v0.1.0.md` are filled in.

The Raspberry Pi soak in requirement 1.3 is a post-0.1.0 follow-up. It
is not part of this tag.

The soak uses compose project `barnacle-soak`. It does not replace a
container already named `barnacle`.

## Soak

From the checkout that contains `compose.yaml`. The default is 30
minutes per store mode. `--duration 30m` is the same default written out:

```bash
scripts/soak.sh --duration 30m
```

That starts `compose.yaml` twice (ephemeral storage, then an on-disk
store) and writes `docs/soak/<date>-<digest-short>.md` with the host
arch, OS, kernel, CPU model, and image digest.

Copy those fields and the table into `docs/release-notes/v0.1.0.md`,
replacing every `TODO_*` placeholder, and commit the report with the
notes.

## Real-device captures

From the repository root, with this workstation as the device. SSH is
to localhost (or this machine's LAN address). Syslog is one message
sent with `logger` to the Barnacle that is already running and
publishing port 514. Stop host `rsyslog` first if it owns 514. Mount
the checkout at `/work`. Replace the SSH key path if it is not
`~/.ssh/barnacle`. `--source` is a public device-and-OS line.

```bash
docker run --rm --network host \
  -v "$PWD":/work -w /work \
  -v "$HOME/.ssh/barnacle":/keys/barnacle:ro \
  ghcr.io/seanmcadam/barnacle:latest \
  capture profile \
  --address 127.0.0.1 \
  --user "$USER" \
  --key /keys/barnacle \
  --profile linux \
  --hostname "$(hostname)" \
  --name workstation \
  --source "Linux Mint workstation" \
  --dir internal/parse/testdata

docker run --rm --network host \
  -v "$PWD":/work -w /work \
  -v "$HOME/.ssh/barnacle":/keys/barnacle:ro \
  ghcr.io/seanmcadam/barnacle:latest \
  capture smart \
  --address 127.0.0.1 \
  --user "$USER" \
  --key /keys/barnacle \
  --profile linux \
  --device /dev/sda \
  --hostname "$(hostname)" \
  --name workstation \
  --source "Linux Mint workstation disk" \
  --dir internal/parse/testdata

logger -n 127.0.0.1 -P 514 "barnacle-capture"

docker run --rm --network host \
  -v "$PWD":/work -w /work \
  ghcr.io/seanmcadam/barnacle:latest \
  capture syslog \
  --from http://127.0.0.1:8080 \
  --hostname "$(hostname)" \
  --name workstation \
  --source "Linux Mint workstation, logger" \
  --dir internal/parse/testdata
```

The command refuses to write if a secret-looking string remains. Commit
the new `internal/parse/testdata/*.input` files. `go test` runs them as
fuzz seeds. Until the image is published, use a locally built image in
place of `ghcr.io/seanmcadam/barnacle:latest`.

## Exit boxes

In `docs/development-plan.md`, section "M10 Hardening and v0.1.0", check
the exit boxes once the soak report, the captures, and the tag below
are done. Leave the Raspberry Pi soak box as the post-0.1.0 follow-up
note until that hardware run exists.

## Tag

```bash
git tag -s v0.1.0 && git push origin v0.1.0
```

## GHCR

After the Docker workflow finishes on that tag, confirm these exist and
point at the same digest as the soak report:

- `ghcr.io/seanmcadam/barnacle:0.1.0`
- `ghcr.io/seanmcadam/barnacle:0.1`
- `ghcr.io/seanmcadam/barnacle:0`

```bash
docker buildx imagetools inspect ghcr.io/seanmcadam/barnacle:0.1.0
docker buildx imagetools inspect ghcr.io/seanmcadam/barnacle:0.1
docker buildx imagetools inspect ghcr.io/seanmcadam/barnacle:0
```
