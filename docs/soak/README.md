# Soak reports

`scripts/soak.sh` writes one file here per run:

```text
docs/soak/<date>-<digest-short>.md
```

The file has a Markdown table and a JSON result: RSS, CPU, and bytes
written, for ephemeral storage and for an on-disk store, plus the host
arch, OS, kernel, CPU model, and the image digest those numbers came
from. The v0.1.0 soak is the owner's amd64 workstation. The Raspberry
Pi soak in requirement 1.3 is a post-0.1.0 follow-up. A `--dry` run
from CI writes a temp file instead of this directory.

Commit the workstation report with the release. Copy its numbers into
`docs/release-notes/v0.1.0.md`.
