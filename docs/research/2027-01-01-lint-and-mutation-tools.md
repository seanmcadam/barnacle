# Lint and mutation tools

Date: 2027-01-01  
Repo: `seanmcadam/barnacle` at `f222838` (`main` after #319)  
Spec: [docs/specs/2027-01-01-rules-to-checks.md](../specs/2027-01-01-rules-to-checks.md)

This note records what this run actually executed. Prototype modules and tool installs stayed outside the Barnacle tree.

## Environment

| Item | Value |
| --- | --- |
| Host | Linux x86_64, 4 CPUs |
| Go | `go1.27.5 linux/amd64` (matches `go.mod`) |
| Docker | not installed on this VM. CI normally runs Go stages inside `golang:1.27.5`. This run used host Go |
| golangci-lint | `v2.16.0`, same pin as `scripts/tools.json`, checksum-verified release tarball, built with go1.27.4 |
| gcc | present, so `go test -race` can run later; mutation runs used plain `go test` |

Issue counts below used `--max-issues-per-linter=0 --max-same-issues=0 --uniq-by-line=false`, so the numbers are full counts.

## golangci-lint

### Current config

`.golangci.json` enables `errcheck`, `govet`, and `staticcheck`, with generated `internal/collect/starlink/devicepb` excluded.

```text
golangci-lint run --config .golangci.json
0 issues.
elapsed 67.8s
```

### Candidate correctness and policy linters

One run enabled the current three plus unused, ineffassign, bodyclose, errorlint, copyloopvar, durationcheck, nilerr, nilnesserr, noctx, unconvert, wastedassign, nolintlint, thelper, usetesting, errname, contextcheck, fatcontext, musttag, gocheckcompilerdirectives, gosec, errchkjson, exhaustive, gocritic, revive, misspell, modernize, protogetter, canonicalheader, forcetypeassert, makezero, asciicheck, bidichk, depguard, gomoddirectives, forbidigo, containedctx, reassign.

Elapsed: 18.1s (warm cache). Total issues: 2686.

| Linter | Findings | Notes |
| --- | ---: | --- |
| depguard | 1091 | Default deny-all. Unusable until an allow-list exists |
| bodyclose | 468 | All 468 in `_test.go`. Production HTTP paths already close bodies |
| gosec | 295 | 219 test, 76 non-test. Top codes: G304, G306, G124, G302, G301, G115 |
| revive | 231 | 131 test, 100 non-test. Unused parameters, `min`/`max` redefines |
| modernize | 206 | 132 test, 74 non-test. `range` over int, `slices.Contains` |
| noctx | 192 | 186 test, 6 non-test (`Listen`, `ListenPacket`, `exec.Command`) |
| contextcheck | 86 | Mostly web resolve paths |
| thelper | 51 | 47 in `internal/storage/storagetest` |
| errorlint | 15 | 11 test, 4 non-test |
| exhaustive | 8 | Includes gosnmp enums |
| forcetypeassert | 8 | All in tests in the sample |
| gocritic | 8 | if-else chains, one off-by-one hint |
| nilerr | 7 | Several `return nil` after a logged read error |
| errchkjson | 4 | Unchecked `json.Marshal` / `Encode` |
| errname | 4 | `errString`, `errNoPath` |
| wastedassign | 4 | Web editor and probe paths |
| copyloopvar | 3 | Leftover Go 1.22 loop copies |
| misspell | 3 | `routeros` flagged as `routers` (false positive) |
| containedctx | 2 | Test fakes holding a context |

Linters in that set with **0** findings: `errcheck`, `govet`, `staticcheck`, `unused`, `ineffassign`, `durationcheck`, `nilnesserr`, `unconvert`, `nolintlint`, `usetesting`, `fatcontext`, `musttag`, `gocheckcompilerdirectives`, `protogetter`, `canonicalheader`, `makezero`, `asciicheck`, `bidichk`, `gomoddirectives`, `forbidigo`, `reassign`.

A second run kept `bodyclose`, `gosec`, and `noctx` off `_test.go`. Elapsed 10.5s. Remaining: gosec 76, noctx 6, plus the small correctness linters that still analyze tests.

### Style and complexity linters

Elapsed 6.6s. Total issues: 35644.

| Linter | Findings |
| --- | ---: |
| wsl_v5 | 18420 |
| exhaustruct_v5 | 4595 |
| nlreturn | 2717 |
| goconst | 2537 |
| paralleltest | 2012 |
| varnamelen | 1650 |
| lll | 1006 |
| cyclop | 652 |
| mnd | 564 |
| wrapcheck | 544 |
| funlen | 325 |
| testpackage | 190 |
| gocognit | 150 |
| gocyclo | 90 |
| maintidx | 61 |
| gochecknoglobals | 45 |
| unparam | 42 |
| nestif | 24 |
| dupl | 9 |
| prealloc | 7 |
| interfacebloat | 2 |
| tparallel | 2 |

`godot`, `nakedret`, `gochecknoinits`, `whitespace`, and `godox` reported 0 in that run.

### Lint decision

Keep `errcheck`, `govet`, `staticcheck`. Add `unused` and `ineffassign` in the build phase: both are already clean.

Do not turn the style set into a merge gate. Do not enable `gosec`, `revive`, `noctx`, `bodyclose`, or `modernize` as merge gates until a cleanup PR exists.

`misspell` needs an ignore for `routeros` before it can gate.

## Mutation testers

Three tools were evaluated: Gremlins, avito-tech/go-mutesting, and ooze. zimmski/go-mutesting is the unmaintained ancestor of the Avito fork.

### Maintenance and Go 1.27

| Tool | Latest seen | Go line | Maintenance | How it enters a repo |
| --- | --- | --- | --- | --- |
| Gremlins `github.com/go-gremlins/gremlins` | v0.10.2, 2026-12-24 | `go 1.27.0` in its `go.mod` | Active 0.x project. Schemata landed in 0.10.0 | `go install` or a release binary. `go get -tool` would edit `go.mod` |
| go-mutesting `github.com/avito-tech/go-mutesting` | tag v2.3.1 on 2026-12-26; `master` `go 1.27` | tagged module path is still unversioned, so `go install ...@v2.3.1` failed. `go install ...@master` succeeded (`v0.0.0-20261002081621-9ce5f731e321`) | Fork is active enough to release; OpenSSF maintained score was 0/10 in the public scorecard snapshot | Binary install |
| ooze `github.com/gtramontina/ooze` | v0.2.0 via `go get`; no GitHub releases | `go 1.25.0`, toolchain `go1.26.6` | README claims support through the current Go release. It ran on 1.27.5 | Library: `go get` adds ooze and testify to `go.mod` |

Gremlins documents that 0.x flags can change between minors. Any CI pin must be exact.

### Package test times (warm-up)

| Package | Command | Elapsed |
| --- | --- | --- |
| `internal/updown` | `go test -count=1 ./internal/updown` | 2.6s first compile, tests 0.003s |
| `internal/collect` | `go test -count=1 ./internal/collect` | 53.3s first run (module download), tests 0.204s for the root package only. The mutation run covers subpackages too |

### Gremlins v0.10.2

Install: `go install github.com/go-gremlins/gremlins/cmd/gremlins@v0.10.2`.

`internal/updown` dry-run: 12 runnable mutants, 0 not covered, 2.2s.  
`internal/updown` with `--schemata`:

```text
Killed: 10, Lived: 2, Not covered: 0
Test efficacy: 83.33% (10/12)
Mutator coverage: 100.00% (12/12)
elapsed 1.6s
```

The two lived mutants are `CONDITIONALS_BOUNDARY` at `updown.go:67` (`downAfter < 1`) and `updown.go:70` (`upAfter < 1`). `TestThresholdsBelowOneClampToOne` passes `0` and `-1`. Changing `<` to `<=` still clamps those values, and no test passes the value `1`.

`internal/collect` dry-run: 1555 runnable, 167 not covered, mutator coverage 90.30%, elapsed 66.2s.  
`internal/collect` with `--schemata`:

```text
Schemata: 1523 mutant(s) ran against the schema build, 32 fell back
Mutation testing completed in 6 minutes 3 seconds
Killed: 1165, Lived: 378, Not covered: 167
Timed out: 0, Run timed out: 10, Not viable: 0, Skipped: 0, Errored: 2
Test efficacy: 75.50% (1165/1543)
Mutator coverage: 90.23% (1543/1710)
elapsed 379.3s
```

Lived mutants by package:

| Package | Lived | Killed |
| --- | ---: | ---: |
| internal/collect/ssh | 137 | 331 |
| internal/collect/starlink | 61 | 98 |
| internal/collect/snmp | 42 | 138 |
| internal/collect/syslog | 31 | 110 |
| internal/collect/trap | 20 | 49 |
| internal/collect/smart | 15 | 74 |
| internal/collect/hoststat | 14 | 53 |
| internal/collect/listen/fake | 13 | 16 |
| internal/collect | 11 | 118 |
| internal/collect/http | 10 | 41 |
| internal/collect/dns | 7 | 47 |
| internal/collect/ping | 7 | 52 |
| internal/collect/ssh/fake | 4 | 14 |
| internal/collect/snmp/fake | 3 | 13 |
| internal/collect/starlink/fake | 3 | 5 |

Most `NOT COVERED` mutants (142) sit in generated `internal/collect/starlink/devicepb`.

Six minutes for one package tree is already over the 5-minute extra PR budget. Nightly or label-triggered is the fit.

### go-mutesting (Avito fork, master build)

`internal/updown`:

```text
The mutation score is 0.738095 (31 passed, 11 failed, 5 duplicated, 0 skipped, total is 42)
elapsed 18.2s
```

In this tool, `PASS` means the tests still passed, so the mutant lived. Killed = 11, lived = 31. Score 0.738 is the lived fraction. Efficacy in Gremlins terms would be 11/42 = 26.2%. The mutator set is larger than Gremlins’ default set, so the scores are not comparable. Runtime on this tiny package was 18s versus Gremlins 1.6s.

`internal/collect`: stopped at 480s. Partial output showed 161 `PASS` lines and 67 `FAIL` lines, plus compile errors such as `undefined: Collector` and `undefined: StoreKey` in `scheduler.go` / `identity.go`. The run did not finish, and some mutants did not type-check cleanly. That is a CI-fit problem.

Tagged `v2.3.1` could not be installed with `go install` because the module path lacks `/v2`.

### ooze v0.2.0

ooze wants a `go.mod` dependency and a `//go:build mutation` test. To keep Barnacle’s `go.mod` unchanged, this run copied `internal/updown`, `internal/clock`, and `internal/model` into `/tmp/ooze-updown` as module `example.com/oozeprobe`.

The test command was `go test ./updown`, so model mutants were judged only by updown tests.

```text
Killed:      31
Survived:    38
Score:     0.45 (minimum: 0.00)
elapsed 13.6s to 18.8s
```

On `updown/updown.go` alone: 18 killed, 8 lived, score 0.69. ooze counts a compile failure as killed. Several model arithmetic mutants failed to compile (`operator - not defined on string`) and counted as killed.

ooze ran on Go 1.27.5. It has no release binaries. Using it in Barnacle would add ooze, testify, and friends to `go.mod`, which rule 2 requires the owner to approve. Whole-module ooze was not run: each mutant copies the tree and re-runs tests, and `internal/collect` would be slower than Gremlins schemata.

## What was not tested, and why

- Whole-module Gremlins. `internal/collect` already took 6 minutes. A full-module run would not fit this research time-box, and it is the wrong default for PR CI.
- Gremlins without `--schemata` on `internal/collect`. Schemata is the CI-relevant mode; the dry-run already showed 1555 runnable mutants.
- go-mutesting on `internal/collect` to completion. The 8-minute cap expired, and the partial log already showed type errors.
- ooze on Barnacle’s real module, and ooze on `internal/collect`. That would have edited `go.mod` or needed a full copy of the repo. The isolated updown module was enough to judge Go 1.27.5 compatibility, speed, and the `go.mod` cost.
- golangci-lint inside the `golang:1.27.5` image. Docker was not available. Host Go matched the `go.mod` version.
- `gomodguard_v2` with a real allow-list. Rule 2’s diff check is the proposed first gate.
- Custom golangci-lint plugins.
- Mutation of packages other than `internal/updown` and `internal/collect`.
- Branch protection contents. The API returned 403.

## Decision

Gate 1 approved this choice on 2027-01-01.

**Gremlins v0.10.2**, installed as a CI-only binary and pinned in `scripts/tools.json`.

Reasons:

- It installed and ran on Go 1.27.5.
- It is actively released (0.10.2 on 2026-12-24).
- `--schemata` finished `internal/updown` in 1.6s and `internal/collect` in 6m 3s.
- It reports killed / lived / efficacy / mutant coverage and supports `--diff` for a later PR-scoped run.
- It stays out of `go.mod` if CI downloads the binary the same way `scripts/test.sh` already downloads golangci-lint.

Nightly plus `workflow_dispatch` plus label `mutation`. No default PR mutation job.

golangci-lint stays the lint runner. First extra linters: `unused`, `ineffassign`.

## Runner-up

Gate 1 decided not to use go-mutesting. The research runner-up remains:

**avito-tech/go-mutesting**, built from a pinned commit or a repaired release, CI-only.

It ran on `internal/updown` (18.2s) and offers more mutators. It lost because:

- tagged `v2.3.1` failed `go install` due to the module path
- `internal/updown` was about 10 times slower than Gremlins schemata
- `internal/collect` did not finish in 8 minutes and emitted `undefined:` compile errors

ooze is third. It worked on Go 1.27.5 in an isolated module, but it wants to be a `go.mod` dependency, has no release binaries, and judged mutants by re-running tests without Gremlins’ test selection.

## Build-phase dependency list

Owner approval is required for each new tool.

| Name | Proposed pin | go.mod? | Role |
| --- | --- | --- | --- |
| Gremlins | v0.10.2 | No. CI-only, `scripts/tools.json` | Mutation testing |
| golangci-lint | v2.16.0 (already pinned) | No | Existing lint binary; extra linters need no new download |
| go-mutesting | only if Gremlins is rejected | No. CI-only | Runner-up mutation tester |
| ooze | not proposed | Would add a module and testify | Rejected for this repo unless the owner wants a library-style mutation test |

No new Barnacle library dependency is proposed. Policy checks can be Python 3 scripts (Python 3 is already required by `scripts/coverage.sh`) or small Go programs under `scripts/` that use only the standard library.
