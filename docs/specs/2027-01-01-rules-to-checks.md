# Rules to checks

Date: 2027-01-01  
Status: draft for owner approval. This document is the spec. Implementation waits on that approval.  
Research: [docs/research/2027-01-01-lint-and-mutation-tools.md](../research/2027-01-01-lint-and-mutation-tools.md)

## Problem

Barnacle already runs a strong CI set: `gofmt`, `go vet`, golangci-lint (`errcheck`, `govet`, `staticcheck`), race tests, a 94.0% coverage floor, image smoke, and Compose integration. Several working rules still live only in review comments and PR prose:

- pretty-printed JSON for files people edit
- owner approval before a new third-party module
- GPL-2.0-only license text
- SemVer tags and the runtime version string
- PR branch names
- coverage reported on every PR
- public CLI, flag, and config compatibility
- review-before-merge and no direct pushes to `main`

A later build phase should turn every rule that a type, lint, test, or CI check can enforce into that check. Rules that are judgment calls stay review items, and the spec says so.

## Goal

Map each working rule named in the kickoff to a concrete check, or to an explicit statement that the rule cannot be enforced mechanically. After the owner approves this spec, a later PR implements the checks. A later throwaway branch plants bugs and records which named check catches each one.

Success looks like:

- a PR that violates a checkable rule fails CI with a named error
- a PR that follows the rules stays inside the CI time budget
- mutation testing runs on a slower cadence and reports a score
- no new third-party dependency lands without a committed approval record that the owner reviews

## Non-goals

- Implementing the checks in this PR. This run is spec and research only.
- Raising `COVERAGE_MIN` above 94.0, or chasing 100% statement coverage in this project.
- Changing the public CLI, config format, or license.
- Adding golangci-lint style linters that produced thousands of findings on current `main`.
- Putting mutation testers, ooze, or golangci-lint into `go.mod` as `require` or `tool` directives unless the owner later asks for that.
- Changing GitHub branch protection or rulesets. Those need repository-settings access this run does not have.
- Enforcing tradeoff order, smallest diffs, or “name data shapes first.”
- Mapping design-principles, project-goals, or empirical-research rule sets that were not in the kickoff list and are not in this repository. Those stay out of scope until the owner supplies the text. See [Out of scope rule sets](#out-of-scope-rule-sets).
- Merging this PR. The owner reviews it.

## Current baseline

Measured on `main` at `f222838` (merge of #319), with label state updated after this PR was opened:

| Item | Current state |
| --- | --- |
| Go | `go 1.27.5` in `go.mod` |
| Lint | `.golangci.json`: `errcheck`, `govet`, `staticcheck`. Pin `scripts/tools.json` `golangciLint: v2.16.0` |
| Format / vet | `scripts/test.sh` stages `fmt` and `vet` |
| Coverage | `scripts/coverage.sh` with `COVERAGE_MIN=94.0`. Recent PRs report about 95.1% |
| Integration | `scripts/test.sh integration` plus soak `--dry` |
| Example config | `scripts/dev-smoke.sh` already checks that `deploy/examples/lan.json` matches `barnacle check --print` |
| Config docs | `internal/config.TestConfigDocExamples` loads complete examples from `docs/config.md` |
| Version | `internal/version.Version` defaults to `dev`. Dockerfile ldflags set `Version`, `Commit`, `Date`. `Label()` treats `MAJOR.MINOR.PATCH` as a release and prefixes `v` |
| License | `LICENSE` is the GPL-2.0 text (sha256 `edaef632cbb643e4e7a221717a6c441a4c1a7c918e6e4d56debc3d8739b233f6`). README License section names GPL-2.0-only. Go files carry `SPDX-License-Identifier: GPL-2.0-only` |
| CI time | PR #319 CI: `test (ubuntu-24.04)` about 11 minutes, `test (ubuntu-24.04-arm)` about 5 minutes |
| Branch names | Recent PRs already use `NNNN-kebab-slug` (`0319-adopt-resolves-alert`) |
| Labels | `needs-review` exists on the repository as of PR #321. `mutation` does not exist yet |
| Branch protection | `GET /repos/seanmcadam/barnacle/branches/main/protection` returned 403. Rulesets list was empty. Whether `main` is protected is unconfirmed |

## Out of scope rule sets

The kickoff named twelve working rules. This spec maps those twelve.

A later review asked about other rule sets: design-principles items (large delete or rewrite, versioning-scheme change, language choice explained in the PR, direct push to `dev`), most project-goals rules, and most empirical-research rules. Those texts are not in this repository and were not in the kickoff list. This spec does not invent checks for unnamed rules. If the owner supplies those texts, a later spec revision can map each item to a check or an exemption.

Until then:

| Topic named in review | Status in this spec |
| --- | --- |
| Large delete or rewrite | Out of scope. Review item if the owner adds the rule |
| Versioning-scheme change | Partly covered by rule 4 for tags and the runtime version string. A broader scheme change stays review |
| Language choice explained in the PR | Out of scope. Review item if the owner adds the rule |
| Direct push to `dev` | Out of scope. This repository’s default branch is `main`. Rule 11 covers `main` |
| Project-goals rules beyond the twelve | Out of scope until the owner supplies the list |
| Empirical-research rules beyond rule 8 | Out of scope until the owner supplies the list. Rule 8 covers research-note path and PR link |

## Rule-to-check map

| # | Rule | Check type | Tool | Where it runs | How it fails / why it cannot be enforced |
| --- | --- | --- | --- | --- | --- |
| 1 | Config files are pretty-printed JSON where there is a choice. Compose and GitHub workflow files stay YAML. | File format check | In-repo script (Python 3 or a small Go program under `scripts/`). Optional later: `barnacle check --print` for Barnacle config files | PR CI, `scripts/test.sh` new `policy` stage | Fail if a tracked file in the [config file set](#rule-1-config-file-set) is not UTF-8, 2-space indent, and a trailing newline. Fail if a tracked file in the [YAML file set](#rule-1-yaml-file-set) is rewritten as JSON, or if a new Compose or workflow file uses a `.json` suffix. testdata payloads that copy an external protocol stay exempt. |
| 2 | Ask before adding a new third-party dependency. CI flags new modules, tools, Actions, and base images. | Diff check against the merge base, plus a committed approval record | In-repo script using `git diff`. Approval record: pretty-printed `scripts/approvals.json` | PR CI | Fail when the PR adds a `go.mod` `require`, `tool`, or `replace` path, a new `go.sum` module path, a new `scripts/tools.json` key or version pin, a new or changed GitHub Action `uses:` value, or a new or changed Dockerfile / workflow base image, unless that identifier is listed in `scripts/approvals.json` on the same commit. A PR-body sentence is not an approval. The owner reviews the approval-record diff before merge. Removals and version bumps of an existing Go module are reported and do not fail, unless the owner later wants bumps to fail too. Direct pushes to `main` skip the PR diff; branch protection covers that path. |
| 3 | Ask before changing the license. `LICENSE` holds the full GPL-2.0 text. README mentions GPL-2.0-only. | Content hash and string checks | In-repo script. Pin the current `LICENSE` sha256 | PR CI | Fail if `LICENSE` bytes change, if README loses `GPL-2.0-only` or the GPL-2.0-only sentence, or if a non-generated `.go` file lacks `SPDX-License-Identifier: GPL-2.0-only`. Generated `internal/collect/starlink/devicepb` stays excluded, matching `.golangci.json`. A license change needs an explicit owner-approved spec update that also updates the pinned hash. |
| 4 | SemVer: annotated tags `vMAJOR.MINOR.PATCH` (optional `-prerelease`). Runtime version string and ldflags fallback use the same format. | Tag check plus unit tests | In-repo script for tags. Existing `internal/version` and `cmd/barnacle` tests, extended | Tag workflow on `v*` pushes. PR CI for source defaults and tests | Fail a `v*` tag that is lightweight, or whose name is not `vMAJOR.MINOR.PATCH` with an optional `-prerelease`. Fail if the untagged default is no longer `dev`, or if a release build’s `version=` value is not the tag. Current `Label()` accepts `MAJOR.MINOR.PATCH` and not `-prerelease`. Open question D decides whether prerelease labels keep the commit suffix. |
| 5 | PR branch names are `NNNN-kebab-slug` (4-digit PR number). Optional tool prefix such as `cursor/` is allowed. | Branch name check | In-repo script reading `GITHUB_HEAD_REF` and the PR number from the event payload | PR CI | Fail when the head ref, after an optional `tool/` prefix, does not match `^[0-9]{4}-[a-z0-9]+(-[a-z0-9]+)*$`, or when the four digits are not the PR number. Push events to `main` skip this check. |
| 6 | Coverage as close to 100% as practical. Every PR states overall coverage before and after plus touched packages. Core bar: integration and failure-case tests plus mutation testing. | Existing coverage gate, PR-body check, nightly mutation report | `scripts/coverage.sh` (already). PR-body script. Gremlins (proposed, CI-only) | Coverage gate: every amd64 PR. Body check: every PR, including `edited`. Mutation: nightly and `workflow_dispatch`. Label `mutation` is optional after the owner creates it | Coverage below 94.0 already fails. New body check fails if the PR text lacks overall coverage before and after and a touched-package list. Docs-only PRs may state that coverage is unchanged. Mutation jobs write killed, lived, efficacy, and mutant coverage. The first recorded run is a baseline and does not fail on score. A later owner-approved floor may fail the nightly job if efficacy drops. Until that floor exists, PRs do not fail on mutation score. Integration and failure-case tests already run in CI. |
| 7 | Tradeoff order: maintainability, then simplicity, performance, fewer dependencies. | None | Review | PR review | Cannot be enforced mechanically. A dependency-count check would fight rule 2 and would not measure maintainability. Reviewers apply the order. |
| 8 | Spec first. Research notes live in `docs/research/YYYY-MM-DD-topic.md`, linked from the PR. Throwaway prototype code stays out of `main`. | Path and PR-link check for research notes. Prototype ban is review | In-repo script | PR CI for research-note paths and PR body links when `docs/research/` or `docs/specs/` files change | Fail if a new research file is not named `docs/research/YYYY-MM-DD-topic.md`, or if the PR body does not link it. Fail if a new spec file is not named `docs/specs/YYYY-MM-DD-topic.md`. “Spec first” as a process rule, and “no prototype code on main,” stay review items: a checker cannot know whether a file is a prototype. |
| 9 | Builder bots never merge. PRs are labeled `needs-review`. Merge only after CI passes on the exact commit. | Label check plus required CI. Merge policy needs repo settings | In-repo label check. GitHub branch protection or ruleset | PR CI for the label, including `labeled` and `unlabeled`. Merge gate: repository settings | Fail if the PR lacks `needs-review`. The label exists. Required status checks and “require branches to be up to date” need admin. This run could not read branch protection (HTTP 403). Until those settings are confirmed, CI can fail the PR check, and merge remains a human action. |
| 10 | Do not break a public API, CLI flag, or config format without asking. | Snapshot and load tests | Go tests already in tree, plus a new golden of CLI usage and flags | PR CI unit stage | Fail if `barnacle` usage, `check --print`, or capture flags change without a golden update in the same diff. Fail if `deploy/examples/lan.json`, `integration/config/config.json`, `integration/ssh-config.json`, `integration/smart-ata.json`, or `docs/config.md` complete examples no longer load. `dev-smoke.sh` already compares `lan.json` to canonical pretty JSON; the unit stage should load the same files so the arm64 job also sees a break. A PR-body claim of owner approval does not pass the check. The golden or loader change is the visible ask; the owner approves it by reviewing and merging. |
| 11 | Never push directly to `main`. | Branch protection | GitHub settings | Repository settings | CI on `push` to `main` cannot stop the push. Required: protect `main`, require PRs, require the CI checks. Needs admin. This run could not confirm whether protection is already on. |
| 12 | Smallest diff, name data shapes first. | None | Review | PR review | Cannot be enforced mechanically. Diff size limits punish generated files and coverage tests. Reviewers apply the rule. |

### Rule 1 config file set

These tracked JSON files are in scope:

- `deploy/examples/lan.json`
- `integration/config/config.json`
- `integration/ssh-config.json`
- `integration/smart-ata.json`
- `scripts/tools.json`
- `scripts/approvals.json` (when the build phase adds it)
- `.golangci.json`
- any new `*.json` file under `deploy/`, `integration/`, or `scripts/`

Exempt:

- `internal/web/testdata/labels.json`
- `internal/web/testdata/query_range.json`
- other testdata that copies an external protocol payload

A new JSON file outside the exempt testdata paths is in scope unless the implementing PR adds it to the exempt list with a reason.

### Rule 1 YAML file set

These tracked files stay YAML:

- `compose.yaml`
- `compose.dev.yaml`
- `compose.dev.host.yaml`
- `integration/compose.yaml`
- `integration/compose.ssh.yaml`
- `.github/workflows/ci.yml`
- `.github/workflows/docker.yml`
- `.github/workflows/nightly.yml`
- any new Compose or GitHub workflow file

## Approval record

CI cannot prove that the owner typed an approval. It can require a committed, reviewable record.

Proposed file: `scripts/approvals.json`, pretty-printed, listing approved identifiers for:

- Go module paths
- `scripts/tools.json` pins
- GitHub Actions `uses:` values
- Dockerfile and workflow base images

A new identifier fails CI until that same commit lists it in `scripts/approvals.json`. The owner reviews that file as part of the PR. A builder can edit the file; the owner still has to merge the PR. A PR-body claim alone does not pass.

## golangci-lint

Keep the current pin (`v2.16.0`) and the current required set (`errcheck`, `govet`, `staticcheck`). Current `main` reports 0 issues.

Build-phase recommendation, based on the research counts:

Enable immediately, because `main` is already clean:

- `unused`
- `ineffassign`

Enable after a small cleanup PR, because findings are few and mostly real:

- `copyloopvar` (3)
- `wastedassign` (4)
- `errorlint` (15, of which 4 are non-test)
- `errchkjson` (4)
- `nilerr` (7; several look like intentional `return nil` after logging)

Leave off as merge gates until a dedicated cleanup, because current `main` is noisy:

- `bodyclose` (468, all in tests)
- `gosec` (295, 76 outside tests; many are path, permission, and integer-conversion reports)
- `revive` (231)
- `modernize` (206)
- `noctx` (192, 6 outside tests)
- `contextcheck` (86)
- style and complexity linters (`wsl_v5` 18420, `exhaustruct_v5` 4595, and the rest of the style set)

`depguard` and `gomodguard_v2` can later encode an allow-list of current modules. Rule 2’s diff check is the better first gate, because it flags *new* modules without rewriting every import.

Custom golangci-lint plugins are out of scope. The policy checks above are scripts, which keeps the lint binary unchanged.

## Mutation testing

Use Gremlins `v0.10.2` as a CI-only binary, pinned in `scripts/tools.json` next to golangci-lint. Do not add it to `go.mod`.

Cadence:

- Nightly workflow, beside the existing fuzz and bench jobs
- `workflow_dispatch`
- Optional PR label `mutation` after the owner creates that label. The workflow trigger is `pull_request` types `labeled` and `synchronize`, and the job runs only when the label is present

Do not run mutation testing on every PR. `internal/collect` alone took 6 minutes 3 seconds with `--schemata` on the research VM. A whole-module run would miss the “under 5 extra minutes per PR” budget.

First packages: `internal/updown` and `internal/collect`. Later expand by package as nightly time allows.

Gate, stated once:

1. The first successful nightly writes the baseline efficacy and mutant coverage. That run does not fail on score.
2. Later nightlies keep writing the report. They fail on score only after the owner approves a floor at or below the recorded baseline.
3. Default PR CI does not run mutation testing and does not fail on mutation score.
4. Research baselines, if the owner wants them as the starting numbers: `internal/updown` efficacy 83.33%, `internal/collect` 75.50%.

## Proposed CI shape

Add one `policy` stage to `scripts/test.sh` and run it on both CI matrices. The stage runs the in-repo scripts for rules 1, 2, 3, 4 (source and tests), 5, 6 (PR body), 8 (paths), 9 (label), and 10 (config load and CLI golden).

Change `.github/workflows/ci.yml` `pull_request` triggers to include `opened`, `synchronize`, `reopened`, `edited`, `labeled`, and `unlabeled`, so body and label checks re-run when those change.

Keep mutation testing in `.github/workflows/nightly.yml`, plus `workflow_dispatch`, plus the optional `mutation` label job.

Keep the coverage gate as it is.

Target: the new PR checks add well under 5 minutes. File, diff, and golden checks should take seconds. Extra golangci-lint linters `unused` and `ineffassign` should stay inside the current lint stage.

## Acceptance criteria

AC-1. Rule 1: compact JSON in `scripts/tools.json` or `deploy/examples/lan.json` fails the policy stage. A pretty-printed in-scope file passes. Rewriting `compose.yaml` or `.github/workflows/ci.yml` as JSON fails. Exempt testdata payloads may stay compact.

AC-2. Rule 2: a PR that adds a new `go.mod` `require`, `replace`, `tool`, `go.sum` module, `scripts/tools.json` pin, GitHub Action, or base image fails unless `scripts/approvals.json` on that commit lists the identifier. A PR-body approval sentence does not pass. A PR that only bumps an existing module reports the bump and passes, unless the owner later chooses to fail bumps too.

AC-3. Rule 3: a one-byte change to `LICENSE` fails. Removal of `GPL-2.0-only` from README fails. A non-generated `.go` file that lacks `SPDX-License-Identifier: GPL-2.0-only` fails. Current `LICENSE` sha256 stays pinned.

AC-4. Rule 4: a lightweight tag, or a tag named `v1.0` or `1.0.0`, fails the tag check. An annotated tag `v1.2.3` or `v1.2.3-rc.1` passes the name check. An untagged build still prints `version=dev`. A tagged image prints `version=` plus the tag. Whether `Label()` treats a prerelease as a release label waits on open question D.

AC-5. Rule 5: branch `planted-bugs` fails. Branch `0320-rules-to-checks-spec` fails for PR 321 because the four digits are not the PR number. Branch `0321-rules-to-checks-spec` passes for PR 321. Branch `cursor/0321-rules-to-checks-spec` also passes.

AC-6. Rule 6: `COVERAGE_MIN=94.0` still fails a drop below the floor. A PR body without before/after overall coverage and touched packages fails, unless the body states that the PR is docs-only and coverage is unchanged. Nightly Gremlins writes killed, lived, efficacy, and mutant coverage for `internal/updown` and `internal/collect`. The first successful nightly does not fail on score.

AC-7. Rule 8: a research file named `docs/research/notes.md` fails. A correctly named research file whose PR body does not link it fails. `docs/research/2027-01-01-lint-and-mutation-tools.md` passes when the PR body links it.

AC-8. Rule 9: a PR without `needs-review` fails. Adding or removing the label re-runs the check. Merge remains blocked until required CI is green on the exact commit, once branch protection is confirmed.

AC-9. Rule 10: renaming `barnacle check --print` to `--canonical` fails the CLI golden. A config example that no longer unmarshals fails the load test. A PR-body approval sentence without a golden or loader change does not pass a real break. Existing examples on current `main` pass.

AC-10. Rules 7 and 12 stay review items. The spec and the PR template or contributing note say so. The out-of-scope rule sets stay review items until the owner supplies their text.

AC-11. golangci-lint still passes on `main` after enabling `unused` and `ineffassign`. The lint pin stays in `scripts/tools.json`.

AC-12. Measure CI time from the GitHub Actions job duration of `test (ubuntu-24.04)` on the implementing PR, compared with the latest successful `main` run of that same job. The increase must be under 5 minutes. The job log must also print the policy-stage elapsed seconds. Mutation testing stays off the default PR path.

AC-13. Planted bugs on a throwaway branch, after the checks exist. For each bug, the named check must fail. Other existing tests may also fail; the demonstration records the named check.

| Bug | Plant | Named check that must fail |
| --- | --- | --- |
| B1 | Rewrite `deploy/examples/lan.json` as compact one-line JSON | Rule 1 pretty-JSON policy check |
| B2 | Add `require github.com/google/uuid v1.6.0` to `go.mod` and the matching `go.sum` lines, without using the module and without an approvals-file entry | Rule 2 dependency diff check |
| B3 | Change the README License sentence from GPL-2.0-only to MIT, and leave `LICENSE` in place | Rule 3 README license check |
| B4 | Change the Dockerfile / ldflags fallback so an untagged build prints `version=latest` | Rule 4 version unit test |
| B5 | Rename CLI flag `check --print` to `check --canonical` | Rule 10 CLI golden |
| B6 | Change `internal/updown/updown.go` so `state.Streak < downAfter` becomes `state.Streak <= downAfter` | `go test ./internal/updown`. A Gremlins run on that branch must also complete and report killed / lived counts for `internal/updown` |

B6 is the mutation demonstration. B1 through B5 are the original five policy bugs. The throwaway branch is never merged. After the demonstration, delete it. B2’s `github.com/google/uuid` module exists only on that throwaway branch.

AC-14. This spec PR contains only the two docs named in the request. No check implementation lands until the owner approves.

## CI time budget

Current amd64 PR CI is about 11 minutes. The budget for new default PR checks is under 5 extra minutes, measured as in AC-12.

Expected cost of the policy stage: seconds.  
Expected cost of `unused` and `ineffassign`: small, inside the existing lint stage (research baseline lint was 68 seconds cold on the research VM).  
Mutation testing of `internal/collect` was 6 minutes 3 seconds. That stays nightly, `workflow_dispatch`, or the optional `mutation` label.

If a later whole-module mutation run exceeds the nightly window, keep the package allow-list and publish the score rather than stretching PR CI.

## Rollback plan

Each check lands in git as scripts, tests, workflow edits, and docs. Rollback is `git revert` of the implementing PR.

- Policy scripts: revert the stage; CI returns to the current `lint fmt vet unit docker integration` set.
- golangci-lint enablement: restore `.golangci.json`.
- Gremlins: remove the nightly job and the `scripts/tools.json` pin. No `go.mod` change to undo if the pin stays CI-only.
- Coverage floor: leave `COVERAGE_MIN=94.0` unchanged in this project.
- License hash pin: revert the script. `LICENSE` itself is unchanged by the checks.
- Approval record: revert `scripts/approvals.json` with the policy stage.
- Label and branch protection: those are settings. Turning a ruleset off is an owner action.

If a check is noisy, disable that one script or linter without reverting the rest.

## Dependencies the build phase would add

Each item needs owner approval before the build PR adds it.

| Item | Version | Where it lives | Why |
| --- | --- | --- | --- |
| Gremlins | `v0.10.2` | CI-only binary, pin in `scripts/tools.json`. Not `go.mod` | Mutation testing |
| golangci-lint | already `v2.16.0` | already CI-only | Extra linters ship inside the same binary. No new download besides the existing pin |
| Python 3 | already required by `scripts/coverage.sh` | already on CI | Policy scripts can use it. A Go program under `scripts/` is the alternative and adds no module |
| `github.com/google/uuid` | `v1.6.0` | throwaway planted-bug branch only | B2 demonstration. Not proposed for `main` |

No new `go.mod` `require` is proposed for `main`. A `go tool` directive for Gremlins would add Gremlins and its modules to `go.mod` / `go.sum`; this spec rejects that unless the owner prefers it.

Runner-up mutation tester, if Gremlins is rejected: avito-tech/go-mutesting, also CI-only. Details are in the research note.

## Repository settings the owner may need to change

These need admin. This run could not read branch protection.

1. `needs-review` already exists. Keep it.
2. Create label `mutation` if the owner wants the optional PR trigger.
3. Protect `main`: require a pull request, require CI checks `test (ubuntu-24.04)` and `test (ubuntu-24.04-arm)`, require branches to be up to date, block force-push.
4. Optionally require the `needs-review` label through a ruleset. The CI label check is the in-repo half.
5. Keep merge as a human action. Builder bots do not merge.

## Open questions

A. Approve Gremlins `v0.10.2` as a CI-only pin in `scripts/tools.json`, with mutation testing nightly, on `workflow_dispatch`, and optionally on label `mutation`?

B. Enable `unused` and `ineffassign` in the first build PR, and leave `errorlint`, `gosec`, `revive`, and `noctx` for later cleanup?

C. Should a version bump of an existing module fail CI, or only a newly added module path?

D. Should `internal/version.Label()` treat `vMAJOR.MINOR.PATCH-prerelease` as a release label?

E. Confirm `main` branch protection, since this run received HTTP 403 on the protection API? Create `mutation` if the optional PR trigger is wanted?

F. Prefer policy scripts in Python 3 (already a coverage dependency) or in Go under `scripts/`?

G. Supply the design-principles, project-goals, and empirical-research rule texts if those sets should be mapped in a later spec revision?
