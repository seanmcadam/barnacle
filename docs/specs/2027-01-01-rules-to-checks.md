# Rules to checks

Date: 2027-01-01  
Status: Gate 1 approved, then updated with Sean’s final build decisions on 2027-01-01. See [Final build decisions](#final-build-decisions).  
Research: [docs/research/2027-01-01-lint-and-mutation-tools.md](../research/2027-01-01-lint-and-mutation-tools.md), [docs/research/2027-01-02-owner-approval-bot.md](../research/2027-01-02-owner-approval-bot.md)

## Gate 1 decisions

1. Tools: Gremlins `v0.10.2`, CI-only, pinned in `scripts/tools.json`, not in `go.mod`. Enable golangci-lint `unused` and `ineffassign`. Do not use go-mutesting.
2. Approval unlock: new-dependency and breaking-change checks pass only on an approval record only Sean can set: a label or review from `seanmcadam`, verified by CI. A PR-body statement is not enough.
3. Mutation gate: nightly, plus the `mutation` label and `workflow_dispatch`, is report-only until Sean sets a floor. After that it fails below the floor. Version bumps of existing modules are reported, not failed.
4. Scope: approve the 12 listed rules now. Add the remaining design-principles, project-goals, and empirical-research rules, each with a check or an explicit exemption, in a follow-up PR.

## Final build decisions

These replace the matching Gate 1 items.

1. Approval unlock: every bot acts on GitHub as `seanmcadam`, so a label or review from that login can be forged. Rule 2 and rule 10 use a GitHub Environment named `owner-approval` with Sean as the required reviewer. The policy job detects a new dependency or a breaking change. When either is detected, a job with `environment: owner-approval` must pass before the required check is green. Sean approves that deployment in the GitHub UI. When nothing is detected, that job is skipped. The single required status check depends on it. The `owner-approved` label and review logic are not used. `scripts/approvals.json` is not used.
2. `version.Label()`: prerelease tags are not releases. They keep the commit suffix. The tag check still accepts `vX.Y.Z-prerelease` as a valid annotated tag name.
3. Labels `mutation` and `owner-approved` exist. `owner-approved` is unused.
4. Policy scripts are Go under `scripts/policy`, with no new module.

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
- no new third-party dependency or breaking public change lands without Sean approving the `owner-approval` environment deployment

## Non-goals

- Implementing the checks on the spec PR. The build lands on a separate PR.
- Raising `COVERAGE_MIN` above 94.0, or chasing 100% statement coverage in this project.
- Changing the public CLI, config format, or license.
- Adding golangci-lint style linters that produced thousands of findings on current `main`.
- Putting mutation testers, ooze, or golangci-lint into `go.mod` as `require` or `tool` directives unless the owner later asks for that.
- Changing GitHub branch protection or rulesets. Those need repository-settings access this run does not have.
- Enforcing tradeoff order, smallest diffs, or “name data shapes first.”
- Mapping design-principles, project-goals, or empirical-research rule sets in this PR. Gate 1 decision 4 puts that mapping in a follow-up PR. See [Follow-up rule sets](#follow-up-rule-sets).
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
| Labels | `needs-review`, `mutation`, and `owner-approved` exist. `owner-approved` is unused |
| Branch protection | `GET /repos/seanmcadam/barnacle/branches/main/protection` returned 403. Rulesets list was empty. Whether `main` is protected is unconfirmed |

## Follow-up rule sets

The kickoff named twelve working rules. Gate 1 approved those twelve.

A follow-up PR maps the remaining design-principles, project-goals, and empirical-research rules. Each item in that PR gets a check or an explicit exemption. This spec does not invent those checks before that PR.

## Rule-to-check map

| # | Rule | Check type | Tool | Where it runs | How it fails / why it cannot be enforced |
| --- | --- | --- | --- | --- | --- |
| 1 | Config files are pretty-printed JSON where there is a choice. Compose and GitHub workflow files stay YAML. | File format check | Go program `scripts/policy` | PR CI, `scripts/test.sh` new `policy` stage | Fail if a tracked file in the [config file set](#rule-1-config-file-set) is not UTF-8, 2-space indent, and a trailing newline. Fail if a tracked file in the [YAML file set](#rule-1-yaml-file-set) is rewritten as JSON, or if a new Compose or workflow file uses a `.json` suffix. testdata payloads that copy an external protocol stay exempt. |
| 2 | Ask before adding a new third-party dependency. CI flags new modules, tools, Actions, and base images. | Diff check against the merge base, plus the `owner-approval` environment | Go program `scripts/policy`. Unlock: GitHub Environment `owner-approval` with required reviewer Sean | PR CI | The policy job detects a new `go.mod` `require`, `tool`, or `replace` path, a new `go.sum` module path, a new `scripts/tools.json` key or version pin, a new or changed GitHub Action `uses:` value, or a new or changed Dockerfile / workflow base image. Detection sets `needs_approval`. The `owner-approval` job then waits for Sean. The required check stays red until that job passes. A PR-body sentence is not an approval. Removals and version bumps of an existing Go module are reported and do not fail. Direct pushes to `main` skip the PR diff; branch protection covers that path. |
| 3 | Ask before changing the license. `LICENSE` holds the full GPL-2.0 text. README mentions GPL-2.0-only. | Content hash and string checks | In-repo script. Pin the current `LICENSE` sha256 | PR CI | Fail if `LICENSE` bytes change, if README loses `GPL-2.0-only` or the GPL-2.0-only sentence, or if a non-generated `.go` file lacks `SPDX-License-Identifier: GPL-2.0-only`. Generated `internal/collect/starlink/devicepb` stays excluded, matching `.golangci.json`. A license change needs an explicit owner-approved spec update that also updates the pinned hash. |
| 4 | SemVer: annotated tags `vMAJOR.MINOR.PATCH` (optional `-prerelease`). Runtime version string and ldflags fallback use the same format. | Tag check plus unit tests | Go program `scripts/policy`. Existing `internal/version` and `cmd/barnacle` tests, extended | Tag workflow on `v*` pushes. PR CI for source defaults and tests | Fail a `v*` tag that is lightweight, or whose name is not `vMAJOR.MINOR.PATCH` with an optional `-prerelease`. Fail if the untagged default is no longer `dev`, or if a release build’s `version=` value is not the tag. `Label()` treats only `vMAJOR.MINOR.PATCH` as a release. A prerelease keeps the commit suffix, for example `v1.2.3-rc.1 (995e0d0)`. |
| 5 | PR branch names are `NNNN-kebab-slug` (4-digit PR number). Optional tool prefix such as `cursor/` is allowed. | Branch name check | In-repo script reading `GITHUB_HEAD_REF` and the PR number from the event payload | PR CI | Fail when the head ref, after an optional `tool/` prefix, does not match `^[0-9]{4}-[a-z0-9]+(-[a-z0-9]+)*$`, or when the four digits are not the PR number. Push events to `main` skip this check. |
| 6 | Coverage as close to 100% as practical. Every PR states overall coverage before and after plus touched packages. Core bar: integration and failure-case tests plus mutation testing. | Existing coverage gate, PR-body check, mutation report | `scripts/coverage.sh` (already). PR-body script. Gremlins `v0.10.2`, CI-only | Coverage gate: every amd64 PR. Body check: every PR, including `edited`. Mutation: nightly, `workflow_dispatch`, and label `mutation` | Coverage below 94.0 already fails. New body check fails if the PR text lacks overall coverage before and after and a touched-package list. Docs-only PRs may state that coverage is unchanged. Mutation jobs write killed, lived, efficacy, and mutant coverage. Until Sean sets a floor, those jobs are report-only and do not fail on score. After Sean sets a floor, a score below that floor fails the job. Integration and failure-case tests already run in CI. |
| 7 | Tradeoff order: maintainability, then simplicity, performance, fewer dependencies. | None | Review | PR review | Cannot be enforced mechanically. A dependency-count check would fight rule 2 and would not measure maintainability. Reviewers apply the order. |
| 8 | Spec first. Research notes live in `docs/research/YYYY-MM-DD-topic.md`, linked from the PR. Throwaway prototype code stays out of `main`. | Path and PR-link check for research notes. Prototype ban is review | In-repo script | PR CI for research-note paths and PR body links when `docs/research/` or `docs/specs/` files change | Fail if a new research file is not named `docs/research/YYYY-MM-DD-topic.md`, or if the PR body does not link it. Fail if a new spec file is not named `docs/specs/YYYY-MM-DD-topic.md`. “Spec first” as a process rule, and “no prototype code on main,” stay review items: a checker cannot know whether a file is a prototype. |
| 9 | Builder bots never merge. PRs are labeled `needs-review`. Merge only after CI passes on the exact commit. | Label check plus required CI. Merge policy needs repo settings | In-repo label check. GitHub branch protection or ruleset | PR CI for the label, including `labeled` and `unlabeled`. Merge gate: repository settings | Fail if the PR lacks `needs-review`. The label exists. Required status checks and “require branches to be up to date” need admin. This run could not read branch protection (HTTP 403). Until those settings are confirmed, CI can fail the PR check, and merge remains a human action. |
| 10 | Do not break a public API, CLI flag, or config format without asking. | Snapshot and load tests, plus the `owner-approval` environment | Go program `scripts/policy`, plus a golden of CLI usage and flags | PR CI | The policy job fails immediately if `deploy/examples/lan.json`, `integration/config/config.json`, or `integration/ssh-config.json` no longer loads, or if live CLI usage differs from the golden. `integration/smart-ata.json` is a smartctl fixture, not a Barnacle config; it stays in the pretty-JSON set and is not loaded as a config. A golden file change versus the merge base sets `needs_approval` even when the new golden matches the new CLI. The `owner-approval` job must then pass. `dev-smoke.sh` already compares `lan.json` to canonical pretty JSON. A PR-body claim of owner approval does not pass. |
| 11 | Never push directly to `main`. | Branch protection | GitHub settings | Repository settings | CI on `push` to `main` cannot stop the push. Required: protect `main`, require PRs, require the CI checks. Needs admin. This run could not confirm whether protection is already on. |
| 12 | Smallest diff, name data shapes first. | None | Review | PR review | Cannot be enforced mechanically. Diff size limits punish generated files and coverage tests. Reviewers apply the rule. |

### Rule 1 config file set

These tracked JSON files are in scope:

- `deploy/examples/lan.json`
- `integration/config/config.json`
- `integration/ssh-config.json`
- `integration/smart-ata.json`
- `scripts/tools.json`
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
- `.github/workflows/tag.yml`
- `.github/workflows/mutation.yml`
- any new Compose or GitHub workflow file

## Approval unlock

Rule 2 and rule 10 use GitHub Environment `owner-approval`. A label or review from `seanmcadam` is not an unlock, because every bot acts as that login.

Flow:

1. The `policy` job runs `scripts/policy`. Hard failures (pretty JSON, license, branch name, PR body, `needs-review`, research links, unloadable config, CLI golden mismatch) fail that job.
2. If the policy job sees a new dependency or a CLI golden change versus the merge base, it sets output `needs_approval=true`.
3. Job `owner-approval` runs only when `needs_approval=true`. It uses `environment: owner-approval`. GitHub holds the job until the required reviewer approves the deployment.
4. Job `required` is the single required status check. It fails unless `GET /repos/{owner}/{repo}/environments/owner-approval` lists `seanmcadam` as a required reviewer. It passes only when `test`, `policy`, and, when needed, `owner-approval` succeed. When `needs_approval` is true, it also fails unless the workflow-run approvals API records an approval by `seanmcadam` for environment `owner-approval`. A skipped `owner-approval` job is success when `needs_approval` is not true.

When nothing is detected, `owner-approval` is skipped and Sean is not asked.

The builder installation token cannot approve a pending `owner-approval` deployment. On 2027-01-02, `POST /repos/seanmcadam/barnacle/actions/runs/53225836963/pending_deployments` returned HTTP 403 `Resource not accessible by integration`, and the deployment stayed pending. See [docs/research/2027-01-02-owner-approval-bot.md](../research/2027-01-02-owner-approval-bot.md). A token that GitHub treats as `seanmcadam` was not available to test. `prevent_self_review` is false, so that path is still open if such a token exists.

### Environment setup (Sean, admin)

1. Open the repository Settings → Environments → New environment.
2. Name: `owner-approval`.
3. Enable Required reviewers and add `seanmcadam`.
4. Deployment branches: All branches. Do not restrict to `main`, because the approval runs on pull-request branches.
5. Do not add environment secrets for this gate.
6. After the environment exists, protect `main` and set the required status check to `required`.

Until the environment exists, a PR that needs approval fails the `owner-approval` job.

## golangci-lint

Keep the current pin (`v2.16.0`) and the current required set (`errcheck`, `govet`, `staticcheck`). Current `main` reports 0 issues.

Gate 1 approved enabling these in the first build PR, because `main` is already clean:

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

Gate 1 approved Gremlins `v0.10.2` as a CI-only binary, pinned in `scripts/tools.json` next to golangci-lint. Do not add it to `go.mod`. Do not use go-mutesting.

Cadence:

- Nightly workflow, beside the existing fuzz and bench jobs
- `workflow_dispatch`
- PR label `mutation`. The workflow trigger is `pull_request` types `labeled` and `synchronize`, and the job runs only when the label is present. The label exists.

Do not run mutation testing on every PR. `internal/collect` alone took 6 minutes 3 seconds with `--schemata` on the research VM. A whole-module run would miss the “under 5 extra minutes per PR” budget.

First packages: `internal/updown` and `internal/collect`. Later expand by package as nightly time allows.

Gate, stated once:

1. Nightly, `workflow_dispatch`, and label `mutation` write killed, lived, efficacy, and mutant coverage.
2. Those jobs are report-only until Sean sets a floor. They do not fail on score before that.
3. After Sean sets a floor, a score below that floor fails the job.
4. Default PR CI does not run mutation testing.
5. Research numbers, for later floor-setting: `internal/updown` efficacy 83.33%, `internal/collect` 75.50%.

## Proposed CI shape

Add one `policy` stage to `scripts/test.sh`. CI runs policy in its own job with full git history. The stage runs `scripts/policy` for rules 1, 2, 3, 4 (source and tests), 5, 6 (PR body), 8 (paths), 9 (label), and 10 (config load and CLI golden).

Change `.github/workflows/ci.yml` `pull_request` triggers to include `opened`, `synchronize`, `reopened`, `edited`, `labeled`, and `unlabeled`, so body and label checks re-run when those change.

Add jobs `owner-approval` and `required` as described in [Approval unlock](#approval-unlock).

Keep mutation testing in `.github/workflows/mutation.yml`, on the nightly schedule, `workflow_dispatch`, and the `mutation` label.

Keep the coverage gate as it is.

Target: the new PR checks add well under 5 minutes. File, diff, and golden checks should take seconds. Extra golangci-lint linters `unused` and `ineffassign` should stay inside the current lint stage.

## Acceptance criteria

AC-1. Rule 1: compact JSON in `scripts/tools.json` or `deploy/examples/lan.json` fails the policy stage. A pretty-printed in-scope file passes. Rewriting `compose.yaml` or `.github/workflows/ci.yml` as JSON fails. Exempt testdata payloads may stay compact.

AC-2. Rule 2: a PR that adds a new `go.mod` `require`, `replace`, `tool`, `go.sum` module, `scripts/tools.json` pin, GitHub Action, or base image sets `needs_approval` and waits on environment `owner-approval`. The required check stays red until Sean approves that deployment, and it stays red unless that environment lists `seanmcadam` as a required reviewer. A PR-body approval sentence does not pass. A PR that only bumps an existing module reports the bump and passes.

AC-3. Rule 3: a one-byte change to `LICENSE` fails. Removal of `GPL-2.0-only` from README fails. A non-generated `.go` file that lacks `SPDX-License-Identifier: GPL-2.0-only` fails. Current `LICENSE` sha256 stays pinned.

AC-4. Rule 4: a lightweight tag, or a tag named `v1.0` or `1.0.0`, fails the tag check. An annotated tag `v1.2.3` or `v1.2.3-rc.1` passes the name check. An untagged build still prints `version=dev`. A tagged image prints `version=` plus the tag. `Label()` for `v1.2.3-rc.1` keeps the commit suffix.

AC-5. Rule 5: branch `planted-bugs` fails. Branch `0320-rules-to-checks-spec` fails for PR 321 because the four digits are not the PR number. Branch `0321-rules-to-checks-spec` passes for PR 321. Branch `cursor/0321-rules-to-checks-spec` also passes.

AC-6. Rule 6: `COVERAGE_MIN=94.0` still fails a drop below the floor. A PR body without before/after overall coverage and touched packages fails, unless the body states that the PR is docs-only and coverage is unchanged. Nightly, `workflow_dispatch`, and label `mutation` run Gremlins and write killed, lived, efficacy, and mutant coverage for `internal/updown` and `internal/collect`. Until Sean sets a floor, those jobs do not fail on score. After Sean sets a floor, a score below that floor fails.

AC-7. Rule 8: a research file named `docs/research/notes.md` fails. A correctly named research file whose PR body does not link it fails. `docs/research/2027-01-01-lint-and-mutation-tools.md` passes when the PR body links it.

AC-8. Rule 9: a PR without `needs-review` fails. Adding or removing the label re-runs the check. Merge remains blocked until required CI is green on the exact commit, once branch protection is confirmed.

AC-9. Rule 10: renaming `barnacle check --print` to `--canonical` fails the CLI golden check. A config example that no longer unmarshals fails the load check. A CLI golden change versus the merge base sets `needs_approval` and waits on `owner-approval`. A PR-body approval sentence does not pass. Existing examples on current `main` pass.

AC-10. Rules 7 and 12 stay review items. The spec and the PR template or contributing note say so. The follow-up rule sets are mapped in a later PR.

AC-11. golangci-lint still passes on `main` after enabling `unused` and `ineffassign`. The lint pin stays in `scripts/tools.json`.

AC-12. Measure CI time from the GitHub Actions job duration of `test (ubuntu-24.04)` on the implementing PR, compared with the latest successful `main` run of that same job. The increase must be under 5 minutes. The job log must also print the policy-stage elapsed seconds. Mutation testing stays off the default PR path.

AC-13. Planted bugs on a throwaway branch, after the checks exist. For each bug, the named check must fail. Other existing tests may also fail; the demonstration records the named check.

| Bug | Plant | Named check that must fail |
| --- | --- | --- |
| B1 | Rewrite `deploy/examples/lan.json` as compact one-line JSON | Rule 1 pretty-JSON policy check |
| B2 | Add `require github.com/google/uuid v1.6.0` to `go.mod` and the matching `go.sum` lines, without using the module and without Sean approving `owner-approval` | Rule 2 detection plus the `owner-approval` / `required` jobs |
| B3 | Change the README License sentence from GPL-2.0-only to MIT, and leave `LICENSE` in place | Rule 3 README license check |
| B4 | Change the Dockerfile default from `ARG VERSION=dev` so an untagged build can print `version=latest` | `internal/version.TestDockerfileVersionDefault` |
| B5 | Rename CLI flag `check --print` to `check --canonical` | Rule 10 CLI golden |
| B6 | Change `internal/updown/updown.go` so `downAfter < 1` becomes `downAfter < 0` | No behavioral check can fail. `downAfter == 0` still marks the target down on the first failure, because the next comparison is `streak < downAfter`. `TestThresholdsBelowOneClampToOne` passes on the changed tree. Gremlins `CONDITIONALS_BOUNDARY` at `updown.go:67:15` lives on the clean tree as well: `downAfter <= 1` still assigns 1. The demonstration records that equivalent mutant and a completed Gremlins run |

B4’s named check is the Dockerfile unit test. The policy stage also fails when `ARG VERSION=dev` is missing.

B6 is an equivalent change, not a logic bug the tests can catch. B1 through B5 are the original five policy bugs. The throwaway branch is never merged. Leave the branch for review. A draft PR is opened only if pull-request checks need one, then closed. B2’s `github.com/google/uuid` module exists only on that throwaway branch. The B6 demonstration does not set the standing mutation floor.

AC-14. This spec PR contains only the two docs named in the request. The build PR implements the approved checks.

## CI time budget

Current amd64 PR CI is about 11 minutes. The budget for new default PR checks is under 5 extra minutes, measured as in AC-12.

Expected cost of the policy stage: seconds.  
Expected cost of `unused` and `ineffassign`: small, inside the existing lint stage (research baseline lint was 68 seconds cold on the research VM).  
Mutation testing of `internal/collect` was 6 minutes 3 seconds. That stays nightly, `workflow_dispatch`, or the `mutation` label.

If a later whole-module mutation run exceeds the nightly window, keep the package allow-list and publish the score rather than stretching PR CI.

## Rollback plan

Each check lands in git as scripts, tests, workflow edits, and docs. Rollback is `git revert` of the implementing PR.

- Policy scripts: revert the stage; CI returns to the current `lint fmt vet unit docker integration` set.
- golangci-lint enablement: restore `.golangci.json`.
- Gremlins: remove the nightly job and the `scripts/tools.json` pin. No `go.mod` change to undo if the pin stays CI-only.
- Coverage floor: leave `COVERAGE_MIN=94.0` unchanged in this project.
- License hash pin: revert the script. `LICENSE` itself is unchanged by the checks.
- Approval unlock: revert the `owner-approval` and `required` jobs with the policy stage. Sean can delete the environment.
- Label and branch protection: those are settings. Turning a ruleset off is an owner action.

If a check is noisy, disable that one script or linter without reverting the rest.

## Dependencies the build phase would add

Gate 1 approved the tools below.

| Item | Version | Where it lives | Why |
| --- | --- | --- | --- |
| Gremlins | `v0.10.2` | CI-only binary, pin in `scripts/tools.json`. Not `go.mod` | Mutation testing |
| golangci-lint | already `v2.16.0` | already CI-only | Enable `unused` and `ineffassign` in the existing binary |
| Policy checker | in-repo Go under `scripts/policy` | same module, no new `require` | Rules 1–6, 8–10 |
| `github.com/google/uuid` | `v1.6.0` | throwaway planted-bug branch only | B2 demonstration. Not proposed for `main` |

No new `go.mod` `require` is proposed for `main`. go-mutesting is not used.

## Repository settings the owner may need to change

These need admin. This run could not read branch protection.

1. Keep environment `owner-approval` with required reviewer `seanmcadam` and deployment branches set to all branches. CI fails `required` unless that environment lists `seanmcadam` as a required reviewer. See [Environment setup](#environment-setup-sean-admin).
2. `needs-review` and `mutation` already exist. Keep them. `owner-approved` is unused.
3. Protect `main`: require a pull request, require the status check `required`, require branches to be up to date, block force-push.
4. Optionally require the `needs-review` label through a ruleset. The CI label check is the in-repo half.
5. Keep merge as a human action. Builder bots do not merge.

## Open questions

A. Confirm `main` branch protection, since this run received HTTP 403 on the protection API?

B. Supply the design-principles, project-goals, and empirical-research rule texts for the follow-up mapping PR?
