# Owner-approval bot review

Date: 2027-01-02  
Repo: `seanmcadam/barnacle`  
Spec: [docs/specs/2027-01-01-rules-to-checks.md](../specs/2027-01-01-rules-to-checks.md)  
Run under test: [CI 53225836963](https://github.com/seanmcadam/barnacle/actions/runs/53225836963) on `0322-rules-to-checks` at `4e5d18f`

This note records whether the credential available to this builder can approve a waiting `owner-approval` deployment.

## Environment at test time

`GET /repos/seanmcadam/barnacle/environments/owner-approval` listed one protection rule:

- type `required_reviewers`
- reviewer `seanmcadam`
- `prevent_self_review`: false

`GET /repos/seanmcadam/barnacle/actions/runs/53225836963/pending_deployments` returned one pending deployment for environment `owner-approval` (id `32909477295`). `current_user_can_approve` was false. The reviewer list was `seanmcadam`.

`GET /repos/seanmcadam/barnacle/actions/runs/53225836963/approvals` returned `[]`.

## Credential

`gh auth status` reported account `cursor` and a token prefix `ghs_`, which is a GitHub App installation token. `GET /user` returned HTTP 403 `Resource not accessible by integration`. This credential does not act as the user `seanmcadam`.

No user token for `seanmcadam` was available to this run.

## Approval attempt

Request:

```text
POST /repos/seanmcadam/barnacle/actions/runs/53225836963/pending_deployments
state=approved
environment_ids[]=32909477295
comment=empirical bot approval test
```

Response: HTTP 403

```json
{"message":"Resource not accessible by integration","documentation_url":"https://docs.github.com/rest/actions/workflow-runs#review-pending-deployments-for-a-workflow-run","status":"403"}
```

After the request, `pending_deployments` still returned one pending deployment. The deployment stayed waiting.

## Limit

The GitHub App installation token used by this builder cannot approve the `owner-approval` deployment. The API rejected the review, and the job stayed pending.

This run could not test a bot token that GitHub treats as `seanmcadam`. `prevent_self_review` is false, so a credential that can act as that user might still approve. That path remains untested.

Later, the same run recorded an approval:

- login: `seanmcadam`
- state: `approved`
- environment: `owner-approval`
- comment: `Approved by Sean (PR #322: gremlins pin, new Actions)`

That record shows the `seanmcadam` account can approve the gate. It does not show whether the approver was Sean or a bot using that account. The installation token tested above still received HTTP 403.
