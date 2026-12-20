# GitHub Actions: setup and placeholder secrets

**Planned, not built.** The owner's decisions of 2026-11-26 are §2 (C194,
C195) and the screens' §10 (C196). This doc extends
`gate/docs/design/github-actions.md` (C116, "the plan" below), whose runtime
it keeps: cloud jobs, the exchange, ephemeral tokens, job claims
(`docs/design/jwt-trust.md` replaced its OIDC trusts and job tokens). The screens are
`github-actions-screens.md`. The user guides are `gate/docs/github-actions.md`
(today, a stored token), `docs/guides/jwt-trust.md` (today, a cloud job set
up by hand) and `gate/docs/github-actions-planned.md` (this design, marked
planned). Terms are in `GLOSSARY.md`; §10 lists the new ones. "Unverified"
marks a claim not checked. GitHub facts were read on 2026-11-26; each
carries its link.

## 1. Goal

Setting a repo up is one command and a few taps, and its workflows keep
reading `${{ secrets.NAME }}`:

| Step | Who | Taps |
|---|---|---|
| `scro ci init` in the repo | the person or their agent | — |
| sign each proposed OIDC trust on the vault page | the person | one per trust |
| the placeholder secrets, written through scro | `scro ci init` | one approval for all |
| the workflow change, pushed through scro | `scro ci init` | one approval |
| merge the pull request | the person | one approval when an agent merges, none when the person does on GitHub |

## 2. The owner's decisions (2026-11-26)

1. **Today's path is documented, as interim.** A machine token in an
   Actions secret works today. On GitHub-hosted runners it names any
   address, since they get no static address (§3). The product still builds
   only the plan's OIDC path; this changes C116's "no stored machine
   token path" for the docs only.
2. **Placeholders live in the secrets, under the same names.** Existing
   `${{ secrets.NAME }}` keep working. The scro step also exports each
   placeholder as an env var of that name.
3. **`scro ci init` proposes and the vault page signs.** The CLI reads the
   workflow files and prints a **trust request**, a vault page link that
   fills the trust form, as a mint request fills the mint form (C150).
4. **Both writes go through scro.** The vaulted GitHub token gains
   Secrets read and write, and Workflows write while a repo is set up
   (§4.4). Each write asks.
5. **A push that changes a workflow file asks, on every branch** (§4.5),
   and Workflows stays on the token only while a repo is set up (§4.4).
6. **Values move by a new key or by an import workflow** (§4.6). The guide
   recommends a new key.
7. **A job whose ask outlived its hold** is approved, then re-run from a link
   on the approved screen (§4.8).
8. **The scro step is a JavaScript action in the public repo
   `dsfaccini/scro-action`.** It installs the published CLI and runs
   `scro ci`.
9. **The gate app gets a Workflows page,** with a run page under it
   (`github-actions-screens.md` §5.2, §5.3).
10. **The planned user guide is published on the docs site,** each section
    marked "Planned, not built".

## 3. Today, and why it is interim

`gate/docs/github-actions.md` is the stored token's guide. Its limits:

- The machine token lives in GitHub for up to 30 days
  (`SCRO_PROXY_MAX_TOKEN_TTL`, C46), readable by any step of a job that reads
  the secret.
- GitHub-hosted runners use 8,350 address ranges (`gh api meta`,
  2026-11-26); GitHub recommends against allowlisting them, and only larger
  runners on GitHub Enterprise Cloud get static addresses
  ([IP addresses](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#ip-addresses),
  [larger runners](https://docs.github.com/en/actions/how-tos/manage-runners/larger-runners/manage-larger-runners)).
  A first-use binding (C159) would refuse the second job, so the token names
  `0.0.0.0/0` and `::/0`.
- Tailscale's action joins each job as an ephemeral node with a new address
  ([ephemeral nodes](https://tailscale.com/kb/1111/ephemeral-nodes)), so on a
  tailnet the token names `100.64.0.0/10`.

The OIDC path removes the stored token: a job token is minted per job, lives
in memory, is bounded by a signed trust and ends with the job (the plan
§3.4).

## 4. The design

### 4.1 `scro ci init`

Runs in a checkout of the repo, on a machine whose machine token includes
the GitHub credential: the person's computer, or a machine whose
agent runs it.

1. **Reads.** The repo from `git remote`; its `id`, `owner.id` and
   `default_branch` with `GET /repos/{owner}/{repo}` through scro, an
   allowed read; the workflow files with the workflow scan's reader
   (`gate/packages/core/src/github/workflow-secrets.ts`, widened to report
   every job's secrets, `github-actions-screens.md` §3).
2. **Groups.** One proposed trust per group of workflows that read the same
   set of secrets (screens Q4), so a publish credential never reaches a
   workflow that runs on pull requests. A trust's `workflows` are the
   group's files; its `refs`, `environments` and `events` come from the
   files' `on:` and `environment:`; `runner_environment` from `runs-on`
   (`self-hosted` when a label says so); the machine name
   `ci-<repo>-<workflow>`, cut to D67's rule.
3. **Proposes.** Prints a trust request per group: a URL and, when short
   enough, a QR code (screens §4.1). The person signs each on the vault page.
4. **Collects.** Polls the agent host for each request's answer: the trust id
   and each placeholder secret's name and placeholder (screens §4.1,
   "Afterward").
5. **Writes the secrets.** Opens one approval ahead for every write it will
   make (§4.7), then sets each mapped secret to its placeholder, and
   `SCRO_PROXY` and `SCRO_CA` to the proxy host and the proxy CA, through
   scro with the vaulted token. The CA and the proxy host are no secret, but
   variables would need the token's Variables permission too; as secrets they
   ride the Secrets permission already granted, and the runner masks them.
6. **Writes the workflows.** On a new branch, adds `id-token: write` to each
   job's `permissions` and the scro step after `actions/checkout`, commits,
   pushes (it asks, §4.5) and opens a pull request (`pr.create`, allowed).
   It prints: merge it, then remove Workflows from the token.

Run again, it proposes only what changed: a new workflow, a new secret, a
trust whose files moved.

### 4.2 The trust request and the trust's `secrets`

`github-actions-screens.md` §4.1 designs the link, the form and the tap. Two
changes to the plan's trust record (§3.2 there):

- A signed member **`secrets`**: which Actions secrets, of the repo or its
  organization, hold which of the trust's credentials' placeholders (screens
  Q3). The CLI sets exactly those, and the gate tells a placeholder from a
  real value by it (screens §3).
- **No two trusts match one job** (screens Q5). The plan does not say which
  trust an exchange picks when two match; the vault page refuses an overlap
  and offers "Replaces the trust …".

An organization secret set to a placeholder reaches every repo that reads it.
A job no trust covers then sends the placeholder and fails at its call; the
form warns.

### 4.3 What the scro step does

The plan §3.7, with these changes from the facts of 2026-11-26:

- **A JavaScript action** (`runs.using: node24`), since only JavaScript and
  Docker actions get a post step
  ([metadata syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax)).
  It keeps the job token's id for the post step in `GITHUB_STATE`.
- **Env vars,** written to `GITHUB_ENV`, which reaches later steps only
  ([workflow commands](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#setting-an-environment-variable)):
  - `HTTPS_PROXY` and `https_proxy`, `NO_PROXY` and `no_proxy`, the same
    values: Go reads upper case first, curl, Node and `@actions/http-client`
    lower case first.
  - `NO_PROXY` in leading-dot form: `.actions.githubusercontent.com` and
    `.blob.core.windows.net`. The Azure storage SDK behind `actions/cache`
    and `actions/upload-artifact` matches a subdomain only that way, and
    `@actions/http-client` does not read `*.`.
  - `github.com`, `api.github.com` and `uploads.github.com` in `NO_PROXY`
    unless the trust holds a GitHub credential. Every GitHub preset host is
    named by a credential with a gate, so it is terminated for every token,
    and the proxy process drops the
    client's `Authorization` there (`proxy/docs/ARCHITECTURE.md`, "Request
    path" steps 2 and 7), so `GITHUB_TOKEN` cannot reach GitHub through it.
  - The CA files under `RUNNER_TEMP`, which the runner mounts into Docker
    actions and job containers and rewrites in each variable
    (`actions/runner` v2.338.2, `ContainerActionHandler.cs`,
    `ContainerStepHost`): `SSL_CERT_FILE` as a full bundle, since httpx
    replaces its roots with it; `REQUESTS_CA_BUNDLE`; `NODE_EXTRA_CA_CERTS`;
    `GIT_SSL_CAINFO` and `GIT_PROXY_SSL_CAINFO`, since git checks the proxy
    only with the latter.
  - `NODE_USE_ENV_PROXY=1`, which Node's `fetch` reads from 22.21 and 24.0
    and its `https` module from 22.21 and 24.5; the runner's default `node`
    is 22 and the action runtime 24
    ([runner image](https://github.com/actions/runner-images/blob/defaed523ed759d372cf758620ba2908d434c3be/images/ubuntu/Ubuntu2404-Readme.md)).
    The `https` module connects to the proxy without SNI, and the proxy
    listener's leaf for such a client names the proxy hosts (C203), so the
    proxy host must be the vault host or in `SCRO_PROXY_PROXY_HOSTS`.
    `127.0.0.1` joins `NO_PROXY`, since Node matches no range.
  - Each placeholder, by its secret's name.
- **The system trust store.** curl checks a TLS proxy only against its
  built-in store or `--proxy-cacert`, never `SSL_CERT_FILE` (curl 8.5.0 on
  the image, `src/tool_operate.c`). On GitHub-hosted Linux and macOS, which
  have passwordless sudo
  ([GitHub-hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)),
  the step adds the CA there. Elsewhere it says curl will not trust the
  proxy.
- **Masks** the job token; `add-mask` holds for the rest of the job.

### 4.4 The GitHub token's permissions

The GitHub preset's token page asks for write on contents, pull requests and
issues (`proxy/docs/testdata/github_token.json`). Setup needs two more
([fine-grained permissions](https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens)):

| Permission | What needs it | Kept |
|---|---|---|
| Secrets, read and write | `scro ci init`'s placeholder writes; the secrets lists the Workflows page reads (names and times, screens Q6) | for good: every `secret.write` asks, cap `none` (`gate/docs/actions.md`) |
| Workflows, write | the push of the workflow change; the import workflow (§4.6) | only while a repo is set up |

`GITHUB_TOKEN` has neither (no `secrets` or `workflows` key in
[`permissions`](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions)).
Environment secrets need the Environments permission and organization
secrets the organization's Secrets permission; `scro ci init` asks for them
only when a trust maps one.

Whether GitHub keeps a fine-grained token's value when its permissions
change is unverified; if not, the person replaces the credential on the
vault page. The GitHub preset's token page adds Secrets with the build;
Workflows stays off it.

### 4.5 A push that changes a workflow file asks

Today a push to a feature branch is allowed (`gate/README.md`, "Mode"), and
the token's missing Workflows permission is what stops an agent's branch
push from editing CI (`gate/docs/getting-started.md`, "What scro cannot
protect"). With Workflows on the token, that guard is gone. So:

- **A new default:** every write of a file under `.github/workflows/`, by a
  git push or by the contents API, asks, on every branch. The approval page
  lists the workflow files it changes.
- **The lookup.** The gate compares the push's old and new commits through
  the read-through fetch, as it does for default-branch pushes today
  (`defaultBranchPush` in `intent-facts.ts`), now for every push: one read
  per push, charged to the fetch budget. A failed or partial comparison
  asks (approval-options §6.5, "Unknown asks").
- **Relation to the `sensitive` condition** (C190). That condition covers
  every sensitive path, `.github/` and dependency files such as
  `package.json` among them (`sensitive-paths.ts`), and the gate looks it
  up only for a request that already asks. This rule needs a narrower
  condition, `workflowFiles`, so a feature branch's dependency change does
  not ask, and the lookup for pushes the policy allows: one default rule,
  `git.push * {workflowFiles: true} → ask`.
- With Workflows off the token, such a push asks, then GitHub refuses it;
  the approval page says so.

Ships before `scro ci init`, since it stands alone.

### 4.6 Moving values into the vault

GitHub never returns a secret's value through its API
([REST API, secrets](https://docs.github.com/en/rest/actions/secrets)); only
a running job can read one.

**A new key** (the guide's recommendation). The person makes a new key at
each provider, stores it on the vault page and revokes the old one once the
jobs pass. Anyone who could run a workflow may have copied the old value.

**The import workflow,** `scro ci import`:

1. Writes `.github/workflows/scro-import.yml`: `workflow_dispatch` only,
   one job per environment whose secrets it imports, and the import step's
   `env` holding `${{ toJSON(secrets) }}`, which gives every secret the job
   has, `github_token` included
   ([contexts](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#secrets-context)).
   The file must be on the default branch before it can be dispatched
   ([manually running a workflow](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)),
   so its push asks twice over: the default branch, and a workflow file.
2. Proposes a trust with no credential for it, whose job token reaches only
   the agent host's intake (C138).
3. The person opens an intake on the vault page (`intake.open`) and the CLI
   dispatches the workflow with the intake code as an input
   (`workflow.dispatch`, asks).
4. The job runs `scro import --from-actions --code "$CODE"`: a new
   credential source that reads the JSON, drops `github_token`, and uploads
   the rest encrypted to the page's key, as every source does (C6, C26).
   A dispatch input shows in the run's page to anyone who can read the repo;
   the code still works once, for an intake that only a machine token
   reaches.
5. The person seals on the vault page, and `scro ci init` maps the new
   credentials by name. The CLI deletes the import workflow (a push that
   asks).

The old keys stay valid at their providers, so the guide says to rotate
them.

### 4.7 One approval for several writes

The plan's approve ahead (§4.1 there) serves `scro ci init`'s secret writes
too: one pending approval names every write, repo and secret name, and each
write passes once under a grant scoped to its exact target. The gate cannot
read a sealed secret value, so the approval page says the values are the
placeholders `scro ci init` sealed and that scro cannot read them.

An approval opened ahead has no request record, and the vault page refuses
an approval without one today (C180). So the proxy process keeps an **ahead
record** of each approve-ahead call, which the page checks as it checks a
request record (screens Q12, §5.5). It moves from the plan's phase 3 to
phase 2, which `scro ci init` needs.

This lets `secret.write`, cap `none`, pass without its own approval. The
batch is not a wider reach: each write was listed by its exact target
before the tap (approval-options Q10 still holds for grants).

### 4.8 A job's ask after its hold

The flow is screens §5.6: the approved screen links to the run on GitHub,
and a job's approved request waits 1 h for its re-run instead of 15 min
(screens Q11), since the request hash leaves `run_attempt` out (the plan
§3.5).

## 5. Rejected

- **Placeholders in variables** (`vars.NAME`): every workflow would change
  `secrets.` to `vars.`. The owner chose secrets.
- **Env from the step only:** existing `${{ secrets.NAME }}` would break.
- **The person writes secrets and workflow files with their own login:** the
  owner chose scro, so each write asks and is audited.
- **The gate checks a sealed box to let a placeholder write through
  unasked** (screens Q7): a new crypto dependency in the gate for one tap
  at setup. Later, if setup taps prove a burden.
- **Environments with required reviewers or a custom deployment protection
  rule** as the approval: private repos get them only on GitHub Enterprise
  ([deployments and environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)).
- **A composite action:** no post step to end the job token.
- **Pinning a workflow file to its default-branch version:** CI runs the
  branch's code anyway, so the pin would not keep a branch's tests from
  using the trust's credentials.

## 6. Settled facts for the plan

The research of 2026-11-26 settles items of the plan's §10 "To verify":

- **Self-hosted job limit:** 5 days; a hosted job 6 h; a run 35 days
  ([limits](https://docs.github.com/en/actions/reference/limits)). A
  self-hosted trust's `ttl_s` cap can be 5 days.
- **`job_workflow_ref`** is present in jobs that use no reusable workflow and
  equals the workflow's own path: PyPI's verifier requires it, and PyPI
  accepts no reusable workflow
  ([warehouse `github.py`](https://github.com/pypi/warehouse/blob/fc0d8e618fab5afbf41786529b35ff1c5b29f1c2/warehouse/oidc/models/github.py)).
  GitHub's docs describe it only for reusable workflows.
- **Fork `pull_request`** gets no OIDC token
  ([PyPI security model](https://docs.pypi.org/trusted-publishers/security-model/)).
  `pull_request_target` and `workflow_run` very likely can mint one: GitHub
  gives both secrets and write tokens, and PyPI blocks
  `pull_request_target` by event name. Unverified from GitHub itself.
- **The OIDC token's lifetime** is 300 s, measured on a real job in December
  2026.
- **Job claims** gain `workflow_ref` and `run_number` (screens Q13).

## 7. Phases

The plan's §10, revised:

| Phase | Adds |
|---|---|
| 1 | Lock alerts. Built (C117) |
| 1b | The workflow-file push rule (§4.5) |
| 2 | The plan's phase 2, plus the trust request and `secrets` (§4.2), `scro ci init` (§4.1), the ahead record and one approval for several writes (§4.7), `dsfaccini/scro-action` (§4.3), the Workflows and run pages (screens §5) |
| 2b | `scro ci import` (§4.6) |
| 3 | The PyPI gate and the npm preset, on phase 2's ahead record |
| 4, 5 | Persons; vault key rotation, as the plan has them |

## 8. What changes where

With the build, beside the plan's §10 list and the screens' §9:

- `gate/docs/getting-started.md` "What scro cannot protect": Workflows stays
  off the token except while `scro ci init` sets a repo up.
- `proxy/docs/testdata/github_token.json`: Secrets read and write.
- `gate/docs/actions.md`: the workflow-file rule; `secret.write` under an
  approval opened ahead.
- `gate/docs/github-actions-planned.md` becomes the guide, without its
  marks; `gate/docs/github-actions.md` shrinks to self-hosted runners or
  goes.
- `site/pages.ts` for both.
- The agent skill: what a job's refusals mean.

## 9. The screens' decisions

The owner accepted the screens' §10 as recommended (C196): Q2 is §2 item 9,
Q6 follows from §4.4, and Q7 is rejected for now (§5).

## 10. New terms

To add to `GLOSSARY.md` with the build, beside the plan's §9 and the
screens' §8:

| Term | Meaning |
|---|---|
| workflow-file push | A push, or a contents write, that changes a file under `.github/workflows/`. Asks on every branch (§4.5). |
| import workflow | The one-off `workflow_dispatch` workflow `scro ci import` writes, which reads the job's secrets and sends them to the intake (§4.6). |
