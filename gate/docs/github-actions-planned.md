# GitHub Actions, planned

> **Planned, not built.** Nothing on this page works yet: there is no
> `scro ci` command and no `dsfaccini/scro-action`. Agents: do not run these
> steps. Today's ways are a
> [cloud job set up by hand](../../docs/guides/jwt-trust.md) and a
> [stored machine token](github-actions.md). The design behind this page is
> [github-actions-setup.md](../../docs/design/github-actions-setup.md), its
> screens [github-actions-screens.md](../../docs/design/github-actions-screens.md),
> the runtime [github-actions.md](design/github-actions.md) (C116), and the
> cloud job [jwt-trust.md](../../docs/design/jwt-trust.md).

A GitHub Actions job signs in to scro with its GitHub OIDC token. No scro
secret lives in GitHub. The repo's secrets keep their names and hold
placeholders, so `${{ secrets.OPENAI_API_KEY }}` keeps working while the
vault holds the key. One command sets a repo up.

## How it works

> **Planned, not built.**

1. You run `scro ci init` in the repo. It proposes one **cloud job**, of
   profile `github-actions`, per group of workflows that read the same
   secrets: which repo, workflows, refs or environments and events may get
   which credentials.
2. You check each cloud job on the vault page and sign it with one passkey tap.
3. `scro ci init` sets each secret to its placeholder and adds the scro step
   to the workflows, both through scro, so both ask you first.
4. In each run, the scro step trades the job's OIDC token for an
   **ephemeral token** at the proxy process. The ephemeral token lives in
   proxy process memory and ends at the job's last step, or when the trust's
   time for it runs out.
   Each run is one instance: blocking it stops that run and its re-runs, and
   blocking the cloud job stops every run.
5. The job's requests go through the proxy process as an agent's do: allowed
   ones pass, gated ones that ask wait for your tap, and the approval shows
   the job as GitHub signed it: repo, workflow, run, ref, commit and actor.

## Before you start

> **Planned, not built.**

- A scro deployment whose proxy listener the runners reach
  ([GitHub Actions today, step 1](github-actions.md#1-reach-the-proxy-listener)).
  The vault must be unlocked while jobs run.
- The scro CLI on the machine where you run `scro ci init`, with a
  machine token whose credentials include your GitHub credential:
  your computer, or a machine whose agent runs it for you.
- **Your GitHub token's permissions.** On the fine-grained token the vault
  holds, add:
  - **Secrets**, read and write, for good. `scro ci init` writes the
    placeholders with it, and scro reads which secrets exist and when each
    was last written. Every secret write asks.
  - **Workflows**, write, only while you set a repo up. `scro ci init`
    pushes its workflow change with it. Remove it again afterwards: with it,
    a push can change what CI runs, so scro asks before any push that
    changes a file under `.github/workflows/`, on every branch.

  Whether GitHub keeps the token's value when you edit its permissions is
  unverified. If it shows a new value, replace the credential on the vault
  page.

## 1. Move the secrets' values into the vault

> **Planned, not built.**

GitHub never returns a secret's value, so pick one way per secret:

- **A new key (recommended).** Make a new key at the provider, store it on
  the vault page ([Get credentials into the vault](getting-started.md#get-credentials-into-the-vault)),
  and revoke the old one once the jobs pass. Anyone who could run a workflow
  may have copied the old value.
- **The import workflow,** for many secrets. `scro ci import` writes a
  one-off workflow that runs `scro key import` inside a job, the only place a
  secret's value can be read. It sends the values to the vault page's
  intake, encrypted to a key the page made; you seal them there. Its
  workflow file must reach the default branch before it can run, so it
  needs the Workflows permission too. The old keys stay valid, so rotate
  them later.

## 2. Run `scro ci init`

> **Planned, not built.**

In a checkout of the repo:

```sh
scro ci init --vault-host vault.example.com
```

It reads `.github/workflows/`, finds which secrets each job reads, and
prints one link and QR code per proposed cloud job. A workflow that runs on pull
requests and one that publishes on tags read different secrets, so they get
different cloud jobs, and a publish key never reaches pull request jobs.

## 3. Check and sign each cloud job

> **Planned, not built.**

Open each link on the vault page. The form lists every value as
proposed, since an agent can run `scro ci init`, and picks no credential:

- the repo, the workflow, its refs or environments, its events, and the
  name in approvals, such as `ci-pydantic-ai-release`;
- for each secret the jobs read, the credential whose placeholder it holds,
  or "Leave its value as it is";
- warnings that stay on screen: a workflow that runs on code pushed to a
  branch, events such as `pull_request_target` that a fork can trigger, an
  organization secret that other repos read too.

Then sign it: one tap of a passkey that unlocks.

## 4. Let `scro ci init` finish

> **Planned, not built.**

Still running in your terminal, `scro ci init`:

1. Sets each secret you mapped to its placeholder, and `SCRO_PROXY` and
   `SCRO_CA` to the proxy host and the proxy CA, which are no secret. One
   approval on your phone covers every write it lists.
2. Adds the scro step and `id-token: write` to each job, on a branch, and
   pushes it. The push changes workflow files, so it asks.
3. Opens a pull request. Merge it, then remove **Workflows** from the token.

A workflow then looks like this:

```yaml
permissions:
  contents: read
  id-token: write
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: dsfaccini/scro-action@v1
        with:
          proxy: ${{ secrets.SCRO_PROXY }}
          ca: ${{ secrets.SCRO_CA }}
      - run: pytest
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}   # a placeholder
```

The step sets the proxy and CA variables for the rest of the job, exports
each placeholder by its secret's name too, keeps GitHub's own Actions hosts
off the proxy, and ends the ephemeral token in its post step. It keeps
`github.com` and `api.github.com` off the proxy too, so `GITHUB_TOKEN`
works as before, unless the cloud job holds your GitHub credential: then the
job's GitHub requests go out with that token, through the GitHub gate.

## When a job's request asks

> **Planned, not built.**

- The request holds up to 90 seconds. Approve it and the job goes on.
- When nobody taps in time, the step fails. Approve it anyway, then tap
  **Open run on GitHub** on the approved screen and re-run the failed jobs
  within 1 h: the re-run's same request goes through once.
- A grant from a job's approval covers that run only, never the next one.
- A PyPI publish asks once for all its files: `scro ci approve-ahead dist/*`
  before the upload opens one approval that lists each file and its digest.

## What you see in scro

> **Planned, not built.**

- **The vault page, Machines tab, Cloud jobs:** each cloud job with its
  running ephemeral tokens, Edit and Remove.
- **The gate app, Workflows:** per repo, its cloud jobs, each secret's state
  (placeholder, real value, changed since scro set it, left behind), and
  recent runs. Each run has a page with what its gated requests got.
- **The overview:** jobs waiting for you, and secrets that may still hold
  real values.

## What it does not protect

> **Planned, not built.**

- **A job, not a step.** Every step of a job can use the ephemeral token
  while the job runs, as every step can read the job's secrets today.
- **Code pushed to a branch** runs with the cloud job's credentials when the
  cloud job covers branches. Credentials with no gate, such as an LLM key, never
  ask.
- **Providers that trust GitHub directly,** such as a PyPI trusted publisher
  or an AWS role that trusts GitHub's OIDC, never see scro. Configure none
  for a repo that scro gates.
- **Fork pull requests** get no OIDC token, so they get no ephemeral token.
- **Teams:** every passkey on the list can approve a job's ask, including a
  teammate's passkey that approves only. Only a passkey that unlocks signs a
  policy version or a cloud job, or lifts a block or a freeze early. Until
  scro knows persons, add a teammate's passkey only when you trust their
  approvals.
