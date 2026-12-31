# scro gate process

scro lets AI coding agents work on GitHub, AWS, Azure, Google Cloud, Google
Workspace, Cloudflare, Railway, Fly.io, Hetzner Cloud, Slack, Session Syncer's message broker, Polar and API-key services
without holding those credentials on their machine. Each secret sits in the vault of the
proxy process on a server where no agent holds root, and the gate process
decides every request before the proxy process attaches the credential or
signs with it. Safe
actions just work, risky ones wait for a passkey tap on your phone, and nothing
the agent does can loosen the policy: every change that widens access needs
your passkey. [What scro cannot protect](#what-scro-cannot-protect) lists
what lies outside it.

## What it looks like

Both transcripts come from `bun run e2e`, which runs the real `gh` through the
proxy process and the gate process to a fake GitHub holding `e2e-owner/widgets`.

**A merge you approve.** The agent pins the PR head it reviewed:

```console
$ gh pr merge 4 -R e2e-owner/widgets --merge --match-head-commit 0404040404040404040404040404040404040404
```

`gh` waits while the gate holds the request. Your phone shows **scro:
approval needed**, `pr.merge e2e-owner/widgets#4 base main`. The approval page
opens with one sentence that says what you allow. Below it stand the PR title,
marked as text from GitHub that the gate did not check, and what the gate looked
up on GitHub (files changed `1`, lines `+3 −1`, CI `success` at the pinned
head). **Request details** holds the rest, such as sensitive paths `none`. A
grant for this one merge is not offered, since it would pin this head; the times
offered cover any PR into the same base but one from a fork or with a sensitive
path.
You tap **Review and approve** and confirm with your passkey, and `gh` exits 0.
One merge reached GitHub.

The same page for a push to `main`, on a phone:

![The approval page on a phone: a push to main, with a one-hour grant for pushes to main picked](docs/screenshots/approval-phone.png)

If the 90-second hold runs out first, `gh` fails with `scro: … is waiting
for approval` and the approval link. Approve it, and the same command passes
once within 15 minutes.

**An action no policy allows:**

```console
$ gh repo delete e2e-owner/widgets --yes
HTTP 403: scro: denied repo.delete on e2e-owner/widgets: the action is locked and no policy can allow it (https://api.github.com/repos/e2e-owner/widgets)
```

Nothing reached GitHub.

**An AWS call that asks.** `bun run e2e` also runs the real AWS CLI through
both processes to a fake AWS. An AWS ask never holds: the gate answers at
once with the error code `ScroApprovalPending`, which the SDKs do not retry.

```console
$ aws secretsmanager get-secret-value --secret-id scro-e2e-secret
An error occurred (ScroApprovalPending) when calling the GetSecretValue operation: scro: secret.read (secretsmanager:GetSecretValue) on secret scro-e2e-secret is waiting for approval (approval apr_…)
Approve it at http://localhost:…/approvals/apr_…, then run the same request again within 15 minutes.
```

You approve, and the same command prints the secret once. Every scro deny
message starts with `scro:` and says why. The [agent skill](skills/scro/SKILL.md) tells the agent what to do
with each one.

## How it works

```
machine                          scro VM (docker compose)                   approver device
─────────────                    ────────────────────────                   ───────────────
gh / git / curl ──HTTPS_PROXY──▶ proxy process ──authorize──▶ gate process   phone or laptop
scro CLI / MCP ──HTTPS_PROXY───▶ agent host ──signed machine name──▶ gate process ◀── passkey (WebAuthn)
                                 proxy process ──token attached──▶ api.github.com / github.com
```

- **The machine** connects through its local token forwarder (binding its
  machine token to a hardware or OS-isolated P-256 key under `_scro`/`scro`, or
  a direct machine token where no forwarder is installed), plus a placeholder
  `GH_TOKEN` and placeholder AWS keys. No GitHub token, no AWS key, no passkey.
  `scro key import` moves keys from `.env` files, `~/.aws/credentials`,
  `~/.npmrc`, `~/.pypirc` and `~/.cargo/credentials.toml` into
  the vault; `scro setup aws` points the AWS SDKs at S3's path-style hosts;
  `scro github token-url` prints GitHub's token page, filled in as the vault
  page fills it, and `scro cloudflare token-url --permission dns:edit`
  Cloudflare's, with the permission groups you name.
- **[The proxy process](../proxy/)** is the credential vault and proxy. It stores each credential as ciphertext, unlocks
  the vault with your passkey, and asks the gate process before it attaches the token to
  a request or signs an AWS request with the key pair (SigV4).
- **The gate process** classifies the HTTP request, not the command line: the REST
  route, every GraphQL mutation, the refs a `git push` updates. `gh`, `git`,
  `curl` and octokit all work, with nothing to alias. It answers `allow`,
  `deny`, or holds the call up to 90 seconds while it asks you.
- **The approver device** is your phone or your own laptop, even one where
  agents work as your assistants. Never approve from an agent factory, and
  approve only a passkey prompt you started. The approval page warns when it
  can tell you are on the agent's address, but that is a hint, not a check.
  It cannot tell your laptop from an agent factory, so on your laptop it
  warns too.
  The passkey signs a hash of the intent the approval page shows (the actions, the targets, the facts
  the gate looked up and the text it did not check) and the grant you pick, so
  a signature cannot be replayed for another request or widened into a bigger
  grant.
- **Tamper resistance.** Policy versions, grants and passkey changes each need a
  passkey signature. An agent can propose a policy change; it does nothing until
  you sign it on the vault page. The first passkey needs the proxy process's
  setup code, which only its log prints. There is no recovery code: keep a
  second passkey that unlocks.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) has the decision flow, the policy
model and the tamper resistance in full.

## Default policy

| Mode | Actions |
|---|---|
| allow | Reads. In the owners you list: pull requests, comments, reactions, issues, review comments, pushes to feature branches and deleting them, labels other than ask labels, draft releases, rerunning `pull_request` CI runs, cancelling runs. |
| ask | Merge and auto-merge, review approve and dismiss, pushes to the default branch or `release/*`, tags, publishing or deleting releases, workflow dispatch on the default branch, reruns of runs that `pull_request` did not trigger, approving a fork's workflow run, enabling or disabling a workflow, mentioning a bot or AI agent (`@claude`, `@copilot` and others), assigning it an issue or PR, asking it for a review or starting it by a route of its own, commit statuses and check runs, deployments and their approvals, secrets and variables, ask labels such as `safe-to-test`, creating or deleting repo labels, deleting comments and issues, repo create and fork, gists, any write the gate does not name. |
| deny | Repo settings, branch protection and rulesets, repo admin, org admin, account settings, workflow dispatch on any ref but the default branch unless a rule names that ref. A signed policy can change these. In an owner you did not list, every write above: a fine-grained token covers one owner, so none of your tokens reaches it, and the gate denies the write, naming the owner. List the owner and vault a token for it, and its writes ask; otherwise that action is not available through scro there. |
| locked | Tokens and SSH, GPG or deploy keys, collaborator and org invites, webhooks, codespaces, making a repo public, deleting or transferring a repo. `deny` in every policy. |

Two checks sit outside the table. A merge must pin the PR head
(`gh pr merge --match-head-commit <sha>`). A default-branch push that would ask
is denied when GitHub does not have the commit yet, because the approval page
could show only a SHA; the agent pushes to
another branch first. In a repo with no default branch yet, it creates that
branch first instead, as the deny shows, since the first branch pushed becomes
the default.
[docs/actions.md](docs/actions.md) lists every action, its default and its grant
cap.

**AWS** (IAM, STS, Bedrock, Secrets Manager, SSM and S3, from botocore's
service models; [docs/design/aws-gate.md](docs/design/aws-gate.md) §6): list
and describe reads and Bedrock inference are allowed; data reads (S3 objects,
secret and parameter values, a Bedrock call that reads an S3 object) and
writes ask; running commands on nodes through SSM is denied unless a signed
rule allows it, scoped to named documents and instances; minting keys or
session credentials and granting IAM permissions are locked; an operation the
pinned models do not name is denied.

## Use it

- [docs/getting-started.md](docs/getting-started.md): what scro protects,
  the setup, and how to scope the GitHub token.
- Deploy: [docs/deploy/README.md](docs/deploy/README.md) picks a network
  model: [docs/deploy/vm.md](docs/deploy/vm.md) (public ports) or
  [docs/deploy/tailnet.md](docs/deploy/tailnet.md) (a tailnet, no open port),
  both one VM with the host kit, [docs/deploy/fly.md](docs/deploy/fly.md) (three Fly.io apps),
  [docs/deploy/railway.md](docs/deploy/railway.md) (three Railway services),
  [docs/deploy/gcp.md](docs/deploy/gcp.md) (a Google Cloud VM),
  [docs/deploy/unsupported.md](docs/deploy/unsupported.md) (Cloudflare Workers,
  scale-to-zero, more than one instance).
- [skills/scro/SKILL.md](skills/scro/SKILL.md): the agent skill, with one
  file per service or task in `skills/scro/references/`.
  `scro setup skill` installs it for the agents on a machine, so they read
  deny messages, pin merges, wait on approvals and propose policy changes
  instead of retrying.
- The `scro` CLI, for agents. Install it on the machine with
  `npm install -g @scro/cli` or `uv tool install scro`; `npx @scro/cli` and
  `uvx scro` run it without installing. To build it from this checkout
  instead, `bun run --filter @scro/cli build` writes `apps/cli/dist/scro`. It
  reaches the gate process only through the proxy process, which signs the
  machine name onto each call. `scro mcp` serves the same operations as MCP tools
  over stdio.

  ```sh
  scro whoami                                  # machine name, policy version, approval site
  scro policy check pr.merge acme/web#12       # dry run: exit 0 allow, 2 ask, 3 deny
  scro approval wait apr_x1y2z3                # wait for the person's decision
  scro policy propose edits.json --reason "…"  # nothing changes until the person signs
  ```

## What scro cannot protect

These risks are accepted. [docs/getting-started.md](docs/getting-started.md)
says how to limit each.

- **The agent acts as you.** GitHub sees its pushes, comments and reviews as
  yours, and an approving review it sends counts as your review. A bot account
  or GitHub App for agents is on the roadmap (D179).
- **Only the bots on your policy's list ask.** Mentioning a bot or AI agent
  asks only when the policy names its mention; a bot the list does not name
  gets a plain comment, which goes through. Add the bots your repos run on the
  policy page: scro does not read them from your workflow files yet (D245).
- **CI runs what a push brings.** A feature-branch push is allowed by default
  and can run code in CI with the repository's Actions secrets and its
  `GITHUB_TOKEN`. scro sees the push, not what CI does with it. Set the
  default `GITHUB_TOKEN` permissions to read, keep deploy secrets in
  environments that require a reviewer, and leave the token's Workflows
  permission off (gate D34). Once a week the gate
  reads the workflow files of every repo your tokens can push to and lists,
  on the History page and the overview, each job a branch push or a pull
  request runs with secrets and no environment.
- **Allowed means allowed.** The agent can read every repository the token
  reaches and open as many pull requests and comments as it likes.
- **Whoever controls the server while the vault is unlocked can read the
  token.** At rest the proxy process stores only ciphertext. Keep unlock windows short.
- **Wrapped-key reads remain outside known-device enforcement.**
  `GET /v1/wrapped-vault-keys` can return a browser passkey's wrapped vault key.
  Unwrapping it requires the authenticator's WebAuthn PRF output.
- **A token left on the machine bypasses everything.** Run
  `env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke`: without `--no-revoke`, gh
  2.106.0 and later also revoke the token at GitHub, a copy in the vault
  included. Unset all four gh token variables (`GH_TOKEN`, `GITHUB_TOKEN`,
  `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`): gh refuses the
  logout while `GH_TOKEN` or `GITHUB_TOKEN` is set for github.com, or
  the enterprise pair is set for a GitHub Enterprise Server host. gh
  before 2.106.0 has no `--no-revoke`: drop the flag there.
  Then `scro doctor` lists the bypasses left in the environment, shell rc
  files, CLI credential files, git's config files and harness MCP configs:
  real tokens, GitHub SSH remotes and remote MCP servers that reach a gated
  service without a placeholder.
- **An approval is only as careful as the person tapping.** A grant lets the
  same action through again for a set time or number of uses.
- **Anyone who knows the ntfy topic can read it and post to it,** so an "all
  clear" there means nothing. Use Web Push, or a long random topic, or an ntfy
  server that lets only `SCRO_GATE_NTFY_TOKEN` post to it.

## Status

**Built:** the classifier (REST routes generated from GitHub's OpenAPI
description, GraphQL, git smart HTTP), the policy evaluator, approvals and
grants, the web app (setup, onboarding, approvals, activity, policy editor,
proposals, passkeys, Web Push and ntfy), the CLI and MCP server, and the compose
deploy.

**Tested end to end:** `bun run e2e` runs the real `gh`, `git` and `scro`
CLI through the proxy process's test build and the gate process to a fake GitHub that
executes GitHub's public GraphQL schema and serves git through
`git http-backend`. It covers allowed reads and comments, an unpinned merge, a
merge approved while `gh` waits, a late approval and its one retry, locked
actions, feature-branch and default-branch pushes, tags, releases, the
auto-merge freeze, a dispatch's inputs, a held command its harness kills, two
owners with a token each, `gh` without the proxy, and `scro whoami` and
`scro approval list`. For AWS it runs the AWS CLI and boto3 to a fake AWS that checks
each signature with botocore's own signer: allowed reads, locked minting, a
passed role's ask and its retry with a fresh idempotency token, secret reads,
a bucket policy write with its lookup, an S3 copy and a grant, Bedrock
inference, SSM commands under a signed rule, presigned URLs, a locked vault,
and the proxy process's own refusals. A software authenticator plays the
phone.
[agent_docs/e2e.md](agent_docs/e2e.md) lists the scenarios.

**Rehearsed on a VM** ([docs/deploy/vm.md](docs/deploy/vm.md), "How this
guide was checked"): on 2026-11-25 the VM guide ran end to end in a KVM
Ubuntu 24.04 VM, with the host kit and by hand, and the tailnet guide's
install and setup ran with Tailscale stubbed: Docker
builds, Caddy's ACME flow against a local ACME server, the vault page and
onboarding in headless Chromium with virtual passkeys, the setup command,
`scro whoami`, and a push to `main` approved on the vault page. GitHub was the
e2e's fake, reached through the proxy process's test build.

**Unverified:**

- **Provider and DNS steps.** Creating the VM and its firewall in a
  provider's console, and DNS records. The first deployment ran Tailscale
  and Caddy's DNS-01 ([docs/deploy/vm.md](docs/deploy/vm.md), "First
  deployment, 2026-11-25").
- **ACME with Let's Encrypt.** The rehearsal's certificates came from pebble,
  a local ACME server.
- **Phones other than an iPhone.** Tests sign with software or virtual
  authenticators. An iPhone did the vault's setup, an approval with Face ID
  and Web Push in the first deployment; Android and security keys did not.
- **Real GitHub and AWS.** The end-to-end run uses fakes. The first
  deployment reached api.github.com for `gh api user`, a `gh repo create`
  and a push to `main`. Review findings tagged `[verify]` in
  [docs/reviews/](docs/reviews/) were not tested against api.github.com,
  and no call reached AWS.

**Known limits** (gate D182 and D198): a request
that acts on several GitHub owners at once is denied, since one fine-grained
token covers one owner. A release published onto a branch target takes the
branch head when GitHub runs the publish, so a push in the moment after
the gate checks it still moves the tag; a SHA target does not.

## Develop

Read [AGENTS.md](AGENTS.md) first: it holds the security invariants, the code
rules and the workflow, and points at the architecture, the glossary and the
decisions log. Run `bun install`, then `bun run check` (typecheck, lint and
tests for every package) before every commit. `bun run e2e` runs the real
`gh`, `git` and `scro` CLI against a fake GitHub, and the AWS CLI and boto3
against a fake AWS; it builds the proxy process from `../proxy` and is not
part of `check`, and [agent_docs/e2e.md](agent_docs/e2e.md)
says how to run it.
