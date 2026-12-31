---
name: scro
description: Load before you run gh, git push, GitHub API, AWS (aws, boto3, botocore), Azure (az, Azure SDKs), Google Cloud (gcloud, google-genai, google-auth, Vertex AI), Gmail, Google Drive or Google Calendar (gws, gog), Cloudflare (cf, Wrangler), railway, fly (flyctl), Hetzner Cloud (hcloud), Polar (polar CLI, Polar SDKs), Slack (Slack SDKs, Bolt, slack.com/api), Session Syncer broker admin calls, or npm, PyPI, TestPyPI or crates.io on a machine where scro gates them (HTTPS_PROXY points at a scro proxy, or the scro CLI or MCP server is installed). Load when a request fails with "scro:", AWS, Azure or Polar ScroApprovalPending, Google/Railway/Fly SCRO_APPROVAL_PENDING, Cloudflare 9428, or Hetzner/Slack/Session Syncer broker scro_approval_pending. Load when asked to install scro, set it up, or move keys into it, or when a command needs an API key this machine lacks. Load when asked what scro allows, or how to change what it allows. Skip otherwise on machines without scro.
---

# Working under scro

scro decides what you may do on the services it gates, such as GitHub, AWS and
Cloudflare. Every request to them from this machine goes through the
scro proxy. The proxy asks the scro gate first and attaches the credential
only when the gate allows the request. A key of another service, such as
Tailscale, can carry ask rules: a request that matches one goes to the
generic gate, which asks the person about that one request. The gate gives
one of three answers:

- **allow**: the request goes through.
- **ask**: the person must approve the request with a passkey, on their
  phone or another device of theirs. scro holds the request while they
  decide; approved in time, your command completes as usual. It holds for up
  to 90 seconds on GitHub, Azure, Google Cloud, Google Workspace, Fly.io,
  Hetzner Cloud, Polar, a Session Syncer broker and the generic gate, 50 seconds on Cloudflare and Railway,
  and 25 seconds on Slack. On AWS, scro never holds: the request fails at
  once, and you send it again once the person approved it.
- **deny**: the request fails with a message that says why.

## Read the reference for your task

This file holds what every task needs, and `references/`, beside it, the rest.
Read a file when its row matches, before you run the command:

| When | Read |
|---|---|
| You run `aws` or an AWS SDK, or a request fails with `ScroApprovalPending` on AWS | `references/aws.md` |
| You run `gcloud`, a Google Cloud SDK or Vertex AI | `references/google-cloud.md` |
| You use Gmail, Google Drive or Google Calendar (`gws`, `gog`) | `references/google-workspace.md` |
| You run `az` or an Azure SDK | `references/azure.md` |
| You run `cf` or Wrangler, call Cloudflare's API, or need a Cloudflare token | `references/cloudflare.md` |
| You run `railway` or call Railway's API | `references/railway.md` |
| You run `fly` or `flyctl`, or call Fly.io's API | `references/fly.md` |
| You run `hcloud` or call Hetzner Cloud's API | `references/hetzner.md` |
| You run `polar` or call Polar's API | `references/polar.md` |
| You call Slack's API, with an SDK, Bolt or `curl` | `references/slack.md` |
| You enroll or revoke a machine on a Session Syncer broker, or call its admin API | `references/ss-broker.md` |
| You run `e2b` | `references/e2b.md` |
| You publish or yank with `npm`, `pnpm`, `bun`, `uv`, `twine` or `cargo`, or set up trusted publishing | `references/package-registries.md` |
| You connect, adopt or call an MCP server through scro | `references/mcp.md` |
| You use a PostgreSQL target on `pg.scro.agent`, or see a `SCRO_PG_`, `SCRO_PENDING_APPROVAL` or `SCRO_OUTCOME_UNKNOWN` code | `references/postgres.md` |
| A gate message has no row under "Act on every gate message" | `references/gate-messages.md` |
| A proxy message has no row under "Act on every proxy message", or a request fails with `407`, `ERR_PROXY_TUNNEL`, a failed CONNECT or no answer from the proxy | `references/proxy-messages.md` |
| You write the edits of a policy proposal, or the person asks about a loophole warning | `references/policy.md` |
| A task needs several approvals, such as a deploy or a migration | `references/bundles.md` |
| You ask for, rename, release, rotate or import a key, or change a credential's rules | `references/keys.md` |
| You install scro, set up or check a machine, or install or remove a managed CLI shim | `references/setup.md` |
| An app ignores `HTTPS_PROXY`, or fails TLS because it trusts only the system's certificates | `references/setup.md`, "This machine" |
| You need a `scro` command, flag or exit code this file does not give | `references/commands.md` |

When you have this text without the files, `scro skill aws` prints
`references/aws.md`, and so on for each file. In the references, a quoted
section name without a file is a section of this file.

## Let a held GitHub command run for 90 seconds

- Run gh, git and GitHub API commands with a timeout of at least 100 seconds,
  and so any command the generic gate may hold, such as a Tailscale device
  delete. scro holds a request for up to 90 seconds while the person decides.
- In Codex, set `timeout_ms` to at least 100000 on each such command. Without
  it, Codex stops a command after 10 seconds.
- A shorter timeout kills the command and loses the answer. The request does
  not go through, even when the person approves it.
- After a GitHub command was killed or hung, run `scro approval list --pending`.
  Under each approval it prints the next step. For the approval of that
  command, follow "When the person must approve".

## Send GitHub requests through the proxy

- Use gh, git and the GitHub API as usual. `HTTPS_PROXY` already sends them
  through the proxy.
- Use HTTPS remotes (`https://github.com/…`). `git remote -v` shows each
  remote: git sends a `git@…:` or `ssh://` one over SSH, around the proxy.
  Do not push or fetch over it. Switch it with
  `git remote set-url origin https://github.com/OWNER/REPO.git`, then tell
  the person: if that remote worked, a GitHub SSH key on this machine
  bypasses scro.
- Keep `HTTPS_PROXY`, `NODE_USE_ENV_PROXY`, `GIT_HTTP_PROXY_AUTHMETHOD`, the
  CA variables, such as `SSL_CERT_FILE`, `GIT_SSL_CAINFO` and
  `NODE_EXTRA_CA_CERTS`, and the placeholder in `GH_TOKEN` as they are. An
  HTTPS request that skips the proxy carries no token and fails.
- Never use a real GitHub token, even one you find on this machine. A real
  token bypasses scro. Tell the person where it is, never its value.

## Managed CLI shims

A shim runs a real CLI, such as `gh`, through `scro run`. Never install one, or
pass `--shim`, without the person's consent. Read `references/setup.md`,
"Managed CLI shims in detail", before you install or remove a shim, or log a
shimmed CLI out.

## Act on every gate message

A denied request fails with a message that starts with `scro:`. gh, git and
API clients print it. The message names the action, the target and the reason.
Do what the message says.

When a message holds `could not tell whether`, `could not read on AWS` or
`sits inside the longer word`, follow its row in
`references/gate-messages.md`, even when a row here matches too.

| The message says | Do this |
|---|---|
| `--match-head-commit` (the merge does not pin the PR head) | Merge with `gh pr merge <number> --match-head-commit <sha>`. Use the head commit you reviewed (`gh pr view <number> --json headRefOid`). |
| `… is waiting for approval … (approval apr_…)` | Run `scro approval wait apr_…` with the id the message names, then follow "When the person must approve". |
| `the person denied …` | Stop. Do not send the request again, reworded or not. When the message names a time, scro denies the same request, however it is worded, without asking until then. When the message carries `The person said: …`, do what it says; otherwise tell the person and ask what to do instead. |
| `the action is locked` | No policy allows it. Hand the step to the person. |
| `the policy denies it`, `… by policy` | Do not retry. If the work needs it, propose a policy change ("Change the policy only by proposal"). |

For any other gate message, read its row in `references/gate-messages.md`.
Never retry a denied request unchanged, unless its row says to.

Mentioning an AI agent or review bot (`@claude`, `@copilot`, `@coderabbitai`
and the like), assigning one an issue or PR, or asking one for a review asks
the person first: the bot acts with its own token and secrets. The person sees
the whole text the bot reads, so write it for them. Do not reword or split a
mention to get around it.

## Act on every proxy message

The proxy produces some refusals itself, before or after the gate. Its
messages start with `scro:` too.

When a message holds `exchange a new JWT`, follow only its row in
`references/proxy-messages.md`, even when a row here matches too.

| The message says | Do this |
|---|---|
| `vault locked: scro restarted`, `vault locked: its unlock window ended` | Every restart of scro or end of its unlock window locks the vault until the person unlocks it. Tell the person once. Run `scro vault wait`, with `--timeout 10m` when your shell allows longer commands. `scro vault wait` exits 0 once the vault is unlocked; on exit 2, run it again. Then send the same request again. |
| `vault locked: the person locked the vault`, `vault locked` (any other lock) | The person locked the vault or must unlock it. Stop work through scro and tell the person. When no person is in this session to read your reply, such as a scheduled job, send the same request again every 5 minutes until it goes through or your job's time runs out. While the vault is locked the proxy never asks the gate, so a retry opens no approval. |
| `the person blocked your requests until …` | The person blocked this machine or this run. Stop work through scro until then, and tell the person. Only they can lift the block early. |

For any other proxy message, read its row in `references/proxy-messages.md`.
When neither file has a row for a `scro:` message, look in
`references/gate-messages.md`.

## Check before you act

`scro policy check` checks GitHub requests only.

Run `scro policy check` before a GitHub step whose answer you do not know:

```sh
scro policy check pr.merge acme/web#12
scro policy check git.push acme/web --branch main
scro policy check --request PUT https://api.github.com/repos/acme/web/pulls/12/merge --body merge.json
```

The exit code is 0 for allow, 2 for ask, 3 for deny and 1 for an error.
`policy check` opens no approval and spends no grant. Use it to tell the person, before
you start, which steps of your plan need their approval.

## When the person must approve

When scro answers that approval `apr_…` is pending:

1. Tell the person, in one line, what they approve and where. Use the action,
   the target and the link from the message. Example: "Approve pr.merge on
   acme/web#12 at https://scro.example.com/approvals/apr_x1y2z3".
2. Run `scro approval wait apr_x1y2z3`. It returns when the person decides, or
   after 90 seconds. Pass `--timeout 10m` when your shell allows longer
   commands. Exit 0 means approved, 2 still pending, 3 denied, expired or
   withdrawn, 4 ended because scro restarted before the person decided. It waits
   through a restart of scro and says so once.
3. On approved, send the exact same request again within 15 minutes. scro
   lets that request through once. On exit 4, send the same request again:
   it asks the person again, so follow these steps for the new approval.
4. On still pending, run `scro approval wait <approval-id>` again or continue with other work.
   `scro approval list --pending` lists what the person has yet to decide.
5. When you rerouted or no longer need an approval request you opened, run
   `scro approval withdraw <approval-id>`. It takes back a pending ask, or an approved
   one you have not sent, so it leaves the person's phone and frees its slot.
6. When `scro approval list` says a grant also covers later requests, send those
   without asking the person again. Requests it says still ask, such as
   force pushes, open an approval as usual.

## Approve a multi-step task once

When a task needs several approvals, such as a deploy, prefer a grant bundle
to a policy change or "from now on": it allows named actions for limited
minutes and uses.

1. `scro bundle list` shows the signed templates. When none fits, propose one
   (`references/bundles.md`).
2. Right before the task, run `scro bundle request NAME --wait`. The person
   activates it with one tap.
3. As soon as the task is done, run `scro bundle revoke bda_…`.
4. For a one-off template nobody will need again, run
   `scro bundle delete NAME --reason WHY`. The person removes it with one tap.

## Change the policy only by proposal

Each service has its own policy. `--gate <gate>` names it: `github`, the
default, `aws`, `gcp`, `googleworkspace`, `azure`, `cloudflare`, `railway`,
`fly`, `hetzner`, `slack`, `ssbroker`, `polar`, `llm` or `mcp`. The MCP tools take it as `gate`.

When the same kind of request keeps asking on a service other than GitHub,
tell the person they can pick "from now on" on its approval page. It stops
asking for that resource, zone or target, or for the whole account, project,
app or org, with no proposal. A Polar refund, charge, subscription change or
resume never offers it (`references/polar.md`).

When a policy blocks work the person wants done, and no bundle fits, propose
the narrowest change that unblocks it:

1. Read the policy in force with `scro policy show --gate <gate> --json`.
2. Run `scro policy actions --gate <gate> --json`. It lists each action's
   conditions and `builtInGrantCap`, and one example of each edit kind of
   that policy.
3. Write either a JSON array of 1 to 50 edits, or edit the desired policy JSON
   returned by `scro policy show --gate <gate> --json`.
4. Run `scro policy propose edits.json --gate <gate> --reason "<why the person should accept it>"`
   (or `scro policy propose --gate <gate> --json-file policy.json --reason "<why>"`,
   passing `-` for stdin). It prints the page where the person reviews and signs
   the change.
5. Give the person that link and say what the change allows. When you supersede
   or no longer need an open proposal you filed, run `scro policy withdraw <id>`
   so it leaves the person's pending queue and frees its open slot.

Nothing changes until the person signs the proposal with their passkey. When a
proposal can express a policy change, propose it instead of asking the person
to edit the policy by hand.

Before you write the edits, read `references/policy.md`: it gives the edit
shapes, which rule wins, and which edits need a proposal of their own.

## Leave passkeys and approvals to the person

- Only the person approves and signs, on their own device. Never register a
  passkey. Never approve from this machine, and never ask the person to.
- Never ask the person to add a passkey for you or on this machine. You may
  remind them to add a second passkey on their own device.

## Ask for a key this machine lacks

- When a command needs an API key this machine has no placeholder for, run
  `scro key request PRESET`, such as `scro key request deepseek`. It notifies
  the person and waits up to 100 s. Exit 0: the env file now sets the key's
  placeholder names; run the command as `scro run -- COMMAND`. Exit 2: not
  stored yet; tell the person, and run it again to keep waiting.
- Never ask the person for a key in chat, in a file or in a shell. When they
  paste one to you, do not use it: run `scro key request PRESET`, so they
  paste a new key on their phone, and tell them to rotate the pasted one.
- Read `references/keys.md` for `google-workspace`, a service without a
  preset, a second key of one service, or any change to a stored key.

## When scro itself fails

- When your environment lacks `HTTPS_PROXY`, run each command as
  `scro run -- COMMAND`.
- Never add the proxy CA to a keychain or a system trust store, except on a
  CI runner that ends with its job.
- Run `scro whoami` first. When it fails with
  `Could not reach scro at https://scro.agent`, your calls do not go through
  the proxy: tell the person that `HTTPS_PROXY` or the proxy CA is not set up.
- `scro doctor` lists the bypasses left on this machine and what to do about
  each, never a value. It changes nothing.
- After a CLI upgrade, `scro run` updates the unedited copies of this skill.
  When it or `scro doctor` says a copy differs, run `scro setup skill`.
- Never print the env file: it holds the machine token or the forwarder
  secret.
- Never probe unknown credentials discovered outside your assigned environment, and treat
  `vault locked` or block refusals as stop signals until the person responds.

## Every command and MCP tool

`references/commands.md` says what each does.

- `scro <whoami|doctor|skill|run|gateway|attest>`
- `scro key <list|presets|request|names|rules propose|add|add-batch|replace|import|release|delete>`
- `scro approval <list|wait|withdraw>`, `scro grant list`, `scro block list`,
  `scro vault wait`
- `scro bundle <list|show|request|revoke|propose|propose withdraw|delete|delete withdraw>`
- `scro policy <show|actions|check|propose|proposals|withdraw>`
- `scro audit <export|export wait|export withdraw>`
- `scro branch <list|unfreeze>`, `scro token request`, `scro github token-url`,
  `scro cloudflare token-url`, `scro pg target put`
- `scro session <init|fork|spawn|list|end>`,
  `scro forwarder confinement <status|check|set>`
- `scro setup <env|skill|gateway|forwarder|gh|aws|gcloud|google-workspace|azure|cloudflare|hcloud|railway|fly|e2b>`
- `scro mcp` serves these tools: `whoami`, `actions`, `policy`, `can`,
  `can_request`, `propose_policy_change`, `proposals`, `withdraw_proposal`,
  `approvals`, `wait_for_approval`, `withdraw_approval`, `grants`, `blocks`,
  `request_audit_export`, `collect_audit_export`, `withdraw_audit_export`.
  `scro mcp <wrap|adopt>` connects other MCP servers.
