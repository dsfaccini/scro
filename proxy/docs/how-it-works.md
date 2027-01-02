# How scro works

scro is a credential broker for AI coding agents, a key vault for your agents:
the keys stay in its vault, where the agents cannot read them, and scro
attaches each only to a request its allowlist and its gate allow, after a
passkey tap on your phone for the risky ones.

A short tour for a developer new to scro: the problem, the path of one request,
and the setup step by step. It describes what runs today. Terms are defined in
the [glossary](../../GLOSSARY.md). Each section links the doc that goes deeper.

## The problem

An AI agent needs secrets such as `GH_TOKEN` or `OPENAI_API_KEY` to do useful
work. A secret on the agent's machine can be read by the agent and by anything
it runs, copied off the machine, and used for any request the provider accepts.

## One product, two processes

- **The proxy process** ([`proxy/`](../)) is a
  `CONNECT` proxy on a VM the agent cannot log into. It stores each credential
  as ciphertext. The machine your agents work on holds a machine token and placeholders
  such as `OPENAI_API_KEY=scro-openai-7hq4m2wz`, never a credential. The proxy process
  attaches the real secret only to a request that matches that credential's
  allowlist, and only while you have unlocked the vault with a passkey.
- **The gate process** ([`gate/`](../../gate/)) runs the
  gates. A gate is what the proxy process asks before it attaches a credential
  of one service. Twelve service gates are built — GitHub (`github`), AWS
  (`aws`), Google Cloud (`gcp`), Google Workspace (`googleworkspace`), Azure (`azure`), Cloudflare (`cloudflare`), Railway (`railway`),
  Fly.io (`fly`), Hetzner Cloud (`hetzner`), Slack (`slack`), Session Syncer's message broker (`ssbroker`) and Polar (`polar`) — plus the opt-in shared direct
  LLM gate (`llm`) for OpenAI, Anthropic, Gemini and OpenRouter credentials
  (ungated by default), the opt-in named PostgreSQL gate (`pg`, default off),
  vaulted SSH logins (`ssh`), and the generic gate (`route`) for presets with ask
  rules such as Tailscale. The GitHub gate
  lets routine GitHub work through, holds risky writes such as a merge or a push to the default
  branch until you approve them with a passkey, and denies the rest, such as
  changing repo settings. A credential's gate comes from its preset and is
  signed with it. A GitHub credential always carries the GitHub gate, whether
  or not the gate process is configured; until it is, each request with that
  credential is refused. Model provider credentials take no gate of their own:
  their presets' allow, ask and deny rules are the control, with any ask rule
  sent to the generic gate.

Commands, environment variables, headers and messages use the scro names.
Strings that enter a signature keep the old ones, such as the crypto domain
labels (`egress-broker/v1/…`, [`formats.md`](formats.md)). One gate process
runs every gate: the proxy process reads its URL from `SCRO_PROXY_GATE_URL`
and shares one seam secret with it. Each authorize
call names the credential's gate; GitHub's id is `github`. A gate's
read-through fetch settings are `SCRO_PROXY_GATE_{ID}_*`.

## One request, end to end

```
machine ──HTTPS_PROXY──▶ proxy process ──secret attached──▶ api.github.com
  machine token,            │      ▲
  placeholders              │      └── passkey on the approver device:
                            │          unlock, every change
                            └──authorize──▶ gate process (GitHub gate)
```

1. **Connect.** The agent runs `gh pr create` or an SDK call. `HTTPS_PROXY`
   points at the proxy process and carries the machine name and the machine
   token as the proxy user name and password. A wrong or expired token, or an
   address outside the token's source CIDRs, gets `407`. A token set to
   bind at its first use takes the address of its first connection as its
   source CIDR then, while the vault is unlocked.
2. **Route.** For a credentialed host, one that a credential's allow or ask rules
   name, the proxy process terminates TLS with the proxy CA, which the
   machine trusts through `SSL_CERT_FILE`, `SSL_CERT_DIR`,
   `REQUESTS_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS`: for a token that may use a
   credential naming the host, and for every token when a credential with a
   gate or ask rules names it, Google's and Azure's hosts aside. Any other public host gets a blind
   tunnel: the bytes pass through untouched, so `HTTPS_PROXY` can stay set
   for everything. The proxy process reads only the TLS server name there,
   and refuses a connection that names a host it terminates for the token. A
   client that connects to such a host without naming it keeps a tunnel that
   no gate checks. The proxy process attaches no credential there, so any
   login in it is one the machine already holds.
3. **Check.** For each request the proxy process checks the token again,
   refuses while the vault is locked, and matches method, host and path
   against the allowlists of the credentials the token may use. A deny rule
   wins over an allow rule. A request that carries the machine's own
   login, not a placeholder, on a host no gate or ask rule covers goes
   upstream with its own headers and no credential instead, while the vault
   is locked too: a Claude Code browser login beside a vaulted Anthropic
   key, for one.
4. **Ask the gate.** If the matching credential has a gate, the proxy process
   sends it the request (method, URL, forwarded headers, body hash and the
   start of the body) and waits. The decision is `allow` or `deny`; the GitHub
   gate may hold the call up to 90 seconds while it asks you. An unreachable
   gate means deny.
5. **Attach and forward.** The proxy process drops the client's own
   `Authorization` and every header outside the forwarded headers, attaches
   the secret by the credential's injection, and sends the request. It never
   follows a redirect. It scrubs the secret from the response in case the
   provider echoes it; the deny rules are the control, the scrub a backstop.

**Refusals** reach the agent as text its tool prints, prefixed `scro:`:

- The proxy process's own: `scro: <reason>; <what to do>`, e.g.
  `503` `scro: vault locked; ask the person to open an unlock window
  on the vault page`. It comes as JSON, as a GraphQL error for
  `POST /graphql`, and as `remote:` lines for git. The `407` from the proxy
  listener is plain text.
- A gate's deny passes through with its status (verbatim except on
  `registry.npmjs.org`, where the proxy repeats `message` in `error` for npm). The GitHub gate's
  start with `scro: denied`, e.g. `scro: denied repo.delete on …`.

Deeper: [`ARCHITECTURE.md`](ARCHITECTURE.md), "Request path" and "Refusals".

## Set it up

1. **Run the proxy process** on a VM that forwards raw TCP. The README's
   [Run it](../README.md#run-it) has the `docker run` line;
   [`deploy.md`](deploy.md) covers the three ports, TLS for the vault page and
   the environment. The vault page needs its own `https` DNS name, the vault
   origin (`SCRO_PROXY_VAULT_ORIGIN`).
2. **Set up the vault** from your phone or your own laptop, the approver
   device, never an agent factory. Open the vault page, enter the setup code from the proxy process's
   log (`docker logs scro-proxy 2>&1 | grep setup_code`, valid 15 minutes), name
   the passkey and tap twice: once to create it, once to prove you hold it.
   Your device generates the vault key; the proxy process never sees it at
   setup. The vault starts locked. The `setup_code` line is a single-use
   credential until the first passkey exists: whoever reads it in its
   validity window and reaches the vault page first can claim the vault —
   keep the proxy log secret until setup finishes and paste no raw
   `docker logs` output anywhere before then.
3. **Unlock.** Pick a window and tap once (24 h
   unless you pick another, at most 7 days by default, `SCRO_PROXY_MAX_WINDOW`). Your device unwraps the vault key and
   sends it; the proxy process keeps it in memory until the window ends.
4. **Add credentials.** Under Credentials, "Add credential", then pick:
   - **a preset** (GitHub, OpenAI, Anthropic, …), which fills in the hosts,
     allow rules, deny rules, injection, placeholder names and gate. Every
     field but the gate stays editable.
   - **Custom**, for any other API: you write those yourself.
   - **Paste a .env file**, to store up to 32 provider keys at once. Your
     device reads the file, and the review shows names, never values. It
     ignores local settings such as `AWS_DEFAULT_REGION`, refuses management
     keys, and sends GitHub and Cloudflare tokens to their own single-key
     flow, which gives each its gate. Rotate the
     imported keys afterwards: they sat on the machine.
   - **Import from a machine**, to take the keys `scro key import` finds on the
     machine: `.env` files, AWS profiles, the npm, PyPI and crates.io tokens
     in `~/.npmrc`, `~/.pypirc` and `~/.cargo`, and the `gh` token
     ([`intake.md`](intake.md)). One tap opens an intake and
     shows a code; `scro key import` encrypts what it finds to a one-time key
     your device made and uploads it through the proxy process, which cannot
     read it. The page shows the machine that uploaded it and the same review as the
     `.env` import, names and lengths only; you seal the keys to keep, and
     `scro key import` replaces exactly those with placeholders. GitHub and
     Cloudflare tokens still go to their own single-key flow, and `scro
     key import` leaves them on disk.

   A pasted key is sealed on your device to the vault's seal key, so storing
   it takes one tap, which may also let the machines you tick use it. A `.env`
   import and an intake take two: the first lets your device read the vault
   key and seal each secret, the second signs the change. Once a computer
   where you watch the agents holds a machine token, `scro key add` there
   adds a key without typing it on the phone ("Day to day", "A new key").
5. **Connect and enroll the machine (default: token forwarder).** On macOS or
   Linux with admin access, install the scro CLI on the machine, run
   `env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke`, and run
   `sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com`
   (or `--proxy HOST:PORT --ca-sha256 <sha256>` on a tailnet host that reaches
   only `:8080`). The machine generates a P-256 key (`secure_enclave`, `tpm2`,
   or OS-isolated `forwarder`) and its own token secret locally, prints an
   8-digit code and QR code, and waits while you pick its credentials and
   lifetime under **Waiting machines** on the vault page and approve with one
   passkey tap. No secret leaves the machine and no source CIDR is needed.
   Unset all four gh token variables: gh refuses the logout while `GH_TOKEN`
   or `GITHUB_TOKEN` is set for github.com, or the enterprise pair
   (`GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`) is set for a GitHub
   Enterprise Server host. `--no-revoke` leaves gh's refresh token valid at
   GitHub (6 months in gh 2.108); if an agent may have read gh's credentials,
   revoke the GitHub CLI grant at GitHub too.
6. **Direct env-file fallback (without the token forwarder).** Under **Machines**,
   add the machine: its name, the credentials it may use, a lifetime (starts at
   the maximum, 30 days by default, `SCRO_PROXY_MAX_TOKEN_TTL`; renewing keeps
   the secret, so a shorter one replaces nothing), where it may connect from
   (the address of its first use, or source CIDRs you name), and the host of
   the proxy URL ("Proxy host" on the page). One tap. The page shows the token
   once, inside the setup line, and keeps no copy. On the machine, clear gh's
   own login (`env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke`),
   then run `scro setup env --connect` (add `--every-shell` for **Every shell**)
   and paste the setup line at the hidden prompt. It reads the proxy CA
   from the proxy listener and keeps it only when its SHA-256 is the one in
   the line; the setup command under it does the same without the CLI, the
   CA in it. It writes the proxy CA to `~/.config/scro/ca.pem`, a copy
   of it under `~/.config/scro/certs` for curl, and the
   setup lines to `~/.config/scro/env`, which only you can read; a second
   token's go to `~/.config/scro/env.<machine name>` beside it, so they never
   replace the first, and `scro run --agent ID` loads them. By default
   ("Env file only") it changes no shell and prints how to load the file: in
   one shell, or for one agent with the scro CLI's `scro run -- claude`
   (likewise `codex` or `opencode`), or without it
   `(. ~/.config/scro/env && exec claude)`.
   "Every shell" (`--every-shell`) instead adds a line to the shell's rc file
   that loads `~/.config/scro/env` in every new shell (without the CLI, the
   setup command also loads it in the current shell). An agent that
   was already running needs a restart; a harness that starts commands and
   MCP servers without that shell needs the file loaded there too. The setup
   lines set `HTTPS_PROXY` with the token, the CA bundle in `SSL_CERT_FILE`
   and `REQUESTS_CA_BUNDLE`, the copy in `SSL_CERT_DIR`,
   `NODE_USE_ENV_PROXY=1` unless set already, so Node uses the proxy too,
   `NO_PROXY` for the
   addresses the proxy process never tunnels to and
   `release-assets.githubusercontent.com` (omitted when a stored credential
   overlaps it), the lines a preset needs
   (GitHub's git lines), and each placeholder, e.g.
   `export GH_TOKEN=scro-github-k3n9x2ab`. Then remove every other real
   secret from the machine: a keychain entry for GitHub, git's credential
   store, the values in `.env` files; the scro CLI's `scro doctor` lists the
   ones it finds. `gh`, `git` and the SDKs then work as
   before. The [README](../README.md#run-it) shows the command and the macOS
   caveat for `gh`.
7. **Add a second passkey** once the first approval worked, under Passkeys,
   on another device or a security key; the gate's home page asks for it then. There is
   no recovery code: lose every passkey and the stored credentials are gone
   ([`deploy.md`](deploy.md), "Lost passkeys").

## Day to day

- **Unlock** when you start; the window ends on its own. **Extend** it before
  it ends with Extend beside the window, one tap of a passkey that unlocks: the
  window gets a new end and agents' requests go on. **Lock** early with
  Lock or the L key, which opens the lock dialog (one tap), or on the VM with
  `docker exec scro-proxy /scro-proxy lock` (no tap). While locked, every
  request the proxy process terminates gets "vault locked", except one that
  carries the machine's own login on a host no gate or ask rule
  covers.
- **Renew** a machine's token with the renew icon on its row, once the token
  has expired or has less than half the longest lifetime left, 15 days by
  default; earlier, renewing would add little. Pick a lifetime on the dial,
  then tap your passkey. The row says how long the token has left; tap the
  row for the dates. Renewing keeps the secret, so the machine changes nothing.
  Whatever its lifetime, a token works only while the vault is unlocked; the
  page says so when a token outlives the window. A revoked token cannot be
  renewed: add the machine again. When you suspect a token leaked, replace it
  with **New token like this**, below, and revoke the old one.
- **Expiry alerts** notify your devices before a token expires, with a link
  that opens its Renew. A token made for 3 days or more starts with one a
  day before; pick others when you add the machine, or with **Edit alerts** under its pencil
  (one tap).
- **New token like this** under a machine's pencil: on a key-bound forwarded
  machine, shows the exact `sudo scro setup forwarder --enroll --user NAME --vault … --replace TOKEN_ID`
  re-enrollment command so replacement keeps hardware/forwarder key binding
  (with an explicit fallback to mint a direct bearer token). The **Enroll**
  form that command opens is filled from the old token: its machine name,
  label, credentials and expiry alerts. It lists the credentials before you
  tap. The new token has no source CIDRs: it works from any address with the
  machine's key. On a direct token,
  opens the form filled from that token, with **Revoke it with the same tap**
  (`token.replace`) or **Keep it** (`token.mint`).
- **A new key** made on your computer: `scro key add <preset> --label
  <label> --for <machine name>` reads it at a hidden prompt, seals it for the
  vault and sends it through the proxy listener; your phone gets a notice,
  and one tap stores it and lets those machines use it. Every key needs a
  label, which tells several keys of one service apart. A computer no
  agent works on pairs once with a token that names no credentials.
  `--allow 'RULE'` and `--drop-deny 'RULE'` carry a rule change on the
  preset's hosts, which the phone shows in red before the tap. `--env
  <NAME>` gives the key its own placeholder names in place of the preset's,
  also in red, so a second key of one service does not take the first one's
  names. For a service with no preset,
  `scro key add custom --host <host> --allow 'GET <host>/<path>' --inject
  bearer --env <NAME>` names the hosts, rules, how the key is sent and its
  placeholder names; the phone shows each in red, and the second
  confirmation comes before the tap. Run it where you watch the agents,
  never on a machine where they run unwatched: anything running as you there,
  a terminal multiplexer, a process on the same terminal or a debugger, can
  read the keystrokes. On such a machine, the agent runs
  `scro key request` and you paste the key on your phone.
- **Several new keys at once**: `scro key add-batch keys.json` sends 2 to 32
  credentials for one tap. The file describes them and holds no key; each
  takes the flags of `scro key add` by name. Credentials with the same
  `key_name` share one key: you paste that key once, and scro stores it for
  each as a credential of its own. A `key_name` is a short name you make up,
  such as `team`: a letter, then up to 31 of a-z, 0-9, `_` and `-`. Leave it
  out for a key only one credential stores.

  ```json
  {
    "credentials": [
      {"preset": "typesafe", "label": "read", "key_name": "team", "for": ["buildbox"], "env": ["READ_API_KEY"]},
      {"preset": "typesafe", "label": "write", "key_name": "team", "for": ["laptop"], "env": ["WRITE_API_KEY"]},
      {"preset": "openai", "label": "ci", "for": ["buildbox"]}
    ]
  }
  ```

  The phone shows every credential in full. One tap stores all of them, or
  **Reject all** drops them. If a service refuses one of the keys or does not
  answer, none can be stored; check again there. scro says so where it has no
  check for a service. A key that is a file or a sign-in (`gcp`,
  `google-search-console`, `google-workspace`, `azure`) takes `scro key add`.
- **Rotate a key in place** from your computer: `scro key replace <credential id>`
  reads the new secret at a hidden prompt, seals it for the vault and sends it
  to the vault page, where one tap replaces the secret while keeping the
  credential's id, rules, placeholder names, tokens and policies, so nothing
  changes on the machines. Run it where you watch the agents, never on a
  machine where they run unwatched. A `gcp` credential takes its new file with
  `--stdin`, and a `google-workspace` one signs in to Google again with
  `--client FILE`.
- **An agent asks** with `scro key request <preset>` when it lacks a key; your
  phone gets a notice, and you answer from the computer with `scro key add`,
  by pasting the key on the phone, or with a stored key of the preset. For
  Cloudflare, `--permission dns:edit` and the like name the permission
  groups the agent needs, and the request links Cloudflare's token page with
  them preselected; check them there before you create the token. An agent
  that has a key of the preset asks for a second one under names of its own,
  `scro key request <preset> --env <NAME>`, and the request then picks the
  key whose placeholder it carries. An agent asks for new placeholder names
  of a key it uses with `scro key names <credential id> --env <NAME>`,
  which prints a link that opens **Edit placeholders** with those names in red;
  your tap decides.
- **For a service with no preset**, an agent asks with
  `scro key request custom` and proposes the hosts, the rules and the name it
  reads the key from. The vault page shows each in red; you paste the key
  there and confirm.
- **An agent asks to give up or delete a key.** `scro key release` asks you to
  take a credential off its machine's token, which every agent on that machine
  then loses. `scro key delete` asks you to delete a stored credential for
  good, and the page names each machine that uses it. Nothing changes until
  you sign, and you can reject each without a passkey.
- **One holder per name:** the vault page refuses, before the tap, a change
  that gives a token a placeholder name another of its credentials holds.
  Give one of them another name with **Edit placeholders**. GitHub tokens
  and AWS keys on one token may share their names. The setup lines export
  the first holder's placeholder for a shared name. The GitHub gate picks
  by owner. For AWS, give each key its own names to select it by placeholder.
- **Edit credentials** under a machine's pencil adds or removes a credential. Adding
  one widens access, so the tap asks for a second confirmation. The
  machine picks up the new placeholder names at its next `scro run`, or with
  `scro setup env` there, which rewrites the env file and keeps its
  `HTTPS_PROXY` line. `SCRO_PROXY_TOKEN_SET_CREDENTIALS=off` on the VM turns
  this off; then add the machine again instead. "Show setup lines" prints the
  setup command, for a scro CLI without `scro setup env`.
- **Machines that use it** under a credential's pencil picks which machines
  may use the credential, with one tap for all of them. Giving it to
  another machine widens access, so the tap asks for a second confirmation. The
  machines pick up the change as above, and
  `SCRO_PROXY_TOKEN_SET_CREDENTIALS=off` turns this off too.
- **Edit secret** under a credential's pencil rotates its secret.
- **Edit rules** under a credential's pencil changes its allow rules, deny rules
  and how its secret is sent, with one tap and no secret to paste. Its
  tokens and machines change nothing. Adding a host or an allow rule,
  or removing a deny rule, widens access, so the tap asks for a second
  confirmation. A credential keeps the gate its preset gave it.
- **Edit placeholders** under a credential's pencil changes the environment variable
  names a machine sets to its placeholder, with one tap and no secret
  to paste. A name that can turn a TLS check off or make a program run a
  file, such as `PATH` or `NODE_OPTIONS`, is refused.
- **Audit.** The vault audit log holds a record of every setup, unlock, lock,
  expiry and access change, and of every read-through fetch `GET` and AWS
  operation fetch a gate made with a vaulted credential. The Audit view shows the latest of each.
  `scro-proxy audit verify` on the VM re-checks the hash chain and each
  passkey assertion.

## What the GitHub gate adds

The gate process runs beside the proxy process, e.g. in one Docker Compose file
on the same VM ([deploy guide](../../gate/docs/deploy/vm.md)). It has no
passkeys of its own: it checks every tap against the vault's passkey list
(C2), and every tap happens on the vault page (C3). You store one fine-grained GitHub
token per owner in the vault, each with the GitHub gate and, when there are
several, in one credential group; the gate picks the token for each request.
It classifies the HTTP request, not the command line: the REST route, each
GraphQL mutation, the refs a push updates. The default policy:

| Mode | For example |
|---|---|
| allow | reads; in the owners you list, pull requests, comments, issues, pushes to feature branches |
| ask | merges, pushes to the default branch, tags, releases, workflow dispatch on the default branch, writes the gate does not name |
| deny | repo settings, branch protection, admin; a signed policy can change these |
| locked | new tokens and keys, collaborator invites, webhooks, making a repo public, deleting a repo; no policy can allow these |

**Where its policy lives.** In the gate process's own web app, on one
`/policy` page for the whole signed policy: listed owners, GitHub tokens (the
credential map, which owner each vaulted credential covers), the rules per
action, ask labels, chatops commands and grant caps. Every change is a new
policy version, signed with one tap on the vault page: the UI hands off to it,
and the vault page shows the version, what the gate says it loosens, the
edits it computes itself against the version in force, and the whole policy.
A first version, or one over a base whose signature it cannot check, needs a
second confirmation. An agent can propose a change (`scro policy propose`); it does
nothing until you sign it. The vault page links to the UI only once a tap is
done: one UI needs no dashboard link (C4).

**How a held write gets approved:**

1. The agent runs `gh pr merge 4 --merge --match-head-commit <sha>`; a merge
   must pin the PR head. The gate classifies it as `pr.merge`, and the policy
   says ask.
2. The gate process notifies your approver device (Web Push or ntfy, turned on
   from its Approvals page) and holds the proxy process's call up to 90
   seconds. `gh` waits.
3. The approval page on the UI leads with what the gate looked up on GitHub
   through the proxy process (files changed, sensitive paths, CI at the
   pinned head), then the action and its target, then the agent's own text in
   a labeled box. Deny there, or Approve, which opens the vault page. The
   vault page shows what the passkey signs, from the signed intent itself,
   and checks it against the proxy process's own record of the request: the
   agent, the method, the URL as sent, the body's hash and the token. Any
   difference, or a record older than an hour, and it offers no tap. You
   approve with one tap. Some actions also offer a grant, which you pick on
   the vault page: it lets the same action through again for a set time or
   number of uses.
4. Approved in time: the gate answers `allow`, the proxy process attaches the
   token, and `gh` exits 0. Too late: `gh` fails with the approval link; once
   you approve, the agent's identical retry passes once within 15 minutes
   (`scro approval wait <id>` waits for you). Denied: the same request stays denied
   for an hour.

Give the agent's GitHub commands at least 100 seconds: a command killed
sooner loses the answer. The `scro` CLI and the agent skill go on the
machine; the CLI reaches the gate process only through the agent host, which
signs the machine name onto each call. The gate's
[getting started](../../gate/docs/getting-started.md) has its setup and what it
cannot protect.

## Deploying scro

The [deploy guides](../../gate/docs/deploy/README.md) run the gate process and
the proxy process together on a Linux VM (`scro-host` or Docker Compose), as a
laptop deployment on your own macOS or Linux machine, over a Tailscale tailnet,
on Fly.io, or on Railway. Product and architecture decisions live in
[`DECISIONS.md`](../../DECISIONS.md) and [`decisions/`](../../decisions).

## Read next

- [`PRODUCT.md`](../PRODUCT.md): the requirements.
- [`ARCHITECTURE.md`](ARCHITECTURE.md): packages, request path, vault state
  machine, admin API.
- [`deploy.md`](deploy.md): ports, environment, operations, lost passkeys.
- [`DECISIONS.md`](../../DECISIONS.md) and [`decisions/`](../../decisions) for
  scro, and the frozen [`proxy/DECISIONS.md`](../DECISIONS.md) for why each
  choice was made before the merge.
- The gate process: [README](../../gate/README.md),
  [architecture](../../gate/docs/ARCHITECTURE.md).
