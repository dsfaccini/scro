# Connect a machine

This page connects one machine to a scro deployment that already runs
(the [deploy guides](deploy/README.md) set one up). The person can follow it,
or their agent can follow it with them: an agent may run every command here
except step 6 (`sudo scro setup forwarder --enroll` from an admin terminal, or
pasting a direct setup line at `scro setup env --connect`'s hidden prompt),
which the person runs at their own terminal so root credentials and machine
tokens stay out of chat and transcripts.
The person does each passkey tap, on their own device. When a step needs the
person, the agent gives them the shortest command or link to copy and paste.
Each step links to the guide with the details.

## Ask the person first

The machine cannot tell these for sure, so ask:

1. **The network model:** public ports, a tailnet, Fly.io or Railway
   ([Deploy scro](deploy/README.md)). It decides the proxy host and whether
   this machine joins a tailnet. A vault host that resolves into
   `100.64.0.0/10` points to a tailnet, a proxy host under `fly.dev` to
   Fly.io, and one under `proxy.rlwy.net` to Railway.
2. **The vault host,** such as `vault.example.com`, and the UI origin, such
   as `scro.example.com`.
3. **Which agents run here, under which OS users.** Each OS user gets its own
   machine token and its own env file, in its home. Processes of one OS
   user can read each other's token, so agents under one user share one
   identity. Give an agent that needs an identity of its own an OS user of its
   own. A second token for one user, such as a narrow one for one script,
   gets an env file of its own, `~/.config/scro/env.<machine name>`, which
   `scro run --agent ID` loads; agents under that user can still read it.
4. **How closely the person watches the agents here.** Every machine runs
   agents; what differs is oversight. On an agent factory, a machine where
   agents run with little oversight, no passkey lives, and agents that run
   unattended need
   [Running agents unattended](../../proxy/docs/deploy.md#running-agents-unattended).
   On the person's own machine, where agents work as their assistants, a
   passkey may live too
   ([Where the passkeys live](deploy/README.md#where-the-passkeys-live)).
5. **The GitHub owners and repos the agents here work on,** so the person
   ticks the right credentials for this machine.
6. **Can an admin install the token forwarder here?** By default, scro connects
   a machine through its local token forwarder (`_scro` on macOS, `scro` on
   Linux) with a hardware-bound machine key (Secure Enclave on macOS, TPM 2.0
   on Linux, or an OS-isolated software key), keeping both the machine token
   and key out of the agents' env file and process environment. It needs an
   admin once to install the system service. Without admin access, use the
   direct env-file fallback (`scro setup env --connect`).

## 1. Join the tailnet

Tailnet only: [tailnet.md, step 6](deploy/tailnet.md#6-the-vault-the-policy-the-machines)
says how the machine joins and reaches the proxy listener.

## 2. Install the CLI

```sh
npm install -g @scro/cli     # or: uv tool install scro
```

Step 3 uses `scro setup skill`, which needs 0.5.0 or later. Steps 4, 8 and 10
use `scro token request` (alias `mint-request`), `scro run` and `scro doctor`:
`mint-request`, `run` and `doctor` need 0.2.0 or later, and the noun-verb name
`scro token request` needs 0.8.0 or later. Step 6 (`scro setup env --connect`
with the setup line at a hidden prompt), a second token's env file and
`scro run --agent` need 0.7.0 or later. Hardware-bound 1-tap enrollment
(`scro setup forwarder --enroll`) and local forwarder sessions (`scro session`,
`scro run --session`) need `v0.12.0` or later. `scro --version` prints yours.

## 3. Install the agent skill

The skill tells the agent what scro's messages mean and how to wait on an
approval. The CLI from step 2 carries the skill of its own version. Run, as
each OS user the agents run under:

```sh
scro setup skill
```

It writes the skill for Claude Code and for the harnesses that read
`~/.agents/skills`, such as Codex, and prints each `SKILL.md` it wrote.
After an upgrade of the CLI past v0.13.3, `scro run` updates the copies nobody
edited.
`scro skill` prints the same skill, for an
agent whose harness loads none, and names the references `scro skill REFERENCE`
prints. Other harnesses and the MCP server:
[Install the agent skill](deploy/vm.md#install-the-agent-skill).

## 4. Enroll the machine (default: token forwarder)

On a machine with admin access, skip straight to step 5 and enroll in one
command in step 6 (`sudo scro setup forwarder --enroll`): it opens a machine
offer and lets the person approve with one passkey tap on the vault page.

On enrolled forwarder machines, you can also opt into per-command kernel
confinement for `scro run` without re-enrolling keys:

```sh
scro forwarder confinement check
scro forwarder confinement check --agent ID
scro forwarder confinement set sandbox
scro forwarder confinement status
```

Use `scro run --confinement=sandbox -- COMMAND`,
`scro run --confinement=whole-agent -- COMMAND`, or
`scro run --confinement=none -- COMMAND` to override the saved preference
(`~/.config/scro/confinement.json`, default `none`) for a single outer run.
`--confinement=whole-agent` isolates the full harness process, its tools, hooks,
and MCP servers (Linux `bwrap --unshare-net` with a read-only proxy bridge
socket, or macOS deny-default `system.sb` Seatbelt; see
[Laptop deployment](deploy/laptop.md)). If `confinement.json` is malformed, run
`scro forwarder confinement set none` to reset it. Inside an active sandbox,
nested `scro run` reuses the inherited session and refuses `--confinement=none`
and scope-changing flags. On macOS, Seatbelt isolates each confined session
onto a dedicated loopback lease port (`49100..49199` by default, configurable
via `sudo scro setup forwarder --upgrade --user NAME --lease-pool START-END`)
and blocks the management port, sibling pool ports, and other configured
forwarder ports while keeping normal local dev and outbound traffic open. On
Linux, `bwrap` runs with private user/PID namespaces, hidden `~/.config/scro`,
read-only public CA files and hooks, and shared host loopback. Local confinement
hardens individual commands against local scro credential reads, accidental
lateral session use, and common dotfile or hook writes; it is not mutual
hostile-tenant isolation across processes sharing one OS login.

**Fallback without the token forwarder:** add the machine on the vault page,
once per OS user, and check each field there:
[vm.md, step 4](deploy/vm.md#4-set-up-the-proxy-process), item 5. Pick a
machine name such as `box1`; when agents run under several OS users, add the
user's name to it, such as `box1-ci`. With the CLI from step 2, this command
prints a QR code and a URL that open the form filled in; give either to the
person:

```sh
scro token request --agent box1 --vault-host vault.example.com
```

The person ticks the credentials and approves with their passkey. The page
then shows the setup line once.

## 5. Log gh out

The vault holds the GitHub token the agents use, so take gh's own login off
this machine. Run, as each OS user the agents run under:

```sh
env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke
```

`--no-revoke` clears the login on this machine and leaves the token working
at GitHub. Without it, gh 2.106.0 and later also revoke the token at GitHub,
and a copy in the vault dies with it. gh before 2.106.0 revokes nothing and
has no `--no-revoke`: drop the flag there. `--no-revoke` leaves gh's
refresh token valid at GitHub (6 months in gh 2.108); if an agent may
have read gh's credentials, revoke the GitHub CLI grant at GitHub too.
`env -u …` over all four variables lets it run after the setup line too:
gh refuses to log out while `GH_TOKEN` or `GITHUB_TOKEN` is set for
github.com (or the enterprise pair for a GitHub Enterprise Server
host), and the setup line sets `GH_TOKEN`.
`not logged in to any hosts` means there is nothing to do. gh logs out of one
account at a time, and without a terminal it refuses to pick one: add
`--hostname github.com --user NAME` for each account `gh auth status` lists.
A refusal that names `GITHUB_TOKEN` means a real token sits in the
environment already; step 10 finds where.

## 6. Connect the machine

**Token forwarder with 1-tap enrollment (default):** run as root from an admin
terminal (not an agent's terminal):

```sh
sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com
```

On a tailnet host reaching only `:8080`, pass `--proxy HOST:PORT --ca-sha256 SHA256`
(from **Proxy CA**) instead of `--vault`. Add `--agent ID` to pick a machine
name or `--replace TOKEN_ID` to replace a token in one tap. Setup checks that
`NAME` is not root, has no passwordless `sudo`, and is not in a root-equivalent
group (`docker`, `lxd`, `incus`, `libvirt`, `disk`), generates a P-256 key (`secure_enclave`, `tpm2`, or `forwarder`), prints an
8-digit code (plus `#machine-offer=<id>` URL and QR code with `--vault`), and
after one passkey tap installs `_scro`/`scro` and writes `NAME`'s env file with
`http://AGENT:scrofw_…@localhost:PORT`.

Setup warns, and goes on, when the token forwarder protects little for `NAME`:
`NAME` is the person's own login, or an administrator (`sudo` with a password,
or group `admin`, `sudo` or `wheel`). For an administrator, one prompt the
person approves, with a password or Touch ID, lets an agent read the token
store. In the person's own login, an agent shares the login session and can act
as the person there. To protect the token, run the agents as an OS user of their own, with no `sudo` and in none of
these groups, and set up the forwarder for that user:

```sh
sudo sysadminctl -addUser agents -password -           # macOS
sudo useradd --create-home --shell /bin/bash agents    # Linux
sudo scro setup forwarder --enroll --user agents --vault https://vault.example.com
```

When the env file held a direct machine token before, setup says to revoke it
only while it is still active. When it cannot check, it says how to tell.

With an existing setup line, run `sudo scro setup forwarder --user NAME` and
paste it at the hidden prompt (or `--stdin`). Use `--new-secret` to rotate a
leaked forwarder secret (no tap), `--refresh-ca SHA256` after a proxy CA change,
`--upgrade` after a CLI upgrade, and `--remove` to uninstall (add `--agent ID`
when `NAME` has several). Start isolated groups or narrowed subsessions with
`scro session {init,fork,spawn,list,end}` or
`scro run --session [--only CRED,... | --no-credentials] [--ttl 30m] -- COMMAND`.

**Direct env-file fallback (without the token forwarder):** run
`scro setup env --connect` as the OS user the agents run under (add
`--every-shell` for the Every shell variant), and paste the setup line the
vault page's **Copy setup line** copied at the hidden prompt. The setup line
holds `https://AGENT:TOKEN@HOST:PORT ca-sha256=<64 hex digits>`, and reading
it at a hidden prompt keeps the machine token out of the process list and
the shell's history:

```sh
scro setup env --connect
```

The CLI reads the proxy CA from the proxy listener before it sends the
token, and keeps it only when its SHA-256 is the line's; on a mismatch it says
so and writes nothing. Then it writes the CA to `~/.config/scro/ca.pem`, a
copy of it that `~/.config/scro/certs` links to, for curl, and the setup lines
to the token's env file, which only that user can read, empties the clipboard
when it still holds the line, and prints how to load the file. The env file is
`~/.config/scro/env`, or `~/.config/scro/env.<machine name>` when that holds
the token of another machine name, so neither replaces the other. With
`--every-shell` it also appends `. "$HOME/.config/scro/env"` to the shell's rc
file, for `~/.config/scro/env` only. Without a terminal (such as an installer),
pipe the setup line to stdin (`scro setup env --connect --stdin`).

Without the CLI, the page's **Other ways to set it up**, **Without the scro
CLI**, has the setup command: one shell command that writes the same, the CA in it.
Check that the CA in it is the one the proxy listener presents. [The proxy
reference](../../proxy/README.md#run-it) shows the whole command, and [vm.md,
step 6](deploy/vm.md#6-connect-a-machine) explains each line.

Never print the env file: it holds the machine token or the forwarder secret.

Then check that gh answers through the proxy process:

```sh
scro run -- gh api user --jq .login    # answers through the proxy process
scro whoami                            # the machine name and the policy version
```

Without the CLI, `(. ~/.config/scro/env && gh api user --jq .login)` checks
the same.

## 7. Give commands enough time for holds

Each gate holds an asked request for a fixed maximum while the person decides.
A command killed sooner loses the answer:

| Gate | Hold | Suggested command timeout |
|---|---|---|
| AWS (`aws`) | 0 s (fails immediately with `ScroApprovalPending`) | Any; wait and retry |
| Slack (`slack`) | 25 s | `>= 60 s` |
| Cloudflare (`cloudflare`), Railway (`railway`), MCP (`mcp`), PostgreSQL (`pg`) | 50 s | `>= 60 s` (`>= 120 s` for Railway commands that can ask twice) |
| SSH (`ssh`) | 88 s | `>= 100 s` |
| GitHub (`github`), GCP (`gcp`), Azure (`azure`), Google Workspace (`googleworkspace`), Fly.io (`fly`), Hetzner Cloud (`hetzner`), Polar (`polar`), Session Syncer broker (`ssbroker`), LLM (`llm`), generic (`route`) | 90 s | `>= 100 s` (`>= 120 s` for Fly.io commands that can ask twice) |

Set these timeouts in your harness:

- Claude Code and opencode: their shell tools wait 2 minutes unless a call
  sets less.
- Codex: a command stops after 10 seconds unless the call sets `timeout_ms`.
  The skill tells the agent to set it.

## 8. Restart the agents

A running agent keeps the environment it started with, so it does not pick
up the env file. Start each agent again through the run wrapper, such as
`scro run -- claude`, and an MCP server as `scro run -- scro mcp`
([vm.md, step 6](deploy/vm.md#6-connect-a-machine) has one line per
harness). Whoever starts the agents here does it: the person in a terminal,
or whatever launches agents on an agent factory. An agent whose token is in
`~/.config/scro/env.<machine name>` starts as `scro run --agent ID -- claude`.
Without the CLI, `(. ~/.config/scro/env && exec claude)` starts one. Until
then, an agent runs its own GitHub commands through `scro run --`.

## 9. The first approval

Run one request that asks, approve it on the approver device, and undo it:
[vm.md, step 7](deploy/vm.md#7-first-approval). It creates a repo
label and deletes it again.

## 10. Retire the old tokens

A real token left on this machine bypasses scro, and so do a GitHub SSH
remote and a remote MCP server that reaches a gated service without a
placeholder. `scro doctor` lists each bypass it finds in
the environment, shell rc files, `.env` files, CLI credential files
(`~/.aws`, `gh`, `~/.terraform.d`, `~/.terraformrc` and others), the MCP
configs of Claude Code, Claude Desktop, Codex, Cursor, VS Code, Copilot CLI, opencode, Gemini CLI, Windsurf, Factory, pi, Zed, Cline, Roo Code, Amp, Continue, Goose, Antigravity and Pax (remote MCP servers and real tokens), the MCP logins that harnesses store (below),
git's config files and the current repo's `.gitmodules` — where each is
and what to do, never a value. It exits 2 when it finds one. It prints what
it cannot tell is a bypass, such as a remote MCP server for a service scro
does not gate or a GitHub host in `~/.ssh/config`, as a doctor note, which
leaves the exit code at 0. Run it in each project folder the agents
work in: it reads the `.env` files, git config and MCP configs of the folder
it runs in. Follow doctor's cleanup steps for saved proxy passwords and
proxy CA certificates in a keychain or a Linux trust store. Doctor suggests
removal when a certificate's fingerprint matches `~/.config/scro/ca.pem`.
On Linux, doctor checks the trust bundles before suggesting removal from a
trust store. On macOS, it reads only Keychain item attributes. Verify reported
password items in Keychain Access and look there for older session labels.

A harness keeps its login to a remote MCP server after you delete the server
from its config. `scro doctor` reads the stored logins of Claude Code and Codex
(`.credentials.json`), opencode (`mcp-auth.json` and `opencode.db`), and Gemini
CLI and Antigravity (`mcp-oauth-tokens-v2.json`), and names each by its server's
host. It reads no other harness's stored logins. A login for a service scro
gates, or one whose server host doctor cannot identify, is a bypass, and doctor
says how to log out. The logout commands of
Claude Code, Codex and opencode take only a server in the config: if you deleted
it, first add it back with the same name and URL, then log out and delete it
again. A login for any other remote server is a doctor note; a loopback server
is no finding. Doctor
cannot read Pax's encrypted logins (`credentials-mcp-*.enc`) or the ones Claude
Code and Codex keep in the macOS Keychain. It notes that they may exist: check
them with `/mcp` in Claude Code, `codex mcp list` in a shell, and
`/mcp auth logout` in Pax.

Check the credential helper's own store, local gateways, claude.ai connectors
and other harnesses' MCP configs separately. Once the agents can reach the
services through scro, revoke the old service logins at their issuers
([Move a machine that already holds tokens](getting-started.md#move-a-machine-that-already-holds-tokens)).
Expect approval requests from every agent on the machine at first.

A GitHub SSH key bypasses scro too: git sends a `git@github.com:` or `ssh://`
remote over SSH, which `HTTPS_PROXY` does not cover. `scro doctor` flags
GitHub SSH remotes and submodules in the current repo and `insteadOf` rules
that rewrite URLs to them, notes GitHub hosts in `~/.ssh/config`, and reads
no SSH key. This answers `Hi …!`
when GitHub accepts a key from this machine, a key an SSH agent serves
included, and `Permission denied (publickey)` when it accepts none:

```sh
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=accept-new git@github.com
```

Tell the person what it answered. They remove the key from GitHub
(https://github.com/settings/keys, or the repo's deploy keys) and run the
check again until it answers `Permission denied`; the same command with `-v`
names the accepted key's fingerprint. A key from a forwarded SSH agent
(`ssh -A`) is the person's own: they turn forwarding off for this machine
instead. Then switch each remote to HTTPS:
`git remote set-url origin https://github.com/OWNER/REPO.git`.

## Connect MCP servers

Remote Streamable HTTP / OAuth MCP servers and local `stdio` MCP servers work
both inside `scro run` and outside it:

1. Start the loopback gateway (`scro setup gateway`, adding `--watch-mcp` to
   opt in to automatic adoption of newly added user-scope MCP entries).
2. Run `scro mcp adopt` in each project directory to route Antigravity, Claude
   Code, Codex, and Pax MCP entries through `scro gateway` (remote HTTP/OAuth)
   and `scro mcp wrap --name SERVER -- CMD ...` (local `stdio`).
   - Inline plaintext API keys found in headers or `env` blocks are sealed to
     the seal key as one-tap credential offers; only the 8-digit verification
     code is printed. For `stdio` `env` blocks, secret sealing covers built-in
     preset variable names; unknown `stdio` env keys print
     `scro key add custom --host <api-host> --env <VAR>` guidance and leave
     that server entry untouched so you can seal it and re-run `scro mcp adopt`.
   - Plain-loopback OAuth discovery rewrites Leg 1 OAuth metadata served on
     the MCP resource host. Cross-origin OAuth enrollments can be completed
     once under `scro run` and used over loopback afterwards.
   - Git-tracked repository files (`.mcp.json`, `.codex/config.toml`,
     `.pax/mcp_servers.json`, `.agents/mcp_config.json`) are left untouched
     unless `--in-place` is passed; overrides go to local/user scope instead.
   - Run `scro mcp adopt --remove` to restore original URLs and commands while
     keeping sealed placeholders.
3. For a single local `stdio` MCP server, wrap it directly with
   `scro mcp wrap --name SERVER [--agent ID] -- CMD [ARGS...]`. It loads the
   machine's env file (including `HTTPS_PROXY`, `SSL_CERT_FILE`,
   `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `NODE_USE_ENV_PROXY=1`, and
   placeholders) into the child process and gates `tools/call`,
   `resources/read`, and `prompts/get` inline through
   `POST https://scro.agent/v1/agent/mcp/authorize`.
4. Under `scro run`, unrewritten remote `https://` MCP server hosts in readable
   configs are registered best-effort via `POST /v1/mcp/enroll-intent` before
   the target command starts.

## What runs out

Two things stop this machine's requests: the vault's unlock window and the
machine token's lifetime. The person renews either on the vault page, and
nothing changes on this machine. The gate alerts the person before the window
ends, and before a token expires when the token has expiry alerts: by default
one a day before, for a token that lives 3 days or more
([What expires](getting-started.md#what-expires-and-what-renewing-costs)).
An expired token's refusal says when it expired.

## Node, Bun and Python

The setup lines send gh, git, curl, uv, pip, httpx, Python `requests` and
botocore through the proxy process, and Node and Bun as below. Python's
`urllib` cannot reach a TLS proxy at all. A request that goes direct
carries the placeholder, so a credentialed host answers it `401`, and scro
neither gates nor logs it.

Node's own `fetch` and `https` module read `HTTPS_PROXY` only with
`NODE_USE_ENV_PROXY=1`, which the env file sets unless the environment holds
a value already:

| Node | `fetch` | `https` module |
|---|---|---|
| 20, and 22 before 22.21 | direct | direct |
| 22.21 and later 22 | proxy | proxy |
| 24.0 to 24.4 | proxy | direct |
| 24.5 and later | proxy | proxy |

Bun's `fetch` uses the proxy without the variable, and its `node:https` with
it. A library that reads `HTTPS_PROXY` itself, such as axios or
`@actions/http-client`, and a program that passes its own proxy agent use
the proxy either way.

To keep Node off the proxy, set `NODE_USE_ENV_PROXY=0` before the env file
loads:

- One command: `NODE_USE_ENV_PROXY=0 scro run -- <agent>`, or
  `NODE_USE_ENV_PROXY=0 node app.js` in a shell that loaded the env file.
- The whole machine: `export NODE_USE_ENV_PROXY=0` in the shell's rc file
  above the line that loads the env file, or in the agent's launcher.
- Back on for one command: `NODE_USE_ENV_PROXY=1 node app.js`.

With the variable on:

- HTTPS from Node to a private address by IP, such as `https://10.1.2.3/`,
  goes to the proxy process, whose network guard refuses it
  (`ERR_PROXY_TUNNEL`): Node matches `NO_PROXY` by name and exact address,
  never by range. `127.0.0.1` is in it already. Add another address for one
  command: `NO_PROXY="$NO_PROXY,10.1.2.3" node app.js`. Plain `http://` goes
  direct.
- Node 22 prints `[UNDICI-EHPA] Warning: EnvHttpProxyAgent is experimental`
  on stderr in each process that fetches. Opt that command out, or use
  Node 24.
- Node 26's `fetch` refuses a proxy named by IP address. Name it by host, as
  the setup lines do.

Where the variable does not reach, a program that needs a vaulted credential
sets the proxy in code: for `fetch` on any Node,
`setGlobalDispatcher(new EnvHttpProxyAgent())` from undici at startup; for
the `https` module, `https.globalAgent = new HttpsProxyAgent(process.env.HTTPS_PROXY)`
from `https-proxy-agent`. Deno's `fetch` reads `HTTPS_PROXY`, but trusts the
proxy CA only with `DENO_CERT="$HOME/.config/scro/ca.pem"`.

curl reads the proxy CA from `SSL_CERT_DIR`. A `CURL_CA_BUNDLE` already set
turns that off, and curl then fails with exit 60: unset it.

## Managed CLI shims

To run ordinary `gh`, `aws`, `gcloud`, `wrangler`, `hcloud`, `railway`, `fly`/`flyctl` or `e2b` commands
through `scro run` without sourcing `~/.config/scro/env`, run `scro setup gh`,
`scro setup aws`, `scro setup gcloud`, `scro setup cloudflare` (`wrangler`;
`cf` shim withheld—run verified `cf` via `scro run -- /path/to/cloudflare-cf`),
`scro setup hcloud`, `scro setup railway`, `scro setup fly` (paired `fly` and
`flyctl` shims) or `scro setup e2b`. Interactive runs ask first;
noninteractive runs need `--shim` or `--no-shim` (bare noninteractive
`aws`/`gcloud` update only provider files, refusing `--dir` without
`--shim`/`--no-shim`; `--remove` leaves provider files untouched and works
without a `gcp` credential). Shims install in `~/.local/bin` (or `--dir DIR`),
resolve the real CLI without re-selecting themselves, and forward args, stdio,
cwd and exit status. Setup never edits shell rc files: put the shim dir before
the real CLI on `PATH`. Install and `--remove` preserve wrappers, unrelated
executables, symlinks and user edits.

An upgrade with `scro self upgrade` from v0.15.1 or later refreshes the
unmodified shims in `~/.local/bin`. For `aws` and `gcloud`, whose setup also
rewrites provider files, it prints the command to run instead. After an
upgrade from an older scro or through a package manager, run
`scro setup <cli> --shim` again, with `--dir DIR` for a shim kept elsewhere.

Provider caveats:

- **Fly.io (`fly` and `flyctl`):** `scro setup fly` installs both `fly` and
  `flyctl` shims. The `fly` shim prefers a non-shim `flyctl` on `PATH` and
  falls back to `fly` (so `fly` works even when only `flyctl` is installed and
  avoids executing a colliding non-Fly.io `fly`, such as Concourse CI `fly`,
  when `flyctl` is present); `flyctl` resolves only `flyctl`. If another `fly`
  or `flyctl` already lives in `~/.local/bin` (or `--dir`), setup leaves it
  untouched and refuses to install—use another `--dir` or run
  `scro run -- /path/to/flyctl`. `scro doctor` checks
  `FLY_CONFIG_DIR/config.yml` (default `~/.fly/config.yml`) directly on disk
  even with the shims installed. Because shimmed `fly`/`flyctl` calls run
  through `scro run` (setting placeholder `FLY_ACCESS_TOKEN`/`FLY_API_TOKEN`
  and routing through the gate, which denies `logOut`), run the real `flyctl`
  binary directly outside scro (with proxy and `FLY_*` token variables unset)
  to revoke a saved login with `fly auth logout` or to mint a token with
  `fly tokens create org`.
- **Railway (`railway`):** the shim does not route `railway ssh` (system `ssh`
  to `ssh.railway.com`) or remote `railway mcp` (`mcp.railway.com`) through
  scro. `scro doctor` checks `~/.railway/config.json` (which `railway logout`
  clears locally without a network call), `~/.ssh/config` Railway hosts and
  Railway MCP entries directly on disk even with the shim installed.
- **GitHub, Google Cloud and Cloudflare:** shimmed `gh`/`gcloud`/`wrangler`
  calls run through `scro run`: use `scro doctor`'s resolved-path command for
  saved `gh` logins, and its manual guidance for saved `gcloud` accounts
  (`auth revoke --all` revokes every CLI user account on Google's servers and
  locally, keeping vaulted ADC intact) and `cf`/`wrangler` OAuth files
  (copyable commands withheld). See [E2B](#e2b) for Bun checks.

## E2B

With the `e2b` preset, the Python SDK (`e2b`) and Bun route through
`HTTPS_PROXY` automatically. On Node.js 22.19 and later, the JS SDK (`e2b`)
creates an `undici` dispatcher that ignores `HTTPS_PROXY` and
`NODE_USE_ENV_PROXY=1`: pass `proxy: process.env.HTTPS_PROXY` (or run under
Bun). The `@e2b/cli` binary passes no `proxy` option and carries a Node
shebang, so stock `e2b` and plain `bun run e2b` bypass `HTTPS_PROXY`. Run
`scro setup e2b` to offer and install a managed `e2b` shim (default
`~/.local/bin/e2b`, or `--dir <absolute-path>`) that resolves the real
installed E2B CLI without re-selecting itself or a same-named project script
and runs it under isolated Bun (`--config=/dev/null --no-env-file`) through
`scro run`. Pass `--shim` to install noninteractively, or `--no-shim` to
decline and print the manual command. Setup does not edit `PATH` or shell rc
files: put the shim directory on `PATH` before the real `e2b` executable
(`scro setup e2b` prints guidance if it is missing or shadowed). Bun is
required, with no direct `e2b` fallback; the shim inspects the resolved `e2b`
target's shebang for `node` or `bun` and refuses shell or binary wrappers
(install `@e2b/cli` with `bun install -g @e2b/cli` or
`npm install -g @e2b/cli`). Run `scro setup e2b --remove` (with the same
`--dir` if used) to remove the managed shim; both install and `--remove`
preserve unrelated executables, symlinks and user changes. Once a released
`@e2b/cli` honors `HTTPS_PROXY` on Node.js, the Bun shim will no longer be
needed and can be removed with `scro setup e2b --remove`. With `E2B_API_KEY`,
sandbox and template commands work through scro; `e2b workspace`,
`e2b project`, `e2b auth login` and `e2b auth configure` require an E2B OAuth
login, not an API key.

## WebSockets

The proxy process carries a WebSocket only on a route whose allow rule has
the method `WEBSOCKET`, for a key without a gate. The presets give OpenAI
and xAI their realtime and Responses sockets, DeepInfra its realtime
transcription, ElevenLabs its realtime, agent, text to speech and speech to
text sockets, and Gemini its Live API. OpenAI's WebRTC calls work too, with
their audio outside scro; scro places no phone call over SIP. A key with a gate,
such as GitHub's or Railway's, carries none, and a deny rule on a route
refuses its WebSocket whatever the rule's methods. Send the placeholder in
the header the key goes in, not in the URL or a subprotocol.

A key stored before its preset had these rules keeps its own: its row on
the vault page offers them, as `Apply it to <id>`. A key stored as Custom
takes an allow rule such as `WEBSOCKET api.deepgram.com/v1/listen`.

The client must reach an `https://` proxy:

| Client | Through scro |
|---|---|
| Python `websockets`, asyncio | yes |
| Python `websockets`, sync | only with `proxy_ssl=ssl.create_default_context()` |
| The OpenAI, ElevenLabs and Deepgram SDKs' sync clients | no |
| Go `coder/websocket` | yes |
| Go `gorilla/websocket`, `x/net/websocket` | no |
| Node's built-in `WebSocket` | yes, with `NODE_USE_ENV_PROXY=1` |
| Node `ws` | no |

## Apps that ignore HTTPS_PROXY

The loopback gateway (`scro gateway`) requires an app that lets you set its API
base URL. Use it when the app ignores `HTTPS_PROXY` or trusts only system
certificates, such as a macOS app that fails through the proxy with `-67843`.
The app uses a placeholder to reach vaulted keys through the gateway.

Keep the proxy CA out of keychains and system trust stores on machines
that outlive the task. Apps that use system trust would trust certificates the
proxy CA signs. A CI runner that ends with its job is the exception.

1. **Give the app its own machine token (recommended):** on the vault page,
   add a machine for the app with only the credentials it needs, then connect
   it so it gets its own env file (`~/.config/scro/env.<machine name>`).
2. **Set up the gateway:** run as the app's OS user:

   ```sh
   scro setup gateway --agent ID   # omit --agent for the machine's default env file
   ```

   This writes `~/.config/scro/gateway.<machine name>.json` (or `gateway.json`,
   mode `0600`), installs a launch agent on macOS or systemd user units on
   Linux, and starts it. It never prints the gateway secret. Use `--new-secret`
   to rotate the secret while keeping the port, or `--remove` to uninstall it.
3. **Configure the app:** read `base_url` from the gateway file (never print or
   share it), append `/<host>` for the API the app calls (for example,
   `http://localhost:47100/scrogw_…/api.mistral.ai`), and paste the
   credential's placeholder from the env file as the app's API key. On macOS,
   the app's Info.plist must set `NSAllowsLocalNetworking` so App Transport
   Security permits plain HTTP to `localhost`.

The gateway forwards only to the token's hosts, verifies upstream TLS against
the proxy CA alone, follows no redirects (rewriting a `3xx` `Location` that
names a token host back onto itself), and sends no CORS headers. It also serves
`/<secret>/mcp/<host>[:<port>]/<path>` and
`/.well-known/oauth-*/<secret>/mcp/...` for remote HTTP/OAuth MCP servers,
automatically posting `POST /v1/mcp/enroll-intent` for unenrolled MCP hosts.
On a machine using the token forwarder, the gateway loads the env file's
forwarder line and holds no machine token either.

## Opt-in breach canaries

Breach canaries are off by default on `scro-proxy`. Set
`SCRO_PROXY_BREACH_CANARIES=on` on `scro-proxy` before enrolling decoys; when
it is `off`, `sudo scro setup forwarder --user NAME --canaries` and
`--rotate-canaries` fail without writing any decoy files.

Once enabled, an administrator can enroll per-machine breach canaries on a
forwarded machine with `sudo scro setup forwarder --user NAME --canaries`.
Changing the response policy (`alert`, `block_session`, `block_machine`, or
`lock_vault`; default `alert`) requires a passkey tap on the Vault page
(`Machines` → `Breach detection`); `--canary-policy
<alert|block_session|block_machine|lock_vault>` prints that exact Vault page
step after enrollment rather than modifying policy from the CLI.
`--rotate-canaries` rotates decoys and retires older tombstones;
`--disable-canaries` and `--remove` unlink only unmodified receipt-matched files.
`scro doctor` exposes no canary manifest or query flag.

## SSH logins

To let the agents log in to your servers with a key that stays in the vault:

1. Run `scro setup ssh`. It includes `~/.config/scro/ssh_config` first in
   `~/.ssh/config`, so every `ssh` on this login asks scro's SSH agent for keys,
   in place of any other agent. `scro setup ssh --remove` undoes it.
2. Make a key with `scro ssh key create ID`, or move one with
   `scro ssh key import ID --file FILE`, which takes a file without a
   passphrase. Store it on the vault page.
3. Add the public key it prints to `~/.ssh/authorized_keys` on each server. Keep
   a second way in: nobody can export a key the vault made.
4. Enroll each server with
   `scro ssh target add ID --host HOST --user USER --hostkey-file FILE`. Take
   FILE from the server itself, `/etc/ssh/ssh_host_*_key.pub`, or from a
   `known_hosts` you trust.
5. Run `ssh USER@HOST` and approve it. Once you paired an iPhone, only a
   phone passkey can, unless you change the SSH policy and the SSH target. Then delete the old key
   files. `scro doctor` notes the ones named `~/.ssh/id_*`, and no others.

Keep HTTPS remotes for GitHub: scro's `github` gate does not see a push over
SSH, so one tap on a login would approve any push.

When a host in `~/.ssh/config` sets `IdentitiesOnly yes`, write
`scro ssh key pubkey ID` to a `.pub` file and name it as that host's
`IdentityFile`.

Under `scro run --confinement=whole-agent`, SSH works once you ran
`scro setup ssh` outside the sandbox and the session holds a vaulted SSH key.
Make keys and enroll servers outside it too: inside the sandbox, `scro ssh dial`
connects only to enrolled SSH targets. The sandbox hides your `~/.ssh`, so the
agent names the enrolled target's address, user and port in place of a host alias.

<details><summary>End open connections on a lock or a block</summary>

An approved connection stays open after the vault locks. With
`scro setup ssh --lifeline`, and always in a whole-agent sandbox, scro closes it within seconds of a lock, a block or
the end of its session. A host with a `ProxyCommand` of its own in
`~/.ssh/config` keeps that route, which scro does not close. With a `ProxyJump`,
scro closes the connection to the first jump host, and every hop behind it ends
with it.

</details>

## Named PostgreSQL (`pg.scro.agent`)

With `SCRO_PROXY_PG_BROKER=on`, enroll with `scro pg target put --file <path>`
(`#pg-target=`) and connect with `scro mcp wrap --name <server> --url
https://pg.scro.agent/mcp/<target_id>`, which spawns no child and ignores PG
env vars. Stdio `scro mcp wrap --name S -- CMD` scrubs `PGPASSWORD`,
`PGPASSFILE`, `PGSERVICEFILE`, `DATABASE_URL`, and `POSTGRES_URL` unless
`scro-`-prefixed.
