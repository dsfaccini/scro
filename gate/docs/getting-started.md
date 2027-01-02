# Getting started

scro lets an AI coding agent use GitHub — and AWS, Azure, Google Cloud,
Google Workspace, Cloudflare, Railway, Fly.io, Hetzner Cloud, Slack, Polar,
Session Syncer's broker, MCP servers, named PostgreSQL, SSH, and API keys —
without holding your credentials, and asks you on your phone before it does
anything that matters.

This guide walks through the **dedicated server** setup with GitHub as the
first service. To run scro on your own Linux or macOS machine under a dedicated
OS user and whole-agent confinement instead, follow
[Laptop deployment](deploy/laptop.md). For another service after setup, start
from `docs/guides/` or the agent skill (`scro skill`).

## What it protects

An agent such as Claude Code or Codex runs `gh`, `git` and `curl` on its
machine. Usually that machine holds a GitHub token, and the agent can do
anything the token can: merge, push to `main`, publish a release, change
settings.

With scro, the token leaves the machine:

- **The proxy process** keeps the token encrypted on a server the agent cannot
  log into. The machine connects through its local token forwarder with a
  hardware-bound machine key (`secure_enclave` on macOS, `tpm2` on Linux, or an
  OS-isolated `forwarder` key), so a copy of the machine token is useless
  anywhere else. Bearer tokens bound to a machine's address remain available
  when no forwarder is installed.
- **The gate process** sees every request before the proxy process adds the
  token, and decides:
  - **allow**: reads, and in the owners you list: pull requests, comments,
    issues, pushes to feature branches. The command just works.
  - **ask**: merges, pushes to the default branch, releases, tags, workflow
    runs on the default branch, mentioning a bot or AI agent such as
    `@claude`, and anything it does not recognize. Your phone gets a
    notification; you check what the request does and approve it with your
    passkey. The agent's command waits up to 90 seconds and then completes.
  - **deny**: repo settings, branch protection, and workflow runs on any other
    branch, until you sign a rule that allows them. New tokens and keys,
    collaborator invites, webhooks, making a repo public and deleting a repo
    are locked: no policy can allow these.

In an owner you did not list, the everyday writes above are denied. A
fine-grained token covers one owner, so none of your tokens reaches that
owner, and the message names it: list the owner and vault a token for it, and
those writes ask you first; otherwise that action is not available through
scro for that owner.

You change the policy on the policy page, and every change needs your
passkey. An agent can propose a change; it takes effect only when you sign it.

## The 10-minute setup

The time is an estimate for after DNS resolves; certificates and image
downloads take their own minutes.

1. **A server.** A VM (`docs/deploy/README.md` picks public ports or a
   tailnet), Fly.io (`docs/deploy/fly.md`) or Railway (`docs/deploy/railway.md`). Two DNS names point at it: one for the gate process,
   one for the vault page. A VM's admin key is root there, so make it one no
   agent can use without you (`docs/deploy/vm.md`, step 1). An agent that
   needs SSH to the VM logs in as the agent user, with no sudo.
   `docs/deploy/unsupported.md` lists what does not work.
2. **Start it.** Copy the release's deploy bundle to the VM and run the host kit,
   `sudo /opt/scro/gate/deploy/host/scro-host install`, which hardens the VM,
   writes `deploy/.env` and starts scro (`docs/deploy/vm.md`, step 3). Your
   agent can run steps 1 and 2 for you. If it held root on the VM, take that
   away before step 3 with the custody transfer, three steps
   (`docs/deploy/README.md`, "Who runs what").
3. **The proxy process, from your phone.** `docs/deploy/README.md`, "Where
   the passkeys live", says where a passkey may be kept. Enter the setup code, which `sudo scro-host setup-code`
   prints from the proxy process's log, and create a passkey. Unlock the vault and store one GitHub token per owner (below). If you will connect a machine without the token forwarder in step 5, also add that machine here; with the token forwarder, step 5 enrolls it in one tap instead. The taps, label by label:
   `docs/deploy/vm.md`, step 4.
4. **The gate process, from the same device.** Sign in, list the GitHub
   owners your agents work in, say which vaulted token covers each, read what
   scro cannot see, and sign the first policy on the vault page. Turn on
   notifications from the bell at the top. The taps, label by label:
   `docs/deploy/vm.md`, step 5.
5. **The machine.** Your agent can do this step with you:
   `docs/agent-machine.md` is the checklist. Install the `scro` CLI there,
   with `npm install -g @scro/cli` or `uv tool install scro`, and run
   `scro setup skill`: it writes the agent skill of the CLI's
   version for Claude Code and for the harnesses that read `~/.agents/skills`,
   Codex among them. After an upgrade of the CLI past v0.13.3, `scro run`
   updates the copies nobody edited. Step 6 of
   `docs/deploy/vm.md` shows both. Then clear gh's own login with
   `env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke`, so no GitHub token is left
   there: without `--no-revoke`, gh 2.106.0 and later also revoke the token
   at GitHub, a copy in the vault included. Unset all four gh token
   variables: gh refuses the logout while `GH_TOKEN` or `GITHUB_TOKEN`
   is set for github.com, or the enterprise pair
   (`GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`) is set for a
   GitHub Enterprise Server host. On a host with several accounts add
   `--user <account>`; one run removes one account.
   `--no-revoke` leaves gh's refresh token valid at GitHub (6 months in
   gh 2.108); if an agent may have read gh's credentials, revoke the
   GitHub CLI grant at GitHub too. Then enroll the machine with the
   token forwarder from an admin terminal:
   `sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com`.
   It generates a hardware-bound machine key (Secure Enclave on macOS, TPM 2.0
   on Linux, or OS-isolated software fallback), prints an 8-digit code and a QR
   code, and waits for one passkey tap on the vault page. Once approved, it
   installs the forwarder service and writes the loopback forwarder line and
   placeholders to `~/.config/scro/env`.
   Without a forwarder (for example, without root on the machine), mint a
   machine token on the vault page, run `scro setup env --connect`
   (or `scro setup env --connect --every-shell` for Every shell) and paste the
   setup line that the vault page's **Copy setup line** copied at the hidden
   prompt, so the machine token stays out of the process list and shell
   history. Either way, load the file with `. ~/.config/scro/env` in a shell,
   or start one agent with it through the scro CLI: `scro run -- claude`,
   `scro run -- codex` or `scro run -- opencode`. Without the CLI,
   `(. ~/.config/scro/env && exec claude)` does the same. With `--every-shell`
   it also loads `~/.config/scro/env` in every new shell.
   A second token on the same machine, such as a narrow one for one script,
   goes to `~/.config/scro/env.<machine name>` instead, so it never replaces the
   first; `scro run --agent ID -- COMMAND` runs a command with it.
   The lines set `HTTPS_PROXY`, `SSL_CERT_FILE`,
   `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`,
   `GIT_PROXY_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS`, `NODE_USE_ENV_PROXY`,
   `NO_PROXY`,
   `GIT_HTTP_PROXY_AUTHMETHOD=basic` and `GH_TOKEN` to the credential's
   placeholder, such as `scro-github-k3n9x2ab` (`docs/deploy/vm.md`, step 6).
   An MCP server gets the file when its command starts with `scro run --`,
   such as `scro run -- scro mcp`. `GIT_HTTP_PROXY_AUTHMETHOD=basic` is optional: it saves git a round
   trip, since by default git first asks the proxy process without credentials
   and sends them after its `407`.
6. **Try it.** Create a repo label with `gh label create`: your phone asks.
   Approve it, then delete the label the same way (`docs/deploy/vm.md`,
   step 7). A push to a feature branch passes at once; a push to `main`
   asks, once GitHub has the commit from another branch.
7. **A second passkey**, once that approval worked: on another device or a
   security key (see "Lost passkeys" below). The gate's home page asks for
   it then, while only one passkey unlocks.

Give the agent's GitHub commands at least 100 seconds. The gate holds an
asked request up to 90 seconds while you decide. A harness or `timeout` that
kills the command sooner loses the answer: the request does not go through,
even when you approve it, and your approval lets the agent's next identical
retry through once, within 15 minutes. After a deny that names an approval, the agent runs
`scro approval wait <id>` and retries once you approve; the skill tells it to, and
`docs/agent-machine.md`, step 7, says how each harness sets the timeout.

After you approve or deny, scro opens the next request that waits, or
the Now page (with what you decided in one line on top) when nothing
waits. To land on the Now page every time, set **After a decision**,
on the **Settings** page that the menu opens, to **Show the list**; every
device you use follows it.

The Now page lists, besides what waits for you, everything that holds
beyond your policy until a time, each as one sentence with its end and one
button: under the **Allowed** tab, what you allowed until a time and what you
approved that the agent has not sent yet, with **End**; under **Blocked**, a
blocked machine with **Unblock**, a deny that stands for an hour with
**Ask me again**, and a frozen branch with **Unfreeze**. End and Ask me again
act at once and need no passkey, since the request then asks you; Unblock and
Unfreeze take a passkey that unlocks, on the vault page. An agent whose push a frozen
branch denies may ask you to unfreeze it: you get a notification that opens
Unfreeze on the vault page, and the row names the machine. Everything else
follows your policy. **History** lists what was asked and how it ended.

Approve from your phone or your own laptop, never from an agent factory, and
approve only a passkey prompt you started. The approval page warns when it
can tell you are on the agent's address; that is a hint, not a check. It
cannot tell your laptop from an agent factory, so on your laptop it warns
too. Read the one-time `setup_code` directly over SSH as an admin
(`sudo scro-host setup-code`), never through an agent, and keep proxy logs
secret until the vault has a passkey (see
[How scro works](../../proxy/docs/how-it-works.md)). Every tap runs on the
vault page; the gate's pages never ask for a passkey.

To stop one machine, cloud job, session group, or cloud-job run, tap the block icon on its
card on the vault page, then **Block for 1 h**. It takes no passkey tap of its
own. For an hour the proxy process refuses every request of that scope that
would use a credential, its pending approvals are denied, and its grants end,
so nothing resumes when the hour is over. While runs of a cloud job or
forwarder session groups are connected, the block icon lets you block the
whole machine, one session group (revoking only that group's grants) or one
run/member (leaving sibling grants intact). Each approval links to its machine
or cloud job on the vault page. Stop every
agent: lock the vault, with Lock on the vault page. While the vault is
locked, the proxy process attaches no token for any agent.

## What expires, and what renewing costs

Four things run out on their own. None of them needs a new setup code.

| What | How long | When it ends | Renewing |
|---|---|---|---|
| The vault's unlock window | You pick it at each unlock, 24 hours unless you pick another, at most 7 days (`SCRO_PROXY_MAX_WINDOW`, default `168h`) | The vault locks. Every agent request that needs the vault fails with "vault locked: its unlock window ended, and the person was told; run scro vault wait, which returns once it is unlocked, then send the same request again": `gh` prints it after the 503, `git` as `remote:` lines. | Sign in to the vault if prompted, then unlock with one passkey tap. Nothing changes on the machine. With the window the page starts at, that is once a day. Before the window ends, Extend gives it a new end with one tap of a passkey that unlocks, and agents' requests go on. |
| A machine token | You pick it when you add the machine, at most 30 days (`SCRO_PROXY_MAX_TOKEN_TTL`, default 30 days) | The proxy process refuses that machine: a new connection gets 407 "machine token expired at 2026-11-26 12:25 UTC; ask the person to renew it on the vault page", and so does a request on a connection that is already open, as a 403. A wrong or unknown token keeps getting 407 "machine token missing, unknown or expired". Before that, an expiry alert reaches your devices: by default one a day before, for a token that lives 3 days or more, and none for a shorter one. Change them when you add the machine, or with **Edit alerts** under its pencil (one passkey tap). | With the vault unlocked, tap the renew icon on the machine's row on the vault page, pick a lifetime and confirm with your passkey. An expiry alert's link opens that renewal. The icon shows once the token has expired or has less than half the longest lifetime left, 15 days by default. The token keeps its id and secret, so nothing changes on the machine, and a token that already expired can still be renewed; one that was revoked cannot. Each renewal lasts at most 30 days. On a forwarded machine, if the loopback forwarder secret leaked, rotate it with no mint or passkey tap via `sudo scro setup forwarder --user NAME --new-secret`; to replace a key-bound token with a fresh key and token, run `sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com --replace TOKEN_ID`. For a direct env-file token that may have leaked, use **New token like this** under the machine's pencil with **Revoke it with the same tap**, and paste its setup line at `scro setup env --connect` on the machine. |
| Your gate session | 24 hours after your last request (`SCRO_GATE_SESSION_IDLE`, at most `168h`), 7 days after you signed in, or when its passkey is removed | Pages ask you to sign in. Notifications keep coming. | Sign in on the vault page: one tap, or two after a restart of the proxy process (below). |
| This device's notifications | 30 days after you last used the gate's pages on it while signed in. Each visit renews them. | Notifications stop. A week before, the device gets a notice that says when. They also stop when you sign out on this device or stop them on it on the passkeys page, and a day after you remove the passkey that turned them on on the vault page, with only lock alerts in that day. Signing out everywhere leaves them. | Open the gate's pages on the device and sign in: one tap. Signing in turns them back on. |

Locking the vault early takes one passkey tap, and so does revoking a
machine while the vault is unlocked.

A restart of the proxy process, such as an upgrade or a migration, locks the
vault, and until the first unlock after it scro can check no passkey tap:
signing in and approving wait for it. The gate's pages lead you through it,
on a laptop and in the home-screen app alike, and you never need the vault
page's address:

- **Sign in to scro** says "The vault is locked." and its button reads
  **Unlock and sign in on the vault page**. The vault page unlocks first,
  then signs you in, on the same page: two passkey taps, then back to scro.
- Signed in, the overview, the Now page, the Passkeys page and the
  policy setup show "The vault is locked." with **Unlock on the vault
  page**. It opens the vault page's unlock alone and brings you back to the
  page you were on. A lock at the window's end shows the same, without the
  restart.
- An approval, a policy signature or a lift that you start while the vault
  is locked after a restart unlocks first on the vault page, then goes on
  there. An approval asked before the restart cannot go through, since the
  proxy process kept no record of its request: the agent asks again.
- In an iPhone's home-screen app the vault page opens in a sheet over the
  app. The app reads the vault's state again when you come back to it, so it
  moves on by itself once you unlock (close the sheet with **Done** if it
  stays open).

The gate process sends lock alerts to every device with notifications on, and
to the ntfy topic when `SCRO_GATE_NTFY_URL` is set: when the window has an
hour left, when the vault locks and why, and when it cannot reach the proxy
process. A machine token's expiry alerts go to the same devices,
and so does a notice when an agent proposes a policy change. The bell at the
top of the gate app turns each kind on or off for the device you hold.

On an iPhone, the home-screen app's icon shows how many approvals wait for
you, and the count clears when none remain. A
notification closes on its own once it is no longer true: that of an
approval decided, expired or let through by a grant or policy version you
signed, and a lock alert once the vault's state moved on.
That happens when you open the app, come back to it or leave it, and, for
approvals, when the next notification arrives. A decision on another device
leaves the phone's notification and count as they were until then: iOS lets
a web app neither update in silence nor replace a notification. iOS does not
close a notification in its first 30 seconds, so one that new closes at the
next of these. Expiry alerts stay until you clear them.

For agents that run on a server while nobody is at a keyboard,
`proxy/docs/deploy.md`, "Running agents unattended", covers a window of up to
a week, an outside monitor of the vault, and restarting only when you can tap.

## Lost passkeys

scro has one passkey list, the proxy process's. Keep two passkeys that
unlock, on different devices or a security key. Lose one and you remove it on
the vault page, signed with the other. While another passkey unlocks, adding
or removing one waits 24 h, and every device is told. Meanwhile any passkey
can cancel it on the vault page, even while the vault is locked. If no one
cancels, the passkey that started it taps Finish there once the wait ends.

There is no recovery code: only your passkeys open the vault.
Lose every passkey that unlocks and you start over with a fresh setup and new
GitHub tokens; starting over ends every grant and every pending or unused
approved approval from the old vault (`proxy/docs/deploy.md`, "Lost passkeys", gives the steps). An
agent cannot recover access for you, and no agent needs a code to.

### Phone theft

A thief who knows your phone's passcode can tap its passkeys. scro cannot
tell: WebAuthn tells it that you verified, not whether by face, fingerprint
or passcode. scro cannot check any of these either, so set them up yourself:

- **Passkeys that need biometrics.** On an iPhone, turn on Stolen Device
  Protection and set it to Always. On Android, turn on Identity Check.
- **An alphanumeric passcode.**
- **A second passkey that unlocks, on a security key** kept off the phone.
- **Notifications on a device other than the phone,** such as a laptop's
  browser, so lock alerts reach you where the thief is not.

After a theft, revoke every stored credential at its provider first: that
works whatever the thief does with the vault. Then remove the phone's
passkey on the vault page, signed with another (`proxy/docs/deploy.md`,
"Phone theft"). A passkey change the thief starts waits 24 h too, and your
other devices are told: cancel it on the vault page.

## The GitHub tokens

For each GitHub user or org your agents work in, create a [fine-grained
personal access token](https://github.com/settings/personal-access-tokens/new)
and store it on the vault page, nowhere else. The vault page's GitHub preset
links GitHub's page with the name, description and permissions filled in; on
a laptop, `scro github token-url --owner OWNER` prints the same link. Several owners work: one
fine-grained token per owner.

- **Resource owner:** that owner. A fine-grained token covers one owner.
- **Credential id, label and group:** store each token from the GitHub
  preset, which gives it the gate `github`. The vault page assigns each its
  own credential id, such as `github-k3n9x2ab`, which never changes, and puts
  every one in the credential group `github`. Give each a label that names
  its owner, such as `acme org`: the label is a note shown beside the id and
  decides nothing. The proxy process then offers every token in the group
  for each request, and the gate picks the one whose owner owns the repos the
  request acts on. With one token, the gate reads GitHub with it, no id
  typed anywhere. The gate needs a proxy process with credential groups;
  it refuses the authorize calls of an older one, which then denies every request.
- **Repository access:** only the repositories your agents work on.
- **Permissions:** what your agents use, such as Contents, Pull requests and
  Issues, read and write. Metadata read is always on.
- **Workflows: leave it off.** GitHub then refuses any push that adds or
  changes a file in `.github/workflows/`, so an agent cannot write a workflow
  that runs with your secrets.
- **Expiration:** set one. To rotate, tap the credential's pencil on the
  vault page, then **Edit secret**: the new token keeps the credential id, label and group.

Do not use a classic token. Its `repo` scope reaches every repository you can
access, and with the `workflow` scope it can change workflows.

### When you need a classic token

GitHub Packages, `ghcr.io` included, take only classic tokens, and scro does
not serve `ghcr.io` yet. Keep a separate classic token
(https://github.com/settings/tokens/new) with only `read:packages` outside
scro, for `docker login`, and keep the
vaulted token fine-grained. A classic token in the vault costs more: `repo`
reaches every repository, and one token covers every owner.

## Get credentials into the vault

Four routes, and what each exposes:

1. **Make the token on the approver device and paste it there.** The value
   exists only on that device; GitHub's token page on a phone is the slow
   part.
2. **Make it on a laptop and paste it on the phone over a shared clipboard.**
   The value also sits in the laptop's clipboard, where any process,
   agents included, can read it.
3. **`scro key import` on the laptop.** It reads `.env` files, `~/.aws`
   profiles and the npm, PyPI and crates.io tokens in `~/.npmrc`, `~/.pypirc`
   and `~/.cargo`, and encrypts each value to a one-time key the vault page made;
   the page shows only names, sources and lengths, and you seal what you
   keep. It needs a machine token: add the laptop as a machine with no
   credentials.
   Your agent can run it: open an intake on the vault page and give the
   agent the code it shows. A GitHub token is not sealed through the
   intake: the review opens the GitHub credential form with the value filled
   in (`proxy/docs/intake.md` §4). gh's own login is never uploaded: `scro
   key import` lists it as left behind.
4. **`scro key add` on the laptop**, for a key you just made. You paste it at
   a hidden prompt, it goes to the vault sealed, and one tap on the phone
   stores it. For several keys, `scro key add-batch keys.json` stores them all
   with one tap; the file describes the credentials and holds no key
   ([Several new keys at once](../../proxy/docs/how-it-works.md#day-to-day)).
   A key you copied sits in the laptop's clipboard until `scro` empties it
   after you paste, and anything running as you there can read what you type:
   run it where you watch the agents, never on a machine where they run
   unwatched.

## Move a machine that already holds tokens

1. Enroll the machine with `sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com` (default, one passkey tap on the vault page). Without admin access, add the machine on the vault page and connect it with `scro setup env --connect` (pasting the setup line at the hidden prompt).
2. Make a new fine-grained token for each owner and store it on the vault
   page. Never store gh's own login token: it reaches every owner the
   account can reach. `scro key import`, the migration command for `.env` files,
   `~/.aws` and package registries' tokens, moves the machine's other keys.
3. Run `env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke`, then revoke the old
   token at GitHub. `--no-revoke` clears gh's login on this machine and
   makes no network call. Without it, gh 2.106.0 and later also revoke the
   token at GitHub, a copy in the vault included. gh before 2.106.0 revokes
   nothing and has no `--no-revoke`: drop the flag there. gh refuses to log
   out while `GH_TOKEN` or `GITHUB_TOKEN` is set for github.com (or the
   enterprise pair for a GitHub Enterprise Server host), and the env file
   sets `GH_TOKEN`, so `env -u` drops it for that one command.
4. Look for other copies of the old token: `scro doctor` lists each bypass
   it finds, real tokens among them, in the environment, shell rc files,
   `.env` files, `~/.aws`, `gh`, git's credential and config files,
   `~/.terraform.d` and `~/.terraformrc`, other CLIs' credential files, agent
   harnesses' MCP configs (remote MCP servers and real tokens; the harnesses
   are in [agent-machine.md](agent-machine.md#10-retire-the-old-tokens)),
   the MCP logins that some of them store, and the current repo's
   `.gitmodules`, never a value. Run it
   in each project folder the agents work in: it reads the `.env` files, git
   config and MCP configs of the folder it runs in. It looks for saved proxy
   passwords, including machine tokens and forwarder secrets. Keychain
   password candidates come from item attributes. Verify that a candidate
   belongs to scro before removing it. Doctor also notes possible proxy CA
   certificates in a keychain or a Linux trust store. It suggests removal
   for a fingerprint match to the current proxy CA.
   A stored MCP login for a service scro gates, such as
   `mcp.cloudflare.com`, is a bypass even after you delete the server from
   the harness's config. If you deleted the server from Claude Code, Codex or
   opencode, first add it back with the same name and URL, run the logout
   command doctor names, then delete it again. On macOS, Claude
   Code and Codex can keep MCP logins in the Keychain, which doctor cannot
   inspect: check them with `/mcp` in Claude Code and `codex mcp list`.
   A credential helper's own store, a local gateway with its own
   token, claude.ai connectors and other harnesses' MCP configs it cannot
   read. What it cannot tell is a
   bypass, such as a remote MCP server for a service scro does not gate or
   a GitHub host in `~/.ssh/config`, it prints as a doctor note, which
   leaves the exit code at 0. Your agent can run it and search the rest.
5. Look for GitHub SSH keys too: git sends a `git@github.com:` or `ssh://`
   remote over SSH, which `HTTPS_PROXY` does not cover. `scro doctor` flags
   GitHub SSH remotes and submodules in the current repo and `insteadOf`
   rules that rewrite URLs to them, notes GitHub hosts in `~/.ssh/config`,
   and reads no SSH key.
   `ssh -T -o BatchMode=yes -o StrictHostKeyChecking=accept-new git@github.com`
   answers `Hi …!` when GitHub accepts a key from the machine, a key an SSH
   agent serves included. Remove that key from GitHub
   (https://github.com/settings/keys, or the repo's deploy keys) and run the
   check again until it answers `Permission denied (publickey)`; with `-v`
   it names the accepted key's fingerprint. For a key from a forwarded SSH
   agent (`ssh -A`), turn forwarding off for the machine instead. Then
   switch each remote to `https://github.com/OWNER/REPO.git`.
6. Expect approval requests from every agent on the machine at first.

Then tell the gate which owner each token covers: onboarding offers the ids
the vault holds, each with its label, and fills an owner's when there is one
owner and one token (`docs/deploy/vm.md`, step 5.2). Its **Check** button reads the token's GitHub user through the
proxy process with that id, so a typo shows before you sign. The user is whose token it is, not the owner it covers: a token for
an org shows you too, so make sure each id is the token you made for that
owner.
The policy page lists them under "GitHub tokens", where every change needs
your passkey. With several tokens:

- A request goes out with the token of the owner of every repo it acts on. A
  GraphQL query counts the owners it names, so `gh pr view` and `gh pr merge`
  use the token of the repo's owner.
- A write that acts on repos of several owners, or on an owner no token
  covers, is denied with a message that names the owner. For an owner no
  token covers: list it and vault a token for it, or that action is not
  available through scro for that owner.
- A read the gate cannot route by owner (it names no owner, several, or one no
  token covers) goes out with the read credential, and is denied when you
  name none. `gh` sends reads that name no owner before many commands: who you
  are, and which features GitHub has. Onboarding names your first token; that
  token then sends those reads and sees only what its owner can see.

With one owner and one token you may skip the map: the gate then sends every
request with the token the proxy process offers.

Onboarding ends with the defaults you adopt for your owners, summed up by
category, and what you added beyond them. Adopting the defaults needs one
passkey signature; anything beyond them that gives agents more access also
needs the second confirm.

The token is the outer limit. scro narrows what an agent does with it; it
cannot give the agent more than the token allows.

## What scro cannot protect

These risks are accepted. Know them before you rely on scro.

- **The agent acts as you.** GitHub sees its pushes, comments and reviews as
  yours, and an approving review it sends counts as your review for branch
  protection. A separate bot account or GitHub App for agents is on the
  roadmap.
- **Only the bots on your policy's list ask.** A comment that mentions a bot
  or AI agent asks only when the policy names that mention: `@claude`,
  `@copilot` and other common ones by default. A bot the list does not name
  gets a plain comment, which goes through, and may act on it with its own
  token and your repo's secrets. Add the bots and chatops commands your repos
  use on the policy page; scro does not find them in your workflow files.
- **CI runs what a push brings.** A push to a feature branch is allowed by
  default, and a push can run code in CI: a workflow the push triggers, or a
  script an existing step runs, such as the test command in `package.json`.
  That code runs with the repository's Actions secrets and its
  `GITHUB_TOKEN`. scro sees the push, not what CI does with it. Limit what
  CI can do:
  - Set the default `GITHUB_TOKEN` permissions to read (Settings → Actions →
    General → Workflow permissions), per repository or organization.
  - Keep deploy secrets in environments that require a reviewer.
  - Leave the token's Workflows permission off.
- **Allowed means allowed.** Anything the policy allows happens without asking:
  an agent can read every repository the token reaches and open as many pull
  requests and comments as it likes. Tighten the policy where that matters.
- **Whoever controls the server while the vault is unlocked can read the
  token.** At rest the proxy process stores only ciphertext. Lock the vault when no
  agent needs it, and pick an unlock window no longer than your agents need,
  renewed with one passkey tap ("What expires" above).
- **A token left on the machine bypasses everything.** If `gh`, git's
  credential store or an environment variable still holds a real token, the
  agent can skip the proxy process. So can a GitHub SSH key on the machine:
  git sends a `git@github.com:` remote over SSH, around `HTTPS_PROXY`. Run
  `env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke`, then `scro doctor` lists
  what is left; check the keychain yourself, and SSH keys as "Move a machine
  that already holds tokens", step 5, says.
- **An approval is only as careful as the person tapping.** The approval page
  shows the facts the gate looked up first, and the agent's own words below in a
  labeled box. Read the facts. A grant lets the same action through again for
  a set time or number of uses.
- **ntfy notifications are public to whoever knows the topic.** They name the
  action and the repository, and anyone who knows the topic can also post to
  it, so an "all clear" there means nothing. Use Web Push, or a long random
  topic, or an ntfy server that lets only `SCRO_GATE_NTFY_TOKEN` post to it.

## Next

- `docs/ARCHITECTURE.md`: how a request is classified, decided and approved.
- `docs/actions.md`: every action and its default.
- [GitHub Actions today](github-actions.md): scro in a GitHub Actions job.
- [Sign in from GitHub Actions without a stored token](../../docs/guides/jwt-trust.md):
  a cloud job, for a job or any workload whose platform signs it a JWT.
