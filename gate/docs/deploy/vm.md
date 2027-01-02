# Deploy on a VM with public ports

The proxy process and the gate process run with Docker Compose on one
VM with a public IP: Hetzner, or any host that forwards raw TCP.
`deploy/host/scro-host` installs the Compose stack and the host ingress on
a fresh Ubuntu 24.04 VM. `README.md` compares this model
with the tailnet one and lists what every model needs. `docs/getting-started.md`
explains what each piece is for.

<details id="how-this-guide-was-checked">
<summary>How this guide was checked</summary>

A rehearsal on 2026-11-25 ran it in a KVM VM with Ubuntu 24.04, 2 vCPU and
4 GB, behind NAT, from scro `12276ab` plus the host kit. Steps 3 to 6 ran,
once with the kit and once by hand ("By hand on another Linux"), with a
source archive of that commit, whose images the VM built, in place of step
3's deploy bundle, and with that day's setup command in place of step 6's `scro setup env --connect`.
Not in the rehearsal: the skill's archive in step 6, and step 7's repo
label; step 7 ran with a push to `main` instead.
What stood in for the real thing:

- Let's Encrypt: pebble, a local ACME server. Caddy got both certificates
  from it over 80 and 443.
- GitHub: the gate e2e's fake GitHub (`e2e/src/fake-github/`), reached
  through the proxy process's test build (`SCRO_PROXY_TEST_UPSTREAM`). Every
  other piece ran its production build.
- The phone: headless Chromium at phone size with two CDP virtual
  authenticators that support PRF, one as the phone, one as a security key.
- The machine the agents work on: an Ubuntu 24.04 container with `gh` 2.105 and git 2.43.

Steps marked **(unverified)** did not run: they happen in a provider's
console or at a DNS host. Also unverified: `claude mcp add`, and a security
key as the second passkey.

</details>

<details id="first-deployment-2026-11-25">
<summary>First deployment, 2026-11-25</summary>

The tailnet model (`tailnet.md`) on a rebuilt Hetzner VM, set up by an agent
as root, then steps 4 to 7 with a real iPhone and a Mac:

- `install` finished; Caddy got both certificates by DNS-01 in 24 s.
- The vault's setup, a credential and a machine, in iPhone Safari.
- The setup command on macOS with `gh` 2.105.0: `gh api user` answered
  through the proxy process. The `scro` CLI, built with bun on that Mac
  (91 MB), printed the agent and the policy in `scro whoami`.
- The first policy version, signed on the phone.
- Two writes held for approval: a `gh repo create` and a push to `main`. Web
  Push reached the iPhone's home-screen app, the person approved with Face
  ID, and both retries went through.

Not seen there: Tailnet Lock, a security key, `claude mcp add`.

</details>

## 1. The VM and its firewall (unverified)

In your provider's console, on Hetzner
https://console.hetzner.com/projects/<project id>:

- Allow inbound TCP 22, 80, 443 and 8080, and UDP 443. UFW covers SSH and
  host Caddy. Docker publishes TCP 8080 for agents. The provider firewall
  can limit it to your machines' addresses. Keep all other ports private.
- A server with Ubuntu 24.04, 2 vCPU and 4 GB, the firewall attached.
- User data: [`deploy/host/cloud-init.yaml`](../../deploy/host/cloud-init.yaml)
  with your admin key's public half
  in place of `ADMIN_PUBLIC_KEY`. It creates the admin user `scroadmin`, the
  only account that logs in, with sudo and no password.

A VM that is already running, such as a rebuild, needs no user data: step 3
creates the admin user.

**The admin key** is root on the VM, so make it one no agent can use without
you, such as a hardware key that asks for a touch. Make it an Ed25519 or
ECDSA key: `install` refuses an RSA one. An agent that needs SSH to
the VM logs in as the agent user, with no sudo (`README.md`, "An agent user on
the scro VM").

### On a rebuilt VM

- **Root's keys.** A rebuild form may take only an image; Hetzner's does.
  Root then gets only the SSH keys the server was created with. If yours is
  not among them, boot the rescue system with your key, run
  `mount /dev/sda1 /mnt`, append your public key to
  `/mnt/root/.ssh/authorized_keys`, unmount and reboot. Or rebuild through
  the provider's API with new user data, which needs a project token.
- **The old user data.** The rebuild keeps the user data the server was made
  with, and cloud-init runs it again. `cloud-init status --long` (also in
  `scro-host check`) tells which: "degraded" with "Unhandled non-multipart
  (text/x-not-multipart) userdata" means it had no `#cloud-config` line and
  never ran, so there is nothing to undo. Otherwise read it
  (`/var/lib/cloud/instance/user-data.txt`) and undo what it set up. Either
  way the metadata service still serves it to every process on the VM, so
  revoke every secret in it.
- **Backups.** The provider's backups image the whole disk; "Operate" says
  what an image holds.

## 2. DNS (unverified)

Point the UI origin and the vault host, such as `scro.example.com` and
`vault.example.com`, at the VM's public addresses with A (and AAAA)
records. Caddy gets each certificate once its name resolves.

## 3. Install

On your machine, download the release's deploy bundle and check its SHA-256.
The bundle holds the deployment files, and names the release's two images by
digest:

```sh
SCRO_VERSION=v0.15.0
BUNDLE="scro-deploy-$SCRO_VERSION.tar.gz"
URL="https://github.com/dsfaccini/scro/releases/download/$SCRO_VERSION/$BUNDLE"
curl -fL --remote-name-all "$URL" "$URL.sha256"
shasum -a 256 -c "$BUNDLE.sha256" || rm -f "$BUNDLE"
```

`OK` means the bundle is whole. A bundle that fails the check is deleted, so
download it again. v0.14.0 is the first release with a deploy bundle; for an
older one, follow this guide at its tag.

Then, in the same directory, copy the bundle's tree to `/opt/scro` on the VM
and run the kit. Set `VM_IP` to the VM's public IPv4, and `GATE_HOST` and `VAULT_HOST` to the
names from step 2. On a VM that already has `/opt/scro`, upgrade instead
("Operate"): unpacking over a tree mixes two releases.

```sh
SCRO_VERSION=v0.15.0
VM_IP=203.0.113.10
GATE_HOST=scro.example.com
VAULT_HOST=vault.example.com
H="scroadmin@$VM_IP"
gzip -dc "scro-deploy-$SCRO_VERSION.tar.gz" | ssh "$H" sudo tar -x -C /opt
ssh -t "$H" sudo /opt/scro/gate/deploy/host/scro-host install --network public \
  --gate-host "$GATE_HOST" --vault-host "$VAULT_HOST"
ssh "$H" sudo scro-host check
```

On a VM made without the kit's user data, copy as root and create the admin
user first, then run the block above. Set `ADMIN_KEY` to the file that holds
your admin key's public half:

```sh
SCRO_VERSION=v0.15.0
VM_IP=203.0.113.10
ADMIN_KEY="$HOME/.ssh/id_ed25519_sk.pub"
gzip -dc "scro-deploy-$SCRO_VERSION.tar.gz" | ssh "root@$VM_IP" tar -x -C /opt
ssh "root@$VM_IP" /opt/scro/gate/deploy/host/scro-host set-admin-key < "$ADMIN_KEY"
```

`set-admin-key` makes the Ed25519 or ECDSA public keys on stdin the admin
user's only keys, and creates the user, with passwordless sudo, when it is
missing. It refuses an RSA key, which sshd on the scro VM refuses
(`README.md`, "What install hardens"). `install` then refuses root's logins
and empties root's key list.

`install` hardens the VM (`README.md`, "What install hardens"), installs
Docker Engine and the compose plugin from Docker's repository, writes
`deploy/.env` with a fresh seam secret and every interface address of the VM
in `SCRO_PROXY_SELF_ADDRS`, pulls both images from `ghcr.io` and starts the
gate process, the proxy process and Caddy. A
second run needs no flags: `deploy/.env` keeps them. It pulls only an image
the VM lacks, and says
beforehand when the proxy process restarts, which locks the vault: when its
image or its compose settings changed. To run a commit that is not released,
see "Build from source".

- Behind NAT, such as on AWS or GCP, the public address is not an interface
  address. Add it with `--self-addrs <public IP>`, so the proxy process
  refuses tunnels back to the VM.
- `check` lists the listening sockets (80, 443 and 8080 on every address),
  the sshd settings, ufw, core dumps and the containers. The gate turns
  `healthy` within a minute.
- `sudo journalctl -fu caddy` shows Caddy get both certificates.

## 4. Set up the proxy process

If an agent set up the VM as root, run the custody transfer now (`README.md`,
"Who runs what").

Steps 2 to 5 run on the approver device, your phone. Each names the page's
labels in screen order. Every tap that changes the vault asks for a passkey.

1. **The setup code.** On the VM, `sudo scro-host setup-code --qr` prints a
   QR code of the vault page's link with the code, then the code and how many
   minutes it stays valid, 15 at most. Run it again for a fresh one. The code
   works once, before the vault has a passkey, so an agent that runs the
   install may read it out to you.
2. **Set up the vault.** Scan the QR code from 1 with the approver device's
   camera: `https://vault.example.com` opens with the code filled in, and
   clears it from the address bar. Or open that page and type the code.
   Under "Set up the vault":
   - **Setup code**: filled in by the QR code, or the code from 1.
   - **Name for this passkey**: such as `phone`. `README.md`, "Where the
     passkeys live", says where a passkey may be kept.
   - Tap **Create passkey and set up**: one tap creates the passkey, one
     proves you hold it.
3. **Unlock.** The **Vault** tab, "Unlock the vault": pick a **Window**,
   then tap **Unlock**.
4. **A credential.** The **Credentials** tab, **Add credential**. In "Add a
   credential":
   - **What does the secret unlock?**: type `GitHub` and pick the GitHub
     preset.
   - **Credential id**: the page assigns it, such as `github-k3n9x2ab`: the
     preset's name and a random suffix. It never changes, and the gate
     process reads GitHub with the vault's one GitHub credential, so nothing
     needs the id typed.
   - **Label** (optional): a note shown beside the id, such as the owner the
     token covers, `acme org`. It decides nothing, and **Edit label** on the
     credential changes it later.
   - **Secret**: the GitHub token. The link under it, **Create a
     fine-grained token on GitHub**, opens GitHub's page with the name,
     description and permissions filled in; pick the resource owner and the
     repositories there (`docs/getting-started.md`, "The GitHub tokens"). To
     make the token on a laptop instead, `scro github token-url --owner
     OWNER` prints the same link.
   - Leave the rest: the preset sets **Gate** to `github` and **Credential
     group** to `github`.
   - Tap **Store credential**.

   For several owners, store one credential per owner from the GitHub
   preset, each with its owner's token and a label that names the owner. The
   page puts each in the group `github` by itself. Other ways in, `scro key
   import` among them: `docs/getting-started.md`, "Get credentials into the
   vault".
5. **The machine your agents work on.** With admin access, skip adding a token
   here and enroll in step 6 with
   `sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com`
   (one passkey tap under **Waiting machines**, no pasted secret or source
   CIDR). Without the forwarder, open **Machines**, tap **Add machine**, or run
   `scro token request --agent laptop --vault-host vault.example.com` and scan
   its QR code (under "Prefilled from a request").
   With public ports it proposes no source CIDR and says so, since the
   machine cannot learn its public address. In "Add a machine":
   - **Machine name**: such as `laptop`. **Label** (optional): such as
     `Work laptop`.
   - **Credentials it may use**: tick the GitHub credential from step 4.
   - **Lifetime**: it starts at 30 d (maximum). The choices run up to it,
     the proxy process's `SCRO_PROXY_MAX_TOKEN_TTL`, and **Custom…** takes
     any duration from 1 min up to it. A token renews on this page later
     without a change on the machine.
   - **Alerts before it expires**: 1 d is ticked for a lifetime of 3 days or
     more. Your devices get a notice then, with a link that opens its renewal.
   - **Where it works from**: keep **The address of its first use**. Step
     6's first connection binds the token to the
     machine's public address, and a copy used from any other address gets
     `407`. Tap the machine's row to see the address; when it
     changes, **Edit source CIDRs** binds it again at its next use, with one
     tap.
   - **Proxy host for the proxy URL**: `vault.example.com`. Name it by host,
     never by IP address: Node 26's `fetch` refuses a TLS proxy named by IP.
     The proxy listener's certificate names the vault host for a client that
     sends no server name, such as Node's `https` module. To reach the proxy
     by another name, set `SCRO_PROXY_PROXY_HOSTS` first
     (`proxy/docs/deploy.md`).
   - Tap **Add machine**.

   "Machine token for laptop" shows the token once. Tap
   **Copy setup line** for step 6. **Show the setup line** shows the line.
   **Other ways to set it up** has the commands for a machine without the
   token forwarder, and under **Without the scro CLI**, the setup command for
   a machine without the CLI. **Done, hide the token** drops it
   from the page for good.

## 5. Set up the gate process

Each ⓘ next to a line opens its explanation on a tap.

1. **Sign in.** On the approver device open
   `https://scro.example.com/login`. Under "Sign in to scro", tap **Sign in
   on the vault page** once it turns active, when the page has loaded. The
   vault page asks for a passkey from step 4 and sends you back.
2. **Set up the policy.** While no policy is signed, the sign-in lands on
   "Set up the policy" (`/onboarding`). Later, the home page's banner "No
   policy is signed yet." links it as **Set up the policy**. Four steps:
   1. "Your owners": in **GitHub users or orgs**, type the GitHub users and
      orgs whose repos agents work on, such as `acme`, separated by commas
      or spaces.
   2. "The GitHub tokens in the vault": **Credential id of acme's token**
      comes filled with the id the vault holds when there is one owner and
      one token, such as `github-k3n9x2ab`. With several, each starts empty
      unless an id ends in the owner, and "Ids scro knows" lists the vault's GitHub credentials, each with
      its label, while the vault is unlocked. Pick the one whose label names
      the owner, as the vault page's **Credentials** tab shows it, then tap
      **Check**: "Works: the token belongs to GitHub user …" names whose
      token it is. Leave **Read credential** as it is.
   3. "What scro cannot see": read it, then tick **I read what scro cannot
      see and how to scope the tokens.**
   4. "The defaults you're adopting": tap **Review the first version**, read
      "Every action and rule" and "Beyond the defaults", then tap **Sign on
      the vault page** and sign there with the passkey, after ticking that
      you read the whole version.
3. On an iPhone, first add the UI origin to the home screen from its
   Approvals page, `/approvals`: iOS sends Web Push only to home-screen apps,
   and on the [first deployment](#first-deployment-2026-11-25) the app opened
   at the page it was added from.
   Then tap the bell at the top of any page and, in "Notifications", tap
   **Turn on** (unverified).

## 6. Connect a machine

This step is the short form of the checklist for one machine,
[Connect a machine](../agent-machine.md). On the machine, as
the OS user the agents run under, install the scro CLI ("Install the scro
CLI" below), clear gh's own login so no GitHub token is left there, and
connect:

```sh
env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke
```

Without `--no-revoke`, gh 2.106.0 and later also revoke the token at GitHub,
a copy in the vault included
([agent-machine.md, step 5](../agent-machine.md#5-log-gh-out)). The command
unsets all four gh token variables — gh refuses the logout while
`GH_TOKEN` or `GITHUB_TOKEN` is set for github.com, or the enterprise
pair is set for a GitHub Enterprise Server host — and `--no-revoke`
leaves gh's refresh token valid at GitHub (6 months in gh 2.108);
revoke the GitHub CLI grant at GitHub too if an agent may have read
gh's credentials.

**Default (token forwarder, 1-tap enrollment):** from an admin terminal (not an
agent's terminal):

```sh
sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com
```

Generates a P-256 key (`secure_enclave`, `tpm2`, or `forwarder`), prints an
8-digit code and QR code, and after one passkey tap on the vault page installs
`_scro`/`scro` and writes `NAME`'s `~/.config/scro/env` with a loopback
forwarder line.

**Direct fallback (no forwarder):** as the agent user, run
`scro setup env --connect` and paste step 4.5's setup line at the hidden prompt
(add `--every-shell` for **Every shell**). Paste it yourself so the token stays
out of chat, transcripts, argv and shell history.

The CLI reads the proxy CA from the proxy listener and keeps it only when
its SHA-256 is the one in the line, so the line need not carry the CA; on a
mismatch it writes nothing. It writes `ca.pem` to `~/.config/scro/ca.pem`, a
copy of it that `~/.config/scro/certs` links to, and the setup lines to
`~/.config/scro/env`, which only you can read. The CLI verifies ownership and
write permissions along the setup path before loading files and keeps the
verified directory at mode 0700. On macOS, the CLI accepts deny-only ACLs.
If the CLI reports an unsafe config directory, move it aside and connect
again with a fresh vault setup line. The CLI changes no shell without
`--every-shell`.

For CLI-free setup, make sure only you can write to the setup path. Move an
unsafe `~/.config/scro` aside and create a fresh directory at mode 0700 before
pasting the command under **Other ways to set it up**, **Without the scro CLI**.
The command carries the CA. `proxy/README.md`, "Run it", shows it whole.
The env file then holds lines like these:

```sh
export HTTPS_PROXY=https://laptop:scro_…@vault.example.com:8080
# Clears earlier Git credential helpers that match this proxy URL
case "$HTTPS_PROXY" in *://*@*) _scro_git="'credential.${HTTPS_PROXY%%://*}://${HTTPS_PROXY##*@}.helper='"; case " ${GIT_CONFIG_PARAMETERS-}" in *" $_scro_git") ;; *) export GIT_CONFIG_PARAMETERS="${GIT_CONFIG_PARAMETERS:+$GIT_CONFIG_PARAMETERS }$_scro_git" ;; esac; unset _scro_git ;; esac
roots=/etc/ssl/certs/ca-certificates.crt; [ -f "$roots" ] || roots=/etc/ssl/cert.pem
(scro_bundle="$HOME/.config/scro/ca-bundle.pem"; scro_ca="$HOME/.config/scro/ca.pem"; scro_t=$(mktemp "$scro_bundle.XXXXXX") && { { { [ ! -r "$roots" ] || cat "$roots"; } && [ -s "$scro_ca" ] && cat "$scro_ca"; } >| "$scro_t" && chmod 644 "$scro_t" && [ ! -d "$scro_bundle" ] && mv -f "$scro_t" "$scro_bundle" || rm -f "$scro_t"; }) || :
export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"
export SSL_CERT_DIR="$HOME/.config/scro/certs"
export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"
export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"
export NODE_USE_ENV_PROXY="${NODE_USE_ENV_PROXY:-1}"
export NO_PROXY=localhost,::1,127.0.0.1,0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,…
export no_proxy="$NO_PROXY"
export GIT_SSL_CAINFO="$SSL_CERT_FILE"
export GIT_PROXY_SSL_CAINFO="$SSL_CERT_FILE"
export GIT_HTTP_PROXY_AUTHMETHOD=basic
export GH_TOKEN=scro-github-k3n9x2ab
```

Load the file where scro should apply, as the command prints:
`. ~/.config/scro/env` in one shell, or start one agent with it through the
scro CLI ("Install the scro CLI" below), which loads it as a shell does and
exits with the agent's exit code:

| Harness | Command |
|---|---|
| Claude Code | `scro run -- claude` |
| Codex | `scro run -- codex` |
| opencode | `scro run -- opencode` |
| An MCP server | `scro run --` before the command the harness starts, such as `scro run -- scro mcp` |

Without the CLI, `(. ~/.config/scro/env && exec claude)` does the same for
one agent. Start an MCP server through `scro run` even when its agent runs
under it, since a harness need not pass its environment on to the servers it
starts. The page's other variant, **Every shell**, adds the
load to the shell's rc file: then every HTTPS request from every new shell,
an agent's own model calls included, needs the token, and gets `407` once it
expires or is revoked.

`NO_PROXY` holds `localhost`, `::1`, every IPv4 range the proxy process never
tunnels to (such as LAN and tailnet addresses), `127.0.0.1` (since Node matches
no range), and `release-assets.githubusercontent.com` (for direct public GitHub
release asset downloads, omitted if any stored credential overlaps it), so
those requests go direct.
git checks the TLS proxy with its own setting: without
`GIT_PROXY_SSL_CAINFO`, `git clone` fails with `certificate signer not
trusted`. Node does not read `SSL_CERT_FILE`, so a Node or Bun program, such
as the `scro` CLI or an MCP server, trusts the proxy process only through
`NODE_EXTRA_CA_CERTS`. Python's `requests` and botocore read
`REQUESTS_CA_BUNDLE`, not `SSL_CERT_FILE`. curl checks the TLS proxy only
against a hashed directory, `SSL_CERT_DIR`, which holds the proxy CA alone;
a `CURL_CA_BUNDLE` already set turns it off. Node's own `fetch` and `https`
module send through `HTTPS_PROXY` only with `NODE_USE_ENV_PROXY=1`, from
Node 22.21 and 24 on. The line keeps a value already set, so
`NODE_USE_ENV_PROXY=0` keeps a command or a machine off the proxy
(`docs/agent-machine.md`, "Node, Bun and Python"). The system roots are Debian's and Ubuntu's, else
macOS's `/etc/ssl/cert.pem` (`proxy/README.md` covers `gh` on macOS). Each
load of the env file writes the bundle to a file of its own and moves it into
place, so a program reading it during a load never sees part of it. Then
check in a shell that loaded it:

```sh
. ~/.config/scro/env
gh api user --jq .login     # answers through the proxy process
```

With the scro CLI installed (below), `scro doctor` lists any bypass still on the
machine, real tokens among them, and exits 0 when it finds none.

### Install the scro CLI

The agent runs `scro` to dry-run a step, wait on an approval and propose a
policy change. Install it on the machine from npm or PyPI:

```sh
npm install -g @scro/cli     # or: uv tool install scro
```

`npx @scro/cli` and `uvx scro` run it without installing. This guide needs
the CLI at 0.9.0 or later; `scro --version` prints yours. The packages ship
one self-contained binary for macOS 13 or later on arm64 and x64, and for
Linux with glibc 2.17 or later on x64 and arm64. Once `scro setup env
--connect` has run, check that the CLI reaches the gate process through the
proxy process:

```sh
scro whoami      # the machine name and the policy version
```

To build it from source instead, such as a commit that is not released, use
bun from `gate/` in a scro checkout on any machine with bun. The binary is
about 90 to 110 MB:

```sh
bun install
bun run --filter @scro/cli build          # apps/cli/dist/scro, for this machine
cd apps/cli && bun build --compile --no-compile-autoload-dotenv --no-compile-autoload-bunfig --target=bun-darwin-arm64 src/bin.ts --outfile dist/scro-darwin-arm64
```

Targets: `bun-linux-x64`, `bun-linux-arm64`, `bun-darwin-x64`,
`bun-darwin-arm64`. Built on a Mac, it ran there ([first
deployment](#first-deployment-2026-11-25)); a darwin build compiled on Linux
has not run on a Mac (unverified). Copy the binary to a directory on the
machine's `PATH`:

```sh
scp apps/cli/dist/scro laptop:.local/bin/scro
```

`scro` calls `https://scro.agent`, a host only the proxy process answers, so
it needs no other setting. `Could not reach scro at https://scro.agent`
means the call skipped the proxy process or does not trust it: check
`HTTPS_PROXY` and `NODE_EXTRA_CA_CERTS`. A 401 means the gate process got the
call without the proxy process's signature: `SCRO_GATE_URL` is set to an
address that skips the proxy process, so unset it.

### Install the agent skill

`skills/scro/SKILL.md` tells the agent what scro's messages mean, how to
wait on an approval, and how to write a proposal. The CLI carries the skill
of its own version. Write it for the harnesses on the machine, as the
user the agents run under:

```sh
scro setup skill
```

It writes `SKILL.md` and, in `references/` beside it, one file per service or
task, and removes the references an earlier version left there. It prints each
`SKILL.md` it wrote:

- Claude Code: `~/.claude/skills/scro/SKILL.md`, or under
  `CLAUDE_CONFIG_DIR` when that is set. It writes this one only where that
  directory exists.
- Codex, opencode, Gemini CLI and pi: `~/.agents/skills/scro/SKILL.md`.

After an upgrade of the CLI
([Install the CLI](../../apps/cli/packaging/README.md#upgrade)), the next
`scro run` updates each copy that an older CLI wrote and nobody edited, and
says so on stderr. It leaves an edited copy, names it once, and
`scro setup skill` replaces it. v0.13.3 and earlier do not: after an upgrade
to one of them, run `scro setup skill` again. `scro doctor` says when a copy differs from
the CLI's, and names an old copy in `~/.codex/skills/scro/`, which Codex still
reads beside `~/.agents/skills/`.

A harness without skills: `scro skill` prints `SKILL.md` without its front
matter, and `scro skill REFERENCE` prints one reference, such as
`scro skill aws`. Add the output of `scro skill` to the instructions the harness loads, such as the
repository's `AGENTS.md`, and again after each upgrade. An agent with only
the CLI finds it too: `scro --help` names `scro skill`.

To give the agent the same operations as tools, register the MCP server with
the harness through `scro run`, which loads the setup lines above. `scro mcp`
speaks MCP on stdin and stdout and lists `whoami`, `actions`, `policy`,
`can`, `can_request`, `propose_policy_change`, `proposals`,
`withdraw_proposal`, `approvals`, `wait_for_approval`, `withdraw_approval`,
`grants`, `blocks`, `request_audit_export`, `collect_audit_export` and
`withdraw_audit_export`. It also serves the skill as the resource
`skill://scro/SKILL.md`, with each reference beside it, under the MCP Skills extension, and its
instructions point the agent there.

- Claude Code: `claude mcp add scro -- scro run -- scro mcp`.
- Codex: add `[mcp_servers.scro]` with `command = "scro"` and
  `args = ["run", "--", "scro", "mcp"]` to `~/.codex/config.toml`.
- opencode: add `"scro": {"type": "local", "command": ["scro", "run", "--",
  "scro", "mcp"]}` under `"mcp"` in `opencode.json` (unverified).

## 7. First approval (unverified)

Use a repo of a listed owner that the vaulted token covers. Creating a repo
label asks by default (`label.manage`), and deleting it again leaves the repo
as it was. On the machine, in a shell that loaded the env file:

```sh
gh label list -R OWNER/REPO --limit 1                     # a read: allowed at once
gh label create scro-first-approval -R OWNER/REPO         # a repo label: asks
gh label delete scro-first-approval -R OWNER/REPO --yes   # asks again, unless you granted it
```

The create waits. The approver device gets a notification; open it, or the
Approvals page. The page shows `label.manage` on the repo. Tap **Approve on
the vault page** and approve with the passkey there, and the command
completes. If 90 seconds pass first, the
command fails with the approval's URL: approve it, then run the same command
again within 15 minutes. Approve the delete the same way, or let a grant from
the first approval cover it. If you deny the delete, remove the label on
GitHub.

Once this approval worked, add a second passkey, since the proxy process has
no recovery code (proxy D124). While only one passkey unlocks, the gate's
home page asks for it. The **Passkeys**
tab, **Add passkey**. In "Add a passkey":

- **Name**: such as `security-key`.
- **What it can do**: **Unlock and approve**.
- Tap **Add passkey**. 4 taps to submit, or 5 if the new passkey needs a separate read.

If PRF is missing, try a [compatible passkey](README.md#where-the-passkeys-live).
Delete only the new passkey if your password manager saved it.

## Operate

`sudo scro-host compose …` runs `docker compose` on scro's files, the
overlays included.

- Never set `SCRO_PROXY_PASSKEY_OFFERS=on` here. Passkey offers exist for the
  canary box only (`agent_docs/canary.md`, "The runner's passkey").
- Logs: `sudo scro-host compose logs -f gate proxy`.
- Lock the vault now: `sudo scro-host compose exec proxy /scro-proxy lock`.
- Check the audit log: `sudo scro-host compose exec proxy /scro-proxy audit verify`.
- Lost every passkey: there is no recovery code. Start over with
  `proxy/docs/deploy.md`, "Lost passkeys", which keeps the gate process's
  database and says what to sign again. Starting over ends the old vault's
  grants and its pending and unused approved approvals.
- Upgrade: on the VM, `sudo scro-host self-upgrade` discovers the latest
  stable release from `scro.dev/releases/latest.json` (falling back to GitHub
  Releases if `scro.dev` cannot be reached), downloads its deploy bundle over
  TLS 1.3 HTTPS, verifies the `.sha256` file offline against its Sigstore
  bundle (`.sha256.sigstore.json`) and pinned trust root, verifies the archive
  SHA-256, validates the archive and every pinned image reference in
  `compose.yml`, pulls the new images, prints what changes, and prints the
  restart plan. Run `--check` first to inspect the available
  version without downloading the deploy bundle, or `--dry-run` to download
  and verify without staging. Pass `--version vX.Y.Z` to pin a specific release (including a
  `-rc.N` prerelease); downgrades require `--allow-downgrade` and still refuse
  across a newer gate migration or a higher proxy state version. Each release
  has its own images, so an upgrade to another release restarts the proxy
  process, which locks the vault, and the gate process. Apply it when you can
  tap.
  A request that waited for your approval when the proxy process restarted
  ends once you unlock, marked as ended by the restart; its agent sends it
  again, and you approve the new one.
  `self-upgrade` pulls the new images, so a failed pull changes nothing;
  `--apply` reuses the verified staged tree (when the stage receipt and SHA-256
  match) or stages fresh, pulls any image still missing, swaps the tree in with
  `deploy/.env`, `deploy/compose.local.yml` and `deploy/versions.json`, and
  leaves the previous tree, without its `.env`, in `/opt/scro.old`. When
  `self-upgrade` says the host kit changes, run `install` again after `--apply`.
  A new scro version can ship new read-through queries; the upgrade hands them
  to the proxy process. The gate app's header then names the release, such as
  `v0.15.0`. `--apply` stops the old gate process before
  the new one starts, and the new gate starts after the new proxy process. Never run an older gate or proxy process beside the new
  gate.

  ```sh
  sudo scro-host self-upgrade --check
  sudo scro-host self-upgrade
  sudo scro-host self-upgrade --apply
  ```

  To upgrade in one step once you have reviewed the release notes, run
  `sudo scro-host self-upgrade --version v0.15.0 --apply`.

  For an air-gapped VM, a source-tree build, or a host still running a release
  without `self-upgrade`, download and check the release's deploy bundle on
  your machine and pipe it into `sudo scro-host upgrade`:

  ```sh
  SCRO_VERSION=v0.15.0
  VM_IP=203.0.113.10
  H="scroadmin@$VM_IP"
  BUNDLE="scro-deploy-$SCRO_VERSION.tar.gz"
  URL="https://github.com/dsfaccini/scro/releases/download/$SCRO_VERSION/$BUNDLE"
  # Releases from v0.15.1 onward publish .sha256.sigstore.json beside .sha256.
  curl -fL --remote-name-all "$URL" "$URL.sha256" "$URL.sha256.sigstore.json"
  cosign verify-blob --bundle "$BUNDLE.sha256.sigstore.json" \
    --certificate-identity "https://github.com/dsfaccini/scro/.github/workflows/images-release.yml@refs/tags/$SCRO_VERSION" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    "$BUNDLE.sha256" || rm -f "$BUNDLE"
  shasum -a 256 -c "$BUNDLE.sha256" || rm -f "$BUNDLE"
  ```

  After `OK`, in the same shell, stage it, read the plan, then apply it:

  ```sh
  gzip -dc "$BUNDLE" | ssh "$H" sudo scro-host upgrade
  ssh -t "$H" sudo scro-host upgrade --apply
  ```

  A VM installed from a git clone upgrades to the deploy bundle with either
  command. On a VM still running a release older than v0.14.0, that first
  `--apply` pulls the images after it swaps the tree, while the old containers
  keep running.
- Roll back: `ssh -t "$H" sudo scro-host upgrade --rollback` puts
  `/opt/scro.old` and its images back with no build, moves the
  newer tree, without its `.env`, to `/opt/scro.rolled-back`, and restarts
  what changed, as an upgrade does. Run it when you can tap: it nearly
  always restarts the proxy process, which locks the vault. It refuses
  (C484) when the newer tree added a gate migration or raised the proxy
  process's state version (`stateVersion` in its message) past what the
  older tree can read, since the older tree does not know what those wrote:
  fix forward with a new upgrade instead. When a newer tree raises
  `stateVersion` conditionally (`baseStateVersion <= old.stateVersion < cur.stateVersion`),
  rollback inspects the live `state.json` version pre-flight and refuses if
  `state.json` exceeds the older tree's `stateVersion` or cannot be read. The first release after v0.6.0 raised the state version to 2
  (C472, C492), so a rollback from it, or from a later release, to a release
  before it refuses. It goes back one tree only, and going forward again is
  a new upgrade. Never start a gate older than v0.10.0 on a database a later
  gate migrated: an older gate does not refuse it, and serves what that
  gate's migrations ended or changed, such as migration `0043`, which ends
  every pending approval and every Fly and AWS grant and unused Fly and AWS
  approval so they ask again with the newer review.
- To restore a pre-R21 release across migration `0042` or Proxy state version
  `5`, follow the [cold-restore procedure](../../deploy/admission-fence/README.md)
  before restoring either predecessor snapshot.
- Local settings, such as `SCRO_PROXY_MAX_WINDOW`: put them in
  `deploy/compose.local.yml`, which the kit layers last.
- Keep every client's idle keep-alive timeout below its server's. A POST sent
  on a connection the server is closing gets a reset: Caddy answers `502` and
  the proxy process fails closed with `503`. Caddy keeps idle upstream
  connections 2 minutes by default, while the gate process closes them after
  5 s and the vault listener after 2 minutes, so `deploy/Caddyfile` sets
  `keepalive 2s` on both upstreams. The proxy process's calls to the gate
  process use 2 s (`proxy/docs/seam.md` §1).
- Back up the volumes `scro_gate-data` (the policy versions, approvals,
  grants and the gate's audit log) and `scro_proxy-data` (the credentials as
  ciphertext, the passkey list and the vault audit log), but leave the proxy
  CA, `ca.key` and `ca.pem`, out of the backup. Its key is not encrypted:
  whoever holds it and sits on a machine's network path can pose as
  any site to that machine. A restored volume without them gets a new proxy
  CA when the proxy process starts, and each machine then needs it, as
  after a rotate (below).
- A provider's backup is your call. It images the whole disk, `deploy/.env`
  with its seam secret and the proxy CA's key included. Whoever can read it
  there can also boot the rescue system with the same cloud account. Without
  one, a lost VM means setting scro up from the start.
- Rotate `SCRO_GATE_SEAM_SECRET` when it may have leaked: a backup of
  `deploy/.env`, `docker inspect`, a pasted env file. With it alone, anyone who
  reaches the proxy process's fetch listener reads code from every repo the
  vaulted tokens see (gate D229), within the proxy process's fetch budget.
  These lines write a new one into `deploy/.env` without printing it, and
  restart both processes with it, which locks the vault. The agent signature
  key derives from the same secret, so it rotates too.

  ```sh
  sudo sed -i '/^SCRO_GATE_SEAM_SECRET=/d' /opt/scro/gate/deploy/.env
  sudo sh -c 'printf "SCRO_GATE_SEAM_SECRET=%s\n" "$(openssl rand -hex 32)" >> /opt/scro/gate/deploy/.env'
  sudo scro-host compose up -d
  ```

  Checked on 2026-12-01 with `docker compose` on a local stack: both
  containers were recreated, and after an unlock a gated request went
  through.
- **Replace the proxy CA** (e.g. if `ca.key` or a backup leaked): while
  unlocked, tap **Replace proxy CA** under **Vault** → **Proxy CA** with a
  passkey that unlocks. The proxy process writes a P-384 CA with no restart or
  lock; machine tokens stay valid. From **Proxy CA replaced** (**CA command**,
  or **Show setup lines** → **After the proxy CA changed**):
  - **Direct:** run **Copy the CA command** (writes `ca.pem` and `certs`; env
    files untouched).
  - **Forwarded:** as root from an admin terminal, run **Copy the forwarder CA
    command** (`sudo scro setup forwarder --user NAME --refresh-ca <sha256>`;
    add `--agent ID` if `NAME` has several; run `--upgrade` first on an older
    helper). Keeps the machine token, enrolled machine key, active local
    sessions, forwarder secret and env file; refresh each machine at that
    endpoint. Forwarder reloads without restart.
  - **Restart:** restart long-running clients retaining proxy trust
    (`gh-gateway`, MCP servers, Pax). New `gh`, `git` and `scro` calls via
    `scro run` (or after reloading the env file) use the new CA; the loopback
    gateway watches `ca.pem` and exits to reload.
- `sudo scro-host rotate` also makes a new proxy CA while keeping machine
  tokens valid; refresh machines as above. Pre-v0.8.0 installs keep their P-256
  CA across upgrades while minting P-384 leaves (C501); **Replace proxy CA** or
  `rotate` moves to P-384. Pre-v0.8.0 proxy processes cannot start with P-384
  and `upgrade --rollback` skips that check: fix forward instead.

## Memory settings for a small VM

On a VM with 1 GB or less, cap what each process may grow to. None of this
is on by default: each setting trades speed, or a crash at its cap, for
memory. Each setting below was measured on compose.

1. **The body budget**, already on: the proxy process holds at most 80 MiB of
   request bodies at once (C303). A request past it waits for room, then
   gets `503`.
2. **`GOMEMLIMIT=96MiB`** for the proxy process. Go's collector then runs
   more often as the process nears 96 MiB, instead of letting its heap reach
   twice the live data. That lowers the peak when large bodies overlap, such
   as concurrent pushes, and slows them; one body alone peaks as without it.
   The limit sits above the body budget on purpose: a full budget is
   80 MiB of live bodies, and at a limit below what is live, Go's collector
   "is constantly executing to maintain an impossible memory limit", up to
   about half the CPU, while the process still grows past it
   ([Go GC guide](https://go.dev/doc/gc-guide), "Memory limit").
3. **`--max-old-space-size=128 --max-semi-space-size=8`** for the gate
   process's Node heap, in place of the heap Node sizes from the machine's
   memory. A heap past 128 MiB ends the process with an out-of-memory error;
   Docker restarts it, and the calls it held fail.
4. **`MALLOC_ARENA_MAX=2`** for the gate process, so glibc keeps fewer
   malloc arenas.

The small-VM layer, `deploy/small-vm.yml`, sets 2 to 4. With the host kit
and no `deploy/compose.local.yml` yet, copy it there, then restart both
processes with it, which locks the vault:

```sh
sudo cp /opt/scro/gate/deploy/small-vm.yml /opt/scro/gate/deploy/compose.local.yml
sudo scro-host compose up -d
```

With a `deploy/compose.local.yml` of your own, merge the layer's settings
into it instead of the copy. `reset` and `rotate` refuse while that file
exists. By hand, add `-f deploy/small-vm.yml` after `-f deploy/compose.yml`
in every `docker compose` command.

## Build from source

For a commit that is not released, or when the VM must not pull from
`ghcr.io`. A source tree holds `deploy/compose.build.yml`, which the deploy
bundle leaves out, so the kit builds both images on the VM instead of pulling
them. In a scro checkout, set `REF` to the commit and pipe its archive where a
step above pipes the bundle:

```sh
REF=main
VM_IP=203.0.113.10
H="scroadmin@$VM_IP"
git --no-replace-objects archive --prefix=scro/ "$REF" | ssh "$H" sudo tar -x -C /opt
```

An upgrade pipes the same archive into `sudo scro-host upgrade`. The kit builds
only an image whose source changed since it built it, so the proxy process keeps
running, with the vault unlocked, when neither its source nor its compose
settings changed: new fetch lists alone are reloaded. A failed build changes
nothing. When the VM still runs a release older than v0.14.0, apply
the first such upgrade with the staged kit,
`sudo /opt/scro.new/gate/deploy/host/scro-host upgrade --apply`, which builds
before it swaps the tree. The gate app's header names the tag and the commits
after it. You can go from a bundle to a source tree, or back, with any upgrade.

## By hand on another Linux

Without the kit, on any Linux VM with Docker Engine and the compose plugin
(Docker's install guide: https://docs.docker.com/engine/install/). You
harden the VM yourself. This path ran in the rehearsal, from the source of
scro `12276ab` in place of the deploy bundle, with Docker 29.10 and Compose
5.8 from Docker's repository.

On the VM, download the deploy bundle and check it as in step 3, with
`sha256sum` in place of `shasum -a 256` when the VM lacks `shasum`. Then:

```sh
SCRO_VERSION=v0.15.0
tar -xzf "scro-deploy-$SCRO_VERSION.tar.gz"
cd scro/gate
cp deploy/.env.example deploy/.env
chmod 600 deploy/.env
```

Fill in `SCRO_GATE_HOST`, `SCRO_VAULT_HOST` and `SCRO_PROXY_SELF_ADDRS` (the
VM's public IPs). `deploy/.env.example` explains each one. The proxy process's
fetch lists, GitHub's, AWS's and Cloudflare's, come from
`deploy/proxy-gate.env.example`; do not copy them. Then write the seam secret
into the file. These lines print nothing: a secret on screen stays in the
terminal's scrollback, and in the agent's transcript when an agent runs the
step.

```sh
sed -i '/^SCRO_GATE_SEAM_SECRET=/d' deploy/.env
printf 'SCRO_GATE_SEAM_SECRET=%s\n' "$(openssl rand -hex 32)" >> deploy/.env
```

Base Compose bind-mounts `deploy/proxy-gate.env.example` and
`deploy/Caddyfile`. The Proxy runs as UID 65532, and Caddy's container
cannot read past file permissions, so everyone must be able to read both
files. If you unpacked with `umask 077`, run
`chmod 644 deploy/proxy-gate.env.example deploy/Caddyfile` before each
`docker compose up`, after an upgrade too. The tailnet overlay also mounts
`deploy/caddy-dns/Caddyfile`: give it the same mode.

For an unfenced install, start with `deploy/compose.yml` alone:

```sh
docker compose -f deploy/compose.yml up -d
docker compose -f deploy/compose.yml ps
docker compose -f deploy/compose.yml logs proxy | grep setup_code
```

For a fenced install, [provision the host ingress, keys and firewall
policy](../../deploy/admission-fence/README.md) first. Add
`-f deploy/admission-fence/compose.r21.yml` after `-f deploy/compose.yml`
for this and subsequent Compose commands. The overlay supplies the Fence
and admission-key paths. Edit the overlay's paths and matching mounts for
a custom host layout. Setting those paths in `deploy/.env` has no effect
on the base file.

Steps 4 to 7 are the same, with `docker compose -f deploy/compose.yml` in
place of `sudo scro-host compose`. To upgrade, download and check the new
release's deploy bundle, unpack it over the same directory, which leaves
`deploy/.env` as it is, and run `docker compose -f deploy/compose.yml up -d`
with your existing overlay flags. Use the base Compose file from the new
bundle. A stale file that fills unset Fence or admission-key paths with empty
strings will still fail startup.

To build from a checkout instead, add `-f deploy/compose.build.yml` after
`-f deploy/compose.yml` in every command, and `--build` to `up`. Without it
Compose looks for an image tagged `unreleased`, which does not exist. A
checkout is not an archive, so the gate app's header names the version `dev`.

## The strictest vault listener setup

Caddy sees the unlock request, which carries the vault key, before it forwards
it over the compose network (`proxy/docs/deploy.md`). To keep every
other process out of that path, let the proxy process terminate TLS itself
(unverified), with these changes in `deploy/compose.local.yml`:

1. Get a certificate for `vault.example.com` with an ACME client such as
   certbot, and mount the certificate and key into the proxy process.
2. Set `SCRO_PROXY_VAULT_TLS_CERT` and `SCRO_PROXY_VAULT_TLS_KEY` to their paths and
   drop `SCRO_PROXY_VAULT_PLAINTEXT`.
3. Remove the `vault.example.com` site from Caddy, and publish
   `8443:8081` on `proxy`. Caddy keeps 443 for the gate process, so set
   `SCRO_PROXY_VAULT_ORIGIN` to `https://vault.example.com:8443`. With a second
   public IP you can publish `<second IP>:443:8081` instead and keep the
   origin on 443.
4. The proxy process has no ACME client: renew the certificate and restart it
   before it expires.
