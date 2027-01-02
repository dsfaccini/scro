# Deploy scro

Choose between a **dedicated server** (recommended — two processes and Caddy
on a VM, tailnet, Fly.io, Google Cloud, or Railway where no agent holds root)
and **single-machine laptop mode** ([`laptop.md`](laptop.md) — both processes
under a dedicated OS user with whole-agent confinement on your own Linux or
macOS machine).

On a dedicated server, scro runs on one VM where no agent holds root or the
admin account once the custody transfer has run: the scro VM. Agents log in
there only as the agent user, if you add one. Machines reach its proxy
listener, and the approver device reaches its two pages: the UI origin and the
vault page. The network model decides how they get there. Pick one, then follow
its guide.

Host Caddy serves both pages through ingress Unix sockets. See the
[host ingress guide](../../deploy/admission-fence/README.md) for backend
isolation, Compose overlays and cold rollback.

| | Public ports (`vm.md`) | Tailnet (`tailnet.md`) |
|---|---|---|
| Who reaches the pages and the proxy listener | Anyone on the internet. Passkeys, machine tokens and source CIDRs keep them out. | Only devices the tailnet policy lets in. |
| Inbound firewall | 22, 80, 443 and 8080 | None |
| Certificates | Caddy by ACME over 80 and 443 | Caddy by ACME DNS-01: a DNS API token on the scro VM, which can change every record of its zone |
| On the approver device | A browser | A browser and the Tailscale app, with VPN On Demand so a notification opens the page |
| On each machine | `sudo scro setup forwarder --enroll` (default) or `scro setup env --connect` | The same (using `--proxy HOST:PORT --ca-sha256 HEX` on `tag:agent` hosts), and the machine joins the tailnet |
| A token's identity | Bound to the machine's P-256 key with the forwarder (`source_cidrs: []`); direct tokens bind to the machine's public address | Bound to the machine's P-256 key with the forwarder, or its tailnet address for direct tokens |
| Who else is in the path | Nobody | Tailscale's coordination server, which can add a device to the tailnet. That device still needs a passkey for the pages and a machine token for the proxy listener. Tailnet Lock, optional, stops it (https://tailscale.com/kb/1226/tailnet-lock). |
| Setup steps | Fewer | More: the tailnet policy, an auth key, the DNS token |

Pick the tailnet when every device that needs scro can run Tailscale and you
want no port open to the internet. Pick public ports otherwise.

Both guides use the host kit, `deploy/host/scro-host`: one command hardens a
fresh Ubuntu 24.04 VM, installs Docker, writes `deploy/.env` and starts scro
from the release's published images.
It installs on a VM made with the kit's user data, or on one already running,
such as a rebuild.
For a manual install on another Linux, [use base Compose on its own for an
unfenced install](vm.md#by-hand-on-another-linux). For a fenced install,
provision the [host ingress](../../deploy/admission-fence/README.md) and
layer `deploy/admission-fence/compose.r21.yml` over the base file.

Other ways to run it:

- **Fly.io**: `fly.md`. Fly's edge forwards raw TCP, so it is a public ports
  model without a VM of your own.
- **Google Cloud**: `gcp.md`. The public ports model on a Compute Engine
  VM. A new account's Free Trial credit covers it during the trial, and a
  Google AI Ultra plan's credit may.
- **Railway**: `railway.md`, by its template or the CLI. Railway's TCP proxy
  forwards raw TCP on ports it picks, and Caddy gets its certificates by
  DNS-01.
- **Coolify, Dokploy, CapRover, Kamal, Dokku, Elestio**: each runs on a VM
  of yours, and its own proxy holds 80 and 443. Follow `vm.md` on that VM
  instead.
- **Laptop deployment**: `laptop.md`. Runs the proxy and gate processes on
  your own Linux or macOS machine under a dedicated OS user (`scro` or
  `_scro`) with private Unix-socket seams and whole-agent confinement
  (`bwrap --unshare-net` on Linux, deny-default `system.sb` Seatbelt on
  macOS).
- **Not supported**: Cloudflare Workers and Containers, a TLS-terminating
  proxy or tunnel in front, Cloudflare One private networks, platforms that
  take only HTTP (Render, DigitalOcean App Platform, Heroku, Cloud Run and
  others), platforms without a disk for SQLite, platforms that stop idle
  instances, and either process on an unconfined machine agents work on or on
  an agent factory.
  `unsupported.md` says why.

## What every dedicated server model needs

- A VM with 2 vCPU and 4 GB (for VM and tailnet installs; Fly.io and Railway
  provision their own containers), from a provider whose console you alone can
  reach. Whoever has root on it can read the credentials while the vault is
  unlocked (`proxy/PRODUCT.md`, "Custodian").
- Two DNS names for the VM: the UI origin, such as `scro.example.com`, and the
  vault host, such as `vault.example.com`, whose name is every passkey's RP
  ID. They differ, and the UI host is not below the vault host.
- A release's deploy bundle, `scro-deploy-<tag>.tar.gz` on its
  [GitHub release](https://github.com/dsfaccini/scro/releases), from v0.14.0
  on (for VM, tailnet, and Fly.io deploys; Railway uses its template). Each
  guide downloads it and checks its SHA-256 (`vm.md`, step 3). You need neither
  git nor a checkout, except on Railway without the template or to build from
  source (`vm.md`, "Build from source").
- The approver device: a phone, or one of your own machines ("Where the
  passkeys live"), with passkeys that support PRF. Never an agent factory.
- A GitHub fine-grained token per owner (`docs/getting-started.md`, "The
  GitHub tokens").

### Mount the seam secret from a file

For container deployments that mount the seam secret as a file, set
`SCRO_GATE_SEAM_SECRET_FILE` to its absolute path inside the gate container.
Leave `SCRO_GATE_SEAM_SECRET` unset. Mount a regular mode-`0600` file read-only
and give its owner the UID the gate process runs as (`1000` in the gate
image). The path must point directly to the file. The gate process refuses
a symlink.

Use the same secret in the proxy process through
`SCRO_PROXY_SEAM_SECRET_FILE`. The file holds at least 32 printable ASCII
characters with no surrounding whitespace. It can end in one LF or CRLF
and is at most 4096 bytes including the line ending. Both processes read
the secret at startup, so restart both after changing it.

<!-- repo-only -->
## Notifications to the native app

Optional. The native app gets its notices through the push relay
(`docs/design/push-relay.md`). This section stays off the published docs.

- The gate process sends them to scro's push relay, `https://push.scro.dev`,
  unless `SCRO_GATE_PUSH_RELAY_URL` names another one: an https URL with no
  query or fragment, in `deploy/.env` on a VM, in the platform's variables
  on Fly or Railway. It sends only for phones that paired the native app.
- The stock iOS app gets relay tokens from `https://push.scro.dev`. An
  override must accept the tokens the app obtains from its issuer. A relay
  with a different token key requires an app build configured to register with
  that relay. When the configured relay cannot open a token, it returns
  `403` `expired`.
- The gate process needs outbound HTTPS to the push relay's host, as Web Push
  needs it to each browser's push service. A firewall that limits outbound
  traffic must allow both.
- Set `SCRO_GATE_PUSH_RELAY_URL` to `off` to turn them off: the native app then
  cannot turn its notices on, and the gate process sends nothing to a push
  relay. Web Push and ntfy work either way.
<!-- /repo-only -->

## Usage counts

scro sends no telemetry today: no build holds an address to send it to.
Counting is off by default too, and optional.

- `sudo scro-host set-telemetry local` makes the gate process count and write
  each week's report to `/data/telemetry.jsonl` in its data volume. The first
  report comes in the install's second week. `sudo scro-host telemetry` shows
  the setting, each week's outcome and the latest report.
- `sudo scro-host set-telemetry off` stops it and deletes the install id and
  the week's counts. The log stays.
- `ask` and `on` are for a later release that sends the report. Today both
  only write the log: `ask` once a person taps **Send** on the overview, and
  `on` once a browser outside the EU signs in, or a person in the EU taps
  **Send**.
- Without the host kit, set `SCRO_GATE_TELEMETRY` to the same values: in
  `deploy/.env`, with `gate/deploy/fly/deploy.sh --telemetry`, or in the gate
  service's variables on Railway.

A report never holds a secret, an address, or the name of a repo, an owner, a
host or a person. `docs/design/telemetry.md` §2 lists every value it may hold.

## What install hardens

- **Accounts and SSH:** only the admin user logs in, and the agent user if
  you add one, each with its keys only. No root login, and root's key
  list is empty. No forwarding of any kind. Only
  `~/.ssh/authorized_keys` is read, with no key command and no CA. Only the
  Ed25519 and ECDSA host keys load, and no RSA key logs in: `install`,
  `set-admin-key` and `set-agent-key` refuse one.
- **Firewall:** UFW defaults to deny and allows SSH, TCP 80/443 and UDP 443.
  Tailnet mode limits those rules to `tailscale0`. Docker publishes TCP
  8080. In tailnet mode, `host/tailnet-guard` blocks access to it from
  other interfaces.
- **Updates:** Ubuntu's security updates install on their own and never
  reboot; a reboot locks the vault. Docker and Tailscale do not update on
  their own; `scro-host check` lists their pending upgrades.
- **Disk:** core dumps are off everywhere (sysctl, limits, systemd and
  Docker), since the proxy process holds the vault key in memory. Install
  warns when swap is on.
- **Kernel:** `kptr_restrict`, `dmesg_restrict`, `ptrace_scope=2`, no kexec,
  no unprivileged BPF, no ICMP redirects.
- **Docker:** from Docker's repository, with `live-restore`,
  `no-new-privileges` and bounded logs. In the tailnet model dockerd waits
  for the tailnet address before it starts.
- **Audit:** auditd watches `deploy/.env`, the sshd and sudoers files, the
  `.ssh` folders of root, the admin user and the agent user, and every run of
  `docker`.
- **Packages:** `snapd`, `apport`, `qemu-guest-agent` and Google's guest
  environment are removed. A cloud API such as Hetzner's uses
  `qemu-guest-agent` to reset passwords inside the VM; on Compute Engine,
  Google's guest environment lets the project's members reach root
  (`gcp.md`, "What Google Cloud changes").

## Where the passkeys live

A passkey that unlocks opens the vault key on whatever device completes its
prompt, and every prompt asks for your fingerprint, face or PIN.

- Keep passkeys on your own devices: your phone, and machines where agents
  work as your assistants while you watch, such as your laptop. A passkey
  synced between them, in iCloud Keychain or Google Password Manager, is fine.
- Never keep one on an agent factory, a machine where agents run with little
  oversight, such as a cloud box that runs them unattended.
- Approve a passkey prompt only when you started it. An agent may have raised
  any other.

A second passkey covers the loss of the first. One in the same synced
keychain does not cover the loss of that account, so make it a security key
with PRF, or a passkey on a device outside that account. Use a USB security
key or a device passkey; NFC passkey PRF support varies by device and OS.

**Unlock and approve** needs WebAuthn PRF. Try Apple Passwords (iCloud Keychain)
in Safari 18+ on macOS 15+, iOS 18+, or iPadOS 18+, Google Password Manager
in Chrome on Android, or a PRF-capable YubiKey 5 Series over USB in desktop Chrome.
[PRF compatibility](https://developers.yubico.com/WebAuthn/Concepts/PRF_Extension/Developers_Guide_to_PRF.html)

If scro reports missing PRF, it did not enroll the passkey. Delete only the
new passkey if your manager saved it. In Bitwarden, check the creation time
in the login item's **Passkey** field before deleting it. To switch providers,
choose **Use your device or hardware key** in the extension or **Save another
way** on Android.
[Bitwarden help](https://bitwarden.com/help/storing-passkeys/#delete-passkeys)

## Who runs what

Your agent can run the whole install, as root on the VM. Before the vault is
set up, take that access away with the custody transfer: root on the VM reads
the credentials while the vault is unlocked (`proxy/PRODUCT.md`,
"Custodian"). From then on no agent holds root there or a token for its cloud
account. An agent that still needs SSH to the VM logs in as the agent user
("An agent user on the scro VM").

### The custody transfer

Run it before the vault is set up (`vm.md` step 4, `tailnet.md` step 6). Your
agent can give you each command to paste; read it before you run it.

1. **Your key.** Over the setup's login, pipe your admin public key into
   `sudo scro-host set-admin-key`. It becomes the admin user's only key. Make
   it one no agent can use without you (`vm.md`, step 1). Log in with it, then
   end the setup's sessions. With an agent user, give it only the agents' keys
   with `sudo scro-host set-agent-key`.
2. **The agent's tokens.** Revoke every token you gave the agent: cloud API
   tokens, and the SSH keys it added to the cloud project, which give a
   rebuild or the rescue system root on the disk; tailnet auth keys and API
   tokens; the DNS token, which you roll, keeping the new value for step 3. If
   the agent drove a console, log it out there and check what it changed, such
   as the tailnet policy.
   - Hetzner: https://console.hetzner.com/projects/<project id>/security/tokens
     and `…/security/sshkeys`.
   - Cloudflare: user tokens at https://dash.cloudflare.com/profile/api-tokens,
     account tokens under Manage Account > Account API tokens.
   - Tailscale: https://console.tailscale.com/admin/settings/keys.
   - Google Cloud: the project's roles at
     https://console.cloud.google.com/iam-admin/iam?project=<project id>.
3. **New secrets.** `sudo scro-host reset` writes `deploy/.env` again from
   install's settings with a new seam secret, deletes every volume, so the
   proxy CA, the TLS keys and the setup code are new and the databases empty,
   and pulls scro's images again. It refuses while `deploy/compose.local.yml`
   exists. In the tailnet model, then give the new DNS token to
   `sudo scro-host set-dns-token`. `sudo scro-host check` then lists only your
   key and your session.

The transfer ends the access the setup had. It does not undo what root
changed on the disk, such as a unit file of its own, nor the copies it could
keep of the SSH host keys, Tailscale's node key and the setup's certificates,
with which it could pose as the VM on the tailnet until they expire. If you
suspect the agent that ran the setup, such as of a prompt injection, rebuild
the VM and set it up yourself.

An agent that kept root after the vault was set up needs more: "Appendix: a
late custody transfer".

### An agent user on the scro VM

A deviation from "Either process on an unconfined agent machine or agent factory" (`unsupported.md`): pipe the agents' Ed25519 or ECDSA public keys into
`sudo scro-host set-agent-key NAME`, which creates the user and records it in
`deploy/.env`, then run `sudo scro-host install`. Agents then log into the
scro VM as a user without sudo. `install --agent-user NAME` names the same
user, and refuses until that user exists with a key. It costs this: the agent then shares
the VM's kernel with the proxy process, so a local root exploit, or a mistake
that hands the agent user root, reads every credential during a window.

What the kit does for it:

- **No sudo, no Docker:** the user is in neither group, nor `adm` or `lxd`.
  Docker's group is root by another name.
- **No data:** the tree (`/opt/scro`, mode 700), `deploy/.env` and Docker's
  volumes belong to root.
- **No other process's memory:** `kernel.yama.ptrace_scope = 2` lets only
  root trace a process.
- **Network:** an nftables table of its own (`scro_host_agent`) lets the user
  reach the containers only through the proxy listener, on port 8080, and
  never the provider's metadata service, which serves the user data the VM
  was made with. The UI origin and the vault page stay out of its reach, as
  they are for machines.
- **SSH:** `AllowUsers` lets in the admin user and the agent user only.

Not applied: `hidepid` on `/proc`. The agent user sees each process's
command line, which holds no secret: scro passes them through files and the
environment, which only the process's owner reads.

A token for an agent on the VM itself takes `172.30.0.1/32` as its source
CIDR: Docker masquerades a connection from the VM to a container as the
compose network's gateway, so the token works from the VM alone.

## Appendix: a late custody transfer

For an agent that kept root after the vault was set up, such as through a
machine's first approval. Root then held the vault key during every
window, so it could read every credential, and the proxy process could record
every machine token an agent presented. Run steps 1 and 2 of the custody
transfer, then:

1. **New secrets, the vault kept.** `sudo scro-host rotate` rotates secrets and
   makes a new proxy CA while keeping the vault, gate database and machine
   tokens. Refresh each machine from **CA command** or **Show setup lines** →
   **After the proxy CA changed** (**Copy the CA command** on direct machines;
   **Copy the forwarder CA command** on forwarded ones) and restart
   long-running clients. In the tailnet model, then `sudo scro-host set-dns-token`.
   Without `scro-host`, tap **Replace proxy CA** under **Vault** → **Proxy CA**
   with a passkey that unlocks (CA only, not seam secret), then do the same
   refresh.
2. **Credentials.** Unlock, then replace every credential at its issuer, such
   as a new GitHub token on the vault page and the old one revoked.
3. **Machine tokens.** Replace each one whose source CIDRs reach past
   its own machine, such as `0.0.0.0/0`, or that still waits for its first
   use, with its **New token like this** and **Revoke it with the same
   tap**, which makes the new token and revokes the old one. A
   token bound to its machine's `/32` is worth nothing elsewhere, so it can
   stay.
4. **Check** that **Passkeys** lists only yours and that the policy in force
   is the version you signed: with the vault key, root could add a passkey to
   `state.json`.

None of this undoes what root changed on the disk. If you suspect that agent,
rebuild the VM and set it up yourself.
