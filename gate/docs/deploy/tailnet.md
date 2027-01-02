# Deploy on a VM reachable only over a tailnet

The scro VM joins your Tailscale tailnet and opens no port to the internet.
Machines reach the proxy listener over the tailnet, and the approver
device reaches the two pages over it. `README.md` compares this with public
ports.

The host kit (`deploy/host/scro-host`) does the work on the VM. Three things
differ from `vm.md`:

- **Inbound firewall.** The provider firewall has no inbound rules. UFW
  allows SSH, TCP 80/443 and UDP 443 only on `tailscale0`.
- **Tailnet-bound ports.** Host Caddy binds the web listeners to the
  tailnet IPv4. `deploy/tailnet.yml` binds TCP 8080 for agents there.
- **DNS-01 certificates.** Caddy proves each name through the Cloudflare DNS
  API (`deploy/caddy-dns/`), so 80 and 443 stay closed to the internet; 80 on
  the tailnet address only redirects to HTTPS (C128). Another DNS provider
  needs its caddy-dns module in `caddy-dns/Dockerfile` and its own token.

<details id="how-this-guide-was-checked">
<summary>How this guide was checked</summary>

A rehearsal on 2026-11-25 ran steps 5 and 6 in a KVM VM with Ubuntu 24.04,
with stubs for what it could not reach. See [how the VM guide was
checked](vm.md#how-this-guide-was-checked). Tailscale was a second NIC named
`tailscale0` with a 100.x address and a stub `tailscale` CLI, and Caddy's
certificates came from a
local ACME server over TLS-ALPN-01 on the tailnet address, not DNS-01.
Tailscale's apt lines in the cloud-init file ran; `tailscale up` did not.
Steps marked **(unverified)** did not run in the rehearsal.

The [first deployment, 2026-11-25](vm.md#first-deployment-2026-11-25) ran
this guide on a rebuilt Hetzner VM: steps 3 to 6 with a real tailnet, iPhone and
Mac. Caddy got both certificates by DNS-01 in 24 s. Not seen there: Tailnet
Lock.

A second rehearsal VM started the way a rebuild leaves one: only root could
log in, and the old user data had added an account. Step 3's `curl` and apt
lines ran by hand, with the same stub in place of `tailscale up`. Then step 5
with `set-admin-key`, the custody transfer (`README.md`, "Who runs what") and
step 6.

All three runs predate step 5's deploy bundle and the
`scro setup env --connect` that step 6 uses: they copied the source of a
commit of their day, built its images on the VM and ran that day's setup
command.

</details>

Who may run which step: `README.md`, "Who runs what". Whoever can boot
the VM into its provider's rescue system can swap the proxy process before
the next unlock, so the cloud account is part of what you protect.

## 1. The tailnet (unverified)

- Merge
  [`deploy/host/tailnet-policy.hujson`](../../deploy/host/tailnet-policy.hujson) into the tailnet policy at
  https://console.tailscale.com/admin/acls. In `hosts`, set `approver-phone`
  and `admin-machine` to their tailnet IP addresses
  (https://console.tailscale.com/admin/machines lists them). Remove any
  allow-all rule: with it, machines reach every port of the VM.
- The policy lets your phone and your own admin machine reach both pages.
  You can approve on your admin machine while you oversee your agents there.
  Approve only passkey prompts you started. Keep agent factories on the
  `tag:agent` rule, which gives them the proxy listener alone (C153).
- Optional: Tailnet Lock, at
  https://console.tailscale.com/admin/settings/device-management
  (https://tailscale.com/kb/1226/tailnet-lock). It stops Tailscale's
  coordination server from adding a device to the tailnet; without it, such a
  device still needs a passkey for the pages and a machine token for the
  proxy listener. Keep its signing nodes off agent factories.
- On the phone, turn on VPN On Demand in the Tailscale app, so an approval
  page opens from a notification.
- Create a one-off, pre-approved auth key tagged `tag:scro`, with the
  shortest expiry the console allows, at
  https://console.tailscale.com/admin/settings/keys. Tailscale revokes a one-off key once a
  device joins with it (https://tailscale.com/kb/1085/auth-keys).

## 2. An admin key (unverified)

One no agent can use without you (`vm.md`, step 1, "The admin key"). An agent
that needs SSH to the VM logs in as the agent user.

## 3. The VM (unverified)

In the provider's console:

- A firewall with no inbound and no outbound rules. An outbound list without
  UDP keeps Tailscale on a DERP relay. On the [first
  deployment](vm.md#first-deployment-2026-11-25), an old list of TCP 80, 443
  and 6543 and UDP 123 left the peers on a relay until it was cleared. `tailscale ping <vm>` answering `via <ip>:41641` is a direct path;
  `scro-host check` shows the same.
- Ubuntu 24.04, 2 vCPU and 4 GB, x86 or Arm, the firewall attached.
- User data:
  [`deploy/host/cloud-init.tailnet.yaml`](../../deploy/host/cloud-init.tailnet.yaml)
  with the admin key, the
  auth key and the VM's name filled in. It creates the admin user
  `scroadmin`, installs Tailscale and joins the tailnet as `tag:scro` with
  subnet SNAT off.
- Provider backups: your choice. `vm.md`, "Operate", says what a disk image
  holds and what going without one costs.

A VM that is already running, such as a rebuild, does not take the kit's
user data: see `vm.md`, "On a rebuilt VM", for root's keys and the old user
data. Until Tailscale is up,
SSH reaches it only on its public address, so allow 22 from your machine's
address alone in the firewall for now. As root on the VM, with `AUTH_KEY`
set to the auth key from step 1 and `VM_NAME` to the VM's name in the
tailnet:

```sh
AUTH_KEY=tskey-auth-EXAMPLE
VM_NAME=scro
curl -fsSL https://pkgs.tailscale.com/stable/ubuntu/noble.noarmor.gpg -o /usr/share/keyrings/tailscale-archive-keyring.gpg
curl -fsSL https://pkgs.tailscale.com/stable/ubuntu/noble.tailscale-keyring.list -o /etc/apt/sources.list.d/tailscale.list
apt-get update && apt-get install -y tailscale
tailscale up --auth-key="$AUTH_KEY" --hostname="$VM_NAME" --advertise-tags=tag:scro --snat-subnet-routes=false
```

`--snat-subnet-routes=false` keeps Tailscale from masquerading connections
forwarded into the proxy container. With Tailscale's default SNAT on, a
`tailscaled` restart after Docker (such as a Tailscale upgrade) puts
`ts-forward` ahead of Docker's `FORWARD` chains, so the proxy process sees the
Docker bridge gateway instead of each machine's tailnet address and refuses
every `/32` machine token with `407`. The scro VM routes no subnets and is
no exit node, so SNAT has no use there. `scro-host check` fails while
`NoSNAT` is `false`; on a VM already on the tailnet, run
`sudo tailscale set --snat-subnet-routes=false`.

Then remove the rule for 22, and reach the VM over the tailnet from now on.

With Tailnet Lock on, the VM joins locked out
(https://console.tailscale.com/admin/machines?q=property%3Alocked-out lists
it): sign it from a signing node.

## 4. DNS (unverified)

Add A records for the UI origin and the vault host, pointing at the VM's
tailnet IPv4, set to DNS only. Create a Cloudflare API token, at
https://dash.cloudflare.com/profile/api-tokens, with Zone > Zone
> Read and Zone > DNS > Edit on that zone only, and Client IP Address
Filtering set to the VM's public IPv4 and its IPv6 `/64`. The token can change
every record of the zone, and it lives on the VM; the filter makes a copy of
it useless anywhere else. On the [first deployment,
2026-11-25](vm.md#first-deployment-2026-11-25), a zone read from another machine got "Cannot use the access token from location" and
worked from the VM. `/user/tokens/verify` ignores the filter, so
`set-dns-token` tests the token with a zone read from the VM and saves
nothing when it fails. When the zone holds mail or other services, put the
two names in a zone of their own.

## 5. Install

On your machine, download the release's deploy bundle and check its SHA-256
(`vm.md`, step 3, says what it holds):

```sh
SCRO_VERSION=v0.15.0
BUNDLE="scro-deploy-$SCRO_VERSION.tar.gz"
URL="https://github.com/dsfaccini/scro/releases/download/$SCRO_VERSION/$BUNDLE"
curl -fL --remote-name-all "$URL" "$URL.sha256"
shasum -a 256 -c "$BUNDLE.sha256" || rm -f "$BUNDLE"
```

After `OK`, in the same directory, copy the bundle's tree to `/opt/scro` on
the VM over the tailnet and run the kit. Set `VM_IP` to the VM's tailnet IPv4, and `GATE_HOST` and `VAULT_HOST`
to the names from step 4:

```sh
SCRO_VERSION=v0.15.0
VM_IP=100.101.102.103
GATE_HOST=scro.example.com
VAULT_HOST=vault.example.com
H="scroadmin@$VM_IP"
gzip -dc "scro-deploy-$SCRO_VERSION.tar.gz" | ssh "$H" sudo tar -x -C /opt
ssh -t "$H" sudo /opt/scro/gate/deploy/host/scro-host install --network tailnet \
  --gate-host "$GATE_HOST" --vault-host "$VAULT_HOST"
ssh -t "$H" sudo scro-host set-dns-token
ssh "$H" sudo scro-host check
```

On a VM made without the kit's user data, copy the bundle's tree and run
`set-admin-key` as root first, with the last block of `vm.md`, step 3, and
`VM_IP` set to the tailnet address.

`install` checks that Tailscale is up with `tag:scro`, or the tag
`SCRO_HOST_TAILNET_TAG` in `deploy/.env` names, hardens the VM
(`README.md`, "What install hardens"), installs Docker, writes `deploy/.env`
with a fresh seam secret and every address of the VM in
`SCRO_PROXY_SELF_ADDRS`, pulls the two images from `ghcr.io` and starts the
gate process and the proxy process. `set-dns-token` reads the zones once with
the token, stores it in `deploy/.env`, builds Caddy with the DNS module on
the VM (`deploy/caddy-dns/`) and starts it. Caddy gets both certificates by
DNS-01. Watch with `sudo journalctl -fu caddy`. Without a terminal
it reads the token from stdin.

## 6. The vault, the policy, the machines

If an agent set up the VM as root, run the custody transfer now (`README.md`,
"Who runs what").

1. `sudo scro-host setup-code --qr` prints the setup code and a QR code
   that opens the vault page with it filled in. Then follow `vm.md` steps 4
   and 5 on the phone, all but step 4.5: item 4 adds each machine
   once it is in the tailnet.
2. To use another device for a second passkey, check that the device can
   reach 80 and 443. The policy already covers your admin machine. Add a
   rule for any other approver device that needs access. A security key
   uses the browser's existing access. `README.md`,
   "Where the passkeys live", says where a passkey may be kept.
3. Add the UI origin to the phone's home screen from its Approvals page,
   `/approvals`: iOS sends Web Push only to home-screen apps, and on the
   [first deployment](vm.md#first-deployment-2026-11-25) the app opened at
   the page it was added from, not the manifest's `start_url`.
4. Join each machine to the tailnet. The policy from step 1 lets
   `tag:agent` reach the proxy listener, `tag:scro:8080`, and nothing else of
   the VM.
   - **A server:** create a one-off, pre-approved auth key tagged
     `tag:agent` at https://console.tailscale.com/admin/settings/keys,
     install Tailscale (https://tailscale.com/download), then run
     `sudo tailscale up --auth-key=AUTH_KEY --advertise-tags=tag:agent`,
     with the key in place of `AUTH_KEY` (unverified).
   - **A machine already in the tailnet under your login,** such as your
     laptop: keep its login, and add a rule for its address to
     `tag:scro:8080` in the tailnet policy, as the policy file's comment on
     the admin machine says.
   - With Tailnet Lock on, sign the new device from a signing node, as for
     the VM in step 3.

   **Enroll with the token forwarder (recommended):** because `tag:agent` can
   reach `tag:scro:8080` and not `:443`, enroll over the proxy listener using
   the proxy CA's SHA-256 from the vault page's **Proxy CA** tab:

   ```sh
   sudo scro setup forwarder --enroll --user NAME --proxy vault.example.com:8080 --ca-sha256 <64-hex-sha256>
   ```

   (On your `admin-machine`, which can reach `:443`, `--vault https://vault.example.com`
   also works and prints a QR code.) Open **Machines** on the vault page, match
   the 8-digit code under **Waiting machines**, and approve with one passkey
   tap. The proxy host must match the proxy listener's certificate (`vault.example.com`
   by default; another name needs `SCRO_PROXY_PROXY_HOSTS`, `proxy/docs/deploy.md`).

   **Fallback without the token forwarder:** add the machine on the vault page
   as in `vm.md` step 4.5, giving the machine's tailnet address as `/32` in
   source CIDRs and the vault host as the proxy host. With the scro CLI at
   0.9.0 or later on the machine,
   `scro token request --agent laptop --vault-host vault.example.com`
   prints a QR code that opens the form with both filled in: it takes
   the machine's address from `tailscale ip -4` when the vault host resolves
   into the tailnet. Then connect the machine with
   `scro setup env --connect` and the setup line (`vm.md`, step 6).
   `docs/agent-machine.md` is the checklist for one machine.

## Operate

`vm.md`, "Operate", applies, with `sudo scro-host compose` in place of
`docker compose -f deploy/compose.yml`. Also:

- **Check:** `sudo scro-host check`.
- **Unexpected locks:** treat an unexplained reboot, or a vault you did not
  lock, as a compromise. Do not unlock until you know why. A planned restart
  labels its lock (C484): the vault page and the lock alert say, for
  example, "Locked by the upgrade to v0.7.0 at 22:24 UTC", after
  `self-upgrade`, `upgrade`, `upgrade --rollback` or `install`. Any other start of the proxy process
  warns "The proxy process restarted, and no upgrade announced it. Find out
  why before you unlock." That includes your own `rotate`, `compose up`, a
  Docker upgrade and a reboot, so know which of those you ran.
- **Upgrade:** on the VM, run `sudo scro-host self-upgrade` to check,
  download, Sigstore-verify `.sha256`, SHA-256-verify, validate, and stage the
  latest stable release's deploy bundle, then read the diff and restart plan.
  Apply it when you can tap: an upgrade to another release restarts the proxy
  process, which locks the vault (`vm.md`, "Operate"):

  ```sh
  sudo scro-host self-upgrade --check
  sudo scro-host self-upgrade
  sudo scro-host self-upgrade --apply
  ```

  Use `--version vX.Y.Z` to pin a release or `--dry-run` to verify without
  staging. For an air-gapped VM, a source-tree build, or a host without
  `self-upgrade`, download and check the release's deploy bundle on your
  machine and pipe it into `sudo scro-host upgrade`:

  ```sh
  SCRO_VERSION=v0.15.0
  VM_IP=100.101.102.103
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

  After `OK`, in the same shell, pipe it into `upgrade` and read the diff.
  Then apply it when you can tap:

  ```sh
  gzip -dc "$BUNDLE" | ssh "$H" sudo scro-host upgrade
  ssh -t "$H" sudo scro-host upgrade --apply
  ```

  `install` again after an upgrade upgrades every package, Docker's and
  Tailscale's too. Docker's live restore covers patch releases only, so a
  bigger Docker upgrade restarts the containers and locks the vault.
- **Local changes:** put compose settings of your own, such as
  `SCRO_PROXY_MAX_WINDOW`, in `deploy/compose.local.yml`. The kit layers it
  last and keeps it across upgrades, as it keeps `deploy/.env`.
- **Emergency:** no account has a password unless `set-admin-password` gave
  the admin one, so the provider's web console logs in as the admin or not
  at all. Otherwise boot the rescue system, which locks the vault.
- **Public names:** certificates are public in CT logs, so both names are
  public. They resolve to a tailnet address only.
- **The page does not load:** it hangs, then "couldn't establish a
  connection". Three causes:
  - The device has no rule for 80 and 443. Check the addresses in the
    `approver-phone` and `admin-machine` entries from step 1.
  - Tailscale is off on the device.
  - An older deployment (C128) got a bare hostname: Safari tries
    `http://` first, which nothing answered. Type `https://`, or upgrade.
