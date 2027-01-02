# Deploy on Fly.io

The same three services as `deploy/compose.yml`, as three Fly apps in one
organization. Fly forwards raw TCP when a service has no handlers, which the
proxy listener needs (`proxy/PRODUCT.md`, Proxy).

<details id="how-this-guide-was-checked">
<summary>How this guide was checked</summary>

On 2026-12-10 `gate/deploy/fly/deploy.sh` ran twice from a checkout of
`main`, in region `iad`, with flyctl 0.5.30:

- The first run created the three apps, their volumes and addresses and the
  seam secret, and deployed each app. The proxy process logged its setup
  code, and the gate process reached it once it started.
- The second run, with both hosts on `sslip.io`, created nothing, kept the
  seam secret and deployed each app again. Caddy got both certificates by
  ACME, and both hosts answered over HTTPS.
- Both runs went through scro, which denies Fly's remote builders, so a
  local BuildKit built the two images (`-- --buildkit-addr`), and used scro's
  `FLY_API_TOKEN` placeholder. A run without `--buildkit-addr` builds on Fly's
  builder, and a `FLY_API_TOKEN` set yourself without scro is unverified.
- Neither run used a deploy bundle: Fly pulling the release's images from
  `ghcr.io` is unverified.

On 2026-12-07 the same configurations, deployed by hand with flyctl 0.5.26
and both hosts in a Cloudflare zone, were checked further:

- `scro-proxy-testkit bootstrap` set up the vault, stored a GitHub token and
  added a machine through `https://vault.example.com`. Its
  software passkey stood in for the phone.
- The canary (`gate/agent_docs/canary.md`) ran with `CANARY_GATE_ORIGIN` at
  the UI origin and the proxy at `you-proxy.fly.dev:8080`: 116 items
  agreed. The 10 others were refused because the gate's fetch budget ran
  out, and all 10 agreed when run again. The canary never runs
  `workflow.approve`.

Not run: a phone's passkey on the vault page, the setup lines on a real
machine, "Operate" and "Start over". Those steps say so.

</details>

## Topology

```
machine         ──TCP 8080────────▶ you-proxy   proxy listener (dedicated IPv4, no handlers)
approver device ──TCP 80, 443─────▶ you-caddy   Caddy: ACME and TLS for both hosts
you-caddy       ──private network─▶ you-gate :3000, you-proxy :8081
you-proxy       ──private network─▶ you-gate :3000    /v1/authorize, /v1/agent/
you-gate        ──private network─▶ you-proxy :8082   /v1/fetch
```

- Fly applies an app's services to every address it has, public and Flycast
  (Fly configuration reference, `[[services]]`). So the proxy process's vault
  (8081) and fetch (8082) listeners get no service, and the gate process gets
  no service and no address at all. Each is reached on the private network
  at `<app>.internal`, which resolves to the app's Machines.
- Both processes send the seam secret over plain http only to a private
  address, a single-label name or a name under `.internal` (C294).
- Caddy and the proxy listener get raw TCP services, so Fly's edge forwards
  bytes and never sees the unlock request or a machine token in clear.
- Raw TCP needs a dedicated IPv4 (Fly "Public network services"), billed
  monthly, so the proxy app and the Caddy app get one each.
- Each app runs one Machine (`--ha=false`) that never auto-stops: the proxy
  process keeps the vault key in memory, and the gate process keeps SQLite on
  one volume and its held calls in one process.

## What Fly changes

- **Addresses.** Fly's proxy opens a new connection to the Machine for each
  client: a raw TCP service sees every client come from one private address
  of Fly's, such as `172.16.12.218` (seen on the Caddy app). So the proxy
  process sees Fly's address for every machine agents work on. Fly's
  `proxy_proto` handler would carry the client's address, but the proxy process
  does not read PROXY protocol (proxy D50).
  **Use the token forwarder with `--enroll` (recommended):** enrolling with
  `sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com`
  binds the token to the machine's P-256 key (`source_cidrs: []`), so every TLS
  1.3 `CONNECT` proves possession of the machine key and eliminates unbound
  `0.0.0.0/0` bearer tokens behind Fly's TCP proxy. Only direct env-file tokens
  without the forwarder fall back to `0.0.0.0/0` (step 3).
- **The custodian is Fly.** Every member of the Fly organization, and every
  org token, can read the apps' secret values
  (`GET /v1/apps/{app}/secrets?show_secrets=true`), run a command on a
  Machine with `fly machine exec`, and snapshot or fork the volumes. Run scro
  in an organization where you are the only member, and revoke every Fly
  token an agent held before you set up the vault (`README.md`, "The custody
  transfer").

## 1. Run the deploy script

Download the release's deploy bundle and check its SHA-256. The bundle holds
the deployment files, and names the release's two images by digest:

```sh
SCRO_VERSION=v0.15.0
BUNDLE="scro-deploy-$SCRO_VERSION.tar.gz"
URL="https://github.com/dsfaccini/scro/releases/download/$SCRO_VERSION/$BUNDLE"
curl -fL --remote-name-all "$URL" "$URL.sha256"
shasum -a 256 -c "$BUNDLE.sha256" || rm -f "$BUNDLE"
```

v0.14.0 is the first release with a deploy bundle; for an older one, follow
this guide at its tag. After `OK`, unpack it into a directory of its own and
run the script from there. It needs `bash`, `curl`, `openssl`, `jq` and
flyctl, and a Fly token for the organization in `FLY_API_TOKEN` (under
`scro run`, that is scro's placeholder). Replace `you`, `fra` and both hosts throughout:

```sh
SCRO_VERSION=v0.15.0
SCRO_DIR="$HOME/scro-$SCRO_VERSION"
mkdir "$SCRO_DIR"
tar -xzf "scro-deploy-$SCRO_VERSION.tar.gz" -C "$SCRO_DIR" --strip-components=1
"$SCRO_DIR/gate/deploy/fly/deploy.sh" --prefix you --region fra \
  --gate-host scro.example.com --vault-host vault.example.com
```

Fly app names are global, so pick a prefix no other app uses. `--org` names
the organization; without it the script uses your personal one. The script:

- creates the apps `you-gate`, `you-proxy` and `you-caddy`, a 1 GB volume
  for each, and a dedicated IPv4 and an IPv6 for the proxy and Caddy apps;
- sets one seam secret on the gate and proxy apps, and imports the fetch
  lists into the proxy app: `gate/deploy/proxy-gate.env.example` lists what each
  gate reads through the proxy process;
- writes `gate/fly.gate.toml`, `gate/fly.caddy.toml` and
  `proxy/fly.proxy.toml` on every run, over any edit, and deploys the three
  apps, one Machine each: the gate and proxy images are the bundle's, and
  Caddy's is Docker Hub's;
- prints the DNS records for step 2.

It skips the apps, volumes, addresses and seam secret that exist, so run it
again with the same values when a run stops partway. Flags after `--` go to
each `fly deploy`. Run from a scro checkout, the script builds both images
instead, on Fly's builder or on your own BuildKit (`-- --buildkit-addr`).
Set any other variable, such as one from `proxy/docs/deploy.md`,
"Environment", as a Fly secret (`fly secrets set --stage -a you-proxy
NAME=value`), then run the script again: it sets no secret but the seam
secret and the fetch lists.

What the configurations set:

- The gate app has no `[[services]]`. Fly's configuration reference says such
  an app "cannot be reached from the public internet"; the other apps reach
  it over the private network. Its deploy ends with "Your app is deployed but
  does not have a public or private IP address", which is the point. It gets
  512 MB: the gate process peaked at 216 MB resident during the canary, more
  than Fly's default 256 MB Machine leaves free. Until the script deploys the
  proxy app, the gate process logs that the proxy process is unreachable.
- The proxy app serves only the proxy listener, port 8080, with no handlers:
  Fly forwards TCP as-is to the proxy process's own TLS. The vault and fetch
  listeners answer only private peers, and a peer on Fly's private network
  is one (`proxy/docs/deploy.md`). `SCRO_PROXY_PROXY_HOSTS` is
  `you-proxy.fly.dev`, and `SCRO_PROXY_SELF_ADDRS` the proxy app's two
  addresses.
- Caddy serves ports 80 and 443 as raw TCP, with `gate/deploy/Caddyfile`.
- Each deploy runs with `--no-public-ips`, which keeps the script's
  addresses and allocates no shared ones. Fly mounts each volume as the
  image's user: uid 65532 for the proxy process, `node` for the gate
  process.

## 2. Point the two names at Caddy

The script ends with an A and an AAAA record for each of `scro.example.com`
and `vault.example.com`, at the Caddy app's addresses. Create them; at
Cloudflare, keep them DNS only. Caddy gets both certificates once they
resolve.

## 3. Set up the proxy process and the gate process

Follow `docs/deploy/vm.md` steps 4 and 5, with these differences:

- The setup code: `fly logs -a you-proxy --no-tail | grep setup_code`. The
  gate process has none.
- Proxy host for the proxy URL: `you-proxy.fly.dev`, which resolves to the
  proxy app's addresses and is `SCRO_PROXY_PROXY_HOSTS`. Without that
  variable the proxy listener's certificate for a client that sends no
  server name names the vault host, and Node's `https` module fails with
  `ERR_TLS_CERT_ALTNAME_INVALID`.
- **Connect each machine:** enroll with
  `sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com`
  (recommended — key-bound, no `0.0.0.0/0` bearer token). For a direct env-file
  token without the forwarder, add the machine on the vault page under "These
  source CIDRs" with `0.0.0.0/0` ("What Fly changes", Addresses).

## 4. Connect a machine and approve a first request

Follow `docs/deploy/vm.md` steps 6 and 7. The setup line names the proxy as
`you-proxy.fly.dev:8080`.

The first approval is the same: creating a repo label waits for your
passkey, and so does deleting it. A phone and a machine with real agents were not
part of the check: the canary's runner played both.

## Operate

Unverified on a live app.

- **Replace the proxy CA** (e.g. if `ca.key` or a volume snapshot leaked): while
  unlocked, tap **Replace proxy CA** under **Vault** → **Proxy CA** with a
  passkey that unlocks. Machine tokens stay valid; refresh direct and forwarded
  machines from **Proxy CA replaced** (**CA command** or **Show setup lines**)
  and restart long-running clients (`proxy/docs/deploy.md`, "Operations").
- Lock the vault now: on the vault page, or
  `fly ssh console -a you-proxy -C '/scro-proxy lock'`. The proxy image has
  no shell, so this runs the binary directly.
- A deploy of the proxy app restarts the proxy process, which locks the
  vault. Unlock it again on the vault page. No host kit announces the
  restart, so the vault page warns "The proxy process restarted, and no
  upgrade announced it" after your own deploy too.
- Lost every passkey: there is no recovery code. Start over ("Start over"
  below).
- Upgrade: set `SCRO_VERSION` to the new release's tag, download, check and
  unpack its deploy bundle, and
  run the script again with the values of the first run: the prefix, the
  region, both hosts, and `--org` when the apps are not in your personal
  organization. It writes the three configurations again, imports the fetch
  lists and deploys every app from that one release. Apps deployed by hand
  upgrade the same way when they are named `<prefix>-gate`, `<prefix>-proxy`
  and `<prefix>-caddy`; the script overwrites their configuration files:

  ```sh
  SCRO_VERSION=v0.15.0
  BUNDLE="scro-deploy-$SCRO_VERSION.tar.gz"
  URL="https://github.com/dsfaccini/scro/releases/download/$SCRO_VERSION/$BUNDLE"
  curl -fL --remote-name-all "$URL" "$URL.sha256"
  shasum -a 256 -c "$BUNDLE.sha256" || rm -f "$BUNDLE"
  ```

  After `OK`, in the same shell:

  ```sh
  SCRO_DIR="$HOME/scro-$SCRO_VERSION"
  mkdir "$SCRO_DIR"
  tar -xzf "$BUNDLE" -C "$SCRO_DIR" --strip-components=1
  "$SCRO_DIR/gate/deploy/fly/deploy.sh" --prefix you --region fra \
    --gate-host scro.example.com --vault-host vault.example.com
  ```

  The two processes are one version, and nothing checks that they run the
  same one (C484), so a gate process and a proxy process from different
  commits can fail each other's calls. When the agent signature changed
  (C480), such a pair answered every agent API call, such as
  `scro whoami`, with "scro answered 401: Call scro through the proxy
  process's agent host".
- Backups: Fly snapshots each volume daily and keeps snapshots 5 days unless
  `snapshot_retention` says otherwise (`fly volumes snapshots list`). The
  proxy app's snapshots hold the proxy CA's key, which is not encrypted
  (`proxy/docs/deploy.md`, "Operations").

## Start over

When every passkey that unlocks is gone, follow `proxy/docs/deploy.md`,
"Lost passkeys", with the steps below in place of its step 2. Keep the gate
volume: that section says what the gate process keeps and what to sign
again. Starting over ends the old vault's grants and its pending and unused
approved approvals. Wipe the gate volume only to start the gate process from
nothing.

The proxy image has no shell, so the vault cannot be moved aside as on a VM:
the start-over destroys the proxy volume, and the proxy CA with it. Fly
destroys only a volume no Machine holds: "Volumes attached to Machines can't
be destroyed. First, stop and destroy the Machine, then the unattached
volume can be destroyed" ([Fly's volume
docs](https://docs.fly.io/volumes/volume-manage)). The new Machine keeps its
app's `.internal` name, so no other app changes.

Unverified on a live app. The commands and flags are from Fly's flyctl
reference, read 2026-12-01:
[`machine list`](https://docs.fly.io/flyctl/machine-list),
[`machine destroy`](https://docs.fly.io/flyctl/machine-destroy) ("requires a
machine to be in a stopped or suspended state unless the force flag is
used"), [`volumes list`](https://docs.fly.io/flyctl/volumes-list),
[`volumes destroy`](https://docs.fly.io/flyctl/volumes-destroy) and
[`volumes create`](https://docs.fly.io/flyctl/volumes-create). A new Machine
"will pick up an unattached volume" its configuration names
([volumes overview](https://docs.fly.io/volumes/overview)).

The commands below deploy one app with the configuration step 1 wrote into
`SCRO_DIR`, so the other apps keep running. Set `SCRO_VERSION` to the release
you run.

### The proxy volume

```sh
fly machine list -a you-proxy       # shows the Machine id
fly volumes list -a you-proxy       # the id of proxy_data
```

Set `MACHINE_ID` and `VOLUME_ID` to the two ids they printed:

```sh
SCRO_VERSION=v0.15.0
SCRO_DIR="$HOME/scro-$SCRO_VERSION"
MACHINE_ID=148e21ea7d4589
VOLUME_ID=vol_4y5p6v8w2r1q3x7z
fly machine destroy "$MACHINE_ID" -a you-proxy --force
fly volumes destroy "$VOLUME_ID" -a you-proxy
fly volumes create proxy_data -a you-proxy -r fra -s 1
(cd "$SCRO_DIR/proxy" && fly deploy -c fly.proxy.toml --ha=false --no-public-ips)
```

Then read the setup code (step 3 here), and go on with step 3 of "Lost
passkeys". Each machine your agents work on gets the new proxy CA
with the setup line of its new token.

### The gate volume

```sh
fly machine list -a you-gate        # shows the Machine id
fly volumes list -a you-gate        # the id of gate_data
```

Set `MACHINE_ID` and `VOLUME_ID` to the two ids they printed:

```sh
SCRO_VERSION=v0.15.0
SCRO_DIR="$HOME/scro-$SCRO_VERSION"
MACHINE_ID=148e21ea7d4589
VOLUME_ID=vol_4y5p6v8w2r1q3x7z
fly machine destroy "$MACHINE_ID" -a you-gate --force
fly volumes destroy "$VOLUME_ID" -a you-gate
fly volumes create gate_data -a you-gate -r fra -s 1
(cd "$SCRO_DIR/gate" && fly deploy -c fly.gate.toml --ha=false --no-public-ips)
```

### Both volumes

Follow both sections, in either order.
