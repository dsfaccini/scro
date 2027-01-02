# Deploy on Railway

The same three services as `deploy/compose.yml`, as three services of one
Railway project: the proxy process, the gate process and Caddy. Railway's TCP
proxy forwards raw TCP to the proxy listener and to Caddy, so TLS for both
pages and the proxy ends inside the project, never at Railway's edge.

<details id="how-this-guide-was-checked">
<summary>How this guide was checked</summary>

On 2026-12-01 three Railway services ran scro from a checkout of `main`,
deployed with step 1's commands on the Hobby plan, with both names in a
Cloudflare zone:

- Caddy got both certificates by DNS-01.
- `scro-proxy-testkit bootstrap` set up the vault, stored a GitHub token and
  added a machine through the vault host's TCP proxy port. Its
  software passkey stood in for the phone.
- The canary (`gate/agent_docs/canary.md`) ran with `CANARY_GATE_ORIGIN` at
  the UI origin: 119 items agreed. The 7
  others were refused because the gate's fetch budget ran out, and all 7
  agreed when run again. The canary never
  runs `workflow.approve`.

On 2026-12-20 the Railway template (`scro`) was published from `release`
(`v0.11.0`) and checked against `gate/deploy/railway/template.json`. Its
test project was created before `rootDirectory` was restored in Railway's
template editor, so the first build failed until `rootDirectory` was set on
the three services:

- After redeploying with `rootDirectory` set, all three services built and
  started, Caddy got Let's Encrypt DNS-01 certificates and served HTTP 200
  on both the gate app and the vault page, and the proxy emitted
  `setup_code` and answered the gate's private-network call with `503`
  (vault locked).

Not run: a fresh deploy from the published template after `rootDirectory`
was restored, a phone's passkey on the vault page, and the setup lines on a
real machine.

</details>

## What Railway changes

- **Ports.** Railway picks each TCP proxy's public port, five digits, and
  no setting moves it to 443 or 8080
  ([TCP proxy](https://docs.railway.com/networking/tcp-proxy)). The pages are
  `https://scro.example.com:PORT` and `https://vault.example.com:PORT`, and
  machines name the proxy as `https://…@<proxy domain>:PORT`.
  `SCRO_PROXY_PROXY_PORT` tells the vault page's setup lines that port.
- **Certificates.** ACME reaches only ports 80 and 443, so Caddy gets both
  certificates by DNS-01, as in the tailnet model, with a Cloudflare API
  token on the Caddy service. That token can change every record of its
  zone: give it only Zone · DNS · Edit and Zone · Zone · Read on that one
  zone.
- **Addresses.** Railway's TCP proxy opens a new connection to the service
  and sends no PROXY protocol
  ([Railway staff](https://station.railway.com/questions/client-i-ps-via-tcp-proxy-proxy-protoco-9fbd1fe8)),
  so the proxy process sees Railway's address for every machine. The vault
  page's same-address warning never shows.
  **Use the token forwarder with `--enroll` (recommended):** enrolling with
  `sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com:PORT`
  binds the token to the machine's P-256 key (`source_cidrs: []`), so every TLS
  1.3 `CONNECT` proves possession of the machine key and eliminates unbound
  `0.0.0.0/0` bearer tokens behind Railway's TCP proxy. Only direct env-file
  tokens without the forwarder fall back to `0.0.0.0/0`.
- **The custodian is Railway.** Its staff, and every member of the Railway
  workspace, can read the services' variables, browse the volumes and, with
  `railway ssh`, enter a container that has a shell
  ([workspaces](https://docs.railway.com/projects/workspaces),
  [SSH](https://docs.railway.com/cli/ssh)). Run scro in a workspace
  where you are the only member, and revoke every Railway token and SSH key
  an agent held before you set up the vault (`README.md`, "The custody
  transfer").
- **Plan.** Hobby or Pro. The Free plan stops idle services
  ([free plan](https://docs.railway.com/pricing/free-plan)), which locks the
  vault (`unsupported.md`, "Platforms that stop idle instances"). Set no hard
  usage limit: at the limit Railway stops the services, which locks the
  vault too.
- **Root in the containers.** Railway mounts each volume as root
  ([volumes](https://docs.railway.com/volumes)), so
  `RAILWAY_RUN_UID=0` runs the proxy process and the gate process as root
  inside their own containers.

## 1. Deploy

With the template, or with the CLI below.

[![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/new/template/scro?utm_medium=integration&utm_source=button&utm_campaign=scro)

The template (`deploy/railway/template.json`) creates what the CLI steps
create, builds from this repo's `release` branch, and asks for your two names and the
Cloudflare token from "What Railway changes". Then link the CLI to the new
project with `railway link`, and go on at "2. DNS".

<details>
<summary>Deploy to Railway without the template</summary>

From the root of a scro checkout of the release, with the Railway CLI
logged in:

```sh
SCRO_VERSION=v0.15.0
git clone --branch "$SCRO_VERSION" https://github.com/dsfaccini/scro ~/scro
cd ~/scro
```

Replace `scro.example.com` and `vault.example.com` with your two names.

1. **The project, its services, volumes and TCP proxies.** `railway add`
   asks for variables: press Enter.

   ```sh
   railway init --name scro
   for s in proxy gate caddy; do
     railway add --service "$s"
     railway service link "$s"
     railway volume add --mount-path /data
   done
   railway tcp-proxy create --service proxy --port 8080
   railway tcp-proxy create --service caddy --port 443
   ```

   `railway volume add --service NAME` panics in CLI 5.76
   (railwayapp/cli#1231), so the loop links each service first.
2. **Caddy.** The Cloudflare token from "What Railway changes" goes in at a
   hidden prompt:

   ```sh
   railway variable set --service caddy --skip-deploys \
     SCRO_GATE_HOST=scro.example.com SCRO_VAULT_HOST=vault.example.com \
     RAILWAY_DOCKERFILE_PATH=railway/caddy.Dockerfile \
     'SCRO_GATE_UPSTREAM=${{gate.RAILWAY_PRIVATE_DOMAIN}}:3000' \
     'SCRO_VAULT_UPSTREAM=${{proxy.RAILWAY_PRIVATE_DOMAIN}}:8081'
   read -rs token && printf '%s' "$token" | railway variable set --service caddy --skip-deploys --stdin CF_API_TOKEN
   ```
3. **The proxy process**, with a new seam secret and the fetch lists:

   ```sh
   railway variable set --service proxy --skip-deploys RAILWAY_RUN_UID=0 \
     'SCRO_PROXY_VAULT_ORIGIN=https://${{caddy.SCRO_VAULT_HOST}}:${{caddy.RAILWAY_TCP_PROXY_PORT}}' \
     'SCRO_PROXY_UI_ORIGIN=https://${{caddy.SCRO_GATE_HOST}}:${{caddy.RAILWAY_TCP_PROXY_PORT}}' \
     'SCRO_PROXY_PROXY_HOSTS=${{RAILWAY_TCP_PROXY_DOMAIN}}' \
     'SCRO_PROXY_PROXY_PORT=${{RAILWAY_TCP_PROXY_PORT}}' \
     'SCRO_PROXY_GATE_URL=http://${{gate.RAILWAY_PRIVATE_DOMAIN}}:3000' \
     SCRO_PROXY_VAULT_PLAINTEXT=private-network SCRO_PROXY_FETCH_ADDR=:8082 \
     SCRO_PROXY_AGENT_HOST=scro.agent
   openssl rand -hex 32 | tr -d '\n' | railway variable set --service proxy --skip-deploys --stdin SCRO_PROXY_SEAM_SECRET
   grep -E '^SCRO_' gate/deploy/proxy-gate.env.example | while IFS= read -r line; do
     printf '%s' "${line#*=}" | railway variable set --service proxy --skip-deploys --stdin "${line%%=*}"
   done
   ```
4. **The gate process.** Railway sets `PORT`; the gate process must keep
   3000, where the proxy process and Caddy reach it:

   ```sh
   railway variable set --service gate --skip-deploys RAILWAY_RUN_UID=0 PORT=3000 \
     RAILWAY_DOCKERFILE_PATH=apps/web/Dockerfile \
     'SCRO_GATE_ORIGIN=https://${{caddy.SCRO_GATE_HOST}}:${{caddy.RAILWAY_TCP_PROXY_PORT}}' \
     'SCRO_GATE_VAULT_URL=https://${{caddy.SCRO_VAULT_HOST}}:${{caddy.RAILWAY_TCP_PROXY_PORT}}' \
     'SCRO_GATE_SEAM_SECRET=${{proxy.SCRO_PROXY_SEAM_SECRET}}' \
     'SCRO_GATE_PROXY_FETCH_URL=http://${{proxy.RAILWAY_PRIVATE_DOMAIN}}:8082' \
     SCRO_GATE_DEPLOYMENT=railway
   ```
5. **Deploy.** Each upload builds the service's image on Railway:

   ```sh
   railway up proxy --path-as-root --service proxy --detach
   railway up gate --path-as-root --service gate --detach
   railway up gate/deploy --path-as-root --service caddy --detach
   ```

The seam runs over Railway's private network to names under `.internal`
(C294), and `SCRO_PROXY_VAULT_TRUSTED_PROXY` stays unset: Caddy's private
address changes on every deploy, and Caddy sees only Railway's address for
the approver anyway. `SCRO_PROXY_SELF_ADDRS` stays empty too, and `serve`
warns at start: the proxy's public address is Railway's shared edge, and a
blind tunnel never reaches a private address.

</details>

## 2. DNS

Point both names at Caddy's TCP proxy domain, such as
`hayabusa.proxy.rlwy.net`, with a CNAME each; `railway tcp-proxy list
--service caddy` prints it, and so does the caddy service's Settings tab in
Railway's dashboard. At Cloudflare, keep both records DNS only.

## 3. Set up the proxy process and the gate process

Follow `vm.md` steps 4 to 7, with these differences:

- **The setup code.** In the proxy service's deploy logs, the line
  `vault is not set up` carries `setup_code`; or run
  `railway logs --service proxy | grep setup_code`. The vault page is
  `https://vault.example.com:PORT`.
- **Connect each machine.** Enroll with
  `sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com:PORT`
  (recommended — key-bound, no `0.0.0.0/0` bearer token; the vault returns the
  proxy service's TCP proxy domain and port automatically). For a direct
  env-file token without the forwarder, add the machine on the vault page under
  "Where it works from" → "These source CIDRs" with `0.0.0.0/0`, using the
  proxy service's TCP proxy domain such as `autorack.proxy.rlwy.net`.

## Operate

- **A redeploy restarts the proxy process, which locks the vault.** Unlock
  it again on the vault page. No host kit announces the restart, so the
  vault page warns "The proxy process restarted, and no upgrade announced
  it" after your own redeploy too.
- **Upgrade.** Redeploy each service from the same release: in the
  checkout, run `git fetch --tags`, check out the new release's tag, and run
  the three `railway up` lines of step 1. The two
  processes are one version, and nothing checks that they run the same one
  (C484), so a gate process and a proxy process from different commits can
  fail each other's calls. When the agent signature changed (C480), such a
  pair answered every agent API call, such as `scro whoami`, with "scro
  answered 401: Call scro through the proxy process's agent host". Then set
  the proxy service's fetch lists again from `deploy/proxy-gate.env.example`,
  which ships with the gate process. After a template deploy, Railway offers
  an update after each change to `release`: apply it to all three services, then
  set the fetch lists from a checkout of `release` (`git fetch origin release &&
  git checkout origin/release`), with the CLI linked:

  ```sh
  grep -E '^SCRO_' gate/deploy/proxy-gate.env.example | while IFS= read -r line; do
    printf '%s' "${line#*=}" | railway variable set --service proxy --stdin "${line%%=*}"
  done
  ```
- **Replace the proxy CA** (if `ca.key` or a backup leaked): while unlocked,
  tap **Replace proxy CA** under **Vault** → **Proxy CA** with a passkey that
  unlocks. Machine tokens stay valid; refresh direct and forwarded machines
  from **Proxy CA replaced** (**CA command** or **Show setup lines**) and
  restart long-running clients (`proxy/docs/deploy.md`, "Operations").
- **Backups.** A backup of the proxy service's volume
  ([backups](https://docs.railway.com/volumes/backups)) holds the proxy CA's
  key, which is not encrypted (`proxy/docs/deploy.md`, "Operations").
- **Lock the vault now:** on the vault page. The proxy image has no shell, so
  `railway ssh` cannot open one.
