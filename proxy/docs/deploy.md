# Deploying the proxy process

The proxy process needs a VM that forwards raw TCP (or a verified laptop
deployment under a dedicated OS user with whole-agent confinement,
`gate/docs/deploy/laptop.md`). Cloudflare Workers and
Containers cannot host it (`PRODUCT.md`, Proxy). Run the Docker image;
configuration is environment variables (`internal/config`), plus the optional
fetch-lists file named by `SCRO_PROXY_GATES_FILE`.

## Listeners

| Port | Listener | Who reaches it | Transport |
|---|---|---|---|
| 8080 | proxy | machines | TLS with a proxy CA certificate (default) |
| 8081 | vault | approver devices, through HTTPS | TLS with your certificate, or plain HTTP behind a reverse proxy on the same host or its private network |
| 8082 | fetch | the gate process only | plain HTTP on an internal network; binds `127.0.0.1` unless `SCRO_PROXY_FETCH_ADDR` is set |

- Never publish 8082. Publish 8081 only when the proxy process terminates TLS
  on it (`SCRO_PROXY_VAULT_TLS_*`); in plain-HTTP mode publish the reverse
  proxy's 443 instead. A plain-HTTP vault listener and the fetch listener answer only
  loopback and private peers (RFC 1918, RFC 4193); any other peer gets `403`.
- The proxy refuses blind tunnels to the VM's interface addresses and to the
  addresses in `SCRO_PROXY_SELF_ADDRS`, on every port. Behind NAT the
  VM's public address is not an interface address, so set `SCRO_PROXY_SELF_ADDRS`
  to it; `serve` warns when it is empty.
- Machines reach the proxy by DNS name, as the vault page's setup lines
  do. Without a server name the proxy's certificate names the address the
  connection arrived on, which behind NAT or Docker port publishing is not the
  address the agent dialed, and the proxy hosts: the vault origin's
  host, or `SCRO_PROXY_PROXY_HOSTS`. Node's `https` module connects to the
  proxy without a server name and checks that certificate against the proxy
  host, so set `SCRO_PROXY_PROXY_HOSTS` when machines reach the proxy
  by another name. Name the proxy by host, never by IP address: Node 26's
  `fetch` refuses a TLS proxy named by IP.
- The vault origin's host serves nothing else. Its exact host name is the
  WebAuthn RP ID, so another page on that name could ask your passkey for assertions.

### Direct private approvals

If you set `SCRO_PROXY_VAULT_PRIVATE_APPROVAL_CIDR`, limit the range to peers
your network authorizes to review approvals. The vault listener terminates TLS
and checks the immediate TCP peer. Exclude frontends, shared gateways and any
source NAT peer that can present public traffic from an address in the range.
The CIDR check cannot verify your network topology. Leave the variable unset
if you cannot isolate direct connections from authorized peers.

## Environment

An unknown `SCRO_PROXY_` variable stops `serve`, and so does any `CRAM_…`
variable, the names from before the scro rename; the error names the new one.

| Variable | Default | Meaning |
|---|---|---|
| `SCRO_PROXY_VAULT_ORIGIN` | required | `https://` origin of the vault page; a dedicated DNS name |
| `SCRO_PROXY_UI_ORIGIN` | unset | the gate process's UI origin, e.g. `https://scro.example.com`: `https://`, or `http://` on a loopback host. Its host must not be the vault host or a name below it, which could claim the vault's RP ID; such a value stops `serve`. `GET /v1/status` reports it. After a passkey tap for the gate process the vault page's only link goes back to it, and a sign-in returns to its `/signin` |
| `SCRO_PROXY_VAULT_TRUSTED_PROXY` | unset | the reverse proxy in front of the vault listener, one loopback or private IP address, e.g. Caddy's on the compose network. From that peer only, the vault listener takes the client address from the rightmost `X-Forwarded-For` entry; from any other it uses the connection's peer. A public address, a prefix or a name stops `serve` |
| `SCRO_PROXY_VAULT_PRIVATE_APPROVAL_CIDR` | unset | permits direct approval links for authorized TLS peers in this private CIDR (RFC 1918, RFC 6598 or RFC 4193), once the vault has verified its passkeys. See [Direct private approvals](#direct-private-approvals). |
| `SCRO_PROXY_DATA_DIR` | `/data` | `state.json`, `audit.jsonl`, `ca.key`, `ca.pem`, `read-cookie.key`, `blocks.json` |
| `SCRO_PROXY_DATA_DIR_WAIT_TIMEOUT` | `0` | Linux startup wait for a writable vault data mount. A positive duration up to `10m` enables the wait. See [Mount the vault data before startup](#mount-the-vault-data-before-startup). |
| `SCRO_PROXY_DATA_DIR_MOUNT_POINT` | `SCRO_PROXY_DATA_DIR` | Absolute mount point for the startup wait. Set it when the data directory is below the mount point. Requires a positive wait timeout. |
| `SCRO_PROXY_PROXY_ADDR` / `SCRO_PROXY_VAULT_ADDR` / `SCRO_PROXY_FETCH_ADDR` | `:8080` / `:8081` / `127.0.0.1:8082` | listen addresses; a compose file sets `SCRO_PROXY_FETCH_ADDR=:8082`. `SCRO_PROXY_FETCH_ADDR` is mutually exclusive with `SCRO_PROXY_FETCH_SOCKET` |
| `SCRO_PROXY_FETCH_SOCKET` | unset | private Unix domain socket path for the fetch listener; mutually exclusive with an explicit `SCRO_PROXY_FETCH_ADDR`. When set, no TCP fetch listener is bound |
| `SCRO_PROXY_SELF_ADDRS` | empty | this VM's public addresses, comma-separated IPs or CIDR prefixes (`203.0.113.7,2001:db8::/64`); blind tunnels never reach them |
| `SCRO_EGRESS_IPS` | the public addresses of this VM's interfaces | the vault egress IPs, which the vault page shows for a provider's IP filter: 1 to 16 public IP addresses or CIDR prefixes, comma-separated without spaces, in canonical form. Any other value stops `serve`. Set it behind NAT, in a container on a bridge network, or with `SCRO_PROXY_UPSTREAM_PROXY_URL`, where scro cannot know them and asks no outside host. On a Compose install, set it under `services.proxy.environment` in `deploy/compose.local.yml`. `GET /v1/status` serves them as `egress_ips`, only with a read cookie |
| `SCRO_PROXY_PROXY_TLS` | `true` | `false` only behind a private network or tunnel |
| `SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2` | `off` | `on` requires every incoming TCP connection on the proxy listener to arrive from `SCRO_PROXY_TRUSTED_ROUTERS` and begin with a valid PROXY protocol v2 header |
| `SCRO_PROXY_TRUSTED_ROUTERS` | unset | comma-separated router peer IPs or CIDRs permitted to send PROXY protocol v2 headers; required when `SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on` and refused when `off` |
| `SCRO_PROXY_PROXY_HOSTS` | the vault origin's host | the proxy hosts, the names machines give the proxy in `HTTPS_PROXY`, such as `you-proxy.fly.dev`: the certificate for a client that sends no server name names each, besides the listener's address. 1 to 8 host names, comma-separated, lower case, a single label allowed; it replaces the default. An IP address, a port, a wildcard, a trailing dot, an empty value or `SCRO_PROXY_PROXY_TLS=false` stops `serve` |
| `SCRO_PROXY_PROXY_PORT` | the port of `SCRO_PROXY_PROXY_ADDR` | the port machines give the proxy in `HTTPS_PROXY`, where a platform maps another public port to the proxy listener, such as Railway's TCP proxy. `GET /v1/status` serves it as `proxy_port`, and the vault page's setup lines name it. A value outside 1 to 65535 stops `serve` |
| `SCRO_PROXY_VAULT_TLS_CERT`, `SCRO_PROXY_VAULT_TLS_KEY` | unset | vault listener terminates TLS itself |
| `SCRO_PROXY_VAULT_PLAINTEXT` | unset | `private-network` allows a plain-HTTP vault listener on a non-loopback address, for a reverse proxy on a compose network; it still answers only private peers |
| `SCRO_PROXY_MAX_WINDOW` | `168h` | longest unlock window; the vault page starts its unlock and Extend at 24 h, or at the cap below it |
| `SCRO_PROXY_MAX_TOKEN_TTL` | `720h` | longest machine token lifetime, when you add a machine or renew its token |
| `SCRO_PROXY_TOKEN_SET_CREDENTIALS` | `on` | `off` refuses `token.set_credentials`, `credential.set_tokens` and a `credential.add` or `credential.add_many` that names tokens, so a machine's credentials stay as they are and adding a key means a new token; any value other than `on` or `off` stops `serve` |
| `SCRO_PROXY_PG_BROKER` | `off` | `on` enables the built-in named PostgreSQL operations MCP broker on `pg.scro.agent`. Any value other than `on` or `off` stops `serve` |
| `SCRO_PROXY_SSH_BROKER` | `on` | `off` stops signing SSH logins on `ssh.scro.agent` and takes no SSH key or SSH target (`../../docs/design/ssh-keys.md`). Any value other than `on` or `off` stops `serve` |
| `SCRO_PROXY_BLOCK_BLIND_SSH` | `off` | `on` refuses SSH through a blind tunnel for every machine. With `off`, only a machine that may use an SSH key is refused, and with the SSH broker off, none |
| `SCRO_PROXY_SSH_APPROVER_FLOOR` | (empty) | `any_passkey`, `ios_if_paired` or `ios_required`: the least an SSH login's approver must be. The stricter of this and the SSH target applies. Any other value stops `serve` |
| `SCRO_PROXY_PASSKEY_OFFERS` | `off` | `on` takes passkey offers on the vault listener: whoever reaches it can offer a passkey that approves only, which one tap on the vault page adds (`docs/design/ui-merge.md` §8). For the canary box only; **a production deployment never sets it**. With `on`, `serve` logs a warning at start and `GET /v1/status` reports `passkey_offers: true`, which the vault page shows. Any value other than `on` or `off` stops `serve` |
| `SCRO_PROXY_BREACH_CANARIES` | `off` | `on` enables calibrated CONNECT anomaly incidents, opt-in breach-detection canaries, `GET /v1/canaries`, `/v1/forwarder/canary-*`, and the Vault page's Breach detection and Security incidents UI. When `off` (the default), `serve` creates no `canary-meta.key`, `canaries.json`, or `security-incidents.json`, returns `404 breach_canaries_disabled` on canary routes and signed actions, returns `200 {"events":[]}` on `GET /v1/canary-events`, and hides canary UI. Authenticated `GET /v1/status` reports `breach_canaries_enabled`. Any value other than `on` or `off` stops `serve` |
| `SCRO_PROXY_GATE_TIMEOUT` | `120s` | how long the proxy waits for an authorize answer or an agent host answer |
| `SCRO_PROXY_BODY_PREVIEW_LIMIT` | `64KiB` (`1MiB` for `github`, `azure` and `ssbroker`) | proxy-wide default request-body preview cap sent on `/v1/authorize`, from `4KiB` (`4096`) to `4MiB` (`4194304`), as decimal bytes or with `B`, `KiB`, or `MiB` (case-insensitive); empty is treated as unset. Keeps `github`, `azure` and `ssbroker` at `max(value, 1MiB)` unless overridden per gate |
| `SCRO_PROXY_GATE_URL` | unset | the gate process's base URL, the one gate process every gate runs in; `http` only for loopback, private or single-label hosts, or a name under `.internal`, such as `gate.railway.internal`. Mutually exclusive with `SCRO_PROXY_GATE_SOCKET`. Unset (and no socket): no gate process, and a request that would use a credential with a gate gets `503` |
| `SCRO_PROXY_GATE_SOCKET` | unset | private Unix domain socket path for the gate process; mutually exclusive with `SCRO_PROXY_GATE_URL`. When set, all gate traffic dials this socket only with zero TCP fallback |
| `SCRO_PROXY_SEAM_SECRET` | unset | The seam secret, at least 32 bytes. Set exactly one seam secret source with `SCRO_PROXY_GATE_URL` or `SCRO_PROXY_GATE_SOCKET`. |
| `SCRO_PROXY_SEAM_SECRET_FILE` | unset | Absolute path to a regular mode-`0600` file containing the seam secret. See [Read the seam secret from a file](#read-the-seam-secret-from-a-file). |
| `SCRO_PROXY_AGENT_HOST` | unset | the agent host, e.g. `scro.agent`: the host agents use to reach the gate process's `/v1/agent/` endpoints; only with `SCRO_PROXY_GATE_URL` or `SCRO_PROXY_GATE_SOCKET` |
| `SCRO_PROXY_GATES_FILE` | unset | absolute path to an env-style file holding the `SCRO_PROXY_GATE_*` per-gate settings below (fetch lists and body preview limits); mutually exclusive with `SCRO_PROXY_GATE_*` in the environment. `SIGHUP` reloads it live without restarting the proxy process, keeping the previous settings if the file does not parse |
| `SCRO_PROXY_GATE_{ID}_FETCH_PATHS` | empty (`hetzner`: `/v1/servers/*`; `polar`: the single items in `polar.DefaultFetchPaths`; `route`: `/api/v2/device/*,/v1/servers/*` and the Polar item paths in `route.DefaultFetchPaths`; a value you set replaces them all; `azure`: the lookups its decisions need; never set for `slack`) | path globs the gate `{ID}` may `GET` through fetch; for `aws` each is `{service model}:{glob}`, such as `bedrock:/logging/modelinvocations` |
| `SCRO_PROXY_GATE_{ID}_FETCH_QUERIES` | empty | SHA-256 of each GraphQL query the gate `{ID}` may `POST` through fetch; never set for `aws` or `slack` |
| `SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS` | empty | AWS operations the gate `aws` may name in an operation fetch, as `{service model}:{Operation}`, such as `iam:GetRole`; a `Get`, `List` or `Describe` read off the never-fetch list, or `serve` stops |
| `SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES` | empty | S3 subresources the gate `aws` may `GET` through fetch, of `acl`, `policy`, `policyStatus`, `publicAccessBlock` and `ownershipControls` |
| `SCRO_PROXY_GATE_{ID}_FETCH_GET_PER_MINUTE` | `60` | fetch budget: fetch `GET`s, and for `aws` operation fetches too, the gate `{ID}` may make in a burst, refilled at this many a minute; integer ≥ 1. Past it, fetch answers `429` |
| `SCRO_PROXY_GATE_{ID}_BODY_PREVIEW_LIMIT` | proxy-wide default (at least `1MiB` for `github`, `azure` and `ssbroker`, `64KiB` otherwise) | per-gate request-body preview cap override, from `4KiB` (`4096`) to `4MiB` (`4194304`), as decimal bytes or with `B`, `KiB`, or `MiB` (case-insensitive); empty is treated as unset. Also accepted in `SCRO_PROXY_GATES_FILE` and reloaded live on `SIGHUP` |
| `SCRO_PROXY_BLOCKED_ENDPOINTS` | empty | comma-separated local `IP:port` endpoints that proxy, fetch, and hint upstream dialers refuse to connect to, even on credentialed routes (for example, a co-located gate process loopback listener) |
| `SCRO_PROXY_JWKS_ALLOW_CIDRS` | empty | explicit IPv4/IPv6 CIDRs permitted strictly for OIDC discovery and JWKS fetches; never widens general upstream, webhook, or MCP OAuth SSRF checks |
| `SCRO_PROXY_FENCE_PATH` | unset | external-custody Fence JSON path strictly outside `SCRO_PROXY_DATA_DIR` enabling known-device confirmation |
| `SCRO_PROXY_ADMISSION_KEY_FILE` | unset | host-only 32-byte secret file shared with `scro-ingress-fence` for `X-Scro-Admission-Ack` |
| `SCRO_PROXY_UPSTREAM_CA_FILE` | unset | optional PEM bundle of custom root CAs appended to the system pool for upstream TLS connections |
| `SCRO_PROXY_UPSTREAM_PROXY_URL` | unset | optional outbound corporate HTTP or HTTPS proxy URL for upstream requests (credentials in userinfo are redacted from logs and errors). See [Corporate upstream proxy requirements](#corporate-upstream-proxy-requirements). |
| `SCRO_PROXY_UPSTREAM_PROXY_REMOTE_DNS` | unset (off) | `1` sends a name that local DNS cannot answer to the corporate proxy, which then resolves it. Needs `SCRO_PROXY_UPSTREAM_PROXY_URL`, and cannot be combined with `SCRO_PROXY_BLOCKED_ENDPOINTS`. Any value other than `1`, `0` or empty stops `serve`. See [Let the corporate proxy resolve names](#let-the-corporate-proxy-resolve-names). |
| `SCRO_PROXY_HOSTED_CLAIM` | `off` | `on` enables hosted claim setup and disables printing `setup_code` to logs; requires `SCRO_PROXY_HOSTED_CLAIM_HASH`, `SCRO_PROXY_HOSTED_CLAIM_OPERATION` and `SCRO_PROXY_HOSTED_CLAIM_EXPIRES_AT`. Must be `on` when any claim variable is set |
| `SCRO_PROXY_HOSTED_CLAIM_HASH` | unset | claim hash bound into the initial hosted setup link (only with `SCRO_PROXY_HOSTED_CLAIM=on`) |
| `SCRO_PROXY_HOSTED_CLAIM_OPERATION` | unset | provisioner operation ID bound into the initial hosted setup link (only with `SCRO_PROXY_HOSTED_CLAIM=on`) |
| `SCRO_PROXY_HOSTED_CLAIM_EXPIRES_AT` | unset | RFC 3339 expiry timestamp for the initial hosted setup link (only with `SCRO_PROXY_HOSTED_CLAIM=on`) |
| `SCRO_PROXY_HOSTED_CLAIM_SOCKET` | `off` | `on` exposes the local provisioner Unix socket for hosted claims (requires `SCRO_PROXY_HOSTED_CLAIM=on`) |
| `SCRO_PROXY_HOSTED_CLAIM_SOCKET_PATH` | `<DataDir>/claim.sock` | absolute socket file path override for the hosted claim socket (requires `SCRO_PROXY_HOSTED_CLAIM_SOCKET=on`). When set, its parent directory must be mode `0750` owned by the proxy UID and the socket is created with mode `0660` |
| `SCRO_PROXY_ATTESTATION_INTERMEDIATE`, `SCRO_PROXY_ATTESTATION_ROOT` | unset | optional PEM/DER paths supplying AMD intermediate and root certificates when `/dev/sev-guest` returns only the VLEK leaf; must be set together |
| `SCRO_PROXY_ATTESTATION_SETTINGS_SHA256` | unset | lowercase 64-hex SHA-256 digest of the canonical validated hosted settings bound into SEV-SNP `REPORT_DATA` |
| `SCRO_PROXY_ATTESTATION_VAULT_CERT`, `SCRO_PROXY_ATTESTATION_UI_CERT` | unset | paths to public leaf TLS certificate files (never private keys) whose DER SPKI SHA-256 digests are bound into SEV-SNP `REPORT_DATA`; must be set together |
| `SCRO_PROXY_ATTESTATION_AZURE_SKR_URL`, `SCRO_PROXY_ATTESTATION_AZURE_MAA_ENDPOINT`, `SCRO_PROXY_ATTESTATION_AZURE_CCE_POLICY_FILE` | unset | Azure ACI SKR sidecar attestation provider settings; all three must be set together along with `SCRO_PROXY_ATTESTATION_SETTINGS_SHA256`, `SCRO_PROXY_ATTESTATION_VAULT_CERT` and `SCRO_PROXY_ATTESTATION_UI_CERT` |

`{ID}` is a gate id in uppercase, e.g. `GITHUB` or `LLM`, and must be a gate some
preset names, `ROUTE`, or `LLM`; any other `{ID}` stops `serve`. `SCRO_PROXY_GATE_{ID}_URL`,
`_SECRET`, `_AGENT_HOST` and `_DASHBOARD_URL` are no longer read and stop
`serve` with an error that names what to set instead.

The gate process ships the values for its `FETCH_PATHS` and `FETCH_QUERIES`.
A compose file that runs the gate process next to the proxy process must set
`SCRO_PROXY_FETCH_ADDR=:8082` so the gate process reaches fetch over the compose
network. It never publishes 8082, and publishes 8081 only in vault TLS mode.

The person's phone or laptop reaches the vault page in one of two ways:

- **Reverse proxy in the compose file (simplest).** A Caddy service gets the
  certificate by ACME for the vault host and forwards to `proxy:8081` over the
  compose network. The proxy process sets `SCRO_PROXY_VAULT_PLAINTEXT=private-network`.
  Only Caddy's 443 is published. The plaintext hop stays on the VM.
  `gate/deploy/compose.yml` gives Caddy a fixed address on the compose network
  and names it in `SCRO_PROXY_VAULT_TRUSTED_PROXY`, so the vault page sees the
  approver's own address and warns when the person approves from the agent's.
  Without it the page compares the agent's address with Caddy's,
  which never matches, and the warning never shows.
- **The proxy process terminates TLS (strictest).** Mount a certificate and key
  for the vault host (from certbot or any ACME client; the proxy process has no
  ACME client)
  and set `SCRO_PROXY_VAULT_TLS_CERT` and `SCRO_PROXY_VAULT_TLS_KEY`. Publish
  `443:8081`. No other process sees the unlock body. Reload means restart.

### Mount the vault data before startup

For a Linux deployment where another process mounts the encrypted filesystem,
set `SCRO_PROXY_DATA_DIR_WAIT_TIMEOUT` to a positive duration such as `2m`.
Set `SCRO_PROXY_DATA_DIR_MOUNT_POINT` to the encrypted filesystem's mount point
when it is above `SCRO_PROXY_DATA_DIR`. Give the proxy process access to
`/proc` so it can identify the mount through the kernel's mount IDs. Create
the data directory on the encrypted filesystem and give the proxy process
permission to create, write and remove files there.

The proxy process waits for the mount and probes writes before opening vault
data or starting listeners. A writable directory on the underlying filesystem
does not satisfy the wait. A missing seam secret file can arrive within the
same timeout. On timeout, `serve` exits without initializing the vault. Leave
the timeout at `0` to let `serve` create the data directory at startup.

For a container policy that disables standard I/O, configure hosted claim
setup with `SCRO_PROXY_HOSTED_CLAIM=on`. Pass the provisioner's claim hash,
operation ID and expiry through `SCRO_PROXY_HOSTED_CLAIM_HASH`,
`SCRO_PROXY_HOSTED_CLAIM_OPERATION` and `SCRO_PROXY_HOSTED_CLAIM_EXPIRES_AT`.
The person uses the claim link to register their first passkey. The proxy
process never logs a setup code in hosted claim mode.

### Corporate upstream proxy requirements

When `SCRO_PROXY_UPSTREAM_PROXY_URL` is configured, the proxy process still
resolves each target hostname locally and checks every resolved IP against its
blocked-endpoint checks and the network guard. For non-bypassed upstream
targets, it opens the tunnel to the permitted address using an IP-literal
`CONNECT <ip>:<port>` request; local and internal targets on the bypass list
(loopback, link-local, unspecified, `SCRO_PROXY_SELF_ADDRS`, the gate process
host, and `SCRO_PROXY_JWKS_ALLOW_CIDRS`) are dialed directly after
blocked-endpoint checks. TLS certificate verification and SNI still use the
original target hostname.

An outbound corporate HTTP or HTTPS proxy must therefore permit IP-literal
`CONNECT` requests, and the host running the proxy process must have local DNS
resolution for allowed upstream targets. By default, lookup failures and empty
DNS answers fail closed; the proxy process does not fall back to hostname-based
`CONNECT`.

Connections of named PostgreSQL operations use the same route, including
those to a private database address. The corporate proxy must therefore also
permit `CONNECT` to each database's address and port.

#### Let the corporate proxy resolve names

Set `SCRO_PROXY_UPSTREAM_PROXY_REMOTE_DNS=1` only when the host cannot resolve
public names and the corporate proxy can. The proxy process still asks local
DNS first. When local DNS reports that the name does not exist, answers with a
server failure or does not respond, the proxy process sends
`CONNECT <name>:<port>` to the corporate proxy. A local DNS blocklist therefore
no longer stops a name: block it at the corporate proxy.

The proxy process cannot check an address that only the corporate proxy
resolves. Configure the corporate proxy to refuse loopback, link-local, cloud
metadata and internal addresses before you turn this on.

`serve` stops at startup when:

- `SCRO_PROXY_UPSTREAM_PROXY_URL` is unset, or `SCRO_PROXY_BLOCKED_ENDPOINTS`
  is set, as it always is in a laptop deployment.
- The corporate proxy's host does not resolve locally, is the gate process, or
  has a loopback, link-local, unspecified, multicast or cloud metadata address,
  or one in `SCRO_PROXY_SELF_ADDRS`. Private addresses are allowed.

With remote DNS on, these rules hold for every upstream request but OIDC
discovery, JWKS fetches and PostgreSQL connections:

- A name is refused when any address local DNS returns is not public, belongs
  to this machine, is in `SCRO_PROXY_SELF_ADDRS`, or is a blocked endpoint. This
  includes a credentialed host, such as a GitHub Enterprise server on a private
  address.
- `localhost`, `instance-data`, `metadata.goog`, names under `.localhost`,
  `.local`, `.localdomain`, `.internal` and `.home.arpa`, the gate process's
  host, and the vault, gate app, proxy and agent hosts (including `pg.` under
  the agent host) are always refused.
- The corporate proxy never gets `release-assets.githubusercontent.com` or its
  subdomains by name, even when a credential covers it. That host works only
  when local DNS resolves it.
- The corporate proxy gets only DNS names of two or more labels whose last
  label is at least two characters and is alphabetic or starts with `xn--`. It
  never gets an IP address as a name, in any notation.

TLS certificate verification and SNI still use the original name. OIDC
discovery, JWKS fetches and PostgreSQL connections never use remote DNS: they
always need local DNS and keep their own address checks.

### Read the seam secret from a file

Set `SCRO_PROXY_SEAM_SECRET_FILE` instead of `SCRO_PROXY_SEAM_SECRET` and
give the gate process the same seam secret. Both processes accept a regular
file with mode `0600`, no symlink at the file path, and up to 4096 bytes. Put
at least 32 printable ASCII characters on one line, with no surrounding
whitespace. A single final LF or CRLF is optional. Use a copy owned by each
process's user when the processes run under different users.

## The unlock body carries the vault key

Every unlock sends the vault key from the vault page to the proxy process.
Whatever terminates TLS for the vault page sees it.

- Best: set `SCRO_PROXY_VAULT_TLS_CERT` and `SCRO_PROXY_VAULT_TLS_KEY` so the proxy
  process terminates TLS itself.
- Acceptable: your own reverse proxy (Caddy, nginx) that forwards to
  `127.0.0.1:8081`, over a compose network, or over the platform's private
  network (`SCRO_PROXY_VAULT_PLAINTEXT=private-network`), as the Fly.io and
  Railway guides do. Turn off request body logging.
- Avoid: a TLS terminator run by a third party (a platform edge, a tunnel
  service).

## Example: one VM with Caddy

```sh
docker run -d --name scro-proxy --restart unless-stopped \
  -v proxy-data:/data \
  -p 8080:8080 -p 127.0.0.1:8081:8081 \
  -e SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com \
  -e SCRO_PROXY_VAULT_PLAINTEXT=private-network \
  -e SCRO_PROXY_SELF_ADDRS=203.0.113.7 \
  scro-proxy
```

```
# /etc/caddy/Caddyfile
vault.example.com {
	reverse_proxy 127.0.0.1:8081
}
```

Open 443 (vault page, through Caddy) to your devices and 8080 (proxy) to your
machines. Keep 8081 and 8082 closed.

## Fly.io

Fly forwards raw TCP when a service has no `http` or `tls` handler. Give 8080 a
plain TCP service. [Deploy on Fly.io](../../gate/docs/deploy/fly.md) serves
the vault page through a Caddy app of its own: Fly forwards ports 80 and 443
to Caddy as plain TCP, and Caddy reaches the vault listener (8081) over Fly's
private network. Fly's edge never sees the unlock body, and your Caddy does.
Keep Fly's `tls` handler off the vault page: Fly's edge would see the unlock
body.

## Operations

- Lock now, from the VM: `docker exec scro-proxy /scro-proxy lock`.
- Check the audit log: `docker exec scro-proxy /scro-proxy audit verify`.
  Each fetch `GET` leaves a `fetch.get` record and each AWS operation fetch a
  `fetch.call` record; a spike of them is the sign of
  a leaked seam secret.
- On a leaked seam secret, put the same new value in each process's
  configured environment variable or seam secret file, then restart both.
  This also rotates the agent signature key, which derives from the seam secret.
- To end every browser's read cookie, stop the proxy process, delete
  `read-cookie.key` and start it: it writes a new key, and each browser
  taps a passkey once to list the vault again. Removing a passkey ends the
  cookies its taps set.
- Replace the proxy CA (if `ca.key` leaked or moving P-256 to P-384): while
  unlocked, tap **Replace proxy CA** under **Vault** → **Proxy CA** with a
  passkey that unlocks. The proxy process writes a P-384 CA and clears
  its leaf cache with no restart or lock; machine tokens stay valid. From
  **Proxy CA replaced** (**CA command** or **Show setup lines** → **After the
  proxy CA changed**): run **Copy the CA command** on direct machines, or
  **Copy the forwarder CA command**
  (`sudo scro setup forwarder --user NAME --refresh-ca <sha256>`, with
  `--agent ID` if `NAME` has several) as root on forwarded ones (keeps the
  machine token, enrolled machine key, active local sessions, forwarder secret
  and env file; reloads without a restart). Restart long-running clients
  (`gh-gateway`, MCP servers, Pax); new `gh`, `git` and `scro` calls via
  `scro run` (or after reloading the env file) use the new CA, and the loopback
  gateway watches `ca.pem` and exits to reload.
- Back up `/data` without `ca.key` and `ca.pem`, the proxy CA. The
  credentials in `/data` are ciphertext, and the vault key is never on disk,
  but `ca.key` is not encrypted: whoever holds it and sits on a
  machine's network path can pose as any site to that machine. A restored
  `/data` without them
  gets a new proxy CA when the proxy process starts; each machine then
  needs it, from **Show setup lines** of its token on the vault page. A
  restore of an older `state.json` is detected at the next unlock,
  and the gate process sends every device one lock alert, "The vault's files
  went back", once the vault state read serves a lower `state_seq` or fewer
  audit records.

## Running agents unattended

An agent that runs on a server day and night, such as a nightly job or an
issue-triage bot, uses the same deployment and the same phone as a laptop
agent. Setup does not change. Only a passkey tap opens the vault, and a restart
locks it. The design behind this section is
`docs/design/unattended.md`.

### Keep the window open longer

- A window may stay open for up to a week: `SCRO_PROXY_MAX_WINDOW` is `168h`
  unless set, and the vault page's unlock and Extend choices end with "7 d
  (maximum)". They start at 24 h; pick the longer one at the unlock.
- What it trades: during a window, whoever controls the VM can read every
  credential (`PRODUCT.md` "Vault", "Custodian"). A longer cap lengthens that
  time. Agents that run all night keep the window open anyway, so the cap
  mostly sets how often you tap.
- Before the window ends, tap Extend on the vault page. One tap of a passkey
  that unlocks sets a new end, at most the cap from now, and agents' requests
  go on (`vault.extend`). A window whose end has passed has locked;
  unlock again instead.
- A machine token still ends after its lifetime, at most
  `SCRO_PROXY_MAX_TOKEN_TTL` (30 days by default). Renew it on the vault page
  while the vault is unlocked, once it has less than half the cap left. An
  expiry alert notifies your devices before it expires, with a link that opens
  its renewal: by default a day before, for a token that lives 3 days or more.
  The Machines tab marks a token that expires within a day.

### Bind each server's token

- Add one machine per OS user or container that runs agents. With the token
  forwarder (`sudo scro setup forwarder --enroll`), the token binds to the
  machine's P-256 key (`secure_enclave`, `tpm2`, or OS-isolated `forwarder`),
  so agents never read the token or key and a copy fails from any other host.
  Without the forwarder, a direct bearer token
  binds by default to the address of its first use, e.g. `198.51.100.20/32`,
  or to source CIDRs you name.
- Run each agent as its own OS user or container, with its own token in its
  own `HTTPS_PROXY`, or split sessions under one forwarded user with
  `scro session` / `scro run --session`. Processes of one OS user can read
  each other's env file, so agents sharing one env file share that identity
  (`gate/docs/design/scro.md` §7).

### Watch the vault from outside

The gate process sends lock alerts to your devices and the ntfy topic:
an hour before the window ends, when the vault locks and why, and
when it cannot reach the proxy process. A lock by the window's end, a restart
or a failed write, and an unreachable proxy process, are announced again
every 6 h while they last. The alerts run on the VM, so they stop when the VM
goes down. Point an uptime monitor that runs off the VM at
`https://vault.example.com/v1/status`. The `GET` needs no passkey and no token.

- Alert when the request fails, or when `vault` is not `"unlocked"`.
- To monitor the unlock deadline programmatically, read `window_ends_at`
  from the authenticated vault state read on the fetch listener.
- Off the VM, the monitor also sees the VM itself go down.

### Restart only when someone can unlock

A restart of the proxy process starts locked. Until you unlock with a
passkey, every request that needs the vault fails with "vault locked", and
the gate process can check no passkey tap, so signing in and approving wait
for the unlock too. The gate process's pages say the vault is locked and lead to the
unlock on the vault page, which brings you back. The proxy process
restarts on:

- an upgrade;
- a seam secret rotation (see Operations);
- a new vault TLS certificate, when the proxy process terminates TLS; behind
  Caddy, a renewal restarts nothing;
- a host reboot;
- a crash, after which Docker's `unless-stopped` restart policy starts it
  again, locked.

Run upgrades, rotations, certificate changes and reboots at an hour when you
can tap. A crash still waits for your tap; the outside monitor tells you about
it.

### Asks still reach your phone

An agent nobody watches asks as any other agent does.

- The gate process notifies the approver device by Web Push, and by ntfy when
  `SCRO_GATE_NTFY_URL` is set, at most twice a minute per machine name. Anyone who knows an ntfy topic can read it and post to it, so an
  "all clear" there means nothing; `SCRO_GATE_NTFY_TOKEN` sends an access
  token with each post, for a server that lets only that token post.
- On GitHub the request holds 90 s, then fails with the approval id. The
  approval stays pending for 1 h. Once you approve it, one retry of
  the same request goes through within 15 min. On AWS the ask
  refusal comes at once, and a retry after the approval goes through.
- An ask you do not answer within the hour expires; the agent must ask again.
  An agent keeps at most 15 approvals pending.
- Web Push on a device ends 30 days after its last signed-in visit to the gate
  process's pages. Sign in there at least once a month, or set ntfy too.

### Let the agent wait out a lock

While the vault is locked, every request that needs the vault fails with a
`scro: vault locked` refusal (`503`, or a GraphQL error on `POST /graphql`) that says why it locked.
The gate is not called, so a retry opens no approval and sends no notification.
After a restart or a window end, the refusal tells the agent it can wait for the
unlock, and the agent skill (`gate/skills/scro/SKILL.md`, "Act on every proxy
message") tells it to notify you once, wait with `scro vault wait`, and resend
the same request once the vault unlocks; after a lock you triggered (`vault.lock` or `scro-proxy lock`),
the agent stops work through scro and tells you. Whether a job can wait
depends on its harness: give it a time limit that leaves room for your tap.

## Running the preset `aws`

A credential from the preset `aws` holds one IAM user's long-term access key
pair, and the proxy process signs each AWS request with it
(`docs/design/aws-proxy.md`). Give scro an IAM user of its own, never the root
user; the vault page and `credential.put` refuse a temporary `ASIA` key. The gate process runs the gate `aws`
(`gate/docs/design/aws-gate.md`). Behind a gate process that does not, every
request through such a credential gets `503`: that gate process's `no-gate`
deny is not an AWS deny shape.

### IAM policy backstop

AWS enforces the IAM policy on the stored key's user whatever the gate
decides, so the policy bounds a compromised gate: a minting call the gate
allows is still denied at AWS. The mint guard alone would withhold the answer
and leave the new credential in the account (`docs/design/aws-proxy.md` §8).
The policy holds only while the key cannot change it: allow the key no IAM
write on its own user, its groups or their policies, such as
`iam:PutUserPolicy`, `iam:DeleteUserPolicy` or `iam:DetachUserPolicy`.

Attach it as an inline policy of that user, from the console or a machine
with your own admin credentials, never through scro:

```sh
aws iam put-user-policy --user-name scro --policy-name scro-backstop \
  --policy-document file://scro-backstop.json
```

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AgentCalls",
      "Effect": "Allow",
      "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "iam:ListRoles"],
      "Resource": "*"
    },
    {
      "Sid": "AgentBucket",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject"],
      "Resource": "arn:aws:s3:::amzn-s3-demo-bucket/*"
    },
    {
      "Sid": "BucketOwnerCheck",
      "Effect": "Allow",
      "Action": "s3:GetBucketAcl",
      "Resource": "arn:aws:s3:::amzn-s3-demo-bucket"
    },
    {
      "Sid": "DenyMinting",
      "Effect": "Deny",
      "Action": [
        "iam:CreateAccessKey", "iam:UpdateAccessKey",
        "iam:*LoginProfile", "iam:ChangePassword",
        "iam:*ServiceSpecificCredential",
        "iam:UploadSSHPublicKey", "iam:UploadSigningCertificate",
        "iam:*MFADevice",
        "sts:AssumeRole*", "sts:AssumeRoot", "sts:Get*Token",
        "ssm:GetAccessToken", "ssm:CreateActivation"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyS3ReadsThroughBedrock",
      "Effect": "Deny",
      "Action": "s3:GetObject",
      "Resource": "*",
      "Condition": {"ForAnyValue:StringEquals": {"aws:CalledVia": ["bedrock.amazonaws.com"]}}
    },
    {
      "Sid": "DenyOffTheVM",
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "NotIpAddress": {"aws:SourceIp": ["203.0.113.7/32"]},
        "Bool": {"aws:ViaAWSService": "false"}
      }
    }
  ]
}
```

AWS pages below were read on 2026-11-01. Action names were checked against
the service reference in `gate/packages/core/vendor/aws/service-reference.json`
(v1.5).

- **`AgentCalls`, `AgentBucket`: what the agents may call.** The example
  allows the live smoke's calls (`docs/design/aws-proxy.md` §14 step 9),
  an S3 put and get among them: `Converse` and
  `ConverseStream` are authorized as `bedrock:InvokeModel` and
  `bedrock:InvokeModelWithResponseStream`, `list-roles` as `iam:ListRoles`.
  Replace the actions and the bucket with your agents' own; IAM denies
  everything no statement allows.
- **`DenyMinting`: no new credential.** It denies the actions of the locked
  rows `iam.credential_write`, `sts.credential_mint` and `ssm.credential_mint`
  (`gate/docs/design/aws-gate.md` §2), whatever another statement allows.
  The wildcards also deny `GetLoginProfile`, `DeleteLoginProfile`,
  `DeleteServiceSpecificCredential`, `GetMFADevice`, `DeactivateMFADevice`,
  `DeleteVirtualMFADevice` and the MFA device tag calls; do those in the
  console. `ssm:GetAccessToken` and `ssm:CreateActivation` go beyond the
  smoke's policy, for a key that is allowed SSM. An explicit deny overrides
  any allow
  ([policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)).
- **`DenyS3ReadsThroughBedrock`: no S3 read by Bedrock on the key's behalf**,
  so a Converse `s3Location` the gate missed reads nothing
  (`docs/design/aws-proxy.md` §6). The agent's own `GetObject` is not
  affected. `aws:CalledVia` lists the services that called with the
  principal's credentials through a forward access session, and is absent on
  a direct call and when the service uses a service role
  ([global condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html)).
  This statement blocks S3 reads when Bedrock uses a forward access session;
  if Bedrock uses a service role instead, the gate's `object.read` rule is the
  control.
- **`DenyOffTheVM`: the key works only from the VM.** Put the VM's public
  egress address in `aws:SourceIp`, and its IPv6 address too when it has one.
  The vault page shows them as Vault egress IPs when you add the key; on the VM,
  `curl https://checkip.amazonaws.com` prints the one it uses. A copy of the key used
  anywhere else is denied. `aws:ViaAWSService` `false` leaves out the calls
  AWS services make on the key's behalf, such as Bedrock's, and both conditions must
  hold. It does not bound a compromised gate, whose calls leave from the VM.
  `aws:SourceIp` is the requester's public address and is absent
  on a request through a VPC endpoint, where `aws:VpcSourceIp` serves
  instead; `aws:ViaAWSService` is always present, `true` for a forward access
  session and `false` for a direct call (global condition keys); a statement's
  condition operators combine with AND
  ([multiple context keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html)).

### Keep the VM's clock right

The proxy process signs each AWS request with its own clock, one reading per
request, and drops the client's `X-Amz-Date`, so only the VM's clock
counts. "In most cases, a request must reach AWS within five minutes of the
time stamp in the request. Otherwise, AWS denies the request"
([Signature Version 4](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html),
read 2026-11-01). AWS then answers `Signature expired: … is now earlier than
…` or `Signature not yet current: … is still later than …`
([troubleshooting](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-troubleshooting.html)).

- Run NTP on the host. The container reads the host's clock.
- `timedatectl` should show `System clock synchronized: yes` and
  `NTP service: active`.
- To compare with AWS: `date -u; curl -sI https://sts.amazonaws.com/ | grep -i '^date'`.

### S3 path style: `scro setup aws`

botocore addresses a bucket by its own host, such as
`{b}.s3.{r}.amazonaws.com`, and the allowlist has no wildcard hosts, so each
bucket would need its host on the credential. Path style sends every bucket
of a region to `s3.{r}.amazonaws.com`, which the preset puts on every
credential that includes S3 (`docs/design/aws-proxy.md` §6, §7). No environment variable sets it, so the
setup lines cannot.

On each machine, once an AWS credential is in the vault, run
`scro setup aws`. It writes

```ini
[default]
s3 =
    addressing_style = path
```

to `AWS_CONFIG_FILE` or `~/.aws/config`, in `[default]` and in the profile
`AWS_DEFAULT_PROFILE` or `AWS_PROFILE` names, since a profile does not read
`[default]`. It keeps every other line, leaves the config unchanged on a second
run, and refuses a symlink or a file botocore would read another way. It
also offers a managed `aws` shim (`--shim`/`--no-shim`/`--remove`; bare
noninteractive runs update only the AWS config, and `--remove` leaves it
untouched). Without `scro setup aws`, add the setting by hand, or name each
bucket under "Clients that address buckets by host" on the credential form. The
vault page's setup lines say so in a comment.

## Set up a recovery passkey

On a vault running a compatible Proxy and Gate, add a separate security key
as a passkey that unlocks. Verify that it can unlock and keep it away from
your daily devices. In **Passkeys**, choose **Set up recovery** beside that
key and sign to start the 24-hour wait. After the displayed time, unlock the
vault and choose **Finish** using the same passkey that started the change.
Enrolled passkeys currently use ordinary passkey authority. To end enrollment,
choose **Turn off recovery**, wait 24 hours and finish with the same signing
passkey.

## Lost passkeys

Only the passkeys can open the vault key: there is no recovery code, and
nothing on disk opens the vault. Register a second passkey, on another
device or a security key, once the first approval worked; the vault page asks
for it then, and its Passkeys tab warns while only one unlocks. Removing
another passkey that unlocks waits 24 h. Any passkey
may cancel it, even while the vault is locked, and the signer finishes it.
Lose every passkey and the stored credentials cannot be read again; start over:

1. At each provider, revoke the credentials the vault held and issue
   replacements. Do this first if a device was stolen.
2. Stop the proxy process and move the vault aside. Keep `ca.key` and `ca.pem`, so
   machines keep trusting the proxy CA. The image has no shell, so use
   another one:

   ```sh
   docker stop scro-proxy
   docker run --rm -v proxy-data:/data busybox:1.36 \
     sh -c 'd=/data/lost-$(date +%Y%m%d%H%M); mkdir "$d" && mv /data/state.json /data/audit.jsonl "$d"/'
   docker start scro-proxy
   docker logs scro-proxy 2>&1 | grep setup_code
   ```

   Keep that log line secret until setup finishes — it is single-use,
   and whoever reads it first in its validity window can claim the vault
   ([how-it-works](how-it-works.md)); paste no raw `docker logs` output
   anywhere before then.

   The commands above name the container of "Example: one VM with Caddy".
   With the host kit (`gate/docs/deploy/vm.md`), the proxy process is the
   compose service `proxy` and its volume `scro_proxy-data`:

   ```sh
   sudo scro-host compose stop proxy
   sudo docker run --rm -v scro_proxy-data:/data busybox:1.36 \
     sh -c 'd=/data/lost-$(date +%Y%m%d%H%M); mkdir "$d" && mv /data/state.json /data/audit.jsonl "$d"/'
   sudo scro-host compose start proxy
   sudo scro-host setup-code --qr
   ```
3. Set up again on the vault page with the new setup code, and add a second
   passkey. A device that knew the old vault warns "State rolled back?" once;
   confirm with "I restored it on purpose". Every device also gets one lock
   alert, "The vault's files went back": that is this start-over.
4. Store the replacement credentials and add each machine again. The old
   machine tokens went with `state.json`. Give each machine its new
   `HTTPS_PROXY` line and keep its CA files.
5. Keep the gate process's database. It names the old vault only by ids, and
   what it holds still counts:
   - **Policy versions.** The policy in force still maps each owner to its
     old credential id. Until a version maps the new ids, a request whose
     rule needs a GitHub lookup is denied, such as a push, which reads the
     repo's default branch: "scro could not look it up: proxy process
     answered 403". With several GitHub tokens, every request of a mapped
     owner is denied. On the gate app's Policy view, Owners, "GitHub tokens",
     remove each old id, map each owner to its new one, set **Read
     credential**, and sign. The vault page says the version in force does
     not verify, since its passkey is gone, and shows the whole policy in
     place of the edits. Map each AWS credential to its account again too.
     If `SCRO_GATE_PROXY_CREDENTIAL_ID` is set, give it the new id.
   - **Grants and approvals.** A start-over ends every grant, every pending
     approval and every unused approved approval from the old vault
     automatically. History lists them as ended
     when the vault started over, and each agent's next try asks again.
   - **Push devices.** Sessions of the old passkeys end at the new vault's
     first unlock. Their devices get lock alerts for a day; one that signs in
     with a new passkey within that day keeps its notifications. After it,
     turn them on again with the bell.
   - The rollback witness sends step 3's alert once, then keeps the
     new vault's counts.

   Wipe the database only to start the gate process from nothing: no policy
   version, so the sign-in leads to "Set up the policy"; no frozen branches,
   approvals, grants or audit log; new Web Push keys, so every device turns
   notifications on again. With the host kit, move the database aside:

   ```sh
   sudo scro-host compose stop gate
   sudo docker run --rm -v scro_gate-data:/data busybox:1.36 \
     sh -c 'd=/data/old-$(date +%Y%m%d%H%M); mkdir "$d" && mv /data/scro.db* "$d"/'
   sudo scro-host compose start gate
   ```

### Phone theft

A thief who knows the phone's passcode can tap the passkeys on it. The
proxy process cannot tell: user verification may be "a touch plus pin code,
password entry, or biometric recognition", and WebAuthn reports it as one
flag. It cannot check any of these either, so the person sets them up:

- On an iPhone, Stolen Device Protection, set to Always. On Android,
  Identity Check. Both make the phone's passkeys need biometrics.
- An alphanumeric passcode.
- A second passkey that unlocks, on a security key kept off the phone.
- Notifications on a device other than the phone, so lock alerts reach
  one the thief does not hold.

After a theft:

1. Revoke every credential the vault holds at its provider, and create new
   ones. This works whatever the thief does with the vault.
2. Lock the vault: `docker exec scro-proxy /scro-proxy lock`, or with the
   host kit `sudo scro-host compose exec proxy /scro-proxy lock`.
3. Unlock with another passkey that unlocks and remove the phone's passkey
   on the Passkeys tab. The removal waits 24 h; then finish it with the same
   passkey. Cancel each passkey change the thief starts meanwhile: it waits
   24 h too, and every device and the ntfy topic are told. If your last other
   passkey is gone, start over as above.
