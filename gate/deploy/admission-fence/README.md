# Host-owned R21 pre-traffic admission fence (`scro-ingress-fence`)

`scro-ingress-fence` runs on the host outside Docker Compose volumes and app config backups,
paired with host-owned `:80`/`:443` TLS termination (`Caddyfile.host`).

## Host listeners and the Compose bridge

`scro-host install` provisions the host services and the Fence. For the first
upgrade to R21, stage with the installed kit, then run
`sudo /opt/scro.new/gate/deploy/host/scro-host upgrade --apply`. The staged kit
checks for `/usr/sbin/nft` and installs `nftables` if needed before promoting
images or swapping trees. The kit stops Compose Caddy and installs
`Caddyfile.host` at `/etc/caddy/Caddyfile`. The dedicated `caddy` user forwards to
`/run/scro-ingress-fence/{vault,gate}.sock`, leaving `trusted_proxies` unset so
Caddy's default `X-Forwarded-For` handling replaces any client-supplied value
with the peer address from its own connection (without overriding it via
`header_up X-Forwarded-For {http.request.remote.host}`, which expands to empty
during HTTP/3 0-RTT early data). `scro-host` disables QUIC 0-RTT (`0rtt off`),
and `Caddyfile.host` answers early-data requests with `425 Too Early` if a
custom global block leaves 0-RTT enabled. Ingress validates that address
before forwarding it to Vault or Gate. The directory is `0750` and the
sockets are `0660`, all owned by `root:caddy`. In the tailnet model Caddy binds
the tailnet IPv4 and gets certificates by DNS-01.

The root ingress reaches unpublished Vault and Gate backends on the default
Compose bridge. The host-wide `inet scro_r21_ingress` table permits host UID 0
to reach TCP 8081 and 3000 on Docker bridges and drops other local traffic to
those destinations. Docker and ingress require the policy loader at boot.
Proxy reaches Gate privately at `http://gate:3000`. Agents use the published
listener at TCP 8080. `scro-host status` and `scro-host check` verify the
running boundary. The kit copies `scro-ingress-fence` out of the release's proxy
image. From a source tree it builds the binary on the VM. Without the kit,
create a container of the proxy image with `docker create` and copy
`/scro-ingress-fence` out of it with `docker cp`.

Layer `compose.yml`, then `compose.build.yml` when building from a source tree,
then `tailnet.yml` for tailnet, then `admission-fence/compose.r21.yml`, then
any `compose.local.yml`. For manual
Compose operations, provision and verify the host services, keys and nftables
policy before bringing up the overlay. Render the complete model with
`docker compose config` and leave the `legacy-caddy` profile disabled.
The base file runs unfenced. The overlay supplies the Fence and each
admission-key path. For custom paths, edit the overlay's paths and bind
mounts together. Setting the fields in `deploy/.env` does not wire the
base file to those paths.

The overlay sets Vault's trusted peer to the bridge gateway (`172.30.0.1`).
For a custom subnet, set `SCRO_R21_VAULT_TRUSTED_PROXY` to that gateway and
choose distinct in-subnet `SCRO_R21_PROXY_IPV4` and `SCRO_R21_GATE_IPV4`
addresses. The kit writes the ingress destinations from the effective render.
Keep `SCRO_PROXY_VAULT_TRUSTED_PROXY` in `deploy/.env` for the predecessor
Compose Caddy and Vault trust setting.

## Per-role `0600` admission key ownership

`scro-ingress-fence`, `scro-proxy`, and Gate's `health.ts` each refuse any admission key file
that is not a regular file with mode `0600` (zero group or world bits). Because `proxy` runs
as `65532:65532` (`gcr.io/distroless/static-debian13:nonroot`) and `gate` runs as `1000:1000`
(the gate image's user), provision three identical `0600` copies of the 32-byte key on the
host outside Docker volumes:

- `/etc/scro-fence/admission.key` — mode `0600`, owner `0:0` (read-only by host `scro-ingress-fence`)
- `/etc/scro-fence/proxy/admission.key` — mode `0600`, owner `65532:65532` inside `0700` `65532:65532` `/etc/scro-fence/proxy` (mounted `:ro` into `proxy` at `/etc/scro-fence/admission.key`)
- `/etc/scro-fence/gate/admission.key` — mode `0600`, owner `1000:1000` inside `0700` `1000:1000` `/etc/scro-fence/gate` (mounted `:ro` into `gate` at `/etc/scro-fence/admission.key`)

`/var/lib/scro-fence` is owned `65532:65532` (`0700`) so `proxy` can atomically CAS `fence.json`
(`0600`) while `scro-ingress-fence.service` mounts `/var/lib/scro-fence` and `/etc/scro-fence`
via `ReadOnlyPaths=`.

## Per-request attested connection forwarding

`scro-ingress-fence` mounts the external witness Fence read-only (`/var/lib/scro-fence/fence.json`)
and holds the host-only 32-byte `admission.key` (`/etc/scro-fence/admission.key`, mode `0600`).
For every incoming request, it dials one upstream connection, synchronously probes `/v1/health`
or `/api/health` over that connection with a fresh `X-Scro-Admission-Nonce`, verifies
`r21_device_auth_v1`, `boot_id`, `X-Scro-Admission-Ack`, `vault_id`, mode, generation, and
witness hash, re-checks transition closure, and forwards the request over that exact same
attested connection (refusing any second dial if the upstream closes or is replaced).

Each vault mutation changes the witness hash, so the fence allows for a change in progress. It
still forwards only on an exact match:

- When the Vault names another witness than the `fence.json` just read, the fence reads the file
  again, and probes the Vault again if the file moved past that witness, up to 4 probes in all.
  A mismatch with an unchanged `fence.json` is refused at once.
- In staged mode, Gate learns a new witness on its next 5 s poll. A Vault `GET` or `HEAD` that needs
  Gate waits for it up to 8 s, at most 64 requests at a time, and repeats both probes every
  250 ms. Meanwhile the routes that need no Gate, such as locking the vault, stay open. Other
  writes, and every request to the Gate origin, get `503 fence_admission_blocked`.

## Refusals

- `503 fence_admission_blocked`: no change was stored. A read, a challenge request or a relay
  `begin` may have reached the upstream before its connection closed. Each is safe to repeat.
- `503 vault_not_set_up`: the vault has no passkey yet.
- `502 fence_upstream_closed`: the connection closed after the fence sent any other request. The change may be stored: check before you send it again.

The fence logs each of these refusals as `request refused` with its `reason` and `route`. The route is the
path with every segment that is not a lower-case word replaced by `:id`. The log never holds the query,
a header or the body. Each reason logs at most 5 lines in 10 s; `suppressed` counts the lines left
out before this one. Read them with `sudo journalctl -u scro-ingress-fence`.

## Planned host transitions

Before restarting, upgrading, or rolling back either upstream:
1. Send `SIGUSR2` (`systemctl reload scro-ingress-fence`) to immediately fail new requests
   with `503 fence_admission_blocked`, fence held probes before forwarding, and disable client
   keep-alives on both admission listeners.
2. Drain/stop active connections (`SIGTERM`) before replacing the upstream containers.
3. Start a fresh ingress process after both backends are ready. The old process
   remains closed after `SIGUSR2`.

Use `sudo scro-host compose exec -T proxy /scro-proxy check-fence` to compare the
external Fence with the Vault projections.

`upgrade --rollback` refuses across Gate migration `0042` and Proxy state
version `5`. For an authorized restore to a pre-R21 release, stop R21 ingress,
host Caddy and both backends first:

```sh
sudo systemctl disable --now caddy scro-ingress-fence && sudo scro-host compose stop proxy gate
```

From the installed R21 tree, run `sudo scro-host cold-restore-cleanup` before
restoring either cold snapshot.
The command prints a root-owned receipt path. Proceed only after a successful
cleanup. It removes the verified R21 nftables policy, its loader and Docker
dependency, and the managed Caddy allowances while UFW stays active. Restore
both predecessor stores and keep the predecessor's original trusted peer
and Compose Caddy address.
