# What is not supported

`README.md` picks a supported setup. These do not work, or work against what
scro protects.

## Cloudflare Workers

- **The proxy process.** A Worker cannot accept a `CONNECT` or a raw TCP
  connection, and cannot mint a certificate for an upstream host
  (`proxy/PRODUCT.md`, Proxy). An agent's connection to the proxy is exactly that.
- **The gate process.** It runs on Node 24 with SQLite in a file (D9, D66),
  holds the proxy process's authorize call for up to 90 seconds and wakes it in
  the same process when you approve (D105). It also reads GitHub through the
  proxy process's fetch listener, which answers only loopback and private addresses
  (proxy D99). A Worker has no file system, no single long-lived
  process and no private network with the proxy process.

## Cloudflare Containers

Inbound TCP reaches a container only through a Spectrum app whose origin is
a Worker, which hands the connection to a Durable Object and on to the
container (public beta since 2026-11-19,
[changelog](https://developers.cloudflare.com/changelog/post/2026-11-19-inbound-tcp/);
`proxy/PRODUCT.md`, Proxy). It still does not fit the proxy process:

- **One port per zone.** Without Spectrum Enterprise, a zone gets one
  Worker-origin app on one port, on Pro or Business only
  ([plans](https://developers.cloudflare.com/spectrum/protocols-per-plan/)),
  so each install needs its own zone.
- **TLS ends in the container.** A Worker cannot end TLS on an inbound
  socket
  ([`connect` handler](https://developers.cloudflare.com/workers/runtime-apis/handlers/connect/)).
- **Each restart locks the vault.** A container's disk is ephemeral by
  default, and its host restarts on an irregular cadence
  ([architecture](https://developers.cloudflare.com/containers/platform-details/architecture/)).
  Every restart locks the vault, and loses the SQLite files and the CA key
  unless they move to Durable Object storage or R2.

The gate process alone in a container would still sit outside the proxy
process's private network, so the fetch listener would refuse it.

## Cloudflare's proxy or a tunnel in front

- **The name agents use for the proxy.** Cloudflare's proxy carries HTTP, not a
  TLS `CONNECT` to a proxy that presents its own CA. Keep that DNS record
  unproxied ("DNS only").
- **The vault host.** The edge would terminate TLS and read the unlock
  request, which carries the vault key. `proxy/docs/deploy.md` lists a
  third-party TLS terminator under "Avoid".
- **The gate host.** Untested. The edge would see every session cookie and
  approval page. Caddy on the VM already gives it TLS.

## Cloudflare One private networks

The approver device and the machines run the Cloudflare One Client
(WARP) and reach the VM through a Cloudflare Tunnel's private network route,
a CIDR route or a private hostname route. Cloudflare's docs, read 2026-11-25,
rule it out twice:

- **The VM loses every client's address.** Gateway's proxy "will accept the
  connection and establish a new, separate connection to the origin server"
  ([proxy](https://developers.cloudflare.com/cloudflare-one/traffic-policies/proxy/)),
  and the VM sees "the local source IP address of the host machine running
  the `cloudflared` daemon"
  ([private networks](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/private-net/cloudflared/)).
  A machine token's source CIDRs then match every machine at once,
  and the vault page's same-address warning compares two copies of
  cloudflared's address.
- **One setting turns the tunnel into a TLS terminator.** With TLS decryption
  off, "the full URL, headers, and request body, will not be visible to
  Gateway"
  ([TLS decryption](https://developers.cloudflare.com/cloudflare-one/traffic-policies/http-policies/tls-decryption/)).
  Any admin with the Gateway role can turn it on for the whole organization,
  private hostname routes included
  ([hostname routes](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/private-net/cloudflared/connect-private-hostname/)),
  and on every port
  ([protocol detection](https://developers.cloudflare.com/cloudflare-one/traffic-policies/network-policies/protocol-detection/)).
  An admin can also have the client install Cloudflare's root certificate
  on "Windows, macOS, and Debian/Ubuntu Linux devices"
  ([certificate deployment](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/user-side-certificates/automated-deployment/)).
  There the vault page's unlock request, which carries the vault key, and
  each machine's token would be read without a warning. Nothing on
  the VM can tell.

`proxy/docs/deploy.md` lists a third-party TLS terminator under "Avoid". Use
the tailnet model (`tailnet.md`) for a VM with no open port.

## Platforms that take only HTTP

These accept only HTTP from the internet, and their edge terminates TLS. The
proxy listener needs raw TCP, and the vault host needs TLS that ends on the
scro VM ("Cloudflare's proxy or a tunnel in front"). Read 2026-11-27:

- **Render:** "Render forwards inbound traffic to only one HTTP port per web
  service", and "Render's load balancer terminates SSL"
  ([web services](https://render.com/docs/web-services)).
- **DigitalOcean App Platform:** a service's protocol is `HTTP` or `HTTP2`
  ([app spec](https://docs.digitalocean.com/products/app-platform/reference/app-spec/)),
  and "App Platform does not support volumes"
  ([limits](https://docs.digitalocean.com/products/app-platform/details/limits/)).
  A Droplet is a VM: `vm.md`.
- **Heroku:** no TCP routing, and the router terminates SSL
  ([HTTP routing](https://devcenter.heroku.com/articles/http-routing)); the
  filesystem is ephemeral ([dynos](https://devcenter.heroku.com/articles/dynos)).
- **Google Cloud Run:** it terminates TLS, and the filesystem is in memory
  ([container contract](https://docs.cloud.google.com/run/docs/container-contract)).
  A Compute Engine VM is a VM: `gcp.md`.
- **AWS App Runner:** HTTP only, and stateless
  ([develop](https://docs.aws.amazon.com/apprunner/latest/dg/develop.html)).
  It takes no new customers
  ([availability](https://docs.aws.amazon.com/apprunner/latest/dg/apprunner-availability-change.html)).
- **AWS Lightsail container services:** the public endpoint "supports HTTPS
  only, and it does not support TCP or UDP"
  ([container services](https://docs.aws.amazon.com/lightsail/latest/userguide/amazon-lightsail-container-services.html)).
- **Upsun:** "Non-default ports (other than 80 and 443) aren't supported"
  ([routes](https://developer.upsun.com/docs/routes)).
- **Porter:** web services take HTTP
  ([web service](https://docs.porter.run/applications/configuration-as-code/services/web-service)).
- **Back4App Containers:** web apps only, with certificates Back4App issues
  ([custom domain](https://www.back4app.com/docs-containers/custom-domain)).
- **Vercel** (read 2026-12-22):
  - **Functions, Fluid Compute, Services, and Container Runtime:** HTTP and
    WebSocket (`Upgrade`) only, with Vercel-managed TLS at the edge
    ([encryption](https://vercel.com/docs/cdn-security/encryption),
    [WebSockets](https://vercel.com/docs/functions/websockets),
    [Container Runtime](https://vercel.com/docs/functions/runtimes/container),
    [Services](https://vercel.com/docs/services)). The root filesystem is
    read-only with ephemeral `/tmp` scratch space (up to 500 MB), so SQLite
    cannot persist ([runtimes](https://vercel.com/docs/functions/runtimes)).
  - **Daemons:** always-on containers that accept no "Inbound HTTP or TCP
    traffic" and have no "Persistent local storage"
    ([limits](https://vercel.com/docs/daemons/limits)).
  - **Sandbox:** microVM sessions cap at 45 minutes (Hobby) or 24 hours (Pro
    and Enterprise) per session
    ([pricing](https://vercel.com/docs/sandbox/pricing)); exposed ports publish
    HTTPS web URLs under `*.vercel.run`
    ([expose a port](https://vercel.com/docs/sandbox/examples/expose-a-port),
    [example](https://vercel.com/kb/guide/running-openclaw-in-vercel-sandbox)).

## Platforms without a disk for SQLite

The gate process keeps SQLite in WAL mode, and the proxy process keeps
`state.json` and the proxy CA's key, on a disk that outlives a restart. "WAL
does not work over a network filesystem" ([SQLite](https://sqlite.org/wal.html)).
Read 2026-11-27:

- **Clever Cloud:** a Docker app cannot mount an FS Bucket
  ([storage](https://www.clever.cloud/developers/doc/deploy/storage/)).
- **Scalingo:** "The file system … is temporary"
  ([filesystem](https://doc.scalingo.com/platform/app/filesystem)).
- **Koyeb:** volumes "are in public preview and are currently only suitable
  for testing" ([volumes](https://www.koyeb.com/docs/reference/volumes)).
- **AWS ECS on Fargate:** a service task's EBS volume is deleted when the
  task ends
  ([EBS volumes](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ebs-volumes.html)),
  and EFS is a network filesystem.
- **Azure Container Apps and Container Instances:** the persistent storage is
  Azure Files over SMB or NFS
  ([Container Apps](https://learn.microsoft.com/en-us/azure/container-apps/storage-mounts),
  [Container Instances](https://learn.microsoft.com/en-us/azure/container-instances/container-instances-volume-azure-files)).
  Container Apps also runs extra replicas during maintenance
  ([scaling](https://learn.microsoft.com/en-us/azure/container-apps/scale-app)),
  a second gate process ("More than one gate process instance").

## A TCP port that changes

Zeabur assigns a TCP port that "may change"
([public networking](https://zeabur.com/docs/en-US/deploy/networking/public-networking),
read 2026-11-27). Every machine's proxy URL and both origins carry the
port, so a change breaks them all.

## Not covered

These might run scro. No guide covers them, and nobody has tried. Read
2026-11-27:

- **Qovery:** TCP through a dedicated load balancer and block volumes, on a
  Kubernetes cluster of your own or a managed one
  ([application](https://www.qovery.com/docs/configuration/application),
  [pricing](https://www.qovery.com/pricing)). scro ships no Kubernetes
  manifests.
- **Sevalla:** a TCP proxy on a port it assigns
  ([networking](https://docs.sevalla.com/applications/networking)), as on
  Railway (`railway.md`). Unverified: that the port stays, and that the proxy
  passes TLS through.

## Platforms that stop idle instances

Scale-to-zero (Fly `auto_stop_machines`, Cloud Run and similar) stops the
proxy process, which forgets the vault key and locks, and stops the gate
process, which drops every held call. Both must run continuously.

## More than one gate process instance

The hold wakes held calls in one process (D105), and the policy, approvals and
grants live in one SQLite file. Run exactly one gate process instance next to one
proxy process.

## Either process on an unconfined agent machine or agent factory

The agent must not reach the proxy process's data, its vault listener, or the
gate process's database (`docs/ARCHITECTURE.md`, Tamper resistance). Run both
on a host the agent cannot log into.

Two exceptions are defined:

- **An agent user on the scro VM** (C127): without sudo or Docker, set up by
  `scro-host install --agent-user`. `README.md`, "An agent user on the scro
  VM", says what it costs and what the kit does for it.
- **A verified laptop deployment** (`laptop.md`, C-laptop-deployment): on your
  own machine under a dedicated OS user (`scro` on Linux, `_scro` on macOS)
  with private `0600` Unix-socket seams, `0700` data directories, and
  whole-agent confinement (`bwrap --unshare-net` on Linux, deny-default
  `system.sb` Seatbelt on macOS). An unconfined machine or an agent factory is
  never supported.
