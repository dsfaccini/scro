# A ghcr.io preset

**Status: earlier proposal.** The accepted [container registry design](design/container-registries.md)
sets the rollout for ghcr.io (C-staged-registry-credentials). Implementation
is pending. Stage 1 reports saved logins in `scro doctor`. When ghcr.io is
enabled in Stage 2, the proxy process will exchange the classic token for a
registry bearer, keep it on the proxy, and apply policy to each manifest
publication and delete.

This document retains the research and options for backlog item 3
(C131). Paths are repo-relative. "Observed" marks what anonymous requests
for a public image returned on 2026-11-25. "Unverified" marks a claim that
was not checked (§7). Sizes are estimates.

## 1. The problem

Agents pull container images from ghcr.io, and may push them. GitHub Packages
take only a classic personal access token, and scro holds no credential for
ghcr.io. So the person keeps a classic token outside scro, on the
machine, for `docker login` (`gate/docs/getting-started.md`, "When you need a
classic token"). That token works from anywhere, with no window, and reaches
every package its scopes allow, in every owner.

Two things make this more than a header injection:

- **The derived credential.** In the documented flow the token never goes on
  a registry request. It goes as basic auth to ghcr.io's token endpoint, which
  answers a registry bearer token (section 3.1). If that bearer reaches the
  machine, it works outside scro for its lifetime. It is the question
  the mint guard answers for AWS (`proxy/docs/design/aws-proxy.md` §8), and
  `proxy/PRODUCT.md`, "Allowlist", answers it for every service: "The allowlist
  denies any route whose response contains a new credential."
- **The daemon.** `docker pull` and `docker build` reach the registry from
  dockerd, not from the agent's shell. dockerd reads neither the env file nor
  the shell's `HTTPS_PROXY`.

## 2. What exists today

- **The GitHub preset** (`proxy/internal/presets/presets.go`, `GitHub`) names
  `api.github.com`, `uploads.github.com` and `github.com`, not ghcr.io. Its
  deny rules cover every GitHub route whose answer carries a new credential,
  short-lived ones included: Git LFS batch answers "carry short-lived transfer
  tokens" and are denied (`githubDeny`). Its credentials carry the GitHub gate
  (C4).
- **The Hugging Face preset** is the closest precedent (proxy D137, D157): read
  only, no gate, its registry token and Xet token routes denied, and a
  download's `302` to a URL signed for one file followed by the client through
  a blind tunnel, "the bytes the allowed download returns anyway".
- **The mint guard** exists because one AWS route, `POST /`, serves many
  operations, so no path rule can deny the minting ones
  (`proxy/docs/ARCHITECTURE.md`, "Allowlist"). Where a path names the minting
  route, a deny rule is the control.
- **Locking** (`gate/AGENTS.md`, "Locking an action"): lock only an action whose
  purpose is to hand out access that works without the proxy, or one that
  irreversibly destroys a whole store. A delete of one item asks.
- **The proxy process on a credentialed host** (`proxy/docs/ARCHITECTURE.md`,
  "Request path"):
  - drops every client `Authorization` header and attaches the injection
    (step 7), except on a host no credential with a gate or ask rules
    names, where a request with an own login goes upstream with its own
    headers (step 4, C557);
  - buffers each request body, at most 64 MiB, else `413` (step 3;
    a stream route streams it instead, C433;
    `DefaultMaxBodyBytes` in `proxy/internal/proxy/proxy.go`);
  - answers `400` to a forwarded header sent twice; only `User-Agent` lines are
    joined (C89);
  - never follows a redirect; the client follows it, and a host no credential
    names gets a blind tunnel.
- **A host is terminated for every machine token only where a gate or
  ask rules cover it.** A host that a credential with a gate or ask rules
  names is terminated for every token, Google's hosts aside (C332)
  (`hostGatesRequests` in `proxy/internal/proxy/proxy.go`), and a token
  without a matching credential gets `403` there. A host that only credentials without
  a gate or ask rules name is terminated only for a token that may use one of
  them (`tokenReaches`); any other token keeps its blind tunnel (C556).
- **Injection schemes** are `bearer`, `token`, `basic`, `header` and `sigv4`
  (`proxy/docs/ARCHITECTURE.md`, "Injection"). None trades the secret for
  another credential before it attaches one.
- **A credential keeps the gate it was stored with**, under its record MAC
  (C4). The host-to-gate rule is checked when a credential is stored
  (`gateRules` in `proxy/internal/admin/actions.go`).
- **Setup lines** put `HTTPS_PROXY` with the machine token, and
  `SSL_CERT_FILE` as the system roots plus the proxy CA, in the env file
  (`setupLines` in `proxy/internal/admin/assets/app.js`). Only a shell that
  loads the env file uses them.
- **The GitHub gate** routes by owner: its credential map gives each credential
  the one owner its fine-grained token covers
  (`gate/packages/core/src/github/credentials.ts`). It holds an ask 90 s
  (GLOSSARY "hold"), and `holdMillis` is one number per gate module
  (`gate/packages/core/src/gate-module.ts`). Its classifier serves only the
  three GitHub hosts (`githubHosts` in
  `gate/packages/core/src/github/classify/canonical.ts`). The REST package
  routes on `api.github.com`, deletes included, classify as `read` or
  `write.other:{operationId}` (`classify/rest-routes.gen.ts`,
  `classify/rest-actions.ts`).
- **The advice today:** a separate classic token with only `read:packages`,
  outside scro, for `docker login`; the vaulted GitHub token stays fine-grained
  (`gate/docs/getting-started.md`; the onboarding hint, C136).

## 3. Facts

### 3.1 ghcr.io's token flow

- **The protocol.** A registry answers an unauthenticated request with `401`
  and `WWW-Authenticate: Bearer realm=…,service=…,scope=…`. The client sends
  `GET {realm}?service=…&scope=…` with basic auth, and retries with the
  answer's token as `Authorization: Bearer`. `expires_in` is optional; "When
  omitted, this defaults to 60 seconds." With `offline_token=true` the endpoint
  may also answer a `refresh_token`, which gets more tokens later
  ([token authentication spec](https://distribution.github.io/distribution/spec/auth/token/),
  `docs/content/spec/auth/token.md` in distribution/distribution).
- **Observed on ghcr.io:**
  - `GET https://ghcr.io/v2/` answers `401` with
    `www-authenticate: Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:user/image:pull"`.
    The token endpoint is on ghcr.io itself.
  - `GET https://ghcr.io/token?scope=repository:home-assistant/home-assistant:pull&service=ghcr.io`
    without auth answers `200 {"token":"…"}`, with no `expires_in` and no
    `issued_at`. The anonymous token is base64 of
    `v1:<repository>:<issue time in ns>`.
  - That token still worked 690 s after issue, on `/v2/` and on another
    public repository. This says nothing about the lifetime or scope check of
    a token issued for a classic token (section 7).
  - A push scope, or no scope, without auth: `403`
    `{"errors":[{"code":"DENIED",…}]}`. A wrong password on the token
    endpoint: `403 DENIED`.
  - `GET /v2/<name>/blobs/<digest>` answers `307` to
    `https://pkg-containers.githubusercontent.com/ghcrblobs02/blobs/sha256:…?…&sig=…`:
    a signed URL with `sp=r` (read), `sr=b` (one blob) and an expiry, `se`,
    about 7 minutes after the redirect. One observation; the host may vary.
- **The routes.** The OCI distribution spec's endpoint table
  ([spec.md](https://github.com/opencontainers/distribution-spec/blob/main/spec.md),
  "Endpoints"):
  - pull: `GET`/`HEAD` on `/v2/`, `/v2/<name>/blobs/<digest>`,
    `/v2/<name>/manifests/<tag-or-digest>`, `/v2/<name>/tags/list` and
    `/v2/<name>/referrers/<digest>`;
  - push: `POST /v2/<name>/blobs/uploads/`, `PATCH` and `PUT` on the upload
    location, `PUT /v2/<name>/manifests/<tag-or-digest>`, and cross-repository
    mount as `POST /v2/<name>/blobs/uploads/?mount=<digest>&from=<other_name>`;
  - delete: `DELETE` on a manifest or a blob.
  - `<name>` is one or more lowercase path components. A blob `PUT`'s
    `<digest>` "MUST match the blob's digest".

### 3.2 Which tokens GitHub Packages take

- "GitHub Packages only supports authentication using a personal access token
  (classic)"
  ([About permissions for GitHub Packages](https://docs.github.com/en/packages/learn-github-packages/about-permissions-for-github-packages),
  reusable `packages-classic-pat-only`). Fine-grained tokens still list "access
  Packages" among their gaps
  ([Managing your personal access tokens](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens),
  "Fine-grained personal access tokens limitations"). Both read in github/docs
  at `73e24e6`, 2026-11-25. In Actions, `GITHUB_TOKEN` works as well.
- An org owner can stop classic tokens from reaching the org; such a request
  fails with `403` (same page, "Creating a personal access token (classic)").
  An org with SAML SSO needs the token authorized for it
  ([Working with the Container registry](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)).
- GitHub's classic token page takes scopes from the URL:
  `https://github.com/settings/tokens/new?scopes=write:packages` (same page).
  The same form with `read:packages` and a `description` is inference.

### 3.3 What the scopes reach

- `read:packages` downloads and installs, given the account's read permission;
  `write:packages` uploads and publishes, given write; `delete:packages`
  deletes, given admin (About permissions, table). Ticking `write:packages` in
  the UI also ticks `repo`, unless the URL above is used (Working with the
  Container registry).
- A classic token "can access every repository that you can access" (Managing
  your personal access tokens). Its package scopes likewise reach every package
  the account may read or write, in every owner and every GitHub Packages
  registry, not only ghcr.io. A container package has its own access roles, or
  inherits a linked repository's
  ([visibility and access permissions](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)).
  Public container packages need no token.
- No classic scope narrows to an owner or a package. The only narrowing is the
  account: a separate GitHub account granted read on just the packages agents
  need. Its seat cost and terms were not researched.
- **A push can run code with secrets.** The `registry_package` event runs a
  workflow when a package version is `published` or `updated`
  ([Events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#registry_package)).
  Anything that deploys a tag also runs the pushed image.
- Deletes go through the UI or the REST API on `api.github.com`. A deleted
  package or version can be restored within 30 days
  ([Deleting and restoring a package](https://docs.github.com/en/packages/learn-github-packages/deleting-and-restoring-a-package)).

### 3.4 How clients reach the proxy and trust the proxy CA

The five clients are Go programs. Two Go facts carry most of this section:

- Go verifies an `https://` proxy with the same TLS config as the target:
  `dialConn` calls `addTLS` on the proxy's address with a clone of the
  transport's `TLSClientConfig` (`tlsConfigForDial` in
  [net/http/transport.go](https://github.com/golang/go/blob/master/src/net/http/transport.go)).
  So a per-registry CA also has to verify the proxy listener's certificate.
- On Linux, `SSL_CERT_FILE` replaces the system roots file
  (`SystemCertPool` in
  [crypto/x509/cert_pool.go](https://github.com/golang/go/blob/master/src/crypto/x509/cert_pool.go)).
  The env file's `SSL_CERT_FILE` holds the system roots plus the proxy CA, so
  a Go client that reads it trusts the proxy listener, the proxy's leaf for
  ghcr.io and the real certificate behind a blind tunnel.

**dockerd**

- **Proxy.** From `daemon.json` `"proxies"`, which wins, or from `HTTPS_PROXY`
  and `NO_PROXY` in its start-up environment, set by a systemd drop-in; a
  restart applies it. Rootless: `~/.config/systemd/user/docker.service.d/` and
  `systemctl --user`
  ([Daemon proxy configuration](https://docs.docker.com/engine/daemon/proxy/)).
  Never the user's shell.
- **Where the machine token sits.** A systemd `Environment=` is "exposed to
  unprivileged clients via D-Bus IPC" and "not suitable for passing secrets"
  ([systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html),
  `Environment=`); Docker's own example uses it. `docker info` masks a proxy
  URL's user and password (`MaskCredentials` in
  [daemon/config/config.go](https://github.com/moby/moby/blob/master/daemon/config/config.go),
  called from `daemon/info.go`).
- **Which code pulls.** The containerd image store is the default on fresh
  installs of Docker Engine 29.0 and later
  ([containerd image store](https://docs.docker.com/engine/storage/containerd/)).
  There dockerd builds its registry hosts with containerd's `ConfigureHosts`
  over `/etc/docker/certs.d` (`configureRegistryHosts` in
  [daemon/hosts.go](https://github.com/moby/moby/blob/master/daemon/hosts.go)).
  Its transport takes the proxy from the environment and waits at most 30 s
  for response headers (`DefaultHTTPTransport` in
  [core/remotes/docker/registry.go](https://github.com/containerd/containerd/blob/main/core/remotes/docker/registry.go)).
- **`/etc/docker/certs.d/ghcr.io/`.** Its `*.crt` files are added to the
  system roots for that host only (rootless: `~/.config/docker/certs.d`)
  ([Verify repository client with certificates](https://docs.docker.com/engine/security/certificates/);
  `updateTLSConfigFromHost` in
  [core/remotes/docker/config/hosts.go](https://github.com/containerd/containerd/blob/main/core/remotes/docker/config/hosts.go)).
  It does work for a TLS-intercepting proxy on ghcr.io: both the proxy's leaf
  for ghcr.io and the proxy listener's certificate are checked with ghcr.io's
  config, and the redirect to pkg-containers keeps the system roots. It does
  not cover the proxy hop of any other registry. A Docker Hub pull through the
  TLS proxy listener checks the listener's certificate against the system
  roots alone, and fails. Docker's advice for an intercepting proxy is the
  host's trust store
  ([Use CA certificates with Docker](https://docs.docker.com/engine/network/ca-certs/)).
- **Mirrors.** `registry-mirrors` apply to `docker.io` only
  (`mergeLegacyConfig` in `daemon/hosts.go`; "Only the central Hub can be
  mirrored",
  [Registry as a pull through cache](https://docs.docker.com/docker-hub/image-library/mirror/)).
- **Restart.** Stopping dockerd stops its containers unless `live-restore` is
  on ([Live restore](https://docs.docker.com/engine/daemon/live-restore/)).
- **Push.** containerd sends each blob as one `PUT` whose body is the whole
  blob ("TODO: Support chunked upload",
  [core/remotes/docker/pusher.go](https://github.com/containerd/containerd/blob/main/core/remotes/docker/pusher.go)).
  Through the proxy process a layer over 64 MiB gets `413`.

**BuildKit.** The default `docker` driver builds inside dockerd and uses its
registry hosts (inference: `daemon/internal/builder-next` calls
`RegistryHosts`). The `docker-container` driver runs buildkitd in a container:
the proxy goes in by `--driver-opt env.HTTPS_PROXY=…`
([docker-container driver](https://docs.docker.com/build/builders/drivers/docker-container/)),
the CA by `--buildkitd-config` with `[registry."ghcr.io"] ca=[…]`
([Configure BuildKit](https://docs.docker.com/build/buildkit/configure/),
"Setting registry certificates"). The machine token then sits in that
container's environment.

**podman.** Daemonless: the pull runs in the podman process, with
`http.ProxyFromEnvironment` and the system pool (`NewTransport` in
[image/pkg/tlsclientconfig](https://github.com/containers/container-libs/blob/main/image/pkg/tlsclientconfig/tlsclientconfig.go)),
so a shell that loads the env file is enough (inference: not run).
Per-registry CAs live in `~/.config/containers/certs.d` or
`/etc/containers/certs.d`
([containers-certs.d(5)](https://github.com/containers/container-libs/blob/main/image/docs/containers-certs.d.5.md)).
It sends one `Accept` line per media type (`makeRequestToResolvedURL` in
[image/docker/docker_client.go](https://github.com/containers/container-libs/blob/main/image/docker/docker_client.go)),
which the proxy process answers with `400` today.

**crane.** `remote.DefaultTransport` has `Proxy: http.ProxyFromEnvironment`
and the default roots
([pkg/v1/remote/options.go](https://github.com/google/go-containerregistry/blob/main/pkg/v1/remote/options.go)):
the env file is enough (inference: not run).

**oras.** Its transport is a clone of `http.DefaultTransport`, so the proxy
comes from the environment. `--ca-file` replaces the roots with the files
given (`LoadCertPool` builds a new pool,
[internal/crypto/certificate.go](https://github.com/oras-project/oras/blob/main/internal/crypto/certificate.go);
[option/remote.go](https://github.com/oras-project/oras/blob/main/cmd/oras/internal/option/remote.go)).
With the proxy CA alone the redirect to pkg-containers would fail, so pass no
`--ca-file`: the env file is enough (inference: not run).

**distribution's client** also sends one `Accept` line per manifest type
(`internal/client/repository.go` in distribution/distribution). Whether
dockerd's older graphdriver store still pulls with it is unverified.

## 4. Options

Each option says what the proxy process attaches and where, what reaches the
machine, and what it costs to build and to set up. "The dockerd path" is
section 5.3; every option that serves dockerd through scro needs it.

### A. Keep the token outside scro (today)

- **Attaches:** nothing. dockerd sends the classic token as basic auth, from
  `~/.docker/config.json` or a credential helper.
- **Exposes:** a classic token on the machine that every process of the
  user can read, usable from anywhere at any time, on every package the account
  reads; with `write:packages`, every package it writes. No window, no
  machine token, no record in scro.
- **Build:** none. **Setup:** `docker login ghcr.io`.

### B. Basic auth on the token endpoint; the bearer reaches the agent

- **Attaches:** `basic` on `GET ghcr.io/token`. The registry requests carry the
  client's own bearer, so the proxy process must forward the client's
  `Authorization` on `/v2/**`.
- **Exposes:** a bearer for whatever scope the client asks, any package the
  classic token reaches, pull or push, usable off the proxy for its lifetime:
  at least 60 s by the spec, unknown on ghcr.io. A gate could only judge the
  token request, so one approval covers a whole bearer, not one push.
- **Conflicts:** `proxy/PRODUCT.md`, "Allowlist", the LFS deny rule and D157.
  It also breaks step 7, which every preset relies on: no client
  `Authorization` goes upstream.
- **Build:** small: a pass-through exception for one host. **Setup:** the
  dockerd path, plus a `docker login` with a placeholder.

### C. The proxy process trades the token itself; pull only, no gate

- **Attaches:** on each allowed `GET` or `HEAD` under `/v2/`, the proxy process
  asks `https://ghcr.io/token` itself, with the classic token as basic auth,
  for the registry scope the path names, `repository:<name>:pull`. It attaches
  the answer as `Authorization: Bearer`. It keeps the bearer in proxy process
  memory until it expires, never sends it to the machine, scrubs it from
  answers, and drops every bearer when the vault locks. `* /token/**` is a deny
  rule, so the agent cannot ask for one.
- **Exposes:** the image bytes the token can read, and the signed blob URLs of
  the `307`s: each for one blob, read only, minutes long, followed through a
  blind tunnel (D157's precedent). Every pull needs an open window and a
  machine token with the credential, from its source CIDRs. Nothing reaches
  the machine that works off the proxy for more than one blob.
- **Side effect:** once a ghcr credential is stored, ghcr.io is terminated for
  every machine token that may use it (section 2). Such a token loses
  anonymous pulls the allow rules leave out; a token without the credential
  keeps its blind tunnel. dockerd is unaffected until it uses the proxy.
- **Build:** proxy process only; no gate code and no seam change. Section 5.5
  lists the parts.
- **Setup:** store a classic `read:packages` token on the vault page; the
  dockerd path; no `docker login`.

### D. C plus a ghcr gate for push

- **Attaches:** as C, with `repository:<name>:pull,push` for writes, and
  `repository:<from>:pull` added for a mount.
- **The gate:** a gate `ghcr` with its own gate module, not the GitHub gate
  module:
  - the GitHub gate's credential map gives each credential one owner, and a
    classic token covers every owner;
  - `holdMillis` is one number per module. GitHub's 90 s hold outlasts the
    30 s containerd waits for response headers, so every held push from
    dockerd on the containerd store would time out. The ghcr gate answers the ask refusal at once
    (`holdMillis` 0); the person approves, and the agent runs the push again;
  - the protocol and the classifier share nothing with GitHub's but owner
    names.
- **Actions:**
  - `image.pull`, `GET`/`HEAD`: `allow`;
  - `blob.upload`, the upload routes: `allow`. A blob is addressed by its
    digest and does nothing until a manifest names it. Whether an upload alone
    creates a package is unverified;
  - `image.push`, `PUT` on a manifest: `ask`, with a loophole warning:
    `registry_package` workflows run with the repository's secrets, and a
    deployment that tracks the tag runs the image. The intent names
    `<name>:<tag>` and the manifest digest;
  - `image.delete`, `DELETE`: `ask`. Not locked: it removes one version, and
    GitHub restores it within 30 days. Whether ghcr.io serves registry deletes
    is unverified;
  - nothing is locked. The token endpoint is a deny rule, as Git LFS is.
- **Body limit:** blob `PUT`s over 64 MiB need streaming instead of buffering.
  Built since for `registry.fly.io` as stream routes (C433).
  The gate's request hash would bind the URL's `digest` instead of the body,
  as the PyPI design binds an upload to its `sha256_digest`
  (`gate/docs/design/github-actions.md` §4.1). That rests on ghcr.io refusing a
  body that does not match its digest (unverified), and it is a seam change.
- **Deny shape:** a registry error shape for the seam (`proxy/docs/formats.md`,
  "Deny shapes"), signed off by the proxy PM.
- **Token:** classic with `write:packages`, made with the URL that leaves
  `repo` off. It reaches every package the account may write, in every owner.
- **Migration:** a credential keeps the gate it was stored with (C4). Adding a
  gate to ghcr.io after C ships leaves credentials stored under C without one;
  D must refuse them or have them stored again.
- **Build:** a gate module, its edge and wiring in `gates.ts`, plus the
  streaming body path in the proxy process and its seam change. Several times
  C (estimate). **Setup:** as C, with a second classic token.

### E. A pull-through mirror

- **Attaches:** a registry on the scro VM, distribution's `registry` with
  `proxy.remoteurl: https://ghcr.io` and the token as its password, answers
  pulls; or a registry front in the proxy process.
- **Exposes:** distribution's mirror keeps the token in its own config file, in
  plaintext at rest, outside the vault. Docker warns that the user's private
  images are then "made available on your mirror" to anyone who reaches it,
  unless the mirror has its own auth. Pulled layers stay cached on the VM.
  Pull only.
- **Setup:** dockerd mirrors only Docker Hub, so agents rename every image to
  the mirror's host, or, on the containerd store, add a containerd `hosts.toml`
  under `/etc/docker/certs.d/ghcr.io/` (inference: not run). The mirror needs
  its own TLS name and its own auth.
- **Build:** another service on the VM, or a registry server inside the proxy
  process. More work than C, for less.

## 5. Pull-only option considered

Option C was the earlier recommendation. The accepted design covers pulls
and applies policy to publication and deletion. Use the shared design for
the preset, request handling and daemon token. The rationale and Linux
setup sketch below remain background.

Why C was considered:

- No derived credential reaches the machine. The allowlist rule of
  `proxy/PRODUCT.md` holds as written: the token endpoint is denied, and the
  only token-like value the agent sees is a signed URL for one blob, which D157
  already accepts.
- Nothing in scro changes shape: no new gate, no seam change, no exception to
  step 7. The new code is one injection scheme.
- A pull is a read, and reads are `allow` by default in the GitHub gate too. A
  gate on pulls would add a dependency and a round trip for no decision. The
  Hugging Face hub preset is the same shape.
- Push is where a gate earns its place, and push needs the body limit solved
  first. C433 added stream routes for Fly. ghcr.io still needs its own
  routes and client checks.

Why not the others: A leaves a long-lived token on the machine. B hands
the agent a bearer for any scope it asks. E stores the token outside the vault
and renames images.

### 5.1 The preset `ghcr`

**Superseded pull-only sketch.** The accepted preset carries its gate from
the first store under the [shared design](design/container-registries.md#11-relationship-to-the-ghcrio-proposal).

- Host `ghcr.io`. Allow `GET HEAD /v2/**`. Deny `* /token/**`.
- No gate. The injection is the new scheme, `registry` (5.2).
- No placeholder names: no client sends a credential, since the proxy process
  attaches one to every request. The vault page needs a case for a preset with
  none, where today it prints "has no placeholder names".
- Secret page: `https://github.com/settings/tokens/new?scopes=read:packages&description=scro`,
  per section 3.2.
- No setup lines: podman, crane and oras need only the env file. dockerd needs
  the dockerd path (5.3).

### 5.2 The injection: registry token exchange

- The secret is the classic token. The injection names the host and the basic
  username (which username ghcr.io takes with a token is unverified). The
  token endpoint is fixed at `https://{host}/token` with `service={host}`. The
  proxy process never follows a realm from an upstream `WWW-Authenticate`
  header, so the token goes to no host but ghcr.io.
- **Registry scope from the path.** A pure Go parser over the pull routes of
  3.1, read from the right end of the path. A path two routes could read, or
  a name outside the spec's grammar, gets `403`. `/v2/` itself, which crane
  asks first (`Ping` in go-containerregistry's
  `pkg/v1/remote/transport/ping.go`), uses ghcr.io's own challenge scope,
  `repository:user/image:pull`. That a bearer for it opens `/v2/` is
  unverified. If it does not, the fallback is for the proxy process to answer
  `GET /token` itself, without asking ghcr.io, with a fixed stand-in token: the
  client retries with the stand-in, and the proxy process drops it and
  attaches the real bearer as on every request.
- **Cache.** One exchange per credential id, credential stamp and registry
  scope, reused until `expires_in`, or 60 s when the answer names none.
  Bounded in size, in proxy process memory, dropped when the vault locks or
  the window ends. A `401` on a registry route drops that scope's bearer, so
  the next request exchanges again.
- **Failure.** A `401` or `403` from the token endpoint answers the agent `403`
  in the registry error shape, never the upstream's challenge, so the client
  does not try the token endpoint itself.
- **Refusals on ghcr.io** take the registry error shape,
  `{"errors":[{"code":"DENIED","message":"scro: …"}]}`, so docker prints the
  reason, as GraphQL and git get theirs (D111, D123).
- **Repeated `Accept` lines** are joined into one, as `User-Agent` lines are
  (C89). podman and distribution's client need it.
- **Scrub:** the bearer joins the wire forms, beside the basic value.
- The request log line says whether the bearer came from the cache. No vault
  audit log record: the exchange is part of attaching, as a `sigv4` signature
  is.

### 5.3 The dockerd path

On each machine where dockerd pulls from ghcr.io:

1. Mint the daemon machine token with registry scope under the
   [shared daemon design](design/container-registries.md#6-the-daemon-path).
2. Write `/etc/scro/dockerd.env`, `root:root`, mode `0600`:

   ```sh
   HTTPS_PROXY=https://<machine name>:<machine token>@<proxy host>:<port>
   NO_PROXY=<the setup lines' NO_PROXY>
   SSL_CERT_FILE=/etc/scro/ca-bundle.pem
   ```

   `/etc/scro/ca-bundle.pem` is a root-owned copy of
   `~/.config/scro/ca-bundle.pem`.
3. Write `/etc/systemd/system/docker.service.d/scro.conf`:

   ```ini
   [Service]
   EnvironmentFile=/etc/scro/dockerd.env
   ```

   `EnvironmentFile=`, not `Environment=`, which D-Bus shows to every local
   user (3.4).
4. `sudo systemctl daemon-reload && sudo systemctl restart docker`.

What it costs:

- Root on the machine, and a dockerd restart, which stops running
  containers unless `live-restore` is on.
- A second file that holds a machine token. Re-minting means writing it
  again; renewing does not.
- Every registry dockerd pulls from goes through the proxy process, as blind
  tunnels for all but ghcr.io, unless `NO_PROXY` names it. The bundle in
  `SSL_CERT_FILE` is what lets those tunnels work through the TLS proxy
  listener (3.4). That dockerd honors it is inference from the Go and
  containerd source, not a run.

Variants:

- **Rootless Docker:** the same two files under the user, the drop-in in
  `~/.config/systemd/user/docker.service.d/`, then
  `systemctl --user daemon-reload && systemctl --user restart docker`. No
  root.
- **`/etc/docker/certs.d/ghcr.io/ca.crt`** with the proxy CA, instead of
  `SSL_CERT_FILE`, is enough only when the proxy listener is plain TCP
  (`SCRO_PROXY_PROXY_TLS=false`, behind a tailnet) or `NO_PROXY` names every
  other registry.
- **The host trust store** (`update-ca-certificates`) works for every registry,
  and makes every program on the machine trust the proxy CA.
  C-machine-token-stays-in-scro rules it out on a machine that outlives the
  task.
- **BuildKit's `docker-container` driver:** `--driver-opt` lines for the proxy,
  and the CA through `--buildkitd-config` (3.4).
- **Docker Desktop:** the proxy in its settings, the CA in the host's store,
  which C-machine-token-stays-in-scro rules out the same way.
  Whether it takes an `https://` proxy URL with a user and password is
  unverified.

### 5.4 The token

- A classic token with `read:packages` only, an expiry, and SSO authorized for
  each org that needs it. Used only by the preset `ghcr`, never in the GitHub
  preset, whose tokens stay fine-grained and per owner.
- One token per use, not one token for everything: a classic token with `repo`
  in the vault would reach every repository (gate D154). The read token and,
  under D, a write token are separate credentials.
- The reach stays every package the account reads, in every owner (3.3). Two
  narrowings exist: owner paths in the allow rules (§6), and a separate
  GitHub account that holds read on only the needed packages.
- The old token outside scro is a left-behind source: `docker logout ghcr.io`
  on each machine, then revoke it. The [shared import question](design/container-registries.md#12-open-implementation-choices) remains open.

### 5.5 What C costs to build

**Superseded pull-only estimate.** Retained as the comparison in the shared
design's options section.

Proxy process (estimate: one change of moderate size, no gate code):

- the `registry` scheme in `store.Injection`, its record format in
  `proxy/docs/formats.md`, and its checks in `credential.put`;
- the path parser and its test vectors;
- the exchange, its cache, and dropping the cache at lock;
- the registry error shape for refusals on the preset's host;
- joining repeated `Accept` lines;
- the preset, the vault page's form and its no-placeholder case;
- tests against a fake registry as a test upstream, and one run with `crane`,
  `podman` and dockerd through the local proxy process
  (`proxy/agent_docs/local-e2e.md`).

Docs: `proxy/docs/ARCHITECTURE.md` ("Injection", "Refusals", the presets
table), `proxy/PRODUCT.md` "Allowlist", `proxy/docs/deploy.md` (the dockerd
path), `gate/docs/getting-started.md` ("When you need a classic token"), the
onboarding hint (C136), and `../GLOSSARY.md`.

### 5.6 Proposed terms

- **registry token exchange:** the proxy process trading a credential at a
  registry's token endpoint for a registry bearer token scoped to one request,
  before it attaches the bearer. The bearer stays in proxy process memory.
- **registry scope:** the token spec's `repository:<name>:<actions>`, which
  the proxy process reads from the request path. Not a rule's scope.
- **`registry`:** the injection scheme that does a registry token exchange.
  Wire form `Bearer {bearer}`; the secret goes only to the token endpoint, as
  basic auth.

## 6. Open preset question

How should the credential form collect the owner namespaces for the signed
repository rules? The [shared credential selection rules](design/container-registries.md#46-choose-the-credential)
match those namespaces. The shared design also tracks the open choices
about engine setup, blob traffic and inline login import (§12).

## 7. Unverified points

- How long a bearer issued for a classic token lives. ghcr.io sent no
  `expires_in`; an anonymous one still worked after 690 s.
- Whether ghcr.io holds a bearer from a classic token to its scope. An
  anonymous one opened another public repository.
- Whether a bearer for `repository:user/image:pull` opens `/v2/`; 5.2 has the
  fallback.
- Which basic-auth username ghcr.io takes with a classic token.
- Whether ghcr.io takes `Authorization: Bearer <base64 of the token>` directly
  on registry routes, as community posts report. Undocumented, so C does not
  rely on it; if it holds, the exchange could go.
- Whether blob downloads always redirect, and always to
  `pkg-containers.githubusercontent.com`.
- Where ghcr.io's upload location points, and whether it carries state.
- Whether ghcr.io serves registry `DELETE`, refuses a blob whose body does not
  match its digest, and creates a package on a blob upload alone.
- Whether ghcr.io's token endpoint rate-limits.
- That dockerd, BuildKit's `docker` driver, podman, crane and oras behave as
  section 3.4 reads their source. None was run through a proxy process.
- Whether dockerd's graphdriver store still pulls with distribution's client.
- That `EnvironmentFile=` values stay off D-Bus.
- Whether Docker Desktop takes an `https://` proxy URL with credentials.
- That `?scopes=read:packages&description=…` prefills GitHub's classic token
  page.
- The seat cost and terms of a separate GitHub account for package reads.
