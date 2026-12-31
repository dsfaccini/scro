# Container registry credentials

**Status: accepted design. Implementation pending.** (C-staged-registry-credentials)

How scro holds the credentials of container registries, for docker, buildx
and podman, on Docker Hub, ghcr.io, Artifact Registry, ECR, ACR and
Cloudflare's registry. Paths are repo-relative. "Observed" marks what an
anonymous request returned on 2026-12-12. "Source" names the upstream code
read that day. "Unverified" marks behavior still to check (§13). Sizes are
estimates.

[The earlier ghcr.io preset proposal](../ghcr-preset.md) covers one
registry. This design sets the shared rollout and policy (§§10–11).

**Scope.** The earlier ghcr.io proposal considered a preset without a
gate. Three of the six registries here belong
to a credential that already carries a gate: ECR to `aws`, Artifact
Registry to `gcp`, Cloudflare's registry to `cloudflare` (C4), as Fly's
registry belongs to `fly`. Their registry rows are changes to those gates,
which the ghcr doc never touches. And `scro doctor`, `scro key import`, the
daemon path and the credential helper serve every registry at once. A
separate file also keeps parallel branches off each other's lines.

**Accepted scope.** Stage 1 reports saved registry logins in `scro doctor`.
Stage 2 keeps registry logins in the proxy process, with pulls and policy
for each manifest publication and delete. The daemon uses a registry-scoped
machine token. Stage 2 starts with Cloudflare if both client workflows in
§6 pass verification, and with ECR otherwise.

## 1. The problem

- **Logins live outside scro.** `docker login` stores each registry's
  credential in `~/.docker/config.json` `auths` (base64 `user:secret` in
  `auth`, or an `identitytoken`), in a credential store named by
  `credsStore` (`osxkeychain`, `desktop`, `wincred`, `pass`), or in a
  program named per registry in `credHelpers` (source: docker/cli
  `cli/config/configfile/file.go`, `getConfiguredCredentialStore`). podman
  reads `${XDG_RUNTIME_DIR}/containers/auth.json` (on macOS
  `$HOME/.config/containers/auth.json`), then
  `${XDG_CONFIG_HOME:-~/.config}/containers/auth.json`, then
  `~/.docker/config.json`; it honors `credHelpers` and ignores `credsStore`
  (source: containers/container-libs `image/pkg/docker/config/config.go`,
  `getPathToAuthWithOS`, `getAuthFilePaths`, `dockerConfigFile`). Any
  process of the user can read the files and run the helpers that read the
  stores (inference: whether the keychain prompts was not run), and the
  credential works from anywhere.
- **Tools mint logins and leave them behind.**
  `aws ecr get-login-password` prints a 12-hour ECR password (§3.4).
  Wrangler mints a 15-minute Cloudflare registry password, pipes it to
  `docker login --password-stdin` and never logs out, so it stays in the
  credential store until it expires (source: cloudflare/workers-sdk
  `packages/containers-shared/src/login.ts`, `dockerLoginImageRegistry`).
  The ECR credential helper caches its password in plaintext in
  `~/.ecr/cache.json` (source: awslabs/amazon-ecr-credential-helper
  `ecr-login/cache/credentials.go`, `AuthEntry`). `az acr login` hands
  docker an ACR refresh token, valid 3 hours (source: Azure/azure-cli
  `acr/custom.py`, `acr_login`;
  [ACR authentication](https://learn.microsoft.com/en-us/azure/container-registry/container-registry-authentication)).
  Docker Hub's device-code login stores an OAuth access token, a refresh
  token and an auto-generated personal access token (source: docker/cli
  `internal/oauth/manager/manager.go`, `storeTokensInStore`;
  `internal/oauth/api/api.go`, `GetAutoPAT`).
- **The daemon makes the requests.** The docker CLI reads the login and
  hands it to dockerd in `X-Registry-Auth` (source: docker/cli
  `internal/registryauth/registryauth.go`, `Encoded`; moby
  `daemon/containerd/resolver.go`, `newResolverFromAuthConfig`). dockerd
  reaches the registry with its own proxy settings (source: moby
  `daemon/config/config.go`, `Proxies`; that it never uses the shell's is
  inference). dockerd never runs a credential helper: a search of moby/moby
  finds `NewNativeStore` only in a CLI test.
- **Registries derive credentials.** Docker Hub, ghcr.io and ACR trade the
  login at a token endpoint for a bearer; ECR and Cloudflare take a password
  their cloud's API mints. `proxy/PRODUCT.md`, "Allowlist": "The allowlist
  denies any route whose response contains a new credential", except "a
  client secret that works for a short, bounded time, at most the lifetime
  cap where the request names it" (C534).

## 2. What scro has today

- **One registry preset, Fly's.** `registry.fly.io` takes `basic` with
  user `x` on every request, gated by `fly`: reads are `read`, blob uploads
  `image.upload` (allow) on stream routes, a manifest `PUT` or `DELETE`
  `machine.write` (`docs/design/fly.md` §7; C433). The `fly` gate holds an
  ask 90 s on every host, its registry included, longer than containerd's
  30 s (below); a `fly deploy`'s grant from its build record covers the push,
  so the push does not ask. The skill gives a BuildKit container with the
  env file's proxy and CA for builds (`gate/skills/scro/references/fly.md`).
- **Stream routes** are a fixed table with one row, `registry.fly.io`'s
  blob `PATCH` and `PUT` (`proxy/internal/streamroute/streamroute.go`).
  The gate decides from method, path and headers, and the body streams with
  no 64 MiB cap (GLOSSARY "stream route"). The body-limit work that
  `docs/ghcr-preset.md` option D counts as a cost is built.
- **ECR is outside the AWS gate.** The sigv4 host table lists IAM, STS,
  Bedrock, Secrets Manager, SSM, EC2, Service Quotas and S3, not `api.ecr.{r}.amazonaws.com` or
  `{account}.dkr.ecr.{r}.amazonaws.com` (`proxy/internal/sigv4/table.go`),
  and a host joins it only with a gate that classifies its service
  (GLOSSARY "sigv4 host table"). So `aws ecr get-login-password` reaches
  AWS through a blind tunnel, signed with the placeholder, and fails
  (inference from the table and the blind tunnel rule). ECR's registry host
  takes Basic, not SigV4 (§3.4).
- **Artifact Registry is outside the Google host table**, which lists
  Vertex AI, Cloud Storage, IAM and Resource Manager
  (`docs/design/google-cloud.md` §1). On a Google host a request with no
  `Authorization` goes upstream bare, with no gate call (C332), and one
  whose `Authorization` is not `Bearer <placeholder>` gets `401` (C331)
  (`docs/design/google-cloud.md` §3, steps 0 and 1).
- **Cloudflare's registry credentials reach the machine.** The gate asks
  for `POST …/containers/registries/{domain}/credentials` under
  `worker.deploy`, on `registry/{domain}` (C461), holds the ask up to 50 s,
  and lets the answer through, an exception it accepts on purpose
  (`docs/design/cloudflare.md` §8.5; `docs/design/cloudflare-deploys.md`
  §2). The push to `registry.cloudflare.com` then goes around the proxy.
- **Azure Container Registry is unsupported.** The `azure` preset covers Resource Manager and Key Vault (`docs/design/azure-cli.md`), not a registry's token exchange.
- **On a host no credential with a gate or ask rules names**, a request
  with an own login goes upstream with its own headers (C557). On a host a
  credential with a gate or ask rules names, every machine token is
  terminated, and one without a matching credential gets `403` (C556,
  `hostGatesRequests` in `proxy/internal/proxy/proxy.go`). Google's hosts
  are terminated only for a token that may use their credential (C332). A
  host is credentialed only when a credential's allow rules name it
  exactly (`namingHost`), and the `aws` preset names a bucket host only
  for a bucket the person names (`proxy/docs/design/aws-proxy.md` §6).
- **The hold is one number per gate module** (`holdMillis` in
  `gate/packages/core/src/gate-module.ts`): `aws` 0, `cloudflare` and
  `railway` 50 s, `slack` 25 s, `github`, `gcp`, `googleworkspace`, `azure`,
  `fly`, `hetzner`, `ssbroker`, `polar` and the generic gate 90 s (each module's `gate.ts`;
  `route/index.ts`). dockerd on the
  containerd image store waits at most 30 s for response headers
  (`docs/ghcr-preset.md` §3.4).
- **A forwarded header sent twice gets `400`**, `User-Agent` aside
  (`forwarded` in `proxy/internal/proxy/inject.go`, C89). podman sends one
  `Accept` line per media type (`docs/ghcr-preset.md` §3.4).
- **Deny shapes are fixed per gate**, one or a few per route
  (`proxy/docs/formats.md`, "Deny shapes"); `fly` has the registry's
  `{"errors":[{"code":"DENIED",…}]}` on `registry.fly.io`.
- **`proxy/PRODUCT.md`, "Machine":** "The machine trusts the proxy CA only
  through the process environment … The system keychain does not trust that
  CA."
- **`scro doctor`** reads `~/.docker/config.json` (or `$DOCKER_CONFIG`) and
  reports each `auths` entry with a nonempty `auth` or `identitytoken` as a bypass,
  "Run docker logout HOST" (`fromDocker` in `gate/apps/cli/src/doctor.ts`).
  It skips the empty entries a credential store leaves, and reads no
  `credHelpers`, no podman `auth.json` and no `~/.ecr/cache.json`. GLOSSARY
  "bypass" says a keychain entry and a credential helper stay outside what
  it can read.
- **`scro key import`** reads `.env` files, `~/.aws`, the npm, PyPI and
  crates.io tokens and gh's login, not Docker's (`gate/apps/cli/src/intake/sources/`). gh's login is listed as a
  left-behind source and never stored (C321, C452).

## 3. Per registry

| Registry | Challenge (observed) | Credential in the vault | scro attaches | Gate | Reaches the machine (observed unless marked) |
|---|---|---|---|---|---|
| Docker Hub | `Bearer realm="https://auth.docker.io/token",service="registry.docker.io"` | a personal or organization access token | a registry token exchange | `dockerhub` | a CloudFront signed URL for one blob, 50 min |
| ghcr.io | `Bearer realm="https://ghcr.io/token",service="ghcr.io"` | a classic token | a registry token exchange | `ghcr` | a signed URL for one blob, 5 to 10 min |
| Artifact Registry | `Bearer realm="https://us-docker.pkg.dev/v2/token"` | a Google root | `google_oauth`, behind a placeholder bearer (4.5) | `gcp` | a download path for one blob on the registry host, 16 to 21 min |
| ECR | `Basic realm="https://{account}.dkr.ecr.{r}.amazonaws.com/"` | an AWS key | a password from the cloud API; a placeholder in the login response | `aws` | a presigned S3 URL for one layer (unverified) |
| ACR | `Bearer realm="https://{name}.azurecr.io/oauth2/token",service="{name}.azurecr.io"` | a repository-scoped token | a registry token exchange | `acr` | a SAS URL for one blob, 20 to 30 min |
| Cloudflare | `Basic realm="https://registry.cloudflare.com/v2/"` | an API token | a password from the cloud API; a placeholder in the login response | `cloudflare` | unverified |

Each signed URL reads one blob for minutes. The Hugging Face preset
accepts the same for one file (D157); this design accepts it on every
registry. The client follows it through a blind tunnel, but for Artifact
Registry, whose download path is on the registry host (§3.3).

### 3.1 Docker Hub

- **Exchange only.** Observed: `registry-1.docker.io/v2/` answers `401`
  with the challenge above; a repository route adds
  `scope="repository:library/alpine:pull"`. A bogus Basic value gets the
  same `401` as none: the registry ignores Basic. The token endpoint is
  another host, `auth.docker.io`.
- **The token endpoint** takes Basic with the Docker ID and a password or
  personal access token, or an organization's name and an organization
  access token
  ([registry auth](https://docs.docker.com/reference/api/registry/auth/);
  [access tokens](https://docs.docker.com/security/access-tokens/)).
  Observed anonymously: `200` with `token`, `access_token`,
  `expires_in: 300` and `issued_at`, a JWT whose `access` names the one
  repository and `pull`. An authenticated token's lifetime is unverified. A
  `POST` with `grant_type=refresh_token` answers `401`
  "refresh_token grants not allowed".
- **Tokens.** A personal access token has one repository permission for
  every repository the account reaches: public read-only, read-only, read
  and write, or read, write and delete; "You can't limit a token to a single
  repository." It expires never, or in 30 or 90 days, or up to a year. An
  organization access token (Team and Business) is scoped per repository:
  `scope-image-pull`, `scope-image-push`, `scope-image-delete`
  ([token reference](https://docs.docker.com/security/access-tokens/reference/)).
  Prefixes `dckr_pat_` and `dckr_oat_` (source: trufflesecurity/trufflehog
  `pkg/detectors/dockerhub/v2/dockerhub.go`; Docker's docs name none).
- **Blobs.** Observed: a `307` to
  `production.cloudfront.docker.com/registry-v2/…/data?Expires=…&Signature=…&Key-Pair-Id=…`,
  `Expires` 50 minutes on, by digest only.
- **Delete** through the registry: a manifest by digest only, with
  `delete` in the token's scope; a tag reference answers `405`
  ([registry API](https://docs.docker.com/reference/api/registry/latest/)).
- **Rate limits** per 6 hours: anonymous 100 per IPv4 address or IPv6 /64,
  Personal 200, paid plans unlimited
  ([pull usage](https://docs.docker.com/docker-hub/usage/pulls/)).
  Observed: `ratelimit-limit: 100;w=3600`, a one-hour window the docs do not
  give; which one applies is unverified.
- **Out of the preset:** `hub.docker.com`, whose `/v2/auth/token` trades a
  token for an API bearer and whose `/v2/access-tokens` makes tokens.

### 3.2 ghcr.io

`docs/ghcr-preset.md` §3 has the facts: a Bearer challenge with the token
endpoint on ghcr.io itself, a classic token only, and every package the
account reads. Observed again: the same challenge, and an anonymous token
answer with only `token`. Blobs `307` to
`pkg-containers.githubusercontent.com/ghcrblobs{NN}/…` with `sp=r` and
`sr=b`; `se` came 9.4 and 9.7 minutes after the answer's `Date` on two
blobs, both on a five-minute mark, so 5 to 10 minutes (inference); the
ghcr doc saw about 7. The shard varies (`ghcrblobs02` there, `11` here).

### 3.3 Artifact Registry

- **The Google access token works directly.** Observed: `/v2/` on
  `us-docker.pkg.dev` answers `401`,
  `Bearer realm="https://us-docker.pkg.dev/v2/token"`; `gcr.io` answers the
  same with `service=gcr.io`, and is served by Artifact Registry (its token
  decodes to `"product": "artifactregistry"`). Google documents a raw
  access token as `Bearer` on the registry routes, with no exchange:
  `curl -H "Authorization: Bearer $(gcloud auth print-access-token)" …/tags/list`
  ([Docker API](https://cloud.google.com/artifact-registry/docs/reference/docker-api)).
- **The token endpoint** takes Basic `oauth2accesstoken` and an access
  token, or `_json_key` and a service account key
  ([authentication](https://cloud.google.com/artifact-registry/docs/docker/authentication)).
  Observed anonymously: `{"token": …, "expires_in": 43200}`, 12 hours.
- **Public repositories need no token:** observed, manifests, tags and
  blobs of `cloudrun/container/hello` answer `200` without `Authorization`,
  while `/v2/` still answers `401`.
- **Blobs.** Observed: small blobs answer inline; larger ones `302` to
  `/artifacts-downloads/namespaces/{project}/repositories/{repo}/downloads/{id}`
  on the same host, which serves the blob with no `Authorization`: the id
  is the capability. It still served 10.5 minutes after issue and had
  expired between 16 and 21 minutes after.
- **Hosts:** `{location}-docker.pkg.dev`, `docker.{region}.rep.pkg.dev`
  (source: GoogleCloudPlatform/docker-credential-gcr `config/const.go`,
  `DefaultARRegistries`) and `gcr.io` with its regional names.
- **Uploads** are monolithic: "Artifact Registry doesn't support Docker
  chunked uploads" (Docker API). Delete through the registry is
  unverified; Google's docs delete through `gcloud artifacts`.
- **The helper** `docker-credential-gcloud` answers `_dcgcloud_token` and
  the access token gcloud holds
  ([an example](https://skia.googlesource.com/buildbot/+/main/scripts/docker-credential-gcloud-proxy/README.md)).
  Under `scro setup gcloud`, gcloud reads its access token from the file
  that holds the placeholder (`docs/design/google-cloud.md` §2.4), so the
  helper answers the placeholder (inference: not run).

### 3.4 ECR

- **The registry takes Basic on every request, no exchange.** Observed:
  `GET https://123456789012.dkr.ecr.us-east-1.amazonaws.com/v2/` (a made-up
  account; DNS resolves for any) answers `401` with
  `Basic realm="https://123456789012.dkr.ecr.us-east-1.amazonaws.com/",service="ecr.amazonaws.com"`.
  A bogus Basic value gets `400` `DENIED` "Your Authorization Token is
  invalid"; a well-formed fake SigV4 header gets the anonymous `401`, so the
  registry does not read SigV4 (indicative: no valid signature was tried).
  AWS: "you must provide a registry authentication token with every HTTP
  request"
  ([registry authentication](https://docs.aws.amazon.com/AmazonECR/latest/userguide/registry_auth.html)).
  The dual-stack host `{account}.dkr-ecr.{r}.on.aws` answers the same.
- **The password comes from `GetAuthorizationToken`**:
  `POST https://api.ecr.{r}.amazonaws.com/`, JSON 1.1, target
  `AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken`, signed for
  `ecr` (source: boto/botocore `ecr/2015-09-21/service-2.json`). It answers
  `authorizationToken`, base64 of `AWS:<password>`, with `expiresAt` and
  `proxyEndpoint`. The token is valid 12 hours, in the region that issued
  it, for "any Amazon ECR registry that your IAM principal has access to";
  `registryIds` is deprecated
  ([API reference](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_GetAuthorizationToken.html)).
- **IAM still decides each request.** "An authentication token doesn't give
  you additional Amazon ECR permissions" (registry authentication). Pull
  needs `ecr:BatchGetImage` and `ecr:GetDownloadUrlForLayer`; push adds
  `InitiateLayerUpload`, `UploadLayerPart`, `CompleteLayerUpload`,
  `BatchCheckLayerAvailability` and `PutImage`
  ([push IAM](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-push-iam.html)).
  The vaulted key's IAM policy narrows the password, as it narrows every
  AWS call.
- **A global token**, from AWS Sign-In `CreateBearerToken` with
  `resource=ecr.amazonaws.com`, works in every region of the partition and
  lasts 5 minutes to 12 hours (registry authentication, "Using a global
  token"; source: botocore `signin/2023-01-01/service-2.json`,
  `CreateBearerTokenRequest`).
- **Layers live in S3**, bucket `prod-{r}-starport-layer-bucket`
  ([VPC endpoints](https://docs.aws.amazon.com/AmazonECR/latest/userguide/vpc-endpoints.html)),
  and the registry redirects a blob `GET` to a presigned URL there (not
  observed: it needs a credential; dependabot's proxy allows that bucket's
  host as a redirect target, source: dependabot/proxy
  `internal/handlers/egress_dynamic_hosts.go`, `registryRedirectHosts`;
  aws-cli's `get-download-url-for-layer` example shows
  `X-Amz-Expires=3600`). No preset names that bucket's host, so it is a
  blind tunnel and the presigned URL goes through as it is (§2).
- **The credential helper** `docker-credential-ecr-login` answers `get`
  with `AWS` and the password, caches the whole token in
  `~/.ecr/cache.json`, and refreshes it at half its lifetime (source:
  `ecr-login/ecr.go`, `ECRHelper.Get`; `ecr-login/cache/credentials.go`,
  `AuthEntry.IsValid`).
- ECR's API also offers pull and push as SigV4 calls, "used by the Amazon
  ECR proxy and … not generally used by customers" (source: botocore).
  Translating registry routes into them is not proposed: layers would
  travel as base64 JSON parts of at most 20 MiB.
- **ECR Public** (`public.ecr.aws`) is a Bearer registry. Observed:
  `Bearer realm="https://public.ecr.aws/token/",service="public.ecr.aws",scope="aws"`,
  an anonymous token about an hour long, and blobs `307` to a CloudFront
  URL signed for an hour. Pulls need no credential. A push needs an ECR
  Public token from `us-east-1`
  ([public registry auth](https://docs.aws.amazon.com/AmazonECR/latest/public/public-registry-auth.html));
  this design leaves ECR Public pushes out.
- **Pull-through cache rules** let ECR pull Docker Hub, ghcr.io and ACR
  images with upstream credentials kept in Secrets Manager under
  `ecr-pullthroughcache/`, so the machine needs only an ECR credential
  ([pull-through cache](https://docs.aws.amazon.com/AmazonECR/latest/userguide/pull-through-cache.html)).

### 3.5 ACR

- **Exchange on the registry host.** Observed on several registries,
  `contoso.azurecr.io` among them: `401` with the challenge above, and
  ACR's own actions in the scope, `metadata_read` for a tag list. A bogus
  Basic or Bearer value gets `error="malformed_token"`.
- **The token endpoint**, `GET /oauth2/token` with Basic, takes an admin
  user, a service principal's app id and secret, a non-Entra token's name
  and password, or `00000000-0000-0000-0000-000000000000` and an ACR refresh
  token (source: Azure/azure-rest-api-specs
  `containerregistry/data-plane/…/containerregistry.json`,
  `Authentication_GetAcrAccessTokenFromLogin`;
  [ACR OAuth](https://github.com/Azure/acr/blob/main/docs/AAD-OAuth.md)).
  `POST /oauth2/exchange` trades an Entra access token for the refresh
  token, which scro cannot hold today (§2). An admin user or a service
  principal also works as Basic directly on registry routes (ACR OAuth,
  "Catalog listing using SP/Admin with Basic Auth"); a non-Entra token
  directly is unverified.
- **The credential for scro is a non-Entra token.** Its scope map grants
  per repository `content/read`, `content/write`, `content/delete`,
  `metadata/read` and `metadata/write`, on exact names or `prefix/*`; it has
  two passwords and no expiry unless set; it needs no Entra
  ([repository-scoped tokens](https://learn.microsoft.com/en-us/azure/container-registry/container-registry-token-based-repository-permissions)).
  The admin user reaches the whole registry.
- **Lifetimes.** Observed anonymously on a registry with anonymous pull:
  a JWT for 20 minutes, with no `expires_in`, so clients assume 60 s. The
  authenticated access token's lifetime is unverified.
- **Blobs.** Observed: a `307` to `*.blob.core.windows.net` with a
  user-delegation SAS, `sp=r`, `sr=b`, 30 minutes; with dedicated data
  endpoints, `{registry}.{region}.data.azurecr.io`, "valid for at least 20
  minutes and up to 30 minutes"
  ([data endpoints](https://learn.microsoft.com/en-us/azure/container-registry/container-registry-dedicated-data-endpoints)).
- **Delete:** manifests, blobs, tags (`DELETE /acr/v1/{name}/_tags/{reference}`)
  and whole repositories (`DELETE /acr/v1/{name}`), on the registry host
  (source: the REST spec). Uploads go through the registry host, which
  answers `Location` with `_state` (the spec's `StartBlobUpload` example).
- **Hosts:** `{name}.azurecr.io`, a host template per registry.

### 3.6 Cloudflare's registry

- **Basic on every request.** Observed: `GET https://registry.cloudflare.com/v2/`
  answers `401`, `Basic realm="https://registry.cloudflare.com/v2/"`, and a
  bogus Basic or Bearer value gets the same. Images live at
  `registry.cloudflare.com/{account_id}/{repository}`
  ([image management](https://developers.cloudflare.com/containers/guides/image-management/)).
- **The password comes from the API**:
  `POST /accounts/{account_id}/containers/registries/{domain}/credentials`
  with `expiration_minutes` and `permissions` (`pull`, `push`, `list`),
  answering `{account_id, registry_host, username, password}` (source:
  cloudflare/cloudflare-typescript `src/resources/containers/registries/credentials.ts`,
  `CredentialGenerateParams`). The longest lifetime is not documented.
  Wrangler asks for 15 minutes with `push` and `pull` (source: `login.ts`,
  `dockerLoginImageRegistry`).
- The same route answers credentials for an external registry the account
  configured (ECR, Docker Hub, Artifact Registry), whose secret Cloudflare
  keeps in Secrets Store (source: workers-sdk
  `packages/wrangler/src/containers/registries.ts`, `registryConfigureCommand`).
- Whether the registry takes the API token directly, and whether blobs
  redirect, is unverified.

## 4. The blocks

### 4.1 Match the request before attaching a credential

A registry hostname can serve both repositories managed by scro and public
repositories. Check the machine token's signed rules and the normalized
host and repository before choosing an upstream identity (§4.6). For a
machine whose token reaches that host, the proxy terminates the connection
and handles these cases:

| Request | Proposed handling |
|---|---|
| Bare `GET` or `HEAD /v2/` | Answer locally with a registry v2 success response. This is a reachability check. Docker can report login success without presenting the placeholder (§4.4). |
| `/v2/` with a placeholder for a Basic login | For clients that send it, require the placeholder and registry host to match a credential the machine token may use. Apply the ECR destination check in §4.4 and the mint checks in §4.3 before attaching a password. Refuse ambiguous matches and real logins. |
| `/v2/_catalog` | Deny on managed connections. A host-wide listing has no repository from which to select a credential or scope authorization. |
| Read of a managed repository | Apply its policy and attach only its selected credential. Artifact Registry uses §4.5. |
| Read of an unmanaged public repository | Send the `GET` or `HEAD` without client authorization or cookies. On a recognized Bearer challenge, obtain an anonymous token inside the proxy and retry the same read once with that bearer. |
| Other request without a matching rule | Refuse. A denied or failed managed request does not fall back to anonymous or try another credential. |

Treat restricted routes independently of hostnames. On Docker Hub's
separate `auth.docker.io`, and on the token paths of ghcr.io, ACR and
Artifact Registry, recognize the exact method, path and service for the
registry. The Artifact Registry placeholder response (§4.5) is the only
client-facing token response on a terminated connection. Refuse other
client token requests. For the internal anonymous exchange, pin the realm
and service to the preset, build the scope from the original normalized
repository with only `pull`, and send no client credentials or cookies.
Attach the returned bearer only on that retry to the same registry and
repository. Never return it to the client or carry it across a redirect.
Refuse unsupported challenges or token endpoint redirects. This completes
the [registry's bearer retry](https://docs.docker.com/reference/api/registry/auth/)
inside the proxy. Unrelated hosts remain blind tunnels under the proposed
termination rule in §12.

A managed request gets its upstream authorization from the proxy process
before a challenge can reach the client. containerd's authorizer adds
credentials after a `401` (source: containerd
`core/remotes/docker/authorizer.go`, `dockerAuthorizer.Authorize`).
A local ping and the two paths above need end-to-end checks for each client
and registry the proposal would support (§13).

### 4.2 Exchange a vaulted login for a registry bearer

Use fixed token endpoints: `https://auth.docker.io/token` with
`service=registry.docker.io`, `https://ghcr.io/token` with
`service=ghcr.io`, and `https://{name}.azurecr.io/oauth2/token` with
the matched registry service. The exchange stays inside the proxy process.

Derive the upstream scope from the operation authorized in §7. Ask for
repository pull on reads, repository write on uploads or publication (plus
pull where the registry requires it), and the registry's delete scope on
deletes. Use ACR's own actions where required, such as `metadata_read`
for a tag list. A mount needs both source pull and destination write under
the same selected credential. Grant only that scope to the exchange, and
never treat a registry token scope as a gate decision.

### 4.3 Obtain and retain registry credentials

Where a cloud API issues the registry password, the proxy obtains it after
the gate permits the operation. ECR uses `GetAuthorizationToken` signed
in the target partition and region. Cloudflare uses the account's
credentials route for the managed registry domain, with only the
permissions needed and a short lifetime. The proxy attaches the resulting
Basic login to the registry request.

Keep derived credentials only in proxy process memory. Cache keys include
the vault unlock generation, credential ID and stamp, registry and
operation scope. For a registry exchange, include the token endpoint,
service and exact normalized set of scopes. For ECR, include partition,
region and the approved registry host, even when AWS issues a password
that works at other registries. For Cloudflare, include account, registry
domain and exact permission set. Refresh before expiry. For an exchange
with no expiry, retain it for at most 60 seconds and honor any earlier
known expiry. Require a usable upstream expiry for ECR and cap
Cloudflare's cache at the requested lifetime, or the reported expiry if
earlier.

Cache hits still require the current machine token, credential and
allowlist and gate decision for the request. Deduplicate in-flight mints
only within the same cache key. On any lock, advance the generation, clear
the cache and cancel in-flight mints. A late answer from an older generation
is discarded even after the vault unlocks again. Recheck the generation,
credential stamp and calling token before publishing a cache entry,
returning a login response or attaching a cached secret. Credential
rotation, rule edits and deletion invalidate the affected entries. Strip
secret fields from successful replies and suppress upstream error bodies
that could echo credentials. If the vault locks after a request went
upstream, the proxy can stop forwarding and discard replies. An upstream
write already accepted may have taken effect.

### 4.4 Return placeholders to login tools

**ECR.** Standard `aws ecr get-login-password` calls
`GetAuthorizationToken` in the chosen region without naming the later
Docker hostname. AWS uses the caller's default registry when
`registryIds` is omitted. Select one AWS credential the calling machine
token may use. Match the API endpoint and signing scope to an enrolled
partition and region. The signed enrollment names that credential's default
registry account in the region. Refuse the mint if several credentials
still match. After the AWS gate allows the mint for that credential,
validate the single returned `proxyEndpoint` against that account and
region and the signed registry rule. Return the validated endpoint and
expiry with `authorizationToken` set to base64 of `AWS:<placeholder>`.
The proposed placeholder response covers the default request. Explicit
`registryIds` on an enrolled credential are refused until their semantics
are designed.
[AWS CLI login](https://docs.aws.amazon.com/cli/latest/reference/ecr/get-login-password.html)
[GetAuthorizationToken](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_GetAuthorizationToken.html)

On the Docker connection, enforce the actual destination using the
engine's token and signed rules. For an explicit ECR login carrying a
placeholder, require its credential to match the enrolled default registry
for that host and region. On repository requests, independently authorize
the exact account, region and repository even if the ping was bare.
The password minted by the CLI path is usable in the proxy only for the
validated registry. Another enrolled registry requires its own §4.3
authorization and cache entry.

**Cloudflare.** Match the caller's credential and enrollment to the
account and registry domain named in Wrangler's request. After gate
approval return the validated username and a placeholder password.
Reject unconfigured targets or unexpected responses for either service.
Only a request still authorized under §4.3 gets the placeholder. A
credential that has not opted in retains today's behavior (§4.7).

**Verify the engine separately.** Stock Moby pings `/v2/` for auth
challenges, then can accept an HTTP 200 without sending Basic credentials.
In this flow Docker login stores the placeholder. To verify setup, use
the same engine to pull a known private test image from an enrolled
repository. Check that scro saw the repository request under the expected
engine machine name and credential. A login success alone does not prove
routing or access. The engine can reuse a cached password only once its
own registry request passes §4.3. See §6 for the Wrangler paths.
[Moby loginV2](https://github.com/moby/moby/blob/master/daemon/pkg/registry/auth.go#L61-L116)

### 4.5 Artifact Registry uses a placeholder bearer

For an enrolled repository, require the placeholder of the selected Google
credential. A missing placeholder gets a registry challenge pointing to the
local response on `/v2/token`. Accept that exchange only for a scoped
request whose Basic password or form `password` is the selected
credential's placeholder. Return a bearer placeholder with a bounded
client lifetime. On repository requests, require `Bearer <placeholder>`,
then apply the `gcp` gate before attaching the Google access token (C331).
Unmanaged public reads go upstream bare as in §4.1. A same-host
`/artifacts-downloads/` capability URL goes upstream without authorization
after matching the download path. Its bearer capability is in the URL
(§3.3).

A Docker helper sees only the hostname. A Docker config therefore maps
each Artifact Registry host to one Google credential. The selected root
must also cover the requested repository. For a second root on the same
host, use another Docker config and helper mapping, with the matching
token and configuration for the daemon path. The first release should
refuse ambiguous setup. Automatic root selection within one client config
needs another client flow. Apply the same single-root limit when gcloud's
helper supplies the placeholder.

### 4.6 Choose the credential

Match among credentials the calling machine token may use. Use exact
registry names and signed repository namespace or prefix rules. Normalize
Docker Hub's implicit `library/` namespace first. Docker Hub and ghcr.io
match a namespace or owner. ACR uses the host and repository rules for its
scope map. ECR uses the partition, account and region in the host and the
repository in the path. Cloudflare uses the account in the first path
segment and the repository after it. Artifact Registry uses the project
and repository together with the matching placeholder. Treat conflicting
rules as a setup error, and refuse a request if the match is still
ambiguous. A client-supplied placeholder can confirm the match where the
flow calls for it. It cannot enlarge the machine token's scope.

### 4.7 Keys stored before

Fly's preset already names `registry.fly.io`, and custom credentials can
name registry hosts through their signed allow rules (`namingHost` in
`proxy/internal/proxy/proxy.go`). Enroll the new registry behavior by
adding explicit registry rules at store time or in Edit rules
(`credential.set_rules`, C205). Until then the existing rule and injection
behavior applies. In particular, a Cloudflare credential without the new
rules still returns a real password to Wrangler (§2).

## 5. `docker-credential-scro`

A credential helper answers the docker CLI's `get` with a user name and a
secret for one registry, and handles `store` and `erase` when a login is
written or removed (source: docker/docker-credential-helpers
`credentials/credentials.go`, `HandleCommand`). The CLI asks it per
registry host, never per repository or action. What it could answer:

- **The real secret.** The proxy process never releases a stored secret
  (`proxy/PRODUCT.md`). Rejected.
- **A derived credential** the proxy process mints on request: a bearer,
  an ECR password, a Cloudflare password. It needs no change to the daemon,
  the cheapest setup of all, and C534 allows a short-lived secret under a
  lifetime cap. But the helper is asked per host, so what it hands out must
  cover every repository and action the key reaches, for its lifetime: 12
  hours on ECR (5 minutes with a global token), as long as asked on
  Cloudflare, unverified on Docker Hub. The gate then decides only the mint,
  never a push: one approval covers whatever the credential does until it
  expires. It is `docs/ghcr-preset.md` option B. Rejected (option B of §9).
- **A placeholder.** A client can use it where the proxy recognizes the
  corresponding login or token flow:

  | Registry | Where a placeholder travels | Works |
  |---|---|---|
  | ECR, Cloudflare, Fly | ECR and Cloudflare login tools hand it to Docker for storage. Docker may complete the ping without sending it. | Verify the engine with a private pull (§4.4). Fly keeps its existing flow. |
  | Artifact Registry | `Basic` to `/v2/token`, then `Bearer` on every request (4.5) | yes, and needed: C331 takes only the placeholder |
  | Docker Hub, ghcr.io, ACR | nowhere under 4.1; after an escaped challenge, only to the token endpoint, as a GET with Basic or a form `POST` with `password=` (source: containerd `core/remotes/docker/auth/fetch.go`, `FetchTokenWithOAuth`) | managed exchanges stay inside the proxy (§4.2); unmanaged anonymous pulls use §4.1 |

So the helper attaches nothing itself. It has four jobs:

1. **It gives Artifact Registry its placeholder** (4.5) where gcloud's
   helper is not set up.
2. **It keeps real logins out of the credential store.** `scro setup
   docker` writes `credHelpers` entries naming `scro` for the registry hosts
   of the machine's credentials that no vendor helper already serves.
   Use `https://index.docker.io/v1/` as the Docker Hub `credHelpers` key.
   The current Docker CLI normalizes `docker.io` and `index.docker.io`
   to this key before selecting the helper.
   [Docker CLI config](https://github.com/docker/cli/blob/master/cli/config/configfile/file.go#L21-L46)

   A `docker login` to one of them, by the agent or by a tool such as
   Wrangler, calls the helper's `store`, which keeps a placeholder and
   refuses anything else with a `scro:` message that says to store the key
   in the vault. Docker writes to the helper before it writes the file, so a
   refusal leaves nothing behind (source: docker/cli
   `cli/config/credentials/native_store.go`, `Store`).
3. **It marks the route for `scro doctor`.** A `credHelpers` entry naming `scro` identifies the active route. Other
   stores and inline credentials still need checking (§8).
4. **podman reads it too**, since podman honors `credHelpers` (§1).

Its `get` returns the placeholder configured for that host. `erase` cannot
remove another helper's stored login. Before changing the helper mapping,
setup checks for a stored login using §8.2. If it finds a login, it asks
for cleanup with the old mapping in place. If it cannot check an old store,
it asks the person to check that store before switching.

The vendors' helpers stay where they are set up:
`docker-credential-ecr-login` gets the placeholder from 4.4, and
`docker-credential-gcloud` from gcloud's placeholder file.

## 6. The daemon path

The registry requests come from the daemon, so the daemon needs the proxy,
the CA and a machine token. `docs/ghcr-preset.md` §5.3 has the
Linux steps. Per setup:

| Where the pull runs | Proxy | CA | Admin | Restart |
|---|---|---|---|---|
| dockerd on Linux | an `EnvironmentFile=` drop-in, or `daemon.json` `proxies` ([daemon proxy](https://docs.docker.com/engine/daemon/proxy/)) | `SSL_CERT_FILE` in the same file: the system roots plus the proxy CA | root | dockerd; running containers stop unless `live-restore` is on |
| rootless dockerd | the same, under `~/.config/systemd/user/` | the same | none | the user's dockerd |
| a BuildKit container | `-e HTTPS_PROXY`, as built for Fly (`gate/skills/scro/references/fly.md`) | a mounted copy of the bundle | none | none |
| podman, crane, oras, skopeo on Linux | the env file, under `scro run` | the env file | none | none |
| Docker Desktop | Settings, Resources, Proxies, "Containers proxy", manual `https://host:port`; for Basic proxy auth Desktop "prompts for credentials and caches them in the OS credential store" ([settings](https://docs.docker.com/desktop/settings-and-maintenance/settings/)) | the proxy CA in the System keychain, set to "Always Trust" ([CA certificates](https://docs.docker.com/engine/network/ca-certs/)) | an admin password | Desktop |

**Docker engine.** Wrangler's Dockerfile flow uses the engine selected by
its Docker CLI. Wrangler runs `docker login`, then tags and pushes through
that engine ([login.ts](https://raw.githubusercontent.com/cloudflare/workers-sdk/main/packages/containers-shared/src/login.ts),
[build.ts](https://raw.githubusercontent.com/cloudflare/workers-sdk/main/packages/containers-shared/src/build.ts)).
Use a Linux engine configured as above, reachable locally or via the
selected Docker context. Verify that both the CLI's Cloudflare API calls
and the engine's requests go through scro before enrolling the credential.
A separate BuildKit builder does not handle that engine's `docker push`,
including `wrangler containers push`.

**macOS.** Without system-wide CA trust, use the configured Linux engine
for Wrangler's Dockerfile flow, or use a separately configured BuildKit
builder with a registry exporter (`buildx build --push`) to push the
image. In the second flow, set Wrangler's `image` to that published
registry reference (prefer an immutable digest where supported), then
deploy. Cloudflare documents prebuilt image references without Docker at
deploy time. Verify the BuildKit exporter and the chosen image reference
with Cloudflare before advertising support. The BuildKit route covers its
own builds and registry exports. Docker Desktop's `docker pull`,
`docker push` and pull-on-run still use Desktop's engine. Use crane or
skopeo under `scro run` for separate private pulls.
[Docker container driver](https://docs.docker.com/build/builders/drivers/docker-container/)
[Cloudflare image management](https://developers.cloudflare.com/containers/guides/image-management/)

Docker Desktop documents System keychain trust for an intercepting proxy.
That changes `proxy/PRODUCT.md`, "Machine". Verify Desktop's proxy path
for login, pulls and pushes before offering that configuration (§12).
A podman machine on macOS needs the proxy and CA inside its VM. Its
setup is unverified (§13).
[Docker Desktop CA certificates](https://docs.docker.com/engine/network/ca-certs/)

**Machine identity.** The proxy sends the machine name of the token the
daemon actually used, or the builder's token for its own requests. Policy,
grants, one-shot approval replay and polling follow that identity
(`Token.CanonicalAgentID`, `proxy/internal/proxy/terminated.go`,
`gate/apps/web/src/server/agent/approvals.ts`, and GLOSSARY "machine
name"). A request from a shared engine is attributed to the
engine's token, regardless of which Docker client initiated it. A shared
machine name implies shared authority to retry. Use separate engines or
builders per agent or trust group when approval isolation matters.

The daemon uses a separate machine token with a signed scope covering
credential ID, registry host and repository or operation. Enforce it at
CONNECT, credential selection and before injection even when a host
matches. Allow only explicitly delegated status polling on the control
path. Current token membership (`Token.MayUse`) grants access by
credential ID. AWS, Google and Cloudflare credentials shared with API
hosts therefore need the new restrictions before a daemon token can be
called registry-only. Mint calls made internally by the proxy are limited
to the prerequisites of the permitted registry request. The daemon token
itself cannot call cloud APIs with that credential.

Proposed polling for the separate identity: the owner pairs the agent
machine with the dedicated daemon machine in signed configuration. A
paired agent may read the status of that daemon's individual registry
approval by its exact ID using `scro approval wait <apr_id>`. The pairing
grants neither approval nor withdrawal authority, bulk status access, nor
use of the daemon token. Retry through the same daemon and machine
identity under §7. Pair only one agent machine or a single trust group
to a daemon. The existing API needs this new authorization check.

A root-owned daemon proxy file limits ordinary file reads. Anyone with
access to a rootful Docker socket has root-equivalent access and can use
the daemon's registry authority. Limit daemon access to the same trust
group or isolate the daemon. The scope is enforced at scro even if the
daemon's token is copied.
[Docker Linux post-installation steps](https://docs.docker.com/engine/install/linux-postinstall/)

**Traffic.** A routed daemon sends registry traffic through the scro VM,
including blind tunnels for unrelated registries, unless configured
otherwise. Anonymous Docker Hub traffic may share the VM's rate limit.
Set `NO_PROXY` only for hosts with no managed routes and, if the owner
chooses direct blob downloads, approved blob hosts (§12). It works
by hostname, so a host that also serves managed repositories stays routed.

## 7. Push and delete

[OCI Distribution](https://github.com/opencontainers/distribution-spec/blob/main/spec.md)
distinguishes blob upload from manifest publication. Use one classifier
across the proposed registry gates. Fly retains its existing policy
(`docs/design/fly.md` §7).

| Row | Routes and policy | Default |
|---|---|---|
| `read` | `GET` and `HEAD` on blobs, manifests, tags and referrers. Apply §4.1 to pings and catalog, and §4.5 to Artifact Registry downloads. | allow within scope |
| `image.upload` | Blob upload start, status, append, completion and cancel. Require destination write even on an upload-status `GET`. Mount also requires source read under the same credential. Stream the body only on the supported blob routes below. | allow within scope |
| `image.push` | Every manifest `PUT`, by tag or digest, including an index, an artifact with a `subject`, and a referrers fallback index. | ask |
| `image.delete` | Supported manifest, blob or tag `DELETE`. | ask |

- **Gate scope.** Docker Hub, ghcr.io and ACR get separate policies on a
  shared classifier, with rules by host and repository. ECR, Artifact
  Registry and Cloudflare add these operations to their existing gates.
  Cloudflare maps publication to `worker.deploy`; its approval also
  names the repository. Bind the selected credential and repository to
  the decision. A cross-repository mount checks the source read and
  destination write together before sending it. One credential must
  cover both even if the registry accepts `from` as optional. Require an
  explicit source or deny the mount. On upstream `202`, handle the
  response as a destination upload session.
- **Manifest effects.** A digest PUT publishes an object retrievable by
  digest. The OCI spec also describes attaching tags with repeated
  `tag` query parameters on a digest PUT, and a manifest's `subject`
  can add a referrer. Show destination, reference, any associated tags
  and the subject on the approval. Bind the entire buffered manifest,
  URL with all accepted tag parameters, and relevant headers to the
  approval and replay. Deny unknown modifiers. Apply this to fallback
  referrer indexes as well as native referrers. Multiple manifests in one
  image push may each ask. An approval for one manifest does not silently
  cover others. On ghcr.io, publication can run a `registry_package`
  workflow with the repository's secrets (`docs/ghcr-preset.md` §3.3).
- **Supported uploads.** Classify a single monolithic `POST` with
  `digest`, an empty start `POST` followed by a monolithic closing
  `PUT`, and, where supported, the `POST`/`PATCH`/`PUT` sequence
  for chunked uploads. Authorize status `GET` and cancel `DELETE` on
  the returned session URL. Preserve `Location` query state and the
  digest and range headers the upstream uses. Check each returned
  upload location stays on the configured registry and is bound to the
  same repository, credential and initiating machine. Refuse other
  locations until the preset has a verified route for them.
  After a range error, a compatible client can query the status, use
  the returned range to continue or start clean if the upload expired.
  Advertise resume only after the client and registry pass that sequence.
  Artifact Registry supports monolithic uploads only. Verify which POST
  or PUT forms each registry accepts and what locations it returns
  before enabling the matching routes (§13).
  [Artifact Registry upload limits](https://cloud.google.com/artifact-registry/docs/docker/pushing-and-pulling)
- **ACR's own routes.** Classify scoped `GET /acr/v1/**` as reads and
  tag deletion as `image.delete`. Repository deletion destroys a whole
  store and is locked. Deny unclassified writes.
- **Return an approval ID immediately.** A registry ask returns
  `{"errors":[{"code":"DENIED","message":"scro: … (approval apr_…); run scro approval wait apr_…, then retry the same push"}]}`
  with the actual ID and operation. The agent waits under the daemon's
  machine name or the paired status access in §6, then retries through
  the same daemon or builder. An exact replay uses the approval. If the
  client rebuilds a different manifest it must ask again. Check whether
  the client preserves the refusal and whether it resumes or reuploads
  blobs. The proposed per-host hold leaves Cloudflare and Google's API
  holds in place and avoids containerd's 30-second header limit (§2).
- **Cloudflare deployment.** The login API can retain its existing
  approval and return the placeholder under §4.4. That approval does
  not name the manifest or belong to the daemon's machine. A registry
  publish still needs its own decision under the registry identity.
  The prebuilt flow completes the push approval before Wrangler deploys
  the Worker. For the Dockerfile flow, if a push asks or fails, check the
  active Worker version, image and rollout before retrying. With default
  scheduling the new Worker can already be active while its container
  image is still pending. A retry that changes the tag or manifest needs
  a fresh decision. Do not promise a one-approval deploy or assume an
  interrupted deploy is safe to rerun unchanged.
  [Cloudflare deployment order](https://developers.cloudflare.com/containers/guides/deploy/)

- **Deletes per registry:** Docker Hub a manifest by digest; ACR manifests,
  blobs and tags; ghcr.io, ECR and Artifact Registry unverified. ghcr.io
  restores a deleted version within 30 days (`docs/ghcr-preset.md` §3.3);
  restores elsewhere are unverified.
- **Out of scope:** the vendors' management APIs, where repositories are
  made and removed: `hub.docker.com`, `artifactregistry.googleapis.com` and
  Azure's `management.azure.com`. ECR's API host joins the `aws` gate for
  `GetAuthorizationToken`, and the gate's every-operation test then makes
  each other ECR operation take a row or a stated reason to stay
  unclassified, `DeleteRepository` and `SetRepositoryPolicy` among them
  (`gate/packages/core/src/aws/classify/every-operation.test.ts`); that
  table is the AWS gate's to design (`gate/docs/design/aws-gate.md`).

## 8. `scro doctor` and `scro key import`

### 8.1 Walk-through

Suppose Maya uses Docker Desktop on a Mac and dockerd on a Linux agent
factory. The Linux config holds an inline ghcr.io login that doctor reports
today. The Mac config has empty `auths` entries for Docker Hub and ghcr.io,
a global store, and helpers for ECR and Artifact Registry. Doctor's
current Docker check sees none of those Mac logins (§2).

1. The Stage 1 check treats the markers as candidates. It can discover
   a store-only ghcr.io entry through the store's `list`, and confirms
   each login through a supported `get`. If access is unavailable it
   reports a note. It also checks the ECR helper's cache for a live
   password and reports gcloud's source credentials where they live.
2. Once Stage 2 supports her registries, Maya stores narrow Docker Hub
   and ghcr.io tokens and enrolls the
   ECR repository on her AWS key. She removes the confirmed logins
   with `docker logout` and `docker logout ghcr.io` under the old
   Docker config and removes the confirmed ECR cache file.
3. She runs doctor again before configuring the new helpers. If a
   different store still holds a login, she removes it there. Then setup
   routes her Linux engine and Mac builder, and doctor checks the new
   configuration. A later login routed to the scro helper can store
   only the expected placeholder.

### 8.2 Evidence, lookup and cleanup

- **Inline evidence.** Inspect the active Docker config (including
  `DOCKER_CONFIG`), supported podman auth files, and Docker's
  `DOCKER_AUTH_CONFIG` where the client honors it. Decode an inline
  login and check for a real secret, including an identity token or a
  login shadowed by a helper. Check supported credential caches such as
  ECR's `cache.json` for unexpired, non-placeholder logins. An empty
  `auths` entry is evidence only of a possible login.
- **Store lookup.** Docker resolves a per-host `credHelpers` entry
  before its default store. Check those mappings and the configured
  or platform-default store where used. With an explicitly supported,
  trusted helper, enumerate host keys via `list` so store-only logins
  can be found, and check the exact key via `get`. Merge keys from the
  config, store and helper mappings for lookup. A successful `get`
  with a nonempty secret that is not a placeholder confirms a bypass.
  Keep the result in memory only and never print a value or username.
  Use a bounded, user-authorized lookup where the helper can prompt.
  Unknown helpers, skipped checks and access errors are notes. A
  successful lookup with no login is not a bypass. `ecr-login` and
  `gcloud` can derive credentials on demand, so inspect their underlying
  files and caches instead of invoking them to prove a login exists.
  [Docker native store](https://raw.githubusercontent.com/docker/cli/master/cli/config/credentials/native_store.go)
- **Cleanup.** A confirmed bypass gives exit 2 and a one-step remedy
  after the needed key is vaulted. For a login in Docker's active
  store, use `docker logout HOST` or `docker logout` for Docker Hub,
  under the config that selects that store. Docker erases through
  the selected helper; changing the mapping first can leave the old
  item behind. For a shadowed inline entry, remove that entry from the
  file. For a confirmed login in a shadowed store, remove its exact
  entry using that store's supported removal action. Use `podman logout
  HOST` with the matching auth file for an active podman login, remove
  the ECR cache file, or unset `DOCKER_AUTH_CONFIG` for the corresponding
  confirmed source. Recheck the same source after cleanup. Docker Hub
  logout also invokes its OAuth logout handler. Provider revocation
  and coverage of older token records are separate checks (§13).
  [Docker logout](https://raw.githubusercontent.com/docker/cli/master/cli/command/registry/logout.go)
- **Result.** Notes alone do not change the exit status. A marker,
  helper name or inability to inspect a store cannot prove a bypass
  or that the store is clean.

### 8.3 Import

Proposed: list confirmed Docker and podman logins as left-behind sources
with the cleanup step, as import does for gh (C452). Show notes for
unchecked sources. A login may carry a broad account password or short-lived
registry token. Offer the preset's narrow token path first. Inline import
remains open (§12). Import from a helper or OS credential store
would require a separate design.

## 9. Options considered

Sizes are estimates, relative to the ghcr doc's option C for one registry
(`docs/ghcr-preset.md` §5.5), called one unit.

| Option | What reaches the machine | Build | Setup per machine |
|---|---|---|---|
| A. Logins outside scro, doctor extended | every login, as today | doctor's rules (§8.2): under a unit | none, or `docker logout` |
| B. A helper hands out derived credentials | a bearer or password per registry host, for every repository the key reaches, 5 minutes to 12 hours | the helper, and a mint route per registry in the proxy process: about a unit | `scro setup docker`; no daemon change |
| C. The proxy process attaches, pull only | signed blob URLs (§3) | §4's blocks with no gate on Docker Hub, ghcr.io and ACR, read rows in the cloud gates, the helper, doctor and daemon-token scope. Re-estimate after the shared daemon design | the daemon path (§6) |
| D. C plus push and delete | the same | C, plus the shared registry gate module and its three gates, stream routes per host, `image.push` and `image.delete`, per-host hold, and approval and retry work. Re-estimate once daemon scope and client compatibility are verified | the same |
| E. A cloud pull-through cache | an ECR or Artifact Registry credential, behind scro | C for that cloud | the person sets up the cache upstream |

- **A** removes no bypass. It tells the person what bypasses scro.
- **B** is the cheapest to set up, and every credential it hands out works
  without scro for its lifetime, on every repository the key reaches, and
  the gate never sees a push (§5).
- **C** stores Docker Hub, ghcr.io and ACR credentials without a gate. A
  gate added later reaches each only when its owner adds it in Edit rules
  (C366), one credential at a time; until then each keeps working ungated,
  with C315's notice.
- **E** is a variant of C, not a build: the person keeps Docker Hub's and
  ghcr.io's tokens in their cloud, behind ECR pull-through cache rules
  (§3.4) or Artifact Registry remote repositories (unverified).
- The ghcr doc's pull-through mirror on the scro VM stays rejected
  (`docs/ghcr-preset.md` §4 E).

## 10. Accepted rollout

### Stage 1 · Report saved logins

Ship doctor's evidence and cleanup rules (§8.2) independently of the registry
proxy work. Confirm saved logins before reporting a bypass. Report unchecked
sources as notes. This stage covers detection and cleanup guidance.

### Stage 2 · Route pulls, publication and deletion through scro

Build the shared repository selection, classifier and upload rules,
machine-token scope and status polling, manifest approval and retry,
registry denials, header forwarding, helper and setup. Keep registry logins
in the proxy process and enforce the daemon token's registry scope (§6).
Apply policy to every manifest publication, including digest pushes and
referrers, and every supported delete (§7). This brings stored registry
credentials under policy from their first store (C366). Fly's stream routes
supply the starting point for supported blob uploads (C433).

Verify login, assisted retry and uploads with a test registry before
enabling a provider. Start with Cloudflare if both the configured Docker
engine and prebuilt-image workflows in §6 pass verification. Start with
ECR otherwise. Cloudflare enrollment replaces the password delivered to
Wrangler with a placeholder. ECR needs its API host in the sigv4 host table
and AWS gate, the scoped login response in §4.4, and the registry host
mapped to the AWS gate with Basic authorization inside the proxy process.

Verify authenticated and anonymous reads on the same host, Basic and Bearer
flows, multi-manifest pushes and retries, cross-repository mounts and lock
during a mint. Review the approval and policy screens with the design and UX
owner (`AGENTS.md`, "Workflow"). When the gates are implemented, document
their IDs under `credentials_by_gate` and consider aggregate pull and push
counters (`docs/design/telemetry.md` §2).

## 11. Relationship to the ghcr.io proposal

The accepted design supersedes the [earlier ghcr.io proposal](../ghcr-preset.md)'s
pull-only recommendation. The ghcr.io preset will carry its gate from the
first store and follow the publication, upload and deletion rules in §7.
The earlier proposal retains its registry research, the Linux setup sketch
and the open question about configuring owner namespaces. Fly's stream
routes do not establish ghcr.io support. Verify its routes and clients
before enabling it (§13).

Before implementing, update the glossary entries for affected behaviors,
including stream routes, holds, token scope, bypass detection and credential
sources. Define any new product term there before using it in the
implementation or user docs.

## 12. Open implementation choices

- **Which machines should scro terminate registry traffic for?** Recommended:
  terminate registry and associated auth endpoints only for tokens with
  signed rules for the registry. Preserve anonymous reads of unmanaged
  repositories on the same connection (§4.1).
- **Should setup write the Linux engine configuration or print the steps?**
  Recommended: write the selected client helper configuration after cleanup,
  and print the engine steps for the operator. Automatic engine setup needs
  the operator's admin access and may restart the engine.
- **Should import upload confirmed inline Docker logins?** Recommended:
  report confirmed logins with removal steps and tell the person how to
  vault a narrow replacement. Keep uncertain matches as notes either way.
- **Should blob bytes go through the scro VM?** Recommended: route them
  through the VM and document direct access to verified separate blob hosts
  where available. Keep same-host registry downloads routed.
- **May Docker Desktop use system-wide trust for the proxy CA?**
  Recommended: preserve process-local trust. Use a configured Linux Docker
  engine for Wrangler's Dockerfile flow, or push with BuildKit separately
  and deploy a prebuilt image. System-wide trust would change the product
  rule and still needs Desktop login, pull and push verification.
- **Which providers follow the first Stage 2 provider?** The later order
  remains open. Artifact Registry needs the local placeholder token
  response and single-root checks per host and Docker config. Docker Hub,
  ghcr.io and ACR need their gates and exchanges. Each provider needs its
  client and route checks before enrollment.

## 13. Unverified points

- Each client's local ping, mixed managed and anonymous pulls, and
  challenge handling (§4.1).
- That ECR's registry host reads no SigV4, and that its blob `GET`s
  redirect to the layer bucket, and for how long (3.4).
- ECR's `DELETE` on a manifest, and which IAM action it needs.
- Whether the ECR token dies with the STS session that minted it.
- Whether Cloudflare's registry redirects blobs, takes the API token
  directly, and how long its credentials may live (3.6).
- Docker Hub's authenticated token lifetime, and its anonymous rate-limit
  window: the docs say 6 hours, the header one hour (3.1).
- Artifact Registry's registry `DELETE`, and what `docker-credential-gcloud`
  answers under `scro setup gcloud` (3.3).
- ACR's authenticated access token lifetime, and whether a non-Entra token
  works as Basic directly on registry routes (3.5).
- The supported monolithic and chunked upload shapes, returned
  `Location`s, resume sequences, and exact approval retries per client
  and registry (§7).
- Whether ghcr.io fires `registry_package` on an untagged version (§7).
- Docker Desktop login, pull and push through "Containers proxy", and
  the proposed BuildKit-to-prebuilt Wrangler and configured-engine flows
  through scro (§6).
- Docker Hub logout coverage for old OAuth and auto-generated token
  records, and provider revocation (§8.2).
- Whether older Docker CLIs and other clients use the same Docker Hub
  helper key as the current upstream Docker CLI (§5).
- How a podman machine on macOS takes the proxy and CA (§6).
- That the ECR helper's and gcloud's helper's placeholders round-trip as
  4.4 and 4.5 say; neither was run through a proxy process.
- Whether `docker-credential-osxkeychain` `list` or `get` ever prompts.
