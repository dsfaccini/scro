# Fly.io through scro: the gate `fly`

**Status: approved by the product owner (2026-12-01), being built (§14).**
It follows the Cloudflare design (`docs/design/cloudflare.md`, cited as CF§)
wherever Fly.io allows, and says where it departs. §13 holds the owner's
answers.

"Verified" means read or run this session (2026-12-01): flyctl `v0.5.21`
(`5e8fc73`, the release of 2026-12-01), the `fly-go` `v0.12.10`, `macaroon`
`v0.3.3` and `depot-go` `v0.5.4` it pins, the Machines API OpenAPI
([`openapi.json`][mapi-spec], 104 operations, SHA-256 `ea1ddfff…`), and the
Fly docs linked below. "Inference" marks the rest.

## 1. What flyctl talks to

flyctl reads its token from `FLY_ACCESS_TOKEN`, then `FLY_API_TOKEN`, then
`access_token` in `~/.fly/config.yml` (`internal/config/config.go`), and
reaches these hosts:

| Host | What | Auth |
|---|---|---|
| `api.fly.io` | `POST /graphql`: 62 mutations, 32 queries, no subscription, by anonymous introspection on 2026-12-02 (`fly-go`'s `schema.graphql` lists 141 and 39) | `FlyV1 {macaroons}`, or `Bearer {token}` |
| `api.fly.io` | `/api/v1/**`: REST with no published spec, about 45 paths flyctl builds (`internal/uiex`): builds, releases, organizations, Managed Postgres, app logs | `Bearer {token}` |
| `fly.io` | `GET /api/v1/organizations/{org}/billing{,/usage,/spend_alert}`: read-only billing routes flyctl's `fly billing` and `fly billing usage` call (`internal/uiex/billing.go`) | `Bearer {token}` |
| `api.machines.dev` | `/v1/**`: the Machines API, 104 operations in its OpenAPI | `FlyV1 {macaroons}` |
| `registry.fly.io` | Docker registry v2. `GET /v2/` answers `401` with `Basic realm="flyio-registry.fly.dev"` (verified): basic auth on every request, user `x`, password the token, no token exchange | Basic |
| Fly's WireGuard gateways | 6PN, the org's private network: UDP, or WireGuard framed in a WebSocket | a WireGuard peer key |
| `api.depot.dev`, Depot builders | Remote builds (§7) | a Depot build token |
| `flyctl-metrics.fly.dev` | Usage metrics, with `Authorization: Bearer {token}` (`internal/metrics/db.go`) | the token |
| `clientsdk.launchdarkly.com` | Feature flags; no token | none |

Overrides: `FLY_API_BASE_URL`, `FLY_FLAPS_BASE_URL`, `FLY_REGISTRY_HOST`,
`FLY_METRICS_BASE_URL`; `FLY_SEND_METRICS=0` stops the metrics;
`FLY_NO_UPDATE_CHECK=1` the update check.

## 2. The four checks

### 2.1 GraphQL tells operations apart by root field

A path allowlist sees one `POST /graphql`. The gate parses the document with
the `graphql` package the gate already uses for GitHub (`graphql@17`), checks
it against the vendored schema, and reads each root field of a mutation as
one action: `createLimitedAccessToken`, `addWireGuardPeer` and
`issueCertificate` are rows of their own (§6.4). flyctl sends named
operations, but the name is the client's text and decides nothing.

`fly tokens create {org,deploy,ssh,machine-exec,readonly,wireguard}` all call
`createLimitedAccessToken`, then attenuate the answer offline
(`internal/command/tokens/create.go`, verified). The Machines API mints too:
`POST /v1/apps/{app_name}/deploy_token`, `/v1/tokens/oidc`, `/v1/tokens/kms`.

### 2.2 Macaroons and the placeholder

A Fly token is a macaroon, `fm2_…`, usually with discharge tokens after it,
comma-separated, and `FlyV1 ` in front ([tokens][fly-tokens]). Whoever holds
one can attenuate it offline: add caveats (an app, an expiry, a mutation list)
and get a token Fly accepts, with no API call (`macaroon` README;
`tokens attenuate`). What that means here:

- **The placeholder is not a macaroon, and must not look like one.**
  `tokens.Parse` reads a token with the prefix `fm1r_`, `fm1a_` or `fm2_` as a
  macaroon and anything else as a legacy user token (`fly-go`
  `tokens/tokens.go`, verified). The default placeholder `scro` is the
  latter, so flyctl sends `Authorization: Bearer scro` on every host, parses
  nothing, prunes nothing and fetches no discharge. A placeholder shaped
  `fm2_…` would be pruned as unparseable before the first call.
- **The agent cannot attenuate what it does not hold.** `fly tokens
  attenuate`, `tokens create readonly --from-existing` and the offline step of
  `tokens create ssh` fail on the placeholder. Nothing leaks.
- **A minted token is unbounded once out.** Its holder derives copies offline
  that scro never sees; only revoking it upstream ends them. So every route
  that answers a token is locked (§6.4).
- **A leak of the vaulted token is contained only by revocation.** Fly has no
  IP caveat (the caveat list in `macaroon/flyio/caveats.go`: organization,
  apps, volumes, machines, feature sets, mutations, commands, clusters,
  storage objects, roles, `FromMachine`, `FlySrc`, network names, plus
  `ValidityWindow`). So the backstop that C67 gives AWS keys and an IP filter
  gives a Cloudflare token (CF§2) has no Fly equivalent. An expiry is the one
  bound the person sets: the credential form asks for one.
- **Later:** the proxy holds the real macaroon, so it could attenuate it per
  request, to the app and the minute the gate allowed. Not in this design (§12).

### 2.3 WireGuard: which commands need 6PN

flyctl brings up its agent (`fly agent`) and a WireGuard tunnel into the
org's 6PN for (verified, callers of `agent.Establish` and
`apps.BuildContextForApp`):

- `fly ssh console`, `ssh sftp`, `console`, `proxy`, `machine proxy`, `mpg
  proxy` and `connect`, `redis proxy` and `connect`, `dig`, `ping`, `doctor`,
  `apps move`, `apps restart`, `image update`, and the legacy `fly postgres`
  commands (`create`, `connect`, `attach`, `db`, `users`, `failover`, …);
- `fly logs`: it tries NATS over 6PN, and falls back to polling
  `GET /api/v1/apps/{app}/logs` (`internal/command/logs/logs.go`);
- `fly deploy` only with the legacy org builder, a Fly app reached over
  6PN: `--depot=false` and no managed builder. Depot, managed, BuildKit and
  local builds never use WireGuard (`imgsrc/resolver.go`, `UsedWireguard`).

The tunnel needs a peer: `addWireGuardPeer` registers a key flyctl
generated, and the agent stores it in `~/.fly/config.yml`
(`wire_guard_state`). That key reaches every 6PN address of the org, over UDP
to Fly's gateway, with no proxy. `fly ssh console` also takes an SSH
certificate from `issueCertificate`. Both are credentials that work without
the proxy, so both are locked (§6.4), with `createDelegatedWireGuardToken` and
`establishSshKey`. The WebSocket fallback (`WSWG`, `fly wireguard websockets
enable`, always in CI) frames the same WireGuard in a WebSocket that honors
`HTTPS_PROXY`, but still needs the peer.

**Token mode**, new in flyctl (`wg/token.go`, `agent/server/tokenmode.go`),
needs no registered peer: the gateway authenticates the WebSocket with the
macaroon, and flyctl also sends it in the upgrade's `Authorization` header "so
a transparent proxy in front of the gateway can add or replace the
credential". But flyctl uses token mode only for a session with macaroons, so
never with the placeholder, and it refreshes the session in band, with the
token inside a frame. A later design could carry it (§12); it would hand the
agent the org's whole 6PN for the tunnel's life.

So through scro, every command above fails at the locked mutation, with a
`scro:` message that names the alternative. `fly machine exec` runs a command
over the Machines API (`POST …/machines/{machine_id}/exec`), which the gate
asks for (§6.4), and covers `fly ssh console -C '…'`.

### 2.4 `HTTPS_PROXY` and the CA

- flyctl's API clients (`fly-go`, flaps, `uiex`, metrics) use
  `http.DefaultTransport`, which reads `HTTPS_PROXY` (verified). The
  WebSocket WireGuard dial sets `Proxy: http.ProxyFromEnvironment`.
- flyctl is built with Go 1.27.3 (`go.mod`), which honors `SSL_CERT_FILE` on
  macOS as on Linux (`proxy/README.md`, read in Go's source, not tested). The
  setup lines set it. The e2e verifies both.
- **What goes around the proxy:** UDP WireGuard; `depot-go`'s builder
  connection, a raw `net.Dial("tcp", addr)` (`machine/machine.go`, verified);
  a push by the Docker daemon, which reads its own proxy settings, not the
  shell's (§7); and flyctl's trace export, plain HTTP to
  `fly-otel-collector-prod.fly.dev:4318` with the token flyctl holds in
  `authorization` (`internal/tracing/tracing.go`), which `HTTPS_PROXY` does
  not cover. Through scro that token is the placeholder (§9, C440).

## 3. What the gate adds to a Fly token

A token narrows to an org (`fly tokens create org`), one app (`deploy`), read
only (`readonly`), SSH, or exec of named commands ([tokens][fly-tokens]),
with an expiry. Inside that scope a token cannot:

- tell create from destroy: an org token both deploys and runs `fly apps
  destroy`, which takes every Machine, volume and secret with it;
- keep secret values unread: `GET /v1/apps/{app}/secrets?show_secrets=true`
  answers each secret's `value` (OpenAPI `AppSecret`, verified);
- stop minting: an org or deploy token mints deploy tokens and WireGuard
  peers, which deploy tokens are documented to reach;
- ask the person per request, with what the request changes in front of them.

The gate adds those; the token stays the outer bound. Advice: an org token
with an expiry, or a deploy token for an agent that only deploys one app. The
login token of `fly auth token` is short-lived ([tokens][fly-tokens]), and the
gate cannot use one that expires under it.

## 4. Summary of the gate

1. **One gate, `fly`, on the preset `fly`,** for `api.fly.io` (GraphQL and
   `/api/v1/**`), `api.machines.dev`, `registry.fly.io` and `fly.io`
   (read-only billing `GET`s under `/api/v1/organizations/{org}/billing`).
2. **Model data:** the GraphQL schema from `fly-go` and the Machines OpenAPI,
   vendored at pins; the REST paths flyctl builds as hand rows.
3. **GraphQL:** each mutation root field is one action; a query is `read`
   unless its selection reaches a swept field, then `secret.read`.
4. **Defaults:** reads `allow`; writes `ask`; a deploy, `exec`, secret reads
   and public network changes `ask` and high-impact; minting, 6PN access and
   access grants locked; destroying an org, a Postgres cluster or an app that
   holds a volume locked, and an app with no volume `ask`; anything the
   models do not name `deny`.
5. **Rules name orgs by slug and apps by name.** Every Machines API path
   carries the app; a GraphQL input carries `appId`, the app's name.
6. **A deploy asks once:** its first ask's approval page opens with a grant on
   that app picked (CF§8.7, C386), so the Machine updates of one `fly deploy`
   pass under it.
7. **Remote builders are refused with a reason** (§7): they push with the token
   the agent holds, which is the placeholder.

## 5. Custody and the proxy path

### 5.1 The credential and its injection

- **A new scheme, `flyv1`:** `Authorization: FlyV1 {secret}` on `api.fly.io`,
  `api.machines.dev` and `fly.io`. flyctl itself sends `FlyV1` for a macaroon on GraphQL
  and the Machines API (`GraphQLHeader`, `FlapsHeader`), so Fly takes it on
  both, and `fly.io`'s read-only billing routes accept the same token. The placeholder is read after `Bearer` or `FlyV1`, since flyctl sends
  `Bearer scro`.
- **On `registry.fly.io`:** `basic` with name `x`, flyctl's own
  (`registryAuth`, `imgsrc/docker.go`).
- **The stored secret is the macaroons, without the scheme.** People paste
  `FlyV1 fm2_…`; the credential form and the import strip a leading `FlyV1 `
  or `Bearer `, as `tokens.StripAuthorizationScheme` does, and refuse a value
  whose first macaroon is not `fm1r_`, `fm1a_` or `fm2_`.
- **Placeholders:** `FLY_API_TOKEN` and `FLY_ACCESS_TOKEN`, value `scro`.
  Of several Fly tokens on one machine token, such as two orgs', the
  placeholder the request carries picks one, so each needs placeholder names
  of its own (`409 name_taken` on a shared one). **Setup lines:** `FLY_SEND_METRICS=0`, since the metrics post carries the
  token to a host with no credential, and `FLY_NO_UPDATE_CHECK=1`.
- **Credentials stored before the gate:** none; no `fly` preset exists, so an
  install never stored one with another gate (C320).

### 5.2 The floor

The preset's deny rules hold for a credential whatever its gate, and narrow
with the gate to what the gate locks or denies (C355):

- `POST /api/v1/sessions` (email and password login, answers an access token,
  `fly-go` `client.go`) and `/api/v1/cli_sessions/**` (the web login);
- `POST /v1/apps/*/deploy_token`, `/v1/tokens/oidc`, `/v1/tokens/kms`;
- `GET /v1/postgres/*/users/*/credentials`, `POST
  /v1/postgres/*/users/*/rotate_password`, `GET
  /api/v1/postgres{,v2}/*/users/*/credentials` and their `rotate_password`.

`POST /api/v1/builds/depot_builder` stays off the floor: a floor refusal names
only the deny rule, and the gate's `build.remote` deny names `--local-only`
(§7). GraphQL mints sit behind one path, so the gate is their only control, as the
mint guard is for AWS's `POST /`. `decisions.test.ts` checks that every floor
route classifies to a locked or deny row.

### 5.3 The deny answer and the hold

Each surface answers in the shape flyctl prints. The proxy process accepts a
deny of the gate `fly` only in these shapes, at the status given, and answers
`503` to any other; its own refusals on the gate's hosts take the same shape
for the host, with their own statuses but on GraphQL, where they answer `200`
too, since flyctl's GraphQL client (`superfly/graphql`) drops the body of any
other status. The vectors are
`proxy/docs/testdata/fly_denies.json` (`proxy/docs/formats.md` "Deny
shapes", Fly).

- **GraphQL** (`POST https://api.fly.io/graphql`): `200`,
  `application/json`, `{"data":null,"errors":[{"message":"scro: …","extensions":{"code":"SCRO_DENIED"}}]}`;
  an ask's code is `SCRO_APPROVAL_PENDING` with `"approval":"apr_…"` beside
  it in `extensions`. flyctl prints `errors[].message` (`fly-go` `client.go`,
  `getErrorFromErrors`), as `gh` does for the GitHub gate's GraphQL deny
  (proxy D111).
- **Machines API, `api.fly.io/api/v1/**` and `fly.io`**: `403`, `application/json`,
  `{"error":"scro: …","status":"scro_denied"}`, or `"status":"scro_approval_pending"`
  with `"approval":"apr_…"`: flaps' `errorResponse`
  (`flaps/flaps_error.go`), whose `error` flaps prints; `uiex` prints the
  body.
- **Registry** (`registry.fly.io`): `403`, `application/json`,
  `{"errors":[{"code":"DENIED","message":"scro: …","detail":{"approval":"apr_…"}}]}`,
  the registry API's error envelope, `detail` only on an ask.

Every message starts `scro: `, at most 4,096 code points, with LF between
its lines and no other control character.

flyctl retries `502`, `503` and transport errors three times
(`fly-go` `NewHTTPClient`), so no deny uses them, as CF§7.4 maps the flow's
`409`, `429` and `5xx` to `403`. GraphQL, flaps and `uiex` all build their
client with `NewHTTPClient`, which sets no timeout (verified), so the hold is
90 s, GitHub's. An ask's message names the approval and `scro wait`.

### 5.4 Headers and paths

The forwarded set, plus the gate's declared headers
(`proxy/docs/testdata/fly_headers.json`):

- `fly-machine-lease-nonce`, the lease a Machine change holds (`flaps`
  `NonceHeader`, the one header parameter of the Machines OpenAPI): dropped,
  Fly refuses the change while the lease stands;
- `fly-force-instance-id`, the API instance flaps pins a Machine's calls to
  (`flaps.go`);
- `content-range` on the registry's blob uploads.

Every other header is dropped, as for any gate. The dogfood (§9) recorded
each header flyctl `v0.5.26` sent on the API hosts in `status`, `logs`,
`machine list`, `machine restart`, `secrets list`, `volumes list`, `ips
list`, `releases` and `deploy --image`. Beside `fly-machine-lease-nonce`,
none changes an effect: `User-Agent`, `Fly-Client-Interactive`,
`Fly-Client-Parent`, `Accept`, `Accept-Encoding`, `Content-Type`,
`Content-Length`, a deploy's `Traceparent` and `Baggage:
flyctl.deploy=true`, and on the Machines API, after its first answer,
`Fly-Flaps-Affinity` and the cookie `fly_flaps_affinity`: base64 JSON
naming the app, a flaps instance and its region, which pin later calls to
that instance. scro drops both, and every call went through.
`fly-force-instance-id` was not sent.
Paths decode once, the proxy's way (CF§7.7). The proxy process refuses a
`%2F` on the gate's hosts, so a metadata key or a Postgres name with a `/`,
which `fly-go` escapes with `url.PathEscape`, is refused before the gate.

## 6. The gate

### 6.1 Model data

`generate-fly-models.ts` follows the Cloudflare generator (CF§8.1):

- `--introspect` introspects `api.fly.io/graphql` with no token, as the
  Railway generator does, and trims the Machines OpenAPI into
  `vendor/fly/machines.json` (one line per operation: id, method, template,
  query and header parameters, body members, sweep hits), each pinned by date
  and SHA-256. The live schema, not `fly-go`'s copy, is what Fly validates.
- `--flyctl` vendors the 86 GraphQL documents flyctl `v0.5.21` and its
  `fly-go` send. `decisions.test.ts` validates and classifies each; six use
  fields the live schema lacks (`lockApp`, `unlockApp`, `setVmCount`, the
  delegated WireGuard tokens), so the gate refuses them, failing closed.
- Without it, it writes `models.gen.ts`, byte-identical at the pins, so CI
  regenerates and compares offline.
- A weekly model job like `cloudflare-models.md` diffs both against their
  newest versions (step 6).

### 6.2 Classifier

1. **Host and path:** `api.machines.dev` matches the OpenAPI's templates as
   CF§8.2 does; `api.fly.io` takes `/graphql` and the REST hand rows; `fly.io`
   takes the read-only billing hand rows. No match
   is `Unclassified`, a deny.
2. **GraphQL:** a JSON body `{query, variables, operationName}`, strict (no
   duplicate key, no batch array). The document must parse and validate
   against the schema; it holds one operation, or names it in
   `operationName`. A `mutation` gives one action per root field. A `query`
   walks every selection, fragments resolved by type, and any field on the
   sweep list makes it `secret.read`. A body cut at 64 KiB is `Unclassified`.
   Targets come from the variables the root field's arguments name.
3. **The sweep:** object fields typed `String` or `ID` whose name says
   token, secret, password, key, certificate, connection string or URL: 26
   in the live schema, 12 of them secrets (`secretFields`), such as
   `AddOn.password`, `LimitedAccessToken.token`, `IssueCertificatePayload.key`
   and `AttachPostgresClusterPayload.connectionString`, and 14 reviewed with
   their reason (`reviewedFields`). The Machines API's sweep flags 9 answers;
   each sits on a row that reads or mints a secret, but `Secrets_update`,
   reviewed: it answers only the secrets the request sets, with their
   values (verified, §9).
4. **Reviewed lists** in `operation-actions.ts`, each with its reason: the
   `POST`s that only read (`/v1/platform/placements`, `…/certificates/*/check`),
   the `GET`s with effects (`show_secrets`).
5. **Query keys** must be the operation's: `show_secrets` anything but
   `false` is `secret.read`; `kill` on a Machine delete is read into the intent.

### 6.3 Targets, lookups and rule scope

The lookups go through the read-through fetch with the chosen credential:
`SCRO_PROXY_GATE_FLY_FETCH_PATHS` lists `/v1/apps/*`,
`/v1/apps/*/volumes`, `/v1/apps/*/volumes/*` and `/v1/tokens/current` on
`api.machines.dev`, `GET` only, no query.

A rule is `{action, org, app, resource, mode}`:

- `org`: a slug glob. A Machines API path names the app, not the org: the gate
  looks it up with `GET /v1/apps/{app_name}` (`organization.slug`), cached
  five minutes by credential and credential stamp: an app name names one app
  for life (inference; Fly app names are global), but `fly apps move` moves
  it to another org. A failed lookup leaves the org unknown, and an ask that
  needed it is denied as unreviewable. For `allow`-default rows, `carries`
  in `gate/packages/core/src/fly/classified.ts` skips that lookup, so an
  app-scoped call without an `org` in the request keeps `org` unknown even
  when a rule tightens the action to `ask`.
- An app delete also reads `GET /v1/apps/{app_name}/volumes`, never cached
  (C-fly-app-delete). With no `limit` Fly.io answers every volume at once. Any
  volume not `destroyed` counts, one in `pending_destroy` too. A volume, a
  failed lookup or an answer scro cannot read makes the delete
  `store.destroy`.
- `app`: a name glob, `prefix*` or exact.
- `resource`: `machine/{id}`, `volume/{id}`, `secret/{name}`,
  `cluster/{id}`, `certificate/{hostname}`, or `""`.
- GraphQL inputs name the app as `appId` (its name) on most mutations. A
  mutation that names only an object id (an IP address, a volume, a release)
  leaves the app unknown: doubt fails closed (CF§8.4), so it matches only `*`
  in an `allow` rule and asks.

Grants scope by action and targets at four widths: `exact` (the operation
on the org, app and resource), `anyOperation` (any operation of the action on
that resource), `wholeApp` (any operation of the action on any resource of
the app) and, for a Machine create, `teardown` (only the delete of the Machine
it makes, C-tracked-create-teardown). An action with a target scro could not read, or whose lookup
failed, gets no grant.

### 6.4 Action table

**H** marks high impact: a proposal making it `allow` must carry only that
one edit, shows in red and requires confirmation before signing. Caps are
minutes and uses, as CF§8.5; Q3 of `gate-parity.md` may raise them.

| Action | Default | Grant cap | Operations |
|---|---|---|---|
| `read` | allow | 1 h, 100 | Machines API `GET`s no row names; GraphQL queries off the sweep; REST reads (`releases`, `organizations`, `builds`, `fly.io` billing reads). App-scoped calls without `org` skip lookup (`carries`), so only org-scoped or app-less reads can be granted today |
| `logs.read` | allow | 1 h, 100 | `GET /api/v1/apps/{app}/logs`: the app's output, as GitHub Actions logs are `read`. Its route names `app` without `org`, so `carries` leaves `org` unknown and no grant is offered today |
| `secret.read` | ask, H | 15 min, 5 | `secrets` and `secrets/{name}` with `show_secrets`; GraphQL selections on the sweep; `secretkeys/*/decrypt` |
| `app.write` | ask | 1 h, 20 | App create (`Apps_create`, `createApp`), `scaleApp`, `setVmSize`, `setVmCount`, `updateAutoscaleConfig`, pause, resume, restart, lock, unlock |
| `app.delete` | ask, H | 1 h, 5 | App delete (`Apps_delete`, `deleteApp`) when the lookup shows the app holds no volume. Finding: Fly.io deletes the app's volume snapshots too ([app delete][fly-app-delete]). Grants are `exact` only. Locked as `store.destroy` when the app holds a volume or a lookup fails (C-fly-app-delete) |
| `machine.write` | ask, H | 15 min, 50 | Machine create, update, destroy, start, stop, restart, suspend, signal, cordon, uncordon, memory, metadata writes; releases (`createRelease`, `updateRelease`, `/api/v1/releases`, a release update with any member but `status` and `metadata`); `deployImage`, `launchMachine`, `killMachine`; builds records (`/api/v1/builds`, `builds/finish`); registry manifest `PUT` and `DELETE` (§7): the code and config a Machine runs, which reads every secret of the app |
| `machine.lease` | allow | 1 h, 100 | Lease create and release, `wait`: they only order changes. A release's status update, `PATCH /api/v1/releases/{id}` with only `status` and `metadata`: it records a deploy's progress and names no app (C438). Calls naming `app` without `org` hit `carries`, so only `scro:release-update` can be granted today |
| `image.upload` | allow | 1 h, 100 | Registry blob uploads and mounts (§7): content-addressed, serving nothing until a manifest names it. Its routes name `app` without `org`, so `carries` leaves `org` unknown and no grant is offered today |
| `machine.exec` | ask, H | 15 min, 5 | `…/machines/{id}/exec`: any command, with the app's secrets in its environment |
| `secret.write` | ask | 1 h, 20 | Secrets set and delete (Machines API, `setSecrets`, `unsetSecrets`); secret keys set, generate, delete |
| `secretkey.use` | ask | 1 h, 100 | `secretkeys/*/encrypt`, `sign`, `verify` |
| `volume.write` | ask | 1 h, 20 | Create, update, extend, fork, snapshot, restore from a snapshot |
| `volume.delete` | ask, H | 1 h, 5 | Volume destroy. Finding: data since the last snapshot is lost; snapshots keep 5 days by default ([volumes][fly-vol]). Locked as `store.destroy` when the lookup shows snapshots off |
| `network.write` | ask, H | 15 min, 5 | IP allocate and release (GraphQL, `ip_assignments`), egress IPs, certificates (a custom certificate's body holds its private key): who can reach the app |
| `postgres.write` | ask | 1 h, 20 | Managed Postgres create, databases, users, extensions, backups, fork, attach, detach, maintenance window; legacy cluster user grants |
| `postgres.restore` | ask, H | 15 min, 5 | Managed Postgres `restore`: overwrites the cluster |
| `postgres.query` | ask | 1 h, 100 | `…/databases/{name}/query`: SQL may read or write |
| `build.remote` | deny | none | `ensureDepotRemoteBuilder`, `ensureMachineRemoteBuilder`, `/api/v1/builds/depot_builder`, `/api/v1/organizations/{org}/builders`: §7 |
| `wireguard.connect` | **locked** | none | `addWireGuardPeer`, `createDelegatedWireGuardToken`, `issueCertificate`, `establishSshKey`: a key into 6PN with no proxy (§2.3) |
| `credential.mint` | **locked** | none | `createLimitedAccessToken`, `createAccessToken`, `dischargeRootToken`, `deploy_token`, `tokens/oidc`, `tokens/kms`, Postgres user credentials and `rotate_password`, `resetAddOnPassword`, the login routes (§5.2) |
| `credential.revoke` | ask | 1 h, 20 | `deleteLimitedAccessToken`, `deleteAccessToken`, `removeWireGuardPeer`, `deleteDelegatedWireGuardToken`: a removal hands out nothing (C34) |
| `access.grant` | **locked** | none | Org invitations and memberships, `createThirdPartyConfiguration`, cross-org replay and network trust (`addAllowedReplaySourceOrgs`, `setAllowAllCrossNetworkReplays`) |
| `store.destroy` | **locked** | none | The delete of an app that holds a volume, or whose volumes scro could not read; `deleteOrganization`, Managed Postgres cluster delete, database delete, `deleteAddOn`, a volume with snapshots off |
| `spend.commit` | ask, H | none | `changeOrganizationPlan`, `enableDedicatedVms`, paid add-on create (`createAddOn`, `createExtension`) |
| `user.write` | deny | none | The person's own profile, password, two-factor, email, `deleteUser`, `logOut` |
| `write.other` | ask | 1 h, 20 | Any other mutation or operation in the models, keyed `write.other:{name}` |
| *(none)* | **deny** | — | A path or field no model names; a document that fails validation; a subscription |

Locks follow `gate/AGENTS.md`: `wireguard.connect`, `credential.mint` and
`access.grant` hand out access that works without the proxy; `store.destroy`
destroys a whole store. A volume asks, since its snapshots restore it.
An app with no volume asks, since it holds no store.

### 6.5 Asks, grants and the presenter

- **A deploy asks once.** `fly deploy` of an existing app sends, per Machine,
  a lease, an update and a wait, plus a release record and, with a
  `release_command`, a temporary Machine's create and destroy (inference from
  `internal/command/deploy`; the joint run lists them). The first
  `machine.write` ask's approval page opens with `wholeApp` on that app
  picked, at the row's cap, so the rest pass under it. A `machine.exec`
  approval opens with `anyOperation` on that Machine.
- **From now on** offers a rule on the app before one Machine (omitting
  ephemeral `image/*` resources), or on the resource for non-Machine targets,
  then the app and the whole org (C518); an org scro could not read gets no
  draft.
- **A retry joins its approval** without `fly-machine-lease-nonce`, which
  each run of flyctl takes afresh.
- **The presenter** shows the app, the org, the image a Machine update sets,
  the secret names a Machine reads, and each finding.
- **The policy page** gains a Fly tab in `JsonPolicyPanel` (C353).

## 7. Builds and the registry

Every flyctl build hands the token to whoever pushes to `registry.fly.io`
(verified):

- **Depot, BuildKit, the org builder:** flyctl's BuildKit session answers the
  builder's credential request with `x` and the token
  (`buildkitAuthProvider`, `imgsrc/buildkit.go`), and the builder pushes from
  its own host. Through scro it gets `scro`, so the push fails with `401` after
  the build. Depot also gets a build token from `/api/v1/builds/depot_builder`
  and reaches the builder over raw TCP. So `build.remote` denies at once with
  "scro: remote builders push with the token the agent holds; build with
  `--local-only`, or deploy a built image with `--image`".
- **`--local-only`:** the local Docker daemon builds and pushes, with the token
  in `X-Registry-Auth` (`dockerfile_builder.go`). The push goes through scro
  only if the daemon's own proxy is scro and it trusts the scro CA:
  OrbStack and Docker Desktop take proxy settings in their app, a Linux
  `dockerd` in a systemd drop-in, which needs root (inference).
- **Layer size:** the daemon sends each layer as one `PATCH`. The proxy refuses
  a body over 64 MiB (`proxy/docs/ARCHITECTURE.md` step 3), and a Node image's
  dependency layer is often larger. A push through scro needs the proxy to
  stream blob uploads past the gate: a blob is content-addressed and serves
  nothing until a manifest names it, so the gate decides the manifest `PUT`
  and lets the blob routes stream, as `assets.upload` lets Cloudflare's
  content-addressed uploads through (CF§7.3). That is a seam change.
- **`--image`:** a prebuilt image needs no push; the deploy is API calls only.

**Built in this design (Q1):**

- **The registry host.** The preset gates `registry.fly.io` with `basic`, name
  `x`. Its routes are the registry API's, by app (`/v2/{app}/…`, one segment):
  `GET /v2/` and every `GET` or `HEAD` of a blob, a manifest or a tag list is
  `read`; a blob upload's start, `PATCH`, final `PUT` and `DELETE`, and a
  cross-repository mount, are `image.upload`, `allow`; a manifest `PUT` or
  `DELETE` is `machine.write`, since a tag names what a Machine created from
  it runs. A `GET` of `/v2/_catalog` lists every app the token reaches: `read`.
- **Streamed bodies.** A blob `PATCH` or `PUT` on `registry.fly.io` is a
  stream route: the proxy process asks the gate before it reads the body,
  with `body_streamed: true`, no body and no body SHA-256, and on `allow`
  streams the body upstream as it arrives, with no 64 MiB cap and no room in
  the body budget. The request hash takes `-` in place of the body SHA-256.
  The gate allows a streamed call only on a row its classifier marks
  streamed, and denies any other. The registry checks a blob against the
  digest its final `PUT` names, and nothing serves a blob until a manifest
  names it, which the gate reads whole. A seam change: `proxy/docs/seam.md`
  §1 and `formats.md` "Request hash" change with it.
- **Getting the push onto scro.** flyctl's push runs in the Docker daemon or a
  BuildKit daemon, never in flyctl, so the daemon needs the proxy and the CA:
  - a BuildKit container the agent starts, which needs no change to the
    machine's Docker: `moby/buildkit` with `HTTPS_PROXY` and `SSL_CERT_FILE`
    from the env file, then `fly deploy --buildkit-addr tcp://127.0.0.1:1234`;
  - or the Docker daemon's own proxy settings and the scro CA, then `fly
    deploy --local-only`: OrbStack's and Docker Desktop's settings, or a
    systemd drop-in for `dockerd` (root).

  The skill gives the BuildKit container; the e2e drives the registry routes
  with a plain client, the dogfood the BuildKit container (§9). BuildKit
  sends each layer in the final `PUT` of its upload, with no `PATCH`.

## 8. Preset, vault page and CLI

- **The preset `fly`:** the hosts of §5.1, the floor, the gate `fly`, the
  placeholders and setup lines. Secret page: `https://fly.io/tokens`, which
  redirects to sign-in when signed out, as `/dashboard/personal/tokens`
  does, while an unknown path answers `404`; Fly's docs name no URL and no
  prefill ("Manage tokens in the dashboard").
- **`scro doctor`:** `~/.fly/config.yml` with an `access_token`, by path,
  never a value, with `fly auth logout`; `FLY_API_TOKEN` and
  `FLY_ACCESS_TOKEN` in the environment.
- **The skill** gains "Work on Fly.io": the commands that need 6PN and
  `fly machine exec` in their place, `--local-only` or `--image` for builds,
  the `scro:` messages, `scro wait` and the retry.
- **The store choice** (C365): offered once the rule scope is built, as for
  Cloudflare; "Let agents do what this token allows" adds one `allow` rule per
  action on the token's org. Not built yet. The lookup it needs:
  `GET api.machines.dev/v1/tokens/current` (`CurrentToken_show`, `read`)
  answers `tokens[].org_slug` of an org token (verified, §9).

## 9. End to end and dogfood

**Built** (step 6, C438, C439). `gate/agent_docs/e2e.md` "Fly.io" has each
scenario.

- **The fake Fly.io,** `gate/e2e/src/fake-fly.ts`: one listener for the
  three hosts. GraphQL executes the vendored schema over a small world; the
  Machines API keeps apps, Machines with leases, waits and exec, volumes,
  secrets and IP assignments; the REST routes serve the orgs, launch checks,
  releases, builds and the logs poll; the registry takes blob uploads,
  hashing each body as it arrives, and manifests, and answers each upload's
  `Location` with `_state`, as `registry.fly.io` does. It takes only the vaulted
  token: `FlyV1` or `Bearer` on the API hosts, user `x`'s password on the
  registry.
- **The joint run,** `gate/e2e/src/fly.test.ts`, drives flyctl `v0.5.21`,
  downloaded for the run and checked against the release's checksum file,
  under `scro run` with the vault page's setup lines, and a plain registry
  client, `fly-push.sh` (curl), through the proxy and gate test builds under
  the default policy. It runs in `seam-e2e.yml`, about 140 s after the build.
  On Linux each call runs under `strace`, as the Railway file's do (C387 does
  not load in Go).
- **The trace export goes around the proxy.** `apps create`, `deploy`,
  `launch` and the other traced commands send their spans over plain HTTP to
  `fly-otel-collector-prod.fly.dev:4318`, with `authorization` set to the
  token flyctl holds, and `HTTPS_PROXY` covers no plain HTTP. On Linux strace
  caught the DNS lookup and the connect. Through scro the header carries the
  placeholder, never the vaulted token; no switch turns the export off. The
  run points it at a recorder on `127.0.0.1:4318` with
  `FLY_TRACE_COLLECTOR_URL` and checks just that (C440).
- **Two tokenless hosts.** flyctl reaches `clientsdk.launchdarkly.com`, whose
  flags `deploy` and `run` read, and `sentry.io`, where it reports an error,
  with no token and no switch to turn either off. Through scro they are
  blind tunnels; the run accepts them and no other host. `deploy`'s DNS
  check resolves the app's host itself, outside any proxy: the run passes
  `--dns-checks=false`.
- **What the real client showed,** each fixed with a test (C438):
  - `fly apps create` sends `POST /v1/apps?wait=true`, a query the OpenAPI
    lacks; flaps also sends `kill` on a Machine destroy, `force_stop` on a
    restart and `version` on the secrets and secret key reads, and `uiex`
    `limit` on a release list and `org` on `releases/all_current`. The
    reader refused each; it takes them now (`read.ts` `flapsQuery`,
    `restQuery`).
  - Every `fly deploy` marks its release `running`, then `complete`, with
    `PATCH /api/v1/releases/{id}`, which names the release, not its app. As
    `machine.write` no grant covered it, so a deploy asked three times. A
    body of only `status` and `metadata` is `machine.lease` now.

| Command | Routes | Gate |
|---|---|---|
| `fly apps create` | `GET /api/v1/organizations?admin=false`; `POST /v1/apps?wait=true`; `GET /v1/apps/{app}` | `read`; `app.write` asks |
| `fly secrets set` | `GET /v1/apps/{app}`; `POST /v1/apps/{app}/secrets`; `GET …/machines` | `read`; `secret.write` asks |
| `fly volumes create` | `GET /v1/apps/{app}`, `/v1/platform/regions`, `/api/v1/organizations/{org}`; `POST …/volumes` | `read`; `volume.write` asks |
| `fly ips allocate-v6` | `POST …/ip_assignments` | `network.write` asks |
| curl push, 70 MiB layer | `POST /v2/{app}/blobs/uploads/`; `PATCH`, `PUT …/uploads/{id}`, twice; `PUT /v2/{app}/manifests/{tag}` | `image.upload`, the `PATCH` streamed; the manifest `machine.write` asks |
| `fly deploy --image` | `GET /v1/apps/{app}`; GraphQL `viewer`, `app` with `image(ref:)`; `GET /api/v1/organizations/{org}`; `POST /api/v1/builds`, `builds/finish`; `GET …/machines` twice, `…/volumes`, `…/ip_assignments`; `POST /api/v1/releases`; `PATCH /api/v1/releases/{id}` twice; `POST …/machines`; `GET …/machines/{id}`, `…/wait`, `…/ps`; `GET /api/v1/organizations/{org}/launch-checks` | reads `read`; the build record `machine.write` asks once, with `wholeApp` preselected; the build finish, the release and the Machine create go out under the grant; the release updates `machine.lease`; the wait `machine.lease` |
| `fly status`, `fly logs --no-tail` | GraphQL `app`; `GET …/machines`; `GET /api/v1/apps/{app}/logs?next_token=` | `read`, `logs.read` |
| `fly machine exec` | `POST …/machines/{id}/exec` | `machine.exec` asks, with `anyOperation` preselected; held 90 s, no client timeout cut it |
| `fly tokens create deploy` | GraphQL `createLimitedAccessToken` | `credential.mint`, locked |
| `fly wireguard create`, `fly ssh console` | GraphQL `organization`, `viewer`, `nearestRegion`, then `addWireGuardPeer` | `wireguard.connect`, locked |
| `fly deploy --depot` | `POST /api/v1/builds`, then `/api/v1/builds/depot_builder` | the build record under the grant; `build.remote` denied |

- **What flyctl prints for each deny shape:**
  - GraphQL: `Error: failed creating token: input: scro: denied
    credential.mint (graphql:createLimitedAccessToken): the action is locked
    and no policy can allow it`; for a peer, `Error: failed to run
    create_wg_peers: scro: denied wireguard.connect …`, then each further line
    of the message, `fly machine exec` among them.
  - Machines API: `Error: could not exec command on machine {id}: failed to
    exec on VM {id}: scro: machine.exec on machine/{id} ({app}) is waiting
    for approval (approval apr_…); run scro wait apr_…, then send the request
    again`, then the approval link.
  - REST (`uiex`): `Error: … ensure depot builder failed, please try again
    (status 403): {"error":"scro: denied build.remote …\n…","status":"scro_denied"}`:
    `uiex` prints the body raw, its line breaks as `\n`.
  - Registry: curl prints `{"errors":[{"code":"DENIED","message":"scro: the
    person denied machine.write on image/{tag} ({app}) …"}]}`.
- No file under the agent's home, no request record, signed intent or log
  held the vaulted token or any of its macaroons; every request that reached
  the fake carried it, as `FlyV1` or as user `x`'s password.

**Built** (step 7): the dogfood, run 2026-12-03 on the org `personal` with
a 24-hour org token. Homebrew's flyctl, at `v0.5.26` by then (the e2e pins
`v0.5.21`), ran through `deploy/run-local.sh start` with `PROXY_BUILD=test`
and no test upstream, so `api.fly.io`, `api.machines.dev` and
`registry.fly.io` were the real ones. The vault held the token's macaroons
with the preset `fly`; the e2e's approver (`approver.ts`,
`vault-actions.ts`) played the person, approving each ask with the grant the
approval page preselects, or once where it preselects none; flyctl ran
under `scro run` with only a minted machine token's setup lines, a
scratch HOME, `FLY_TRACE_COLLECTOR_URL` at a local recorder and a short
`FLY_AGENT_SOCKET_PATH`. The run created one app, `scro-fly-dogfood-480911`,
and acted only on it. Each route below is from the proxy's request log and
the gate's audit log. `{a}` is `/v1/apps/{app}` and `{m}` is
`{a}/machines/{id}` on `api.machines.dev`; GraphQL is named by its root
fields; the `GET {m}` polls are left out.

| Command | Routes | Gate |
|---|---|---|
| `fly orgs list` | `GET /api/v1/organizations` | `read` |
| `fly apps create … --org personal` | `GET /api/v1/organizations`; `POST /v1/apps?wait=true`; `GET {a}` | `read`; `app.write` asks, on the org `personal` the body names |
| `fly secrets set --stage`; `secrets import --stage` from stdin | `GET {a}`; `POST {a}/secrets` | `secret.write` asks, no grant preselected |
| `fly secrets set`, `secrets unset` | `POST {a}/secrets`; GraphQL `app`; `GET {a}/machines`, `/api/v1/apps/{app}/releases`; `POST /api/v1/releases`; `PATCH /api/v1/releases/{id}` twice; `POST {m}/lease`, `{m}`; `GET {m}/wait`, `{m}/ps`; `DELETE {m}/lease`; `GET {a}/ip_assignments` | `secret.write` asks; the release and the Machine update went out under the deploy's grant |
| `fly secrets list` | `GET {a}/secrets`, `{a}/machines` | `read` |
| `fly volumes create data -r fra -s 1` | `GET /v1/platform/regions`, `{a}`, `/api/v1/organizations/{org}`; `POST {a}/volumes` | `read`; `volume.write` asks |
| `fly volumes list`, `volumes snapshots list` | `GET {a}`, `{a}/volumes`, `{a}/volumes/{id}/snapshots` | `read` |
| `fly ips allocate-v6`, `ips list`, `ips private`, `ips release` | `POST {a}/ip_assignments`; `GET {a}/ip_assignments`; `GET {a}/machines`; `DELETE {a}/ip_assignments/{ip}` | `network.write` asks for the allocate and the release |
| `fly deploy --image docker.io/traefik/whoami:v1.10.3 --ha=false --no-public-ips --dns-checks=false` | `GET {a}`; GraphQL `viewer`, `app`; `GET /api/v1/organizations/{org}`; `POST /api/v1/builds`, `builds/finish`; `GET {a}/machines` twice, `{a}/ip_assignments`; `POST /api/v1/releases`; `PATCH /api/v1/releases/{id}` twice; `POST {a}/machines`; `GET {m}/wait`, `{m}/ps`; `DELETE {m}/lease`; `GET /api/v1/organizations/{org}/launch-checks` | the build record asks once, `machine.write` with `wholeApp` preselected; the rest went out under the grant, as `read` or as `machine.lease` |
| `fly status`, `logs --no-tail`, `machine list`, `releases` | GraphQL `app`, `latestImageDetails`; `GET {a}/machines`; `GET /api/v1/apps/{app}/logs`; GraphQL `app` | `read`, `logs.read`; `logs --no-tail` tried no 6PN |
| `fly machine stop`, `start`, `restart` | `GET {m}`; `POST {m}/lease`; `POST {m}/stop`, `{m}/start`, `{m}/restart?force_stop=false`; `GET {m}/wait`; `DELETE {m}/lease` | `machine.write` under the deploy's grant; a later `restart` with no grant asked, `wholeApp` preselected |
| `fly scale count 2`, then `1` | GraphQL `app`; `GET {a}/machines`, `/api/v1/apps/{app}/releases`, `{a}/volumes`; `POST {m}/lease`; `POST {a}/machines`, or `DELETE {m}`; `GET {a}/ip_assignments`, `{a}`, `…/launch-checks`; `DELETE {m}/lease` | `machine.write` under the deploy's grant |
| `fly machine exec {id} '/whoami -h'` | `GET {m}`; `POST {m}/exec` | `machine.exec` asks, `anyOperation` preselected |
| the same on a second Machine, not approved | as above | flyctl printed the Machines API's ask refusal after 91 s; `scro approvals --pending` listed it; approved with `anyOperation`, `scro wait` exited 0 and the rerun went out under the approval |
| `fly deploy --buildkit-addr tcp://127.0.0.1:1234`, a 70 MiB random layer over `traefik/whoami` | `GET {a}`; GraphQL; `GET /api/v1/organizations/{org}`; `POST /api/v1/builds`; `GET /v1/apps?org_slug=personal`; from BuildKit, blind tunnels to `registry-1.docker.io`, `auth.docker.io` and `production.cloudfront.docker.com` for the base image, then `HEAD /v2/{app}/blobs/{digest}` five times (`404`), `POST /v2/{app}/blobs/uploads/` and `PUT /v2/{app}/blobs/uploads/{uuid}?_state=…&digest=…` five times each, `HEAD` and `PUT /v2/{app}/manifests/{tag}`; then `builds/finish` and the deploy's routes | `image.upload`, each `PUT` streamed, the 70 MiB one past the 64 MiB cap; the manifest `machine.write` under the deploy's grant. Unclassified before the fix: the upload rows took no `_state` |
| `fly deploy`, the default builder | `GET {a}`; GraphQL; `GET /api/v1/organizations/{org}`; `POST /api/v1/builds`, `builds/depot_builder`, `builds/finish` | the build record and its finish under the deploy's grant; `build.remote` denied |
| `fly tokens create deploy` | `GET {a}`, `/api/v1/organizations/{org}`; GraphQL `createLimitedAccessToken` | `credential.mint`, locked |
| `fly wireguard create personal fra …` | `GET /api/v1/organizations/personal`; GraphQL `addWireGuardPeer` | `wireguard.connect`, locked |
| `fly ssh console -C uptime` | `GET {a}`, `/api/v1/organizations/{org}` twice, `/api/v1/organizations`; GraphQL `createLimitedAccessToken`, `organization`, `viewer`, `nearestRegion`, `addWireGuardPeer`; a blind tunnel to `sentry.io` | `credential.mint` and `wireguard.connect`, locked |
| `fly certs add …`, `secrets set --stage`, not approved | `POST {a}/certificates/acme`; `POST {a}/secrets` | `network.write`, `secret.write` ask; flyctl printed each ask refusal after 91 s; denied |
| `fly tokens revoke {id}`, not approved | GraphQL `deleteLimitedAccessToken` | `credential.revoke` asks, `exact` only; flyctl printed GraphQL's ask refusal after 92 s; denied |
| `fly machine destroy {id} --force` | `GET {m}`, `{a}`; `POST {m}/lease`; `DELETE {m}`; `DELETE {m}/lease` | `machine.write` under the restart's grant |
| `fly volumes destroy {id}` | the `volume` lookup; `DELETE {a}/volumes/{id}` | `volume.delete` asks, snapshots on; no grant preselected |
| `fly apps destroy` | `GET {a}`, `/api/v1/organizations/{org}`; GraphQL; `DELETE {a}` | `store.destroy`, locked; since C-fly-app-delete, `app.delete` asks when the app holds no volume |
| `curl` under `scro run` | `GET /v1/tokens/current` | `read` |

- **What flyctl printed for each deny shape:**
  - GraphQL, locked: `Error: failed creating token: input: scro: denied
    credential.mint (graphql:createLimitedAccessToken): the action is locked
    and no policy can allow it`; `ssh console` as `Error: ssh: can't build
    tunnel for personal: failed to run create_wg_peers: scro: denied
    wireguard.connect …`, then each further line of the message.
  - GraphQL, ask: `failed to revoke token {id}: failed to run
    revoke_limited_access_token: scro: credential.revoke is waiting for
    approval (approval apr_…); run scro wait apr_…, then send the request
    again`, then the approval link.
  - Machines API: `Error: could not exec command on machine {id}: failed to
    exec on VM {id}: scro: machine.exec on machine/{id} ({app}) is waiting
    for approval …`; `Error: update secrets: failed to update app secrets:
    scro: secret.write …`; `Error: failed to create ACME certificate: scro:
    network.write …`; `Error: scro: denied store.destroy (Apps_delete) on app
    {app}: the action is locked and no policy can allow it (Trace ID: …)`.
    Each ask's message ends with its approval link.
  - REST (`uiex`): the body raw, as in the e2e: `… ensure depot builder
    failed, please try again (status 403):
    {"error":"scro: denied build.remote (scro:depot-builder)\n…","status":"scro_denied"}`.
  - Registry, through BuildKit: `Error: failed to fetch an image or build
    from source: failed to solve: failed to push registry.fly.io/{app}:{tag}:
    denied: scro: denied PUT registry.fly.io/v2/{app}/blobs/uploads/{uuid}: …`.
- **The BuildKit container:** `moby/buildkit:v0.23.2` on OrbStack, `-p
  127.0.0.1:1234:1234`, with an env file holding the agent's proxy line at
  `host.docker.internal` and `SSL_CERT_FILE` at the system roots plus the
  scro CA: BuildKit pulls its base image from Docker Hub through a blind
  tunnel. The proxy listener names the SNI it gets, and OrbStack's forward
  arrives from loopback, so the token bound to `127.0.0.1/32` held.
- **Skipped:** `fly ips allocate-v4`: Fly bills a dedicated IPv4. `fly
  deploy --local-only` through a Docker daemon set up for scro: the BuildKit
  container carried the push. The self-host guide's `fly deploy -c
  fly.{gate,proxy,caddy}.toml`, which builds scro's own images: their routes
  are the deploy rows above. `fly ssh console -C '/scro-proxy lock'` of its
  "Operate": `ssh console` is locked.
- **Stays denied:** `fly apps destroy`, `store.destroy`: the cleanup deleted
  the app outside scro, `DELETE /v1/apps/{app}` with the token (an app with no
  volume asks since C-fly-app-delete). `fly tokens
  create`, `fly wireguard create`, `fly ssh console` and the Depot builder.
- **Fixed after the run:** the personal org has two slugs. `fly orgs list`
  shows `personal`, and `fly apps create --org personal`, `fly wireguard
  create personal` and `GET /v1/apps?org_slug=` carry it; the app lookup and
  `GET /v1/tokens/current` answer the org's own slug, the person's name and
  a number, which flyctl then puts in `/api/v1/organizations/{org}`. So a
  rule on `org: personal` matched an app create and almost nothing after
  it, and a `deny` rule on `personal` stopped no exec on that org's apps.
  The gate now reads the org `personal` in a request as unknown (C454):
  doubt, which matches only `*` in an `allow` rule and every `ask` and
  `deny` rule, so rules name the org's own slug, as the lookups answer it.
- **Left as is:**
  - `secret.write`, `volume.write`, `network.write` and `volume.delete`
    approvals offer grants but preselect none, so each `fly secrets` call
    took its own tap: five in the run.
  - `fly secrets set` and `unset` check the app's DNS outside the proxy, as
    `deploy` does; both take `--dns-checks=false`.
- **Seen once, not Fly's:** two reads got the proxy process's `503`
  ("connection reset by peer" on its authorize call) while the gate process,
  its SQLite on an SD card, answered its own polls in up to 11 s. Inference:
  the stall outran the gate's 5 s keep-alive, which `GateIdleTimeout` in
  `proxy/internal/gate` assumes it never does. flyctl retried each `503` and
  went on.
- **Verified on the real Fly.io:**
  - `FlyV1` with the macaroons works on every route flyctl called: GraphQL,
    the REST routes `organizations`, `organizations/{org}`, `launch-checks`,
    `builds`, `builds/finish`, `releases`, `releases/{id}`,
    `apps/{app}/releases` and `apps/{app}/logs`, and every Machines API
    route; no request got `401`. The registry took user `x` with the
    macaroons.
  - `registry.fly.io` answers an upload start `202` with `Location:
    https://registry.fly.io/v2/{app}/blobs/uploads/{uuid}?_state={base64url}`,
    `Docker-Upload-UUID` and `Range: 0-0`: the same host, no redirect, and
    the uuid fits the stream route's `[A-Za-z0-9_.=-]+`.
  - `POST /v1/apps/{app}/secrets` answers `secrets[]` with `name`, `digest`
    and `value` of only the secrets the request sets. After the run set
    `SCRO_CANARY` through scro, an update outside scro that set another
    secret answered without the canary's value, plain, base64 or hex.
  - No command cut the 90 s hold: flaps (`machine exec`, `secrets set`,
    `certs add`) and GraphQL (`tokens revoke`) each printed the ask refusal
    after 91 to 92 s.
  - An introspection with the org token answers the anonymous one's schema
    byte for byte: 316 types, 62 mutations, 32 queries.
  - `GET /v1/tokens/current` answers an org token's `tokens[].org_slug`,
    with its `token_id` and `user`.
  - flyctl `v0.5.26`'s 57 trace exports to the recorder carried no
    `authorization` header; `v0.5.21` sent the placeholder there.
- No file of the run held a macaroon of the token or the canary's value: the
  agent's home, what flyctl printed, the proxy's and the gate's logs, the
  gate's database, the intents and the header record.

## 10. Telemetry

`credentials_by_gate` gains the key `fly`. `decisions`, `approvals`,
`deny_reasons`, `grants_created` and `grants_active` key by gate and action,
so they count `fly` with no new counter. `deny_reasons` counts `build.remote`,
which shows how often a build is refused.

## 11. Decisions and glossary

To log at each step's rebase: the action table, defaults, caps and locks; the
`flyv1` scheme and the secret's normalization; the floor; GraphQL by root
field and the sweep; `build.remote`; the deploy's preselected grant; the
registry rows and stream routes. Glossary: "gate" names `fly`; **stream
route**, a request whose body the proxy process streams after the gate
decides it from the method, path and headers alone.

## 12. Not in this design

- 6PN through scro: token-mode WireGuard over a WebSocket the proxy carries,
  with the macaroon injected on the upgrade and in each refresh frame. The
  proxy process carries a WebSocket only for a credential without a gate, and
  injects into the handshake's headers only
  (`proxy/docs/design/websocket.md` §10).
- Per-request attenuation of the vaulted macaroon by the proxy, as a backstop
  the token itself enforces.
- Remote builders: they need a real token on the machine.
- Fly's other hosts: `api.tigris.dev` storage, Sprites, MCP, Upstash.

## 13. Owner questions

- **Q1. Builds.** Remote builders cannot work through scro (§7). Answered
  (2026-12-01): registry pushes in this build, §7's registry host, stream
  routes and daemon setup.
- **Q2. `fly machine exec`.** An exec reads the app's secrets, as a deploy's
  code does, and with SSH locked it is the agent's only way into a Machine.
  Answered (2026-12-01): ask, high impact, a grant per app for 15 minutes.

## 14. Build plan

Each step lands on `main` with its folder's check green.

1. **Proxy:** the `flyv1` scheme, the secret's normalization, the preset
   without a gate, the floor, `scro doctor`'s Fly files, the deny shapes'
   vectors.
2. **Models and classifier:** the generator, the vendored schema and OpenAPI,
   the REST hand rows, GraphQL by root field, the sweep, `decisions.test.ts`.
3. **Gate module:** rule scope, the app lookup, grants, intent, presenter,
   deny answers, the hold, the preselected deploy grant, the policy tab; the
   preset names the gate. Done (C435), with the gate's side of stream routes.
4. **Registry:** the registry rows, stream routes and the seam change, the
   daemon setup docs.
5. **CLI, skill, telemetry, store choice.** Done but the store choice
   (C437): `scro add-key fly` sends the macaroons without `FlyV1 `; `scro
   doctor` also reports flyctl's WireGuard peers' private keys.
6. **e2e:** the fake and the joint run in `seam-e2e.yml`; the weekly model job.
   Done (C438, C439): `.github/workflows/fly-models.md` runs
   `generate-fly-models.ts --diff` each Monday and keeps one issue per pin.
7. **Dogfood:** §9 on a real org; the fixes it shows. Done (run
   2026-12-03, C453, C454): the registry upload rows take `_state`, and the
   org `personal` in a request reads as unknown.

## 15. Open and unverified

- Whether the REST routes the dogfood did not reach take `FlyV1`: Managed
  Postgres, egress IPs, `feedback`, the builders.
- Whether a `uiex` call holds 90 s: the dogfood's build records went out
  under grants, so it held only flaps and GraphQL calls (§9).
- Whether the preset should add a setup line that keeps flyctl's trace
  export on the machine, such as `FLY_TRACE_COLLECTOR_URL=127.0.0.1`
  (C440): the export goes around scro; `v0.5.21` carries the placeholder in
  it, `v0.5.26` no `authorization` at all (§9).
- `fly deploy --local-only` through a Docker daemon whose proxy is scro: not
  run.
- Where `https://fly.io/tokens` lands for a signed-in person, and whether
  any token page prefills (§8).

[mapi-spec]: https://docs.fly.io/api/machines/openapi.json
[fly-tokens]: https://docs.fly.io/security/tokens/
[fly-vol]: https://docs.fly.io/volumes/volume-manage/
[fly-app-delete]: https://docs.fly.io/apps/delete/
