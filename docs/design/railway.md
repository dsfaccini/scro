# Railway through scro: the gate `railway`

**Status: design, approved by the product owner 2026-12-01 (C390).**
Build steps 1 to 6 of §14 are built: the proxy side, the models and
classifier, the gate module, the CLI and skill, the e2e, and the dogfood
(§10). It
follows the Cloudflare design (`docs/design/cloudflare.md`, cited as CF§)
wherever Railway allows, and says where it departs. Its build steps are
CF§14's: design, preset, gate, integration, e2e, dogfood. The design review
(`docs/reviews/railway-gate-design-2026-12-01.md`, cited as R§) shaped this
revision; each section names the findings it takes. A second review,
A1 to A4 in the same file, added the last four changes.

"Verified" means read or run this session (2026-12-01): the Railway CLI
5.76.2 from Homebrew on this Mac and its source at `railwayapp/cli`
`v5.76.2` (`1e9b3663`); Railway's public GraphQL schema, introspected from
`https://backboard.railway.com/graphql/v2` without a token; Railway's docs,
copied 2026-11-27. "Inference" marks the rest.

## 1. The CLI

`railway` is a Rust binary: `reqwest` 0.12.28 with `rustls-tls` and
`rustls-tls-native-roots`, and `rustls-native-certs` 0.8.1 (`Cargo.toml`,
`Cargo.lock`).

- **It runs through scro.** Verified with a local probe proxy that played
  scro's proxy: `railway whoami` with
  `HTTPS_PROXY=https://agent:tok@localhost:18443`, `SSL_CERT_FILE` set to the
  system roots plus a test CA, and `RAILWAY_API_TOKEN` a placeholder. The CLI
  opened TLS to the proxy, sent `CONNECT backboard.railway.com:443` with
  `Proxy-Authorization`, trusted the proxy's leaf for `backboard.railway.com`,
  and sent its GraphQL `POST` inside. scro's setup lines set exactly these
  (`proxy/internal/presets/setuplines.go` `CALines`). An `http://` proxy URL
  works the same.
- **Two tokens, two headers** (`src/client.rs` `GQLClient::new_authorized`):
  `RAILWAY_TOKEN`, a project token, goes as `project-access-token: {token}`
  and wins when both are set; `RAILWAY_API_TOKEN`, an account or workspace
  token, goes as `Authorization: Bearer {token}`. Either env token comes
  before the login session `railway login` stores in `~/.railway/config.json`
  (`src/config.rs`).
- **Every call is `POST /graphql/v2`** but `railway up`'s upload (§6) and
  the WebSocket subscriptions (§6). The CLI checks its documents at compile
  time against its own copy of the schema, `src/gql/schema.json` (graphql_client).
- **Errors** (`parse_graphql_response`): the CLI ignores the HTTP status but
  `429`, reads the JSON body, and prints `errors[0].message` verbatim. A
  message containing `not authorized` turns into a login prompt, and one
  containing `project token not found` into "invalid `RAILWAY_TOKEN`". The
  probe's `{"errors":[{"message":"scro: probe answer"}]}` printed as
  `scro: probe answer`.
- **No retries.** No API call retries on a `5xx` or a timeout; a `429`
  becomes an error naming `Retry-After`.
- **Timeout 90 s** per request (`DEFAULT_HTTP_TIMEOUT_SECS`), which
  `RAILWAY_HTTP_TIMEOUT` overrides.
- **Telemetry:** after each command the CLI sends the mutation
  `cliEventTrack` twice, with the command, the error message and, under an
  agent harness, `caller: "claude_code"` (verified in the probe log).
  `DO_NOT_TRACK` or `RAILWAY_NO_TELEMETRY` turns it off
  (`src/telemetry.rs`).
- **Other hosts:** a `CONNECT api.github.com:443` (the update and skills
  checks), which goes through a blind tunnel; `ssh.railway.com:22` for
  `railway ssh` (§6); `mcp.railway.com` for Railway's remote MCP server,
  which `railway setup` configures and scro does not cover.

## 2. What the gate adds to a Railway token

Railway's tokens carry no scopes ([public API][rw-api], verified):

| Token | Reach | Header |
|---|---|---|
| Account token ("No workspace") | every workspace and resource of the person | `Authorization: Bearer` |
| Workspace token | one workspace, every project in it | `Authorization: Bearer` |
| Project token | one environment of one project | `project-access-token` |

A token cannot be read-only, cannot leave out variables, and cannot stop
token minting, SSH keys or deletes. So everything below the token's reach is
the gate's: one GraphQL endpoint carries reads, secret reads, deploys,
deletes and credential mints alike, and no path rule tells them apart.

What the gate adds:

- **Reads stay free, secret reads ask.** `variables` and
  `variablesForServiceDeployment` answer every variable's value, database
  passwords and API keys among them; most other reads answer configuration.
- **Writes ask**, with the project, environment and service by name.
- **Credential mints are locked:** API and project tokens, SSH public keys
  (a workspace SSH key opens a root shell on every service), invites and
  member changes.
- **Whole-store destruction is locked** where Railway cannot undo it (§8.5).

## 3. Token pages

- Account and workspace tokens: `https://railway.com/account/tokens`. The
  person picks the workspace on the page. Whether the URL prefills a name or
  a workspace is unverified.
- Project tokens: the project's settings, Tokens tab (inference: `https://railway.com/project/{project id}/settings/tokens`).
- scro advises a **workspace token** first, an **account token** for an
  agent that runs the CLI's commands that send the `me` query (below), and a
  **project token** where the agent works in one environment.
- scro advises one Railway token per machine token. An account token
  reaches all a workspace token reaches, so where an agent needs an account
  token the skill recommends it replace the workspace token; the person may
  keep both (§7.1, §9).
- Railway answers `Not Authorized` to a workspace token's `me` query
  (verified, §10). CLI 5.76.2's `whoami`, `init`, `link`, `list` and
  `delete` send it first, so they fail with a workspace token, through scro
  or not. The skill names the project by id instead, and asks for an
  account token where that cannot do the task (§9).

## 4. Gaps today

- No preset names `backboard.railway.com`, so a Railway token goes in only as
  a custom credential with no gate.
- `scro doctor` does not name `~/.railway/config.json`, which holds the
  full-power login session, nor `RAILWAY_TOKEN` or `RAILWAY_API_TOKEN` in the
  environment or a `.env` file.

## 5. Summary of the gate

1. **One gate, `railway`,** on two presets (Q1): `railway` for an account or
   workspace token, `railway-project` for a project token. Host
   `backboard.railway.com`.
2. **The classifier reads Railway's schema,** introspected into a vendored
   copy and validated against it. Every root `Mutation` field maps to
   actions; a query is `read` unless it selects a field on the secret list,
   then `secret.read`. A field the vendored schema lacks is denied.
3. **Defaults:** reads and the CLI's telemetry `allow`; variable reads,
   logs, deploys and writes `ask`; a shell token for a service `deny`;
   tokens, SSH keys, members, invites, project transfer and irreversible
   destruction (project and volume delete) locked. `railway delete` asks:
   Railway keeps the project 48 hours and an API call undoes it.
4. **Targets are ids** (project, environment, service, volume) from the
   arguments; lookups name them on the approval page through the
   read-through fetch.
5. **An ask holds 50 s**, so two asks in one command fit an agent harness's
   120 s command timeout, then answers in GraphQL's error envelope, naming
   the approval (R§14).
6. **`railway up` is one request, one tap:** the tarball `POST` to
   `/project/{id}/environment/{id}/up`, whose approval opens with a grant
   picked, so the rerun after a late approval passes (R§12).
7. **WebSocket subscriptions stay out:** without a terminal the CLI reads
   logs and deploy status over HTTP (R§17).
8. **A secret read names its target by argument:** a secret field reached
   through another object, such as `service{project{environments{config}}}`,
   is denied (R§1).

## 6. Scope and the host

- **Host** `backboard.railway.com`, two routes:
  - `POST /graphql/v2`: Railway's public API, 167 `Query`, 269 `Mutation`
    and 12 `Subscription` fields at the introspection of 2026-12-01.
  - `POST /project/{project id}/environment/{environment id}/up` with the
    query `serviceId` and optionally `message`, the body a gzip tarball
    (`content-type: application/gzip`), and the optional headers
    `x-railway-caller` and `x-railway-agent-session`
    (`src/controllers/upload.rs` `upload_deploy_tarball`). A `400` answer
    prints its JSON `message`; any other refusal prints only "Failed to
    upload code with status code N". With no service in the project the CLI
    sends `serviceId=` empty and Railway creates one
    (`src/controllers/service.rs` `get_or_prompt_service`, verified).
- **Out of scope:**
  - **WebSocket subscriptions** at `wss://backboard.railway.com/graphql/v2`
    (graphql-transport-ws, `src/subscription.rs`). The proxy process carries
    no WebSocket for a credential with a gate, nor on this host
    (`proxy/docs/design/websocket.md` §10); here the socket needs the token,
    so a blind tunnel cannot carry it either. The CLI opens one only on a terminal or in CI
    mode: `railway logs` streams only when stdout is a terminal and no
    `--lines`, `--since` or `--until` is given, and otherwise reads the logs
    with queries (`src/commands/logs.rs`); `railway up` streams build logs
    only with `--ci`, `--json` or a CI environment, and never with
    `--detach` or without a terminal (`src/commands/up.rs`), and when the
    stream fails it polls the deployment over HTTP
    (`poll_deployment_verdict`, verified). An agent's shell has no
    terminal, so only a person's live stream on a terminal is lost. The
    skill names `railway up --detach` and `railway logs --lines N`. Carrying
    the socket would take a proxy that reads each `subscribe` frame and asks
    the gate, since graphql-transport-ws also carries mutations; nothing an
    agent runs needs it.
  - **`/graphql/internal`,** which some CLI subscriptions and the agent
    bootstrap use: no published schema, denied.
  - **`/oauth/*`,** the login flow: denied; the placeholder is a token.
  - **`railway ssh`:** the system `ssh` to `ssh.railway.com:22` with a key
    registered through `sshPublicKeyCreate` (`src/commands/ssh/native.rs`;
    `--native` is a no-op now). The session never passes through scro, and
    the key registration is locked (§8.5). An agent reaches a shell only
    with a key the person registered outside scro, which then works without
    scro on every service of the workspace.
  - `mcp.railway.com`, cloud agents, sandboxes, and the storage buckets'
    S3 host.

## 7. Custody and the proxy path

### 7.1 The credential and its choice

- **Preset `railway`:** an account or workspace token, `bearer` injection on
  `backboard.railway.com`, placeholder name `RAILWAY_API_TOKEN`, gate
  `railway`.
- **Preset `railway-project`:** a project token, `header` injection named
  `project-access-token`, placeholder name `RAILWAY_TOKEN`, gate `railway`.
  The proxy process takes the client's `project-access-token` out and
  attaches the secret, as it does a bearer.
- **Several Railway credentials per machine token**, each under
  placeholder names of its own: a second key of a preset is stored with
  `--env` and a name of its own, such as `RAILWAY_ACCOUNT_API_TOKEN`, and a
  shared name is refused with `409 name_taken`. The person picks; scro
  advises one Railway token per machine token (§3), since an agent that
  holds a workspace token and an account token reaches all the account
  token reaches.
  - **The pick.** One match is the candidate whatever the request carries
    (C93), as on `api.cloudflare.com`. Of several matches, a credential
    group's too, the placeholder the request carries picks one: the bearer
    for `railway`, `project-access-token` for `railway-project`. So the gate
    `railway` sees one candidate. A request that carries the placeholder of
    none, or of two, is refused before the gate.
  - **Requests with no credential header.** The CLI sends its public reads
    with none (`post_graphql_public`: template details and search, the
    changelog), such as the template read of `railway add --database`. Of
    several matches, such a request gets the one under `RAILWAY_TOKEN`, else
    the one under `RAILWAY_API_TOKEN`, in the order the CLI prefers them, and
    the gate decides it. With neither name held once, it is refused, and the
    refusal names them. Sent with no credential, any mutation would reach
    Railway with no gate call, such as `loginSessionCreate`, which the gate
    locks (§8.5).
  - **Which token a command sends.** The CLI reads only `RAILWAY_TOKEN` and
    `RAILWAY_API_TOKEN`, and with both set it always sends
    `project-access-token` (`GQLClient::new_authorized`). The skill runs a
    command with another token by setting the variable the CLI reads to
    that token's placeholder, with `RAILWAY_TOKEN` unset for a workspace or
    account token.
  - **Each preset its own credentials.** Railway's two presets name one
    host, so the proxy process tells their credentials apart by injection
    (`presets.Naming`): a key request, `scro key release` and `scro key
    replace` each act on the credentials of the preset they name.
- **Setup lines** of both presets: `export RAILWAY_NO_TELEMETRY=1`, since the
  CLI's telemetry carries each scro message, with its approval URL, to
  Railway's analytics (R§11; `src/telemetry.rs`), and
  `export RAILWAY_HTTP_TIMEOUT=300`, since the CLI's 90 s covers a tarball's
  upload to the proxy, the hold and the upload to Railway (R§12).
- **Allow rules, the floor:** `POST /graphql/v2` and
  `POST /project/*/environment/*/up`. Nothing else on the host has an allow
  rule, so the proxy refuses `/graphql/internal` and `/oauth/*` before the
  gate, and it refuses the WebSocket `GET` on this host whatever the rules
  (`proxy/docs/design/websocket.md` §4). No deny rule is needed: GraphQL defeats path
  rules, so the gate decides everything inside the two routes.

### 7.2 The deny answer

The gate answers the GraphQL route in GraphQL's error envelope, status `403`:

```json
{"data":null,
 "errors":[{"message":"scro: service.deploy on scro-gate (production) is waiting for approval (approval apr_…); run scro wait apr_…, then send the request again. Approve at https://…/approvals/apr_…",
            "extensions":{"code":"SCRO_APPROVAL_PENDING","approval":"apr_…"}}]}
```

- `SCRO_APPROVAL_PENDING` for an ask refusal, `SCRO_DENIED` for every deny,
  as Google's `SCRO_APPROVAL_PENDING` reason.
- **One message.** The CLI prints `errors[0].message` only, so the approval
  URL goes in the same message.
- **Never** the words `not authorized` or `project token not found` in any
  case: the CLI turns them into a login prompt or a bad-token message. Names
  come from Railway and an agent can rename a project, so the message quotes
  each name and breaks either phrase inside one (R§18).
- The `up` route answers `400` with `{"message":"scro: …"}`, the one shape
  whose message the CLI prints, for every refusal there, the proxy
  process's own included (R§12).
- The flow's `409`, `429` and `5xx` answer `403` as on Cloudflare (CF§7.4);
  the CLI does not retry, but `429` would print as Railway's rate limit.
- The proxy process's own refusals on the host (vault locked, token expired,
  no allow rule) take the same envelopes and keep their statuses. Without it
  the CLI prints "error decoding response body".

### 7.3 The hold

`holdMillis` is 50,000, as CF§7.5. The CLI's own limit is 90 s, or the
setup line's 300 s, but an agent harness gives a command 120 s by default
(Claude Code's `Bash`), and some commands ask twice: `railway variable
delete` reads the variables before it deletes one (R§14). An approval within
50 s lets the command finish in place; otherwise the agent runs `scro wait`
and runs the command again.

### 7.4 Headers

The proxy sends upstream the forwarded set and the gate's declared headers
(C5). The CLI sends `x-source` (its version), `x-railway-opencode-protocols`
(cloud agent images only, per its comment) and, on `up`,
`x-railway-caller` and `x-railway-agent-session`. All four are attribution;
dropping them changes no effect (inference). None is declared.

## 8. The gate

### 8.1 Model data

- `generate-railway-models.ts`, in the shape of the Cloudflare generator
  (CF§8.1): `--vendor <introspection.json>` trims the introspection into
  `gate/packages/core/vendor/railway/schema.graphql` (SDL) with its date and
  SHA-256; without it, it writes `models.gen.ts` from the vendored copy.
- **No commit to pin.** Railway publishes no schema repo, so the pin is the
  introspection's date and hash. The CLI's `schema.json` is not the source:
  the live schema has 47 mutations the CLI's copy lacks, and the copy has 18
  the live one lacks (verified).
- **Normalised** (R§16, verified): graphql-js 17.1.0's `validateSchema`
  refuses the live schema ("Interface field Node.id is not deprecated, so
  implementation field Team.id must not be deprecated"), and an
  introspection without `directives` builds a schema with no `@include` or
  `@skip`. The generator asks for the directives, drops `@deprecated` on
  `Team.id`, and `decisions.test.ts` asserts `validateSchema` is empty and
  that every document the pinned CLI release sends to `/graphql/v2`
  validates. Its agent-bootstrap documents go to `/graphql/internal`
  (`src/controllers/agent_bootstrap.rs`), out of scope by §6, and are not
  in the public schema (A4).
- **The patch schema** (R§3): `environment.schema.json`, the JSON Schema of
  the `EnvironmentConfig` scalar, is vendored beside it with its date and
  hash, and §8.4's member table is generated from it.
- **The weekly model job,** `railway-models.md`, like `cloudflare-models.md`
  (C354): it introspects without a token, diffs against the vendored copy,
  and writes the new, changed and removed fields with the action each gets
  now into one open issue per pin.

### 8.2 Classifier

1. **Route:** `POST /graphql/v2` or the `up` route; anything else is
   `Unclassified`.
2. **Request hygiene** (R§7), as the GitHub gate's GraphQL route: on
   `/graphql/v2`, `Content-Type: application/json` only, no
   `Content-Encoding`, no query string, and a strict JSON object (no
   duplicate key) with `query` and optionally `variables` (object or null)
   and `operationName`, no other member: `extensions` would carry an Apollo
   persisted-query hash in place of a document (inference: Railway's error
   codes are Apollo Server's). A JSON array (a batch) is refused. On the
   `up` route, `Content-Type: application/gzip` and the query keys
   `serviceId` and `message`, each at most once.
3. **Document:** parsed with graphql-js under a token cap and validated
   against the vendored schema, every rule. Railway rejects what validation
   rejects, so a failure is a deny and costs nothing. A field the copy lacks
   fails validation: deny, with the field named, until the model job's bump.
4. **Operations:** every operation in the document is classified, whatever
   `operationName` says. A `subscription` sent over `POST` is denied.
5. **The walk** mirrors GraphQL's `CollectFields`: each fragment once per
   selection set, memoised, with a cap on expanded selections. A walk that
   expands each spread where it appears runs for hours on 1.3 KB of doubled
   fragments that validate in 3 ms (R§9, verified by the reviewer).
6. **Mutations:** each root `Mutation` field, through fragments and
   aliases, maps to its action (§8.5), as the GitHub gate's
   `mutationRules`. At most 20 mutation fields a request.
7. **Secret fields** (§8.6) count only where their object's target is the
   one the request names (R§1): at the root (`variables`,
   `variablesForServiceDeployment`, `bucketS3Credentials`), or one hop
   under a root that names its object by argument (`environment(id)
   {config}`, `environmentStagedChanges{patch}`). A secret field reached
   through any other object edge (`project`, `environments`,
   `sourceEnvironment`, `baseEnvironment`, `service`, `deployments`, `me`,
   …) is denied: its target is not the one the root names, and every secret
   read the CLI makes has one of the two allowed shapes (the reviewer's walk
   of the CLI's documents). A secret field in a mutation's return selection
   is denied; no CLI document selects one. A query with no secret field is
   `read`.
8. **Arguments:** each variable from `variables`, else its declared default,
   as `graphql.ts` `operationVariables` does; then the schema's own defaults
   for absent arguments and input fields, so `skipDeploys`, which defaults
   to `false`, reads as a redeploy (R§5).
9. **JSON-typed inputs** (`EnvironmentConfig`, `EnvironmentVariables`,
   `SerializedTemplateConfig`, `JSON`) must be JSON objects: a string or any
   other value is denied, never read as empty (R§3).
10. **The `up` route:** `service.deploy` on the path's project and
    environment and the query's `serviceId`; with `serviceId` empty,
    `service.create` and `service.deploy` in the environment, the service
    shown as new (R§12). The gate reads no tarball.
11. **Truncation:** the seam carries the first 64 KiB. A GraphQL body past
    it is `Unclassified`: the document and its variables must be read whole.
    The `up` body is never read.

### 8.3 Targets, lookups and rule scope

- **Targets:** `workspace`, `project`, `environment`, `service`, and a
  resource where the field names one (`volume/{id}`, `domain/{id}`,
  `bucket/{id}`). They come from the arguments: top-level `projectId`,
  `environmentId`, `serviceId`, or the same names inside `input`.
- **An absent environment is every environment** (R§8): `serviceDelete`,
  `volumeInstanceUpdate`, `serviceCreate` (all environments that are not
  forks) and `serviceKindUpdate` act on every environment without one, and
  `allEnvironments: true` says so on the egress gateway writes. The target
  is then `*`, which only a rule on every environment matches.
- **`serviceCreate` names one environment only when it is a fork** (A2): with
  an `environmentId` that is not a fork, it still creates the service in
  every environment that is not a fork (`ServiceCreateInput.environmentId`).
  The gate looks the environment up (`environment(id){sourceEnvironment{id}}`,
  cached with its project) and targets `*` unless it is a fork.
- **A project and an environment must agree** (R§8): the gate reads the
  environment's project (`environment(id){projectId}`, cached for the
  process: an environment never moves) and denies a request whose
  `projectId` names another, as the GitHub gate refuses `cross-owner`.
  Railway checks it too: a `variableUpsert` whose `projectId` names another
  project gets `Not Authorized` (§10).
- **Lookups** name a target the arguments carry only by an opaque id: one
  persisted query through the read-through fetch answers its project,
  environment and service, from `deployment(id)`, `environment(id)`,
  `service(id)`, `volumeInstance(id)` or `environmentStagedChanges`. Another
  names the project, its environments and its services for the approval
  page. No query names a service domain, TCP proxy, bucket, deployment
  trigger or notification rule by id alone (the sweep, verified), and a
  volume only through `adminVolumeInstancesForVolume`, which answers
  `Not Authorized` to a workspace token (§10).
- **Id-only asks** (R§8): `domain.write` (`serviceDomainDelete`,
  `customDomainDelete`, `tcpProxyDelete`, which `railway domain` and
  `railway tcp-proxy` send by id), `volume.write` by `volumeId`,
  `bucket.write`, trigger writes and `notification.write` by rule id ask
  showing the id alone, and an `allow` rule on a target narrower than `*`
  cannot match them. Every other ask whose project, environment or service
  the lookups cannot name is unreviewable and denied, naming the lookup.
- **Proxy change, the fetch path:** the fetch takes a GraphQL `POST` only to
  `/graphql` (`proxy/internal/fetch`). It gains the gate's GraphQL path, so
  the gate `railway` posts to `/graphql/v2`, its persisted queries' hashes
  in `SCRO_PROXY_GATE_RAILWAY_FETCH_QUERIES`. A persisted query writes
  `decryptVariables: false` as a literal, never a variable (R§4).
- **Proxy change, the fetch budget** (R§10): the fetch budgets and audits
  only `GET`s and AWS calls (`fetch.go`; seam §2: "A `POST` off the sigv4
  host table is neither budgeted nor audited"), and every Railway lookup is
  a `POST`. The gate `railway`'s fetches are budgeted and audited as AWS
  fetches are, a C entry amending D117 and D118 for it: 20 a minute, and
  the fetch stops while Railway's `X-RateLimit-Remaining` is under 50.
  Railway allows 100 requests an hour on Free, 1,000 on Hobby and 10,000 on
  Pro ([rate limits][rw-api]); the person's own CLI and dashboard share
  them, so a Free workspace runs out fast whatever scro does.
- **Rule:** `{action, workspace, project, environment, service, resource,
  when, mode}`, each a glob over ids. The approval page shows names beside
  them. Names are not rule keys: environments and services can be renamed.
- **Approval options** (gate-parity G1, G2): "this request only"; "requests
  like this, until …" on the same targets; "from now on" on this service in
  this environment, then on this environment, then on this project.

### 8.4 Patch content

`environmentStageChanges`, `environmentPatchCommit`,
`environmentPatchCommitStaged`, `environmentPatchRestage` and
`environmentApplyChangeSet` carry or apply an `EnvironmentConfig` JSON, and
`templateDeployV2` a `serializedConfig`. One document can set variables,
change a service's source, expose a port and delete a volume. The CLI sends
them for `railway scale`, `environment edit`, `environment new`, `bucket`,
`tcp-proxy` and the managed-database verbs (`railway postgres|mysql … ha`,
`pool`, `pitr`; verified, `src/commands/scale.rs`, `environment/edit.rs`,
`controllers/template_apply.rs`, `controllers/cluster_scale.rs`). The gate
parses the patch and emits one action per member, from the vendored
`environment.schema.json` (§8.1, R§3):

| Member | Action |
|---|---|
| `services.{id}.variables.*`, `sharedVariables.*`, `exposure.*.variables` | `variable.write` |
| `services.{id}.source.*`, `build.*` but `watchPatterns`, `deploy.startCommand`, `deploy.preDeployCommand`, `deploy.healthcheckCommand` and `healthcheckType: EXEC` (run inside the container), `deploy.registryCredentials`, `configFile` | `service.source_write` |
| other `deploy.*` (replicas, regions, limits, restart, healthcheck path, cron, sleep), `build.watchPatterns`, `tracing`, `cdn`, `website` | `service.settings_write` |
| `services.{id}.networking.{serviceDomains,customDomains,tcpProxies}` added or changed | `network.expose`; set to `null`: `domain.write` |
| `services.{id}.volumeMounts`, `volumes.{id}` added or resized | `volume.write` |
| `volumes.{id}.forkFromBaseEnvironment: true` | `volume.write` with the base environment as a target too: it copies the base's data |
| `services.{id}.isCreated` | `service.create` |
| `services.{id}.isDeleted`, `services.{id}: null` | `service.delete`, or `store.destroy` with a volume mounted |
| `volumes.{id}.isDeleted`, `buckets.{id}.isDeleted`, `volumes.{id}: null`, `buckets.{id}: null` | `store.destroy` |
| `buckets.{id}` otherwise | `bucket.write` |
| `stopServices` | `deployment.control` on each service it names |
| `privateNetworkDisabled` | `network.write` |
| the cluster members (`parentServiceId`, `groupId`, `clusterRole`, `haTemplateCode`, `clusterWiring`, `replicaConfig`, …), `groups` | `database.write` |
| `sharedVariables.*.encryptedValue`, `degraded`, and any member the vendored schema lacks | denied |

A change set's kinds (`resource.create`, `resource.update`,
`resource.delete`, `service.create`, `volume.create`, `variable.set`,
`variable.delete`, `src/iac/change_set.rs`) map to the row of the same
noun; `resource.delete` of a volume or a database is `store.destroy`. A kind
the parser does not know is denied. `dockerComposeImport`'s YAML is not
parsed: it is `service.create`, H, with the finding "images, commands and
environment from a compose file scro does not read" (R§5).

**Stage, then commit** (R§4). The managed-database verbs stage a patch
(`environmentStageChanges` with `merge: true`, or `templateDeployV2` and
`templateRevert` with `stageOnly: true`, whose staged content Railway
builds), then send `environmentPatchCommitStaged`, which names no patch,
patch id or etag. So:

- Staging asks by the content the request carries; the server-built stages
  ask as their own rows.
- `templateRevert` without `stageOnly: true` applies at once and deletes the
  group `groupId` names, which the gate cannot see before it runs. The CLI
  always stages it (`src/controllers/template_apply.rs`), so the gate denies
  it unstaged (A1).
- The commit is classified by the staged patch the gate looks up
  (`environmentStagedChanges{patch(decryptVariables: false)}`): §8.4's
  actions for each member, plus `service.deploy` unless `skipDeploys:
  true`. A locked member denies the commit. The approval shows every member,
  including changes the person or another agent staged.
- **Residual race, accepted:** the staged patch can change between the
  gate's lookup and Railway's commit. Another stage by the agent asks, so
  it lands only with the person's approval; a change the person stages in
  the dashboard meanwhile is theirs.
- `railway add --database` is not this flow: it sends one
  `templateDeployV2` without `stageOnly` (`src/commands/deploy.rs`,
  verified), `service.create`.

### 8.5 Action table

**H** marks a high-impact action: a proposal making it `allow` must carry
only that one edit, shows in red and requires confirmation before signing. A
grant cap is minutes and uses; `none` offers no grant. *lookup* marks a target
the gate reads through the read-through fetch (§8.3). Each of the 269 mutations
sits in exactly one row; `decisions.test.ts` checks it. A field in a split (by
argument or lookup) is named in its home row and the split's.

| Action | Default | Grant cap | Fields | Targets |
|---|---|---|---|---|
| `read` | allow | 1 h, 100 | Every query selection §8.6 does not name; `egressGatewayHAMigrationPreview` ("without applying them") | the ids it carries |
| `telemetry.send` | allow | 1 h, 100 | `cliEventTrack`, `cliAuthEventTrack`, `setupAgentEventTrack`: the CLI sends them around every command; ids, event names and error messages, no secret | the ids in `input` |
| `account.activity` | allow | 1 h, 100 | `notificationDeliveriesMarkAsRead`, `projectFavoriteSet` (as GitHub's `account.activity` allows a star) | project |
| `secret.read` | ask, H | 15 min, 5 | The selections of §8.6; `webhookTest` with `notificationRuleId`; `environmentPreviewChangeSet` until the dogfood shows its `JSON` effects hold no values (R§5); a written value holding a reference `${{…}}`, on the service or shared variables it names (R§2) | project, environment, service |
| `data.read` | ask | 1 h, 100 | `cloudAgentTaskRecover`; the log, trace, agent output and history selections of §8.6 | environment, service, deployment *lookup* |
| `variable.write` | ask, H | 1 h, 20 | `variableUpsert`, `variableCollectionUpsert`, `variableDelete`, `sharedVariableConfigure`: a variable can change the code the service runs (`NODE_OPTIONS`, `RAILWAY_DOCKERFILE_PATH`, Railpack's `RAILPACK_START_CMD`), and the write redeploys unless `skipDeploys` (R§2) | project, environment, service |
| `service.create` | ask, H | 1 h, 20 | `serviceCreate` (an image and variables of the agent's choosing, in every environment that is not a fork), `serviceDuplicate` (with its variables and volumes), `githubRepoDeploy`, `templateDeploy`, `templateDeployV2` (its `serializedConfig` read as a patch, §8.4; `existingRootServiceId` adds `database.write`: it converts a live database), `dockerComposeImport` (§8.4) | workspace, project, environment; template; repo |
| `service.deploy` | ask, H | 15 min, 5 | `serviceInstanceDeploy`, `serviceInstanceDeployV2`, `serviceInstanceRedeploy`, `deploymentRedeploy`, `deploymentRollback`, `deploymentApprove`, `environmentTriggersDeploy`, `environmentUnskipService`, `serviceKindUpdate` (redeploys in every environment, R§5), `environmentPatchCommitStaged` with the staged patch's actions (§8.4); the `up` route. New code runs with every variable of the service | environment, service; project from the path or *lookup*; a deployment id *lookup* |
| `deployment.control` | ask | 1 h, 20 | `deploymentRestart`, `deploymentStop`, `deploymentCancel`, `deploymentRemove` (`railway down`), `deploymentInstanceExecutionCreate` (runs a cron now) | deployment *lookup* |
| `service.source_write` | ask, H | 15 min, 5 | `serviceInstanceUpdate` setting `source`, `builder`, `buildCommand`, `startCommand`, `preDeployCommand`, `dockerfilePath`, `rootDirectory`, `railwayConfigFile`, `nixpacksPlan`, `healthcheckCommand` or `registryCredentials`; `serviceConnect`, `githubRepoUpdate`, `templateServiceSourceEject`, `deploymentTriggerCreate`, `deploymentTriggerUpdate`, `baseEnvironmentOverride`: each picks the code the service runs next | service, environment |
| `service.settings_write` | ask | 1 h, 20 | `serviceInstanceUpdate` with any other member; `serviceUpdate`, `serviceDisconnect`, `serviceRemoveUpstreamUrl`, `serviceFeatureFlagAdd`, `serviceFeatureFlagRemove`, `serviceInstanceLimitsUpdate`, `serviceInstanceAutoDeployUpdate`, `serviceInstanceAutoUpdateScheduleUpdate`, `serviceInstanceAutoUpdateSnooze`, `serviceInstanceAutoUpdateSnoozeClear`, `deploymentTriggerDelete` | service, environment |
| `service.delete` | ask | 1 h, 5 | `serviceDelete` of a service with no volume mounted (*lookup*); with one, or the lookup failed: `store.destroy` | service, environment |
| `environment.write` | ask, H | 1 h, 20 | `environmentCreate` (finding: `sourceEnvironmentId` copies services, volumes and variables), `environmentRename`, `environmentIacPartialRelease`, `environmentIacPartialTransfer`, `environmentPatchDismissFailure`, `canvasViewMerge`; `environmentStageChanges`, `environmentPatchCommit`, `environmentPatchRestage`, `environmentApplyChangeSet` emit §8.4's actions instead. H: a copy carries every variable into an environment the agent names (R§2) | project, environment |
| `environment.delete` | ask, H | 1 h, 5 | `environmentDelete` of an environment with no volume instance and no bucket (*lookup*); else, or the lookup failed: `store.destroy` | environment *lookup* |
| `network.expose` | ask, H | 15 min, 5 | `serviceDomainCreate`, `customDomainCreate`, `tcpProxyCreate`, `serviceDomainUpdate`, `customDomainUpdate`, `sandboxCreate` with `publicDomains`: a port reachable from the internet. Finding: a TCP proxy on a database | environment, service, domain |
| `domain.write` | ask | 1 h, 20 | `serviceDomainDelete`, `customDomainDelete`, `tcpProxyDelete`, `customDomainIssueCertificate` | domain or proxy id (no lookup by id) |
| `network.write` | ask | 1 h, 20 | `egressGatewayAssociationCreate`, `egressGatewayAssociationsClear`, `egressGatewayUpgradeToHA`, `egressGatewayRollbackFromHA`, `privateNetworkEndpointRename` | environment, service |
| `edge.cache_write` | ask | 1 h, 20 | `enableServiceCdn`, `disableServiceCdn`, `updateServiceEdgeConfig`, `purgeServiceCache` | environment, service |
| `edge.security_write` | ask, H | 15 min, 5 | `updateServiceEdgeRules`, `setServiceUnderAttackMode`, `serviceInstanceClearanceUpdate`, `environmentClearanceDefaultUpdate`, `projectClearanceDefaultUpdate`. Finding: Railway Authentication off opens the service to anyone | project, environment, service |
| `volume.write` | ask | 1 h, 20 | `volumeCreate`, `volumeUpdate`, `volumeInstanceUpdate` (attach, detach, mount path), `volumeInstanceBackupCreate`, `volumeInstanceBackupLock`, `volumeInstanceBackupScheduleUpdate`. Finding: attached to another service, whose code reads the data | project, environment, service; volume instance *lookup* |
| `bucket.write` | ask | 1 h, 20 | `bucketCreate`, `bucketUpdate` | project, environment |
| `volume.restore` | ask | 1 h, 5 | `volumeInstanceBackupRestore` (a new volume; the old one stays unmounted) with `wipeServiceIds` empty, else `store.destroy` until known (R§5); `volumeInstancePITRRestore` (a new service) | volume instance *lookup* |
| `backup.delete` | ask, H | 1 h, 5 | `volumeInstanceBackupDelete`: one backup | volume instance *lookup* |
| `database.write` | ask | 1 h, 5 | `enablePitrForHaCluster`, `disablePitrForHaCluster`, `cancelPitrHaWorkflow`, `clearPitrHaWorkflowProgress`, `templateRevert` with `stageOnly: true` (else denied, §8.4), `serviceInstanceVulnRemediationDismiss`, `serviceInstanceVulnRemediationPatchNow` | project, environment, service |
| `project.write` | ask, H | 1 h, 20 | `projectCreate` (`railway init`), `projectUpdate` but `isPublic: true`, `projectClaim`, `xAgentProjectClaim`, `projectFeatureFlagAdd`, `projectFeatureFlagRemove`, `projectScheduleDeleteCancel`. H: PR deploys (`prDeploys`, `botPrEnvironments`, `baseEnvironmentId`) deploy every pull request's branch into an environment built from the base (R§2) | workspace, project |
| `project.delete` | ask, H | none | `projectScheduleDelete` (`railway delete`): a 48-hour grace period that `projectScheduleDeleteCancel` ends | project |
| `template.write` | ask | 1 h, 20 | `templateClone`, `templateDelete`, `templateGenerate`, `templateUnpublish`, `templateVolumeUpdate` | template, workspace, project |
| `template.publish` | ask, H | none | `templatePublish`: the template's configuration becomes public | template, workspace |
| `sandbox.write` | ask, H | 1 h, 20 | `sandboxCreate`, `sandboxDestroy`, `sandboxHeartbeat`, `sandboxCheckpointCreate`, `sandboxCheckpointDelete`, `sandboxCheckpointRename`, `sandboxTemplateBuild`. H: `sandboxCreate.variables` resolves references, and `sandboxExec` prints them (R§2) | environment, sandbox |
| `sandbox.exec` | ask, H | 1 h, 100 | `sandboxExec`; `generateShellToken` with `kind: "sandbox"` (`railway sandbox exec`) | environment, sandbox |
| `shell.service` | deny | none | `generateShellToken` for a deployment: a 5-minute token for a shell used at `wss://ssh.railway.com:2226/ws/exec`, outside the proxy, where the shell reads every variable. Deny with a loophole warning, as `ssm.session` (C31) | environment, service |
| `cloud_agent.write` | ask | 1 h, 20 | `cloudAgentCreate`, `cloudAgentDelete`, `cloudAgentArchive`, `cloudAgentUnarchive`, `cloudAgentSleep`, `cloudAgentWake`, `cloudAgentCheckpointCreate`, `cloudAgentCheckpointDelete`, `cloudAgentMarkSeen`, `cloudAgentSessionRename`, `cloudAgentStateReport`, `cloudAgentTaskCancel`, `devNewLandingTargetSet`, `devNewLandingTargetClear` | environment; agent id |
| `cloud_agent.dispatch` | ask, H | 15 min, 5 | `cloudAgentTaskDispatch`, `cloudAgentTaskRespond`, `cloudAgentTaskPublish`, `cloudAgentDeploy`, `cloudAgentFork` (its `prompt` is the fork's first message; every fork, A3). Loophole warning: Railway's own agent then acts inside Railway, outside scro | project, environment; agent |
| `signal.write` | ask | 1 h, 20 | `signalCreate`, `signalDefaultSet`, `signalDelete`, `signalReplace`, `signalRollback`, `signalRuleSet`, `signalRuleUnset`: runtime flags the apps read | signal |
| `observability.write` | ask | 1 h, 20 | `observabilityDashboardCreate`, `observabilityDashboardUpdate`, `observabilityDashboardReset`, `observabilityDashboardMonitorCreate`, `observabilityDashboardMonitorUpdate`, `observabilityDashboardMonitorRemove` | environment |
| `notification.write` | ask, H | 15 min, 5 | `notificationRuleCreate`, `notificationRuleUpdate`, `notificationRuleDelete`, `webhookTest`: a rule's webhook sends deploy and usage events to any URL, as CF's `logs.export_write` asks | workspace, project |
| `dns.record_write` | ask, H | 1 h, 20 | `railwayDomainDnsRecordCreate`, `railwayDomainDnsRecordUpdate` (domains bought through Railway) | domain, record |
| `dns.record_delete` | ask, H | 1 h, 20 | `railwayDomainDnsRecordDelete` | domain, record |
| `dns.settings_write` | ask, H | 15 min, 5 | `railwayDomainNameserversSet`, `railwayDomainUpdate` (auto-renew off lets the domain lapse) | domain |
| `email.routing_write` | ask, H | 15 min, 5 | `railwayDomainEmailForwardingRuleCreate`, `…RuleUpdate`, `…RuleDelete`, `…RemoveAll`, `…RuleSendTest`: a forward receives the domain's password resets | domain |
| `workspace.write` | ask | 1 h, 5 | `workspaceUpdate` | workspace |
| `workspace.policy_write` | deny, H | none | `workspacePolicyItemUpdate`, `workspacePolicyDeploySourceAllowlistAdd`, `workspacePolicyDeploySourceAllowlistRemove`, `workspaceTwoFactorEnforcementUpdate`, `workspaceSetRestrictProjectVisibilityToGroups`, `serviceTakedownAcknowledge` | workspace |
| `billing.write` | deny | none | `usageLimitSet`, `usageLimitRemove`, `agentUsageLimitSet`, `customerCreateFreePlanSubscription`, `customerTogglePayoutsToCredits` | workspace |
| `user.write` | deny | none | The person's own account: `userProfileUpdate`, `preferencesUpdate`, `referralInfoUpdate`, `userTermsUpdate`, `fairUseAgree`, `featureFlagAdd`, `featureFlagRemove`, `userFlagsSet`, `userFlagsRemove`, `userBetaLeave`, `userDiscordDisconnect`, `emailChangeCancel`, `twoFactorInfoValidate`, `recoveryCodeValidate`, `twoFactorInfoDelete`, `passkeyDelete`, `providerAuthRemove`, `loginSessionVerify`, `jobApplicationCreate` (a job application under the person's name, R§5) | — |
| `credential.mint` | **locked** | none | `apiTokenCreate`, `projectTokenCreate`, `sshPublicKeyCreate`, `sshSignupApprove`, `clearanceTokenCreate`, `bucketCredentialsReset`, `databasePasswordReset`, `loginSessionCreate`, `loginSessionAuth`, `loginSessionConsume`, `twoFactorInfoSecret`, `twoFactorInfoCreate`, `recoveryCodeGenerate`, `cloudAgentHarnessToken` | workspace, project, environment |
| `credential.revoke` | ask | 1 h, 20 | `apiTokenDelete`, `workspaceApiTokenDelete`, `projectTokenDelete`, `sshPublicKeyDelete`, `clearanceTokenRevoke`, `sessionDelete`, `loginSessionCancel`: a removal hands out nothing (C34) | workspace |
| `access.grant` | **locked** | none | `projectMemberAdd`, `projectMemberUpdate`, `workspacePermissionChange`, `accessGroupCreate`, `accessGroupUpdate`, `accessGroupMemberAdd`, `accessGroupProjectAttach`, `workspaceUserInvite`, `workspaceInviteCodeCreate`, `projectInvitationCreate`, `projectInvitationResend`, `projectInviteCodeCreate`, `inviteCodeUse`, `projectInvitationAccept`, `workspaceInviteCodeUse`, `trustedDomainCreate`, `trustedDomainUpdate`, `trustedDomainRetriggerVerification`, `emailChangeInitiate`, `emailChangeConfirm`; a selection of `InviteCode.code`, a working invite link (`projectInviteCode`, `inviteCode`, R§6) | workspace, project |
| `access.revoke` | ask | 1 h, 20 | `projectMemberRemove`, `workspaceUserRemove`, `accessGroupDelete`, `accessGroupMemberRemove`, `accessGroupProjectDetach`, `projectInvitationDelete`, `trustedDomainDelete`, `projectLeave`, `workspaceLeave`, `botScopeBindingRemove` | workspace, project |
| `project.transfer` | **locked** | none | `projectTransfer`, `projectTransferInitiate`, `projectTransferConfirm`, `projectTransferToTeam`: another workspace's members gain the project, its variables and volumes (GitHub's `repo.transfer`, D47) | project, workspace |
| `project.make_public` | **locked** | none | `projectUpdate` with `isPublic: true` (GitHub's `repo.make_public`, D47) | project |
| `store.destroy` | **locked** | none | `projectDelete`, `projectScheduleDeleteForce`, `volumeDelete`, `workspaceDelete`, `userDelete`; `serviceDelete` and `environmentDelete` that reach a volume; patch `volumes.{id}.isDeleted`, `buckets.{id}.isDeleted`; a change set's delete of a volume or database | project, volume, workspace, environment |
| `write.other` | ask | 1 h, 20 | Keyed `write.other:{field}`: `upsertSlackChannel`, `workspaceUpsertSlackChannel`, `agentDashboardFeedbackCreate`, `cloudAgentFeedbackCreate`, `environmentConfigPlanCommentUpsert` | the ids it carries |
| *(not in the table)* | **deny** | — | A field the vendored schema lacks; a subscription; a document, patch or change set the parser refuses; a body past 64 KiB | — |

Locks follow `gate/AGENTS.md` "Locking an action":

- `credential.mint` hands out access that works without the proxy: tokens,
  SSH keys (a workspace key opens a shell on every service), Railway
  Authentication clearance tokens, a bucket's new S3 key, a database's new
  password, a login session, a second factor. Reading a bucket's current
  key is `secret.read` (C212's purpose test); resetting it mints.
- `access.grant` decides who the workspace trusts: roles, access groups,
  invites and their acceptance, trusted domains, the account email.
- `project.transfer` and `project.make_public` follow GitHub (D47).
- `store.destroy`: `volumeDelete` is borderline. Railway keeps a deleted
  volume 48 hours, restorable only through a link it emails the person, no
  API. It stays locked, as GitHub's `repo.delete` does though GitHub
  restores repos (C34); Cloudflare's D1 delete asks because its `undelete`
  is an API call. `projectScheduleDelete` asks: its undo is an API call.
- `cloudAgentHarnessToken` mints a 5-minute JWT for a cloud agent's
  harness WebSocket, outside the proxy, and no agent command needs it
  (R§5): `credential.mint`.
- **Not locked:** `generateShellToken`, though Railway calls it a token: a
  service shell is `shell.service` deny and a sandbox's `sandbox.exec` ask,
  as C31 keeps `ssm.session` deny, since people need shells and the CLI
  mints one only for `railway sandbox exec`.

### 8.6 The secret list, findings and loophole warnings

**The secret list.** The classifier types the whole selection against the
schema, on queries and on mutations' return selections alike: 34 query and 29
mutation roots reach a variable value within three hops (the sweep, verified
on the introspection). Variable names alone are `read`: `Variable` has no
value member. Sealed variables come back `null` everywhere (Railway's
variables docs; `src/controllers/variables.rs`).

`secret.read`:

| Coordinate | What it answers |
|---|---|
| `Query.variables` | every variable's value, references rendered unless `unrendered` (`railway variables`) |
| `Query.variablesForServiceDeployment` | the rendered map a deployment receives (`railway run`, `shell`, `connect`, `dev`, `variables`) |
| `DeploymentSnapshot.variables` | values at deploy time |
| `Environment.config` with `decryptVariables` not `false` | the patch's variable values; absent counts as `true`, though Railway answered each value `null` without it, as with `false` (§10) |
| `EnvironmentPatch.patch` with `decryptVariables` not `false` | the same, in a staged or past patch; without it, or with `false`, Railway answered each value `*****` (§10) |
| `Query.bucketS3Credentials` | a bucket's S3 secret key |
| `ApiToken.displayToken`, `ProjectToken.displayToken` | a project token's is masked, its first ten and last four characters (§10); an API token's is unverified, since a workspace token cannot list API tokens |
| `ProviderAuth.metadata` | the login provider's data, unverified |
| `NotificationChannel.config` | a webhook URL; a Slack or Discord one is a bearer credential (R§6; header values come back `null`) |
| `AuditLog.payload`, `Event.payload`, `ProjectHistoryEntry.changes` and `payload`, `ProjectOperation.changes` | a patch diff may hold values (R§6). The dogfood found none in audit log and event payloads; a workspace token cannot read history entries or operations (§10) |

`data.read`: `buildLogs`, `deploymentLogs`, `environmentLogs` (an app can
print its variables), `httpLogs` (visitor addresses and paths),
`dnsQueryLogs`, `networkFlowLogs`, `trace`, `traces`, cloud agent tasks and
sessions. `railway logs --lines N` reads `deploymentLogs`,
so it asks once per service, and "from now on" ends it.

`read`, confirmed by the dogfood (§10, R§6): `Deployment.meta`, which
`railway status`, `logs` and `down` select, so `secret.read` would make each
of them ask; `Template.serializedConfig` and `config`, which keep a
variable's name but not its value. `read` and still unconfirmed:
`DeploymentInstanceExecution.deploymentMeta`, a cron run's `Deployment.meta`;
`ServiceInstance.nixpacksPlan` and `railpackInfo`, which answered `null` in
the run. A coordinate found holding a value moves to `secret.read`. `DockerComposeImport.patch` echoes the compose file the
request carried: reviewed, `read`.

`decisions.test.ts` checks that every coordinate whose type is one of the
schema's custom scalars or `JSON` (70 at the pin, R§6), or whose name says
`token`, `password`, `secret`, `privateKey`, `credentials`, `key`, `code`,
`url`, `webhook`, `config` or `payload`, sits on a list above, in a locked
row, or on a reviewed list with its reason.

**Findings:** a variable write's `replace: true` (removes every other
variable), a value that references another service's variable (`${{…}}`),
`skipDeploys: false` (redeploys); a TCP proxy on a database service; Railway
Authentication turned off; a volume attached to another service; an
environment created from another (copies its variables); PR deploys turned
on.

**Loophole warnings** when a rule makes one `allow`:

- `secret.read`: the values work without the proxy. Narrower: one service,
  or seal the variables, which then never come back.
- `variable.write`, `service.create`, `sandbox.write`, `sandbox.exec`: a
  variable or an image can change the code that runs, and that code reads
  every variable of the service; a sandbox command can print any variable a
  reference names. Narrower: one service in one environment.
- `service.deploy`, `service.source_write`: the new code reads every
  variable of the service. Narrower: one service in one environment.
- `network.expose`: the port is open to the internet.
- `notification.write`, `email.routing_write`, `edge.security_write`,
  `template.publish`: each names what it exposes.

### 8.7 Grants and the presenter

- Grants scope by action and targets at `exact` and `anyOperation` (CF§8.4),
  and for a service or environment create at `teardown`: only the delete of
  what it makes (C-tracked-create-teardown).
- **Retries:** the fingerprint is the method, URL and body, as CF§8.7. The
  `up` route's tarball is past 64 KiB, so its fingerprint keeps
  `body_sha256`, and whether a rerun's tarball is byte-identical is
  unverified. So the `up` approval opens with a grant picked on that
  project, environment and service at the row's cap (15 min, 5 uses) and
  the width `exact`, as CF§8.7 opens a deploy's (R§12): a late approval
  lets the rerun through. The person can narrow it to this request.
- The presenter shows the project, environment and service by name and id,
  and for a variable write the names it sets, never their values.
- The policy page gains a Railway tab in `JsonPolicyPanel` (C353).

## 9. Preset, vault page and CLI

- The presets `railway` and `railway-project` (§7.1), each with the gate.
  Their secret pages are §3's.
- **The store choice** (C365): "Ask me before changes", the default, or
  "Let agents do what this token allows", which allows each action on the
  token's workspace or project, never `*`.
- **`scro doctor`** names `~/.railway/config.json` by path, with
  `railway logout`; `RAILWAY_TOKEN` and `RAILWAY_API_TOKEN` in the
  environment; `Host railway-*` blocks in `~/.ssh/config`, which
  `railway ssh config` writes, since a key registered before scro opens a
  shell on every service outside the proxy; and a Railway remote MCP server
  (`mcp.railway.com`) in the agent harness's MCP configs, whose OAuth grant
  reaches Railway through a blind tunnel (R§15). Comparing local key
  fingerprints with `sshPublicKeys` through the proxy is later.
- **The `.env` import** stores `RAILWAY_API_TOKEN` with `railway` and
  `RAILWAY_TOKEN` with `railway-project` (§7.1).
- **The skill** gains "Work on Railway": the 50 s hold, the `scro:` message,
  `scro wait` and the rerun, `railway up --detach`, `railway logs --lines N`,
  and why `railway ssh` does not go through scro. With a workspace token it
  names the project by id, `RAILWAY_PROJECT_ID` and `RAILWAY_ENVIRONMENT_ID`,
  and creates and deletes projects with `railway api`; where that cannot do
  the task, it recommends an account token in place of the workspace token.
  When the person keeps both, it asks for the account token under
  `RAILWAY_ACCOUNT_API_TOKEN` and runs each command that needs it with that
  placeholder in `RAILWAY_API_TOKEN` (§3, §7.1, §10).

## 10. End to end and dogfood

- **The fake Railway,** `gate/e2e/src/fake-railway.ts`, in process: a
  GraphQL endpoint that serves the CLI's documents for `whoami`, `status`,
  `link`, `init`, `add`, `up`, `variables`, `domain`, `logs --lines` and
  `delete`, and the `up` route. It takes only the vaulted account,
  workspace and project tokens, each in its preset's header, and answers
  `me` to the account token alone; a placeholder or no token that reaches
  it fails.
- **The joint run,** `gate/e2e/src/railway.test.ts`: the CLI pinned at one
  release, downloaded from its GitHub release for the run only, through the
  proxy and gate test builds under the default policy. Each command gets its
  row's decision, and no token appears on the agent side. It covers
  `railway up` with no service (empty `serviceId`), a late `up` approval
  and its rerun, `railway variable delete`'s two asks inside 120 s, the
  public template read of `railway add --database`, the `up` route's
  refusals printing their `scro:` message (R§12 to R§14), and a workspace
  token and an account token on one machine token, each command going
  out with the token whose placeholder it carries.
- **Every connection through the proxy.** The CLI is a native binary, so
  `connections.js` does not apply; on Linux the run traces `connect` with
  `strace -f -e trace=connect` and fails a call that dials anything but the
  proxy; where strace is missing, as on macOS, the run says it skipped that
  check. The proxy process's log must name only `backboard.railway.com` and
  the agent host in the agents' tunnels. The run sets
  `RAILWAY_NO_AUTO_UPDATE=1`, which turns off the update and skills checks
  on `api.github.com` (§1), so it reaches nothing off the machine.

**Built** (step 6): the dogfood, run 2026-12-01. CLI 5.76.2, the pinned
release, ran through `deploy/run-local.sh start` with `PROXY_BUILD=test` and
no test upstream, so `backboard.railway.com` was the real one. The vault held
a workspace token with the preset `railway`; the e2e's approver
(`approver.ts`, `vault-actions.ts`) played the person, approving each ask
with the grant the approval page preselects; the CLI ran under `scro run`
with only a minted machine token's setup lines and
`RAILWAY_NO_AUTO_UPDATE=1`. The run created two projects,
`scro-dogfood-d2ec6d` and `scro-dogfood-d2ec6d-b`, and acted only on them.
Each route below is from the proxy's request log and the gate's audit log.
Every route is `POST /graphql/v2`, named by its root fields, but the `up`
route; the `project` read the CLI sends once or twice per command, `read`,
is left out.

| Command | Routes | Gate |
|---|---|---|
| `railway whoami`; `init --name … --workspace …`, `link --project … --environment production`, `delete --project … --yes` | `me`; `me` and `externalWorkspaces` | `read`. Railway answers `Not Authorized` on `me` to a workspace token, which the CLI prints as `Unauthorized. Please check that your RAILWAY_API_TOKEN is valid…` (§3) |
| `railway api` with `projectCreate`, twice | `projectCreate` | `project.write`, asks |
| `railway status`, the project named by `RAILWAY_PROJECT_ID` and `RAILWAY_ENVIRONMENT_ID`, then by the CLI's link file | `regions`, `environment` twice | `read` |
| `railway add --database postgres` | `template`, the read the CLI sends without a token (§7.1); `templateDeployV2`; `workflowStatus` twice | reads `read`; one ask with seven actions from the template's `serializedConfig`: `service.create`, `service.settings_write`, `service.source_write`, `variable.write`, `volume.write`, and `database.write` for `haTemplateCode` and `haConversionConfig`. With the project named by environment variables only, the CLI then exits with `Project not found` while it links the new service |
| `railway add --service web`; `add --image traefik/whoami:v1.10.3 --service whoami` | `environment`; `serviceCreate` | `service.create` on every environment, asks |
| `railway up --detach`, a service linked | the `up` route, `serviceId` set | `service.deploy` asks once; the approval opens with an `exact` grant of 15 minutes and 5 uses picked |
| `railway up --detach` in a project with no service | the `up` route, `serviceId=` | `service.create` and `service.deploy` ask once; Railway created a service named after the project |
| `railway variable set --service web --skip-deploys --stdin SCRO_CANARY`; `variables --set GREETING=hello`; `variable set` of 18 one-kilobyte values, four times | `variableCollectionUpsert` | `variable.write` asks each time |
| `railway variables --service web --kv` | `variablesForServiceDeployment` | `secret.read` asks |
| `railway volume add --mount-path /data` | `environment`; `volumeCreate` | `volume.write` asks |
| `railway domain` | `domains`; `serviceDomainCreate` | `read`; `network.expose` asks |
| `railway tcp-proxy create --service web --port 3000`, `tcp-proxy list --service web` | `tcpProxies`; `environmentPatchCommit` with `networking.tcpProxies`; `tcpProxies` three times | `network.expose` and `service.deploy` ask once; the reads `read` |
| `railway logs --lines 50`; `logs --service web` with no terminal | `deployments`; `deploymentLogs` | `read`; `data.read` asks on each run. No WebSocket |
| `railway environment new staging --duplicate production` | `environmentCreate`; `environment` with `config(decryptVariables: true)`; `environment`; `environmentPatchCommit` with the source's config | `environment.write`, `secret.read`, then the commit with 25 actions in nine rows: three taps |
| the same, `big`, from a config past 64 KiB (72 one-kilobyte values) | as above | the first two ask; the commit is denied, and the CLI prints `scro: denied POST backboard.railway.com/graphql/v2: the GraphQL body runs past the 64 KiB scro reads; its document and variables are read whole`. The empty environment stays (R§18) |
| `railway environment delete big --yes`; `environment delete staging --yes` | `environmentDelete` | `environment.delete` asks after the lookup; `staging`, holding volume instances, is `store.destroy`, locked |
| `railway volume delete --volume web-volume --yes` | `environment`; `volumeDelete` | `store.destroy`, locked |
| `railway service delete --service … --yes` | `environment`; `serviceDelete` with the environment | `service.delete` asks after the lookup |
| `railway api` with `templateGenerate`, then `templateDelete` | `templateGenerate`; `templateDelete` | `template.write` asks each time; the delete names only the template and the workspace |
| `railway api` with `projectScheduleDelete` | `projectScheduleDelete` | `project.delete` asks, no grant offered |

Reads outside scro, with the token from its file, after the run set
`SCRO_CANARY` to a random value through scro. Each answer was checked only
for the value, plain, base64 or hex:

| Read | Answer | Holds the value |
|---|---|---|
| `Environment.config`, `decryptVariables` absent; `false`; `true` | each variable's `value` `null`; the same; the values | no; no; yes |
| `EnvironmentPatch.patch` of five patches of production and two of staging, absent; `false`; `true` | each variable's `value` `*****`; the same; the values | no; no; yes |
| `Deployment.meta` of four deployments | the build and deploy manifest | no |
| `ServiceInstance.nixpacksPlan`, `railpackInfo` of both services | `null` | no |
| a generated template's `serializedConfig` and `config` | the variable's name with `isOptional` | no |
| `AuditLog.payload`, `context`: the workspace's 42 entries, 17 of them the run's | no variable entry | no |
| `Event.payload`, `activityPayload`: the two projects' 59 events | `Variable created` with name, `isSealed` and references; `Variable updated` with names and a count | no |
| `environmentHistory`, `environmentPendingWork`, `apiTokens`, `workspaceApiTokens`, `adminVolumeInstancesForVolume` | `Not Authorized` to a workspace token | not read |
| `ProjectToken.displayToken` of a project token minted outside scro and deleted at once | 18 characters of 50: the first ten, `****`, the last four | — |

- **Skipped:** `whoami`, `init`, `link` and `delete` past their first
  query (§3); the run created and deleted projects with `railway api` and
  named them by id. A notification channel's `config`: the run made no
  channel. The late `up` approval and `railway variable delete`'s two asks,
  which the e2e covers; the run held `railway logs --lines 5` past the hold
  instead: the CLI printed the ask refusal after 52 s, and the rerun after
  the approval went through.
- **Stays denied:** `environment delete` of an environment with volume
  instances, and `volume delete`: `store.destroy`. The cleanup sent
  `projectDelete` and `projectScheduleDeleteForce`, locked, outside scro.
- **Left as the table has it:**
  - `serviceDelete` of a service with a volume mounted is `store.destroy`,
    but Railway kept the volume: deleted outside scro, `web` left
    `web-volume` unmounted and `READY`. Asking it as `service.delete` with a
    finding is a loosening, the product owner's call.
  - `Environment.config` and `EnvironmentPatch.patch` without
    `decryptVariables` answered no value, but absent still counts as `true`:
    the schema names no default, and no CLI document leaves it out.
  - `AuditLog.payload`, `Event.payload` and `ProjectToken.displayToken`
    answered no value or a masked one. They stay `secret.read` until the
    product owner moves them.
  - `environment new --duplicate` past 64 KiB leaves the empty environment
    it created; `railway environment delete` removes it.
  - `railway add --database` asks with seven actions, so its approval
    offers no grant.
- **Railway's own answers:** the first `templateGenerate` got `Service web
  does not have a source that can be used to generate a template`: a
  service deployed with `railway up` has no source.
- **Verified on the real Railway:**
  - An authenticated answer carries `RateLimit-Policy: "default";q=1000;w=3600`,
    `X-RateLimit-Limit` and `X-RateLimit-Remaining` as integers, and
    `X-RateLimit-Reset` as an RFC 3339 time with milliseconds, which the
    proxy process's `railway.Pause` reads. The run sent 120 requests through
    the proxy and the gate's lookups 73, against 1,000 an hour.
  - A workspace token reads its workspace's id and name with
    `apiToken { workspaces { id name } }`.
  - Railway refuses a `projectId` beside another project's environment: a
    `variableUpsert` got `Not Authorized`.
  - A `null` variable in a committed patch deletes the variable; a patch
    sent as a JSON string gets `Invalid patch: : Invalid input: expected
    object, received string`.
  - `projectScheduleDelete` sets `deletedAt` 48 hours ahead, and the project
    stays listed. `projectDelete` removes it at once: `project(id)` answers
    `Project not found`, and only `includeDeleted` lists it.
    `projectScheduleDeleteForce` removed a scheduled project within a
    minute.
  - `templateDelete` hides the template from `workspaceTemplates`; it stays
    readable by id under a new code.
  - The proxy process drops `x-source`, `x-railway-caller` and
    `x-railway-agent-session` (§7.4), and every command worked without them.
  - The agent's tunnels named only `backboard.railway.com:443` and
    `scro.agent:443`, and no `cliEventTrack` reached the gate.
- No file of the run held the workspace token: not the agent's home, the
  proxy's and the gate's logs, the gate's database with the intents the
  person signed, or the proxy's data. The canary's value was in none of
  them either; only the agent's own output of the approved `railway
  variables` printed it.

## 11. Telemetry

- `credentials_by_gate` gains the key `railway`.
- `decisions`, `approvals`, `deny_reasons`, `grants_created` and
  `store_choices` key by gate, so they count the gate with no new counter.

## 12. Decisions and glossary

Decisions to log as each step lands: the presets, the floor, one Railway
credential per token, since replaced by several picked by placeholder, and
the setup lines (§7.1); the deny envelopes (§7.2);
the 50 s hold (§7.3); the fetch's GraphQL path and the budget for the gate's
`POST` fetches, amending D117 and D118 (§8.3); the secret field rule (§8.2);
the action table, defaults, caps and locks (§8.5); WebSocket subscriptions
out of scope (§6).

Glossary: "gate" names `railway` when a preset carries it. No new term: the
secret list is the Cloudflare sweep's under another schema.

## 13. Owner questions

- **Q1. Which tokens.** A workspace token reaches every project of the
  workspace; a project token one environment of one project, and cannot
  create projects, so creating one needs the first (with `railway api`:
  `railway init` fails with a workspace token, §3). A machine token can
  hold only one of them (§7.1, R§13): with both, the CLI uses the project
  token for everything. Recommended: both presets in this build, one per
  machine token, and the store screen says what each reaches. The
  project preset is a header injection the proxy already has
  (`store.SchemeHeader`). The other answer: the workspace preset only, for
  now. **Answered 2026-12-01: both presets, one per machine token.**
  Since C-several-railway-tokens a machine token may hold several Railway
  credentials, picked by placeholder (§7.1).

Settled without a question, each a design call the review raised (R§17):
WebSocket subscriptions stay out (§6), since nothing an agent runs needs
them; the CLI's telemetry is turned off by a setup line (§7.1);
`cloudAgentHarnessToken` is locked and `generateShellToken` stays deny or
ask by C31 (§8.5); the managed-database verbs classify by their patches
(§8.4) but are not in the dogfood; `variable.write`, `service.create`,
`environment.write`, `project.write` and the sandbox actions are H (R§2):
they ask by default either way, and H requires a single-edit proposal with
red confirmation before signing to make them `allow`.

## 14. Build plan

Each step lands on `main` with its folder's check green.

1. **Proxy:** the presets with the gate, the floor and the setup lines;
   one Railway credential per machine token, since replaced by several
   picked by placeholder (§7.1); the GraphQL and `up`
   envelopes for the proxy's own refusals and its check of the gate's
   denies; the fetch's GraphQL path for the gate `railway`, and the budget
   and audit of its `POST` fetches.
2. **Gate models and classifier:** the generator, the vendored schema and
   patch schema, `models.gen.ts`, the classifier of §8.2 with the memoised
   walk, the patch reader of §8.4, the action table, the secret list,
   `decisions.test.ts`, and the reviewer's hostile documents (R§1, R§9) as
   tests.
3. **Gate module:** registered beside the others; rules, lookups, grants,
   intent, presenter, deny answers, hold, retry, the policy tab, the
   approval options.
4. **CLI, skill, telemetry:** `scro doctor`, the import, "Work on Railway",
   `credentials_by_gate`.
5. **e2e:** §10's fake and joint run in `seam-e2e.yml`.
6. **Dogfood:** §10's run with a real workspace; fix what it shows.

## 15. Open and unverified

- Whether Railway's token page prefills from its URL (§3).
- Whether `ProjectHistoryEntry.changes` and `payload` and
  `ProjectOperation.changes` hold variable values: a workspace token cannot
  read them (§10).
- Whether `ApiToken.displayToken` is masked, as `ProjectToken.displayToken`
  is: a workspace token cannot list API tokens (§10).
- Whether `DeploymentInstanceExecution.deploymentMeta`,
  `ServiceInstance.nixpacksPlan` and `railpackInfo` hold variable values
  when Railway fills them: the run's answered `null` or had no cron (§8.6).
- What a public project (`isPublic`) shows anyone.
- Whether `volumeInstanceUpdate` can set a volume's `state` to deleted.
- Whether `templateGenerate` copies a reference's or a generated variable's
  value into the template, which `template.publish` would leak: a plain
  value it does not (§10).
- Whether Railway runs a mutation sent over the WebSocket (§6).
- What a `null` service, volume or bucket entry in a patch does (§8.4 reads
  it as a delete): a `null` variable deletes the variable (§10).
- What `volumeInstanceBackupRestore`'s `wipeServiceIds` wipes.
- Whether dropping `x-source` and the other attribution headers changes an
  effect beyond attribution: every command of the run worked without them
  (§7.4, §10).
- The fetch budget's 20 a minute and its floor of 50 against Free's 100
  requests an hour: the run made 73 lookups beside 120 requests, on a
  workspace allowed 1,000 an hour (§8.3, §10).

[rw-api]: https://docs.railway.com/integrations/api
