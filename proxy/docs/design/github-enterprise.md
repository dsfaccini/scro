# GitHub Enterprise: proxy process inventory and proposal

Status: parked (2026-10-24); not merged with the gate process's proposal.

Not built. Checked against proxy `main` 5d6da25 on 2026-10-24. The
gate process side is `gate/docs/design/github-enterprise.md` (origin/main).
Sections 7 and 8 are the proxy process's own reading of that proposal. The gate
process has not reviewed them, so they are not an agreed merge. Terms are in `../GLOSSARY.md`.
"Inference" marks what was not verified.

New term, to add to `../GLOSSARY.md` before building: **GitHub instance**: one
GitHub deployment a token belongs to: GitHub.com, a GHE.com subdomain, or a GHES
host. Its **instance hosts** are every host it serves.

## 1. Endpoints per GitHub instance

| | GitHub.com | GHE.com `SUB.ghe.com` | GHES `H` |
|---|---|---|---|
| REST | `https://api.github.com/…` | `https://api.SUB.ghe.com/…` | `https://H/api/v3/…` |
| GraphQL | `https://api.github.com/graphql` | `https://api.SUB.ghe.com/graphql` | `https://H/api/graphql` |
| Release uploads | `https://uploads.github.com/repos/…/assets` | unverified; `uploads.SUB.ghe.com` by inference | `https://H/api/uploads/repos/…/assets` |
| git smart HTTP | `https://github.com/O/R.git/…` | `https://SUB.ghe.com/O/R.git/…` | `https://H/O/R.git/…` |
| `gh` token variable | `GH_TOKEN` | `GH_TOKEN` | `GH_ENTERPRISE_TOKEN` |

Sources:

- GHES REST: [quickstart](https://docs.github.com/en/enterprise-server@latest/rest/quickstart) (`http(s)://HOSTNAME/api/v3/repos/…`), [authenticating](https://docs.github.com/en/enterprise-server@latest/rest/authentication/authenticating-to-the-rest-api).
- GHES GraphQL: [forming calls](https://docs.github.com/en/enterprise-server@latest/graphql/guides/forming-calls-with-graphql) (`http(s)://HOSTNAME/api/graphql`).
- GHES uploads: [release assets](https://docs.github.com/en/enterprise-server@latest/rest/releases/assets#upload-a-release-asset) (`https://HOSTNAME/api/uploads/repos/OWNER/REPO/releases/RELEASE_ID/assets?name=…`).
- GHES git: [about remote repositories](https://docs.github.com/en/enterprise-server@latest/get-started/git-basics/about-remote-repositories) (`https://HOSTNAME/user/repo.git`).
- GHE.com: [API access](https://docs.github.com/en/enterprise-cloud@latest/admin/data-residency/about-github-enterprise-cloud-with-data-residency#api-access) (`https://api.octocorp.ghe.com`), [network details](https://docs.github.com/en/enterprise-cloud@latest/admin/data-residency/network-details-for-ghecom) (`*.SUBDOMAIN.ghe.com`).
- `gh` routing: [`ghinstance/host.go`](https://github.com/cli/cli/blob/4f2cfe92e3499f8581bf39db77e0a1431fa7b55c/internal/ghinstance/host.go) `RESTPrefix`, `GraphQLEndpoint`: GHES `https://H/api/v3/` and `https://H/api/graphql`; tenancy `https://api.SUB.ghe.com/`.
- `latest` resolved to GHES 3.22 when read.

**One GHES host, one injection.** D67 allows one injection per host, and a GHES
host serves both the API and git. Probed on github.com on 2026-10-24 with an
OAuth (`gho_`) token: `Authorization: Basic base64(x-access-token:TOKEN)` got
`200` from `GET api.github.com/user`, data from `POST api.github.com/graphql`, and
`200` from `GET github.com/{private repo}.git/info/refs`. `token` and `Bearer`
got `401` from git. So the GHES preset uses `basic` with name `x-access-token`
on `H`. That GHES and fine-grained tokens behave the same is inference; see the
open questions. If it fails, injections must key on host plus path prefix,
which changes the credential record and its record MAC.

**GHES-only routes that mint a credential or grant access** (none exist on
github.com, so today's deny list has no counterpart):

- `POST /admin/users/{username}/authorizations` returns an impersonation OAuth
  token ([doc](https://docs.github.com/en/enterprise-server@latest/rest/enterprise-admin/users#create-an-impersonation-oauth-token)).
- `POST /admin/users`, `PUT /admin/users/{username}/site_admin`, and
  `POST /admin/hooks` (global webhooks) create accounts, site admins and an
  exfiltration channel ([users](https://docs.github.com/en/enterprise-server@latest/rest/enterprise-admin/users),
  [global webhooks](https://docs.github.com/en/enterprise-server@latest/rest/enterprise-admin/global-webhooks)).
- `/scim/v2/…` provisions users and groups ([doc](https://docs.github.com/en/enterprise-server@latest/rest/enterprise-admin/scim)).

## 2. Inventory: where the proxy process assumes github.com

### Presets

- `internal/presets/presets.go`: the constants `githubAPI`, `githubUploads`,
  `githubWeb`; `GitHub()` (allow rules, injections: `token` on API and uploads,
  `basic x-access-token` on `github.com`); `githubDeny()` (every API deny rule on
  `api.github.com` with unprefixed paths; `/login/**` and `/*/*/info/lfs/**` on
  `github.com`); `All()` returns one fixed GitHub preset.
- `internal/presets/presets_test.go` pins those rules.

### GitHub-host guards (D80, D92, D110, D112, D134, D149)

- `internal/admin/actions.go` `githubPresetHosts` (built once from
  `presets.GitHub()`), `presetHosts`, `namesPresetHost`;
  `credentialPutAction.check` (D80, D112); `credentialPutManyAction.check`
  (D134); `limits.authorizerConfigured`.
- `internal/admin/mutate.go` `checkReplaces`: never replaces a stored
  credential on a GitHub preset host (D134, D149).
- `internal/admin/admin.go` builds `limits` from `o.Authorizers`.
- `docs/formats.md` "Actions and challenges" names the three hosts literally.
- D110 (group change is a red row) is host-independent; no change.

### Git smart HTTP and deny shapes (D111, D115, D123)

- `internal/proxy/refusal.go` `writeRefusal`: `POST` with path exactly
  `/graphql` gets status 200 and `{"errors": …}`. On GHES the path is
  `/api/graphql`, so `gh` would print a JSON body it cannot read.
- `internal/proxy/refusal.go` `gitRoute`: suffix match on `/info/refs`,
  `/git-upload-pack`, `/git-receive-pack`. Same paths on GHES; no change.
- `internal/authorizer/deny.go` `checkDeny200`: `path == "/graphql"` for the
  GraphQL deny shape; `/git-receive-pack` suffix needs no change.

### Fetch listener (D29, D40, D47, D69, D116)

- `internal/fetch/fetch.go` `checkPolicy`: `GET /graphql` refused by a deny
  rule on path `/graphql`; `POST` only to path `/graphql`; `FETCH_PATHS` globs
  turned into rules on the URL's host with no prefix.
- `internal/fetch/fetch.go` `parseURL`, the response header list
  (`x-github-request-id`) and `userAgent`: host-independent.
- `internal/config/config.go` `Authorizer.FetchPaths`, `FetchQueries`: no host.

### Proxy

- `internal/proxy/inject.go` forwarded headers (`x-github-api-version`,
  `graphql-features`): GHES accepts the same; no change.
- `internal/proxy/proxy.go` upstream `http.Transport` uses `cfg.UpstreamRoots`,
  set only by the test build (D96); production verifies upstream TLS against
  system roots. A GHES host with a certificate from a private CA fails with
  `502`. Credentialed hosts are dialed wherever they resolve, so a private GHES
  address already works (`docs/ARCHITECTURE.md` "Network guard").

### Vault page

- `internal/admin/page.go` `presetList` serves `presets.All()`.
- `internal/admin/assets/app.js`:
  - `githubHosts`, `namesGithubHost`, `formNamesGithubHost`,
    `updateNoAuthorizerBox` find GitHub hosts through the preset named `github`;
  - `renderChoices` "Needs an authorizer" badge;
  - `chooseCredential` (assigns the id `{preset}-{suffix}` and the group
    by gate, C149; preselects the one authorizer, D151);
  - `PRESET_TITLES`, `RULE_TOPICS`, `ruleTopic`, `presetFold` (D131): topics key
    on the last path segments, so prefixed GHES paths keep their topics;
    `/api/v3/**` folds to "all of H/api/v3";
  - `showMinted` setup lines: fixed `export GH_TOKEN=scro`, no
    `GH_HOST`, no `GH_ENTERPRISE_TOKEN`; `gh auth logout` hint without
    `--hostname`.
- `internal/admin/assets/dotenv.js` maps `GH_TOKEN` and `GITHUB_TOKEN` to the
  single-credential flow (`SINGLE_ONLY`); `GH_ENTERPRISE_TOKEN` and
  `GITHUB_ENTERPRISE_TOKEN` fall to "not imported".
- `internal/admin/assets/index.html`: copy says "GitHub" and "GitHub host";
  generic enough.

### Test hooks and testkit

- `cmd/scro-proxy-testkit/main.go`: `--github-token`, `defaultCredentialID`
  `github-main`, `c.Preset(ctx, "github")`, the D112 refusal for
  `--gate ''`.
- `internal/testing/brokeradmin/brokeradmin.go` `Preset` looks a preset up by name.
- `internal/server/testupstream_on.go`: `SCRO_PROXY_TEST_UPSTREAM` takes any host;
  no change.
- `e2e/e2e_test.go` `fakeGitHub` (hosts `api.github.com`, `github.com`), the
  resolver map, the fake authorizer's `https://api.github.com/repos/` parsing.
- `e2e/testkit/testkit_test.go` `githubHosts`, `fakeGitHub`.
- `agent_docs/local-e2e.md`: certificate SANs and `SCRO_PROXY_TEST_UPSTREAM` for the
  three github.com hosts.

### Docs and other

- `docs/ARCHITECTURE.md` "Injection", topology; `docs/formats.md` (above);
  `README.md` setup lines; `PRODUCT.md` "CLIs" names `api.github.com` (GHES
  adds to it, contradicts nothing).
- `docs/testdata/request_hash.json`: github.com URLs; the format does not change.
- `.github/workflows/ci.yml` CONNECT smoke test to `api.github.com`: unaffected.

## 3. Design options

The proxy process cannot tell how a credential was made: `credential.put` carries
rules, not provenance, and a Custom credential can copy a preset byte for byte.
So "credentials made from the GitHub preset family" is not something a guard
can key on. Every guard keys on hosts.

**A. Parameterized preset, host typed on the vault page.**
`presets.GitHub(instance)` with deny rules rewritten under `/api/v3`; the person
types `H`. The guard set would have to come from stored credentials ("any host a
GitHub-shaped credential names"). `credential.delete` then a Custom
`credential.put` lifts it with two taps, which D112 forbids. Rejected.

**B. A credential member naming its GitHub instance** (`github_host: H`).
Guards key on the member. The member is signed state, so a tap that drops it
(or a Custom credential that never sets it) lifts every guard. To close that,
the host set must come from the VM's environment anyway, and the member is
redundant. Rejected.

**C. GitHub instances in the VM's environment; recommended.** Each authorizer
names the GitHub instance it serves: `SCRO_PROXY_GATE_{NAME}_GITHUB_HOST`
(`github.com` by default, `SUB.ghe.com`, or `H`). The instance hosts are:
GitHub.com's three hosts, always; for each configured GHE.com subdomain
`SUB.ghe.com`, `api.SUB.ghe.com`, `uploads.SUB.ghe.com`; for each GHES host `H`.
Any `*.ghe.com` host also counts, configured or not.

- **Presets.** `presets.GitHub(instance)` builds the preset from the instance
  layout: on GHES every API rule gets the `/api/v3` prefix, uploads move to
  `H/api/uploads/repos/*/*/releases/*/assets`, GraphQL is `H/api/graphql`, git
  and `/login/**`, `/*/*/info/lfs/**` stay unprefixed on `H`, one `basic
  x-access-token` injection. GHES adds deny rules: `/api/v3/admin/users/*/authorizations`
  (any method), writes to `/api/v3/admin/**` and `/api/v3/scim/**`.
  `GET /v1/presets` serves one GitHub preset per configured instance, each
  carrying its `github_host` and the authorizers that serve it.
- **Guards** key on the instance hosts: D80, D92, D112, D134 and D149 apply to
  any credential whose allow rules name one, preset or Custom. A Custom
  credential on `H` gets every guard because `H` is an instance host.
- **What a Custom credential can still do.** A GHES host that no authorizer
  names is not an instance host, so a Custom credential on it has no GitHub
  guard. Acceptable: no authorizer could approve requests to it, the person
  never had a GitHub guard there, and adding the host to the VM's environment
  turns every guard on. The vault page can warn when Custom rules look like
  GitHub (`/api/v3/**`, `…/git-receive-pack`) on a host it does not know. The
  proxy process should not refuse them, since GitLab and Gitea use the same git paths.
- **Why the environment.** Removing an instance host lifts its guards. Under
  D112 that must mean editing the VM's environment, not a tap.

Section 7 adds what the proxy process enforces for "one authorizer serves one GitHub host".

## 4. The authorize call

- The GitHub gate already gets the host: `url` is `https://{host}{request-target}`, and
  it routes by it today (`../gate/packages/core/src/classify/canonical.ts`
  `apiHost`, `uploadsHost`).
- No new field. A `github_api_base` or `github_host` field would be derived from
  the URL host plus proxy process configuration, so it tells the gate nothing
  new. The gate also needs its GitHub host outside an authorize call (approval page
  reads, chatops discovery), so it keeps its own setting either way. With option
  C plus section 7, the proxy process guarantees that every authorize call to an
  authorizer carries a URL on that authorizer's instance hosts.
- Request hash v2 and agent signature v2 do not change: the URL already carries
  host and path, nothing new reaches upstream, and the agent host path does not
  touch GitHub.
- The forwarded header set does not change.

## 5. Fetch listener

- **Host.** The authorizer chooses the URL; the proxy process checks it. A fetch for a
  GHES credential goes to `https://H/api/v3/…` (`GET`) and
  `https://H/api/graphql` (`POST`); GHE.com to `api.SUB.ghe.com`; GitHub.com to
  `api.github.com`. New check: when the credential's authorizer names a GitHub
  host, the URL host must be that instance's API host (`api.github.com`,
  `api.SUB.ghe.com`, or `H`), else `403`.
- **POST** goes only to the instance's GraphQL path: `/graphql` on the API host
  of GitHub.com and GHE.com, `/api/graphql` on `H`. It stays host-keyed rather
  than accepting both paths everywhere, since D69 exists to keep a GraphQL
  body off any other route. Query hashes (D29) and the strict body (D40) do not
  change.
- **GET.** The `/graphql` refusal also covers `/api/graphql` on `H`. D116 (no
  query string), the fetch budget and the `fetch.get` audit record do not
  change; the record already stores the host.
- **FETCH_PATHS.** The GitHub gate writes them with the host's REST prefix
  (`/api/v3/repos/*/*/releases/*` on GHES). The proxy process uses them as written.
  New check at start: for an authorizer whose GitHub host is GHES, every glob
  must start with `/api/v3/`, else `serve` refuses to start. That stops a
  fetch `GET` from reaching web or git routes on `H`, which share the host.

## 6. The machine

- **`gh`.** It picks the host from the repo's git remotes, among known hosts,
  else from `GH_HOST`, else `github.com`. Known hosts are `GH_HOST`, `github.com`
  when `GH_TOKEN` is set, and the hosts in `hosts.yml`
  ([go-gh `auth.go`](https://github.com/cli/go-gh/blob/ca859e006c9329bbf847787c580f635382b167e6/pkg/auth/auth.go)
  `knownHosts`, `defaultHost`). `tokenForHost` reads `GH_TOKEN`, `GITHUB_TOKEN`
  for `github.com` and `*.ghe.com`, and `GH_ENTERPRISE_TOKEN`,
  `GITHUB_ENTERPRISE_TOKEN` for every other host. The `gh` manual says to set
  `GH_HOST` with an enterprise token
  ([help_topic.go](https://github.com/cli/cli/blob/4f2cfe92e3499f8581bf39db77e0a1431fa7b55c/pkg/cmd/root/help_topic.go),
  [manual](https://cli.github.com/manual/gh_help_environment)).
- **Setup lines** for a token whose credentials name a GHES instance add
  `export GH_HOST=H` and `export GH_ENTERPRISE_TOKEN=scro`; for GHE.com
  `export GH_HOST=SUB.ghe.com`, with `GH_TOKEN=scro` as today. With
  GitHub.com and one GHES host, keep `GH_TOKEN` and add both: in a repo `gh`
  follows the remote. A second GHES host is not a known host from the
  environment; it needs a `hosts.yml` entry with the placeholder as its token.
  Inference: `gh auth login --hostname H2 --with-token` with the placeholder
  works, since its check call goes through the proxy process, which attaches the real
  token. The logout hint becomes `gh auth logout --hostname H`.
- **`git`** needs nothing new. The proxy process attaches the credential to every
  allowed git request, so no credential helper is used. Remotes must be
  `https://H/O/R.git`. `GIT_SSL_CAINFO`, `GIT_PROXY_SSL_CAINFO` and
  `GIT_HTTP_PROXY_AUTHMETHOD` stay as they are. SSH stays out of scope
  (`PRODUCT.md`).
- **Proxy VM.** It must reach `H`: a GHES on a corporate network needs a VM
  inside it or a route to it. A GHES certificate from a private CA needs a new
  setting, e.g. `SCRO_PROXY_GATE_{NAME}_GITHUB_CA` (a PEM path). It would
  add roots for that instance's hosts only, so the CA cannot impersonate other
  hosts to the proxy process. It names no upstream address, so D85 and D96 stand.

## 7. Merged with the gate process

The gate process proposes option A: one GitHub host per gate process
deployment; no new authorize field; the GraphQL 200 deny on `/graphql`
(github.com) and `/api/graphql` (GHES); fetch POST to the host's GraphQL path;
FETCH_PATHS with the host's REST prefix; one authorizer serves one GitHub host; a credential
group never spans hosts.

**Agree:**

- No new field; request hash v2 and agent signature v2 unchanged (section 4).
- The GraphQL deny shape and the proxy process's own refusals use the instance's
  GraphQL path. `checkDeny200` and `writeRefusal` key it on the URL host:
  `/api/graphql` on a GHES host, `/graphql` elsewhere.
- Fetch POST to the instance's GraphQL path; FETCH_PATHS written with the
  prefix. The proxy process adds the start check of section 5.
- One authorizer per GitHub instance. Several gate process deployments are several
  authorizers, which the proxy process already supports (D18), each with its own URL,
  secret, agent host and fetch settings.

**Proxy process additions the gate process did not cover:**

- GHE.com: `*.ghe.com` hosts are instance hosts and are guarded even when
  unconfigured.
- One `basic` injection on a GHES host (section 1).
- GHES-only deny rules in the preset. The GitHub gate locks the same routes
  (`enterprise-admin/*`, `addEnterpriseAdmin`); the proxy process's deny rules keep
  them closed if the authorizer is wrong or stalled.
- Private-CA GHES (section 6).

**Disagree:** nothing on the contract. One caution: "the gate denies hosts other
than its configured one" is necessary but not enough. Without proxy process
enforcement, a credential on `H` that names the github.com authorizer gets every
request denied, which fails closed. But a group that mixes instances would let
an authorizer choose a token from the wrong instance and send it to the wrong
host. The proxy process refuses that shape up front:

**What the proxy process enforces for "one authorizer serves one GitHub host":**

1. Config: `SCRO_PROXY_GATE_{NAME}_GITHUB_HOST`, default `github.com`, a
   host name with no scheme or port. Existing deployments do not change.
2. `credential.put` refuses a credential whose allow rules name instance hosts
   of more than one GitHub instance. A token belongs to one instance, so a
   mixed credential would send it to another instance's operator.
3. `credential.put` refuses a credential on an instance's hosts whose authorizer
   does not name that instance. D112 already refuses one with no authorizer
   while any authorizer is configured. Since D106 requires group members to
   share one authorizer, (2) and (3) together mean a group never spans
   instances.
4. At request time, in the proxy (`internal/proxy/terminated.go`
   `serveCredentialed`) and the fetch listener (`checkPolicy`), a credential on
   an instance host whose authorizer does not serve that instance fails closed
   with `503`. This catches a VM environment changed after the credential was
   stored. It reuses the "authorizer is not configured" refusal or adds one
   next to it.
5. Consequence: a proxy process whose authorizers serve only GHES refuses a GitHub.com
   credential, since D112 already requires an authorizer and none serves
   GitHub.com. The vault page then hides the GitHub.com preset.

## 8. Merged contract changes

All in `gate/docs/broker-contract.md`, mirrored in the proxy process's
`docs/formats.md` and `docs/ARCHITECTURE.md`:

- §1: an authorizer serves one GitHub instance, set in the proxy process as
  `SCRO_PROXY_GATE_{NAME}_GITHUB_HOST` (`github.com`, `SUB.ghe.com`, or a GHES
  host). The proxy process sends an authorizer only requests on that instance's hosts.
  Every candidate names that authorizer, so no credential group spans
  instances.
- §1: `url` may be `https://H/api/v3/…`, `https://H/api/graphql`,
  `https://H/api/uploads/…` or `https://H/{owner}/{repo}.git/…` on GHES, or a
  `*.SUB.ghe.com` URL on GHE.com. No new field. Request hash v2, agent
  signature v2 and the forwarded header set are unchanged.
- §1 deny shapes: the GraphQL error shape applies to `POST` to the instance's
  GraphQL path: `/graphql` on `api.github.com` and `api.SUB.ghe.com`,
  `/api/graphql` on a GHES host. The git push rejection is unchanged.
- §2: the fetch URL host must be the API host of the credential's instance:
  `api.github.com`, `api.SUB.ghe.com`, or `H`.
- §2: fetch `POST` goes only to the instance's GraphQL path; `GET` to that path
  is refused.
- §2: `SCRO_PROXY_GATE_{NAME}_FETCH_PATHS` carry the instance's REST prefix:
  `/api/v3/…` on GHES, unprefixed on GitHub.com and GHE.com. For a GHES
  authorizer the proxy process refuses to start on a glob without `/api/v3/`.
  `../gate/deploy/proxy-gate.env.example` needs a GHES variant.
- §4: one compose service per gate process deployment, each with its own authorizer
  `NAME` on the proxy process.

## 9. Open questions

- GHES test instance: confirm `basic x-access-token` on REST, GraphQL, uploads
  and git, with classic and fine-grained tokens. If it fails, injections must
  key on host plus path prefix.
- GHE.com release upload host: is `upload_url` `uploads.SUB.ghe.com`? Read one
  from a tenant.
- GHES with no authorizer configured (D80 mode): should a separate
  `SCRO_PROXY_GITHUB_HOSTS` make it an instance host, or is Custom without guards
  acceptable there?
- Deny all of `/api/v3/admin/**` (reads included), or only writes plus the
  impersonation token route? Proposed: only writes plus that route.
- Is a private-CA GHES a target now, or is `…_GITHUB_CA` deferred?
- Lowest GHES version to support: the gate process's feature table starts at 3.10 for
  fine-grained tokens.
- Two GHES hosts on one machine need `hosts.yml` placeholders. Should the
  setup lines cover that, or only one GHES plus GitHub.com?

## 10. Scope decisions

- The inventory lists test and doc files but does not plan the test changes
  file by file; they follow the code.
- No decisions are written. Building this needs a decision in `../decisions/`
  for each of:
  instance hosts and per-authorizer GitHub host; the instance and authorizer
  checks; the GHES preset and its deny rules; host-keyed GraphQL paths in
  refusals, deny shapes and fetch; the FETCH_PATHS start check; and the
  private-CA roots if adopted.
- Docs to update when built: `../GLOSSARY.md` (GitHub instance, instance hosts),
  `docs/ARCHITECTURE.md` (Injection, Refusals, Authorizer and read-through
  fetch, Vault page), `docs/formats.md` (host list, deny shapes),
  `agent_docs/local-e2e.md`, `README.md` setup lines, and
  `../gate/docs/broker-contract.md` in the same pair of changes.
