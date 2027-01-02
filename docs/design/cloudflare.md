# Cloudflare through scro: the gate `cloudflare`

**Status: built (§14), released in v0.6.0.** The product owner chose a gate
(2026-11-28). §1 to §4 are the study; §5 to §14 are the gate. It follows the
Google Cloud design (`docs/design/google-cloud.md`, cited as G§) and the
AWS design (`gate/docs/design/aws-gate.md`, cited as A§) wherever
Cloudflare allows, and says where it departs.

"Verified" means read or run this session: Cloudflare's OpenAPI
(`cloudflare/api-schemas` `openapi.json` at `904c5434`, 2026-11-27),
`cloudflare/cf` and `cloudflare/workers-sdk` at `main` on 2026-11-28, and
the Cloudflare docs linked below. "Inference" marks the rest.

## 1. The CLIs

- **`cf` succeeds Wrangler.** Beta since 2026-09-28: one CLI for the public
  Cloudflare API and for Workers projects, more than 2,900 commands
  ([changelog][cf-beta]). When the beta ends, Cloudflare releases a final
  major Wrangler that points to `cf`, and maintains Wrangler for 18 months
  after. `cf` still delegates dev and deploy to Wrangler for esbuild,
  Rust and Python Workers ([launch post][cf-launch]).
- **Both read the same token.** Both resolve credentials through
  `@cloudflare/workers-auth`: `CLOUDFLARE_API_TOKEN`, legacy alias
  `CF_API_TOKEN` ([`credentials.ts`][wa-cred]). The preset's placeholder
  names fit `cf` with no change.
- **`cf` refuses the global API key.** It calls `getAuthFromEnv` with
  `allowGlobalAuthKey: false` ([`auth-token.ts`][cf-auth]), as C105 refuses
  `CLOUDFLARE_API_KEY`.
- **The env token wins over OAuth.** `cf` uses `CLOUDFLARE_API_TOKEN` before
  its stored OAuth token, which lives as JSON under `~/.config/cloudflare`, or
  encrypted with a key in the OS keyring ([workers-auth `AGENTS.md`][wa-agents]).
  Wrangler keeps its own TOML. `scro doctor` names each of these files by
  path (C314).

## 2. What the gate adds to a narrow token

The product owner chose a gate (2026-11-28) over narrow tokens alone. The
token stays the outer bound, and scro still advises a narrow one (§3); the
gate decides each request inside it.

What a Cloudflare token restricts ([create token][cf-create]):

- **Permission groups.** 360 groups name the operations a token reaches,
  each at Read or Edit. Cloudflare's OpenAPI tags 3,228 of its 3,951
  operations with the groups that reach them (`x-api-token-group`,
  [`cloudflare/api-schemas`][cf-schemas] `openapi.json` at `904c5434`).
- **Resources.** Specific accounts or zones.
- **Client IP address filtering.** Set to the vault egress IPs, the
  token works only through the proxy process. A copy that leaks off the VM
  fails elsewhere: the backstop C67 gives AWS keys with an IAM policy.
- **Expiry.**

What a token cannot restrict, which the gate adds:

- **Create, change and delete share one group.** `DNS Write` reaches `POST`,
  `PATCH`, `PUT` and `DELETE` on `/zones/{zone_id}/dns_records/…`; `Workers
  Scripts Write` both deploys and deletes a Worker; `Workers R2 Storage
  Write` both creates and deletes a bucket.
- **One record or one Worker.** A token reaches every DNS record of a zone
  and every Worker of an account.
- **Access policies are grants.** `Access: Policies Write` and `Zero Trust
  Write` write who may reach a private app. Under `gate/AGENTS.md` "Locking
  an action", the gate locks these.
- **A person's approval per request**, with what the request changes in
  front of them: the record before and after, the secrets a Worker deploy
  can read.

## 3. Prefilled token pages

Cloudflare prefills its token page from a URL ([token templates][cf-tpl]):

- **User token:** `https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=…&accountId=*&zoneId=all&name=…`
- **Account token:** `https://dash.cloudflare.com/?to=/:account/api-tokens&permissionGroupKeys=…&name=…`.
  The dashboard asks which account when the person has several.
- `permissionGroupKeys` is a URL-encoded JSON array of
  `{"key": …, "type": "read"|"edit"|"revoke"|"run"|"purge"}`. A user token
  takes short keys only; an account token also takes a group id, which
  Cloudflare calls the most reliable, and ignores an id's type. The
  template page documents 28 short keys.
- An entry that matches no group is left out. On a user token page it is
  dropped without a word; an account token page names it in a notice.
- The URL cannot prefill specific zones, the IP filter or the expiry. The
  person sets them on the page.
- Group ids come only from `GET /accounts/{account_id}/tokens/permission_groups`
  (or `/user/tokens/permission_groups`), which needs `Account API Tokens
  Read`. Each result has `id`, `name`, `scopes`, `category` and
  `is_selectable`, and no short key (the OpenAPI's
  `iam_permissions_group_response_collection`). The permissions reference
  lists names, no ids.

**Built** (C311 to C313), mirroring `scro github token-url` (C47). Both
sides build the page alike, pinned to `proxy/docs/testdata/cloudflare_token.json`:

1. **The preset's secret page** (`cloudflareTokenPage` in
   `proxy/internal/presets/cloudflare.go`): the account token page, named
   `scro`, with `permissionGroupKeys=[]`. The credential form's hint asks
   for the zones and for the IP filter set to the vault egress IPs.
2. **`scro cloudflare token-url`** (`gate/apps/cli/src/setup/cloudflare-token.ts`):
   repeated `--permission KEY:TYPE` or `--permission ID`, `--user`,
   `--name` (default `scro`). It refuses a bad type, a malformed entry,
   more than 32 entries, and an id on a user token. A short key outside the
   vendored 28 gets a warning, not a refusal, since Cloudflare adds groups
   faster than its page lists them. It prints the zones and the IP filter
   as the person's steps on the page.
3. **`scro request-key cloudflare --permission …`**: the ask
   `POST /v1/credential-requests` carries `secret_page:
   {"permissions": [{"key", "type"}, …]}`. The member is generic, each
   preset's `SecretPageFor` decodes its own params; only Cloudflare takes
   any. An agent writes it, so the proxy process checks it strictly (strict
   JSON, 1 to 32 entries, a key of `[a-z][a-z0-9_]{0,63}` or 32 hex, the
   five types), builds the URL itself from the preset's base, and keeps only
   that URL. The latest ask of a token and preset names the page. The vault
   page's request screen links it only under the origin of the preset's
   secret page, `https://dash.cloudflare.com/`, as "Cloudflare's key page
   with buildbox's permissions". The agent never sets the token's name.
4. **The skill**, "Ask for a Cloudflare token": the groups from
   `x-api-token-group`, the short keys from the template page, ids through
   scro with `Account API Tokens Read`, and the zones to tell the person.

Not built: a request without `--permission` still links the rotation page
(`ROTATION.cloudflare`, the user tokens list), as before.

## 4. Gaps today

- ~~`scro doctor` misses `cf`'s OAuth JSON under `~/.config/cloudflare` and
  Wrangler's OAuth TOML.~~ Fixed (C314): `scro doctor` lists each profile
  file, `.toml`, `.json` or `.enc`, under `config/` of `cf`'s and Wrangler's
  global config directories, never a value, with manual cleanup guidance
  (withholding a copyable direct-logout command because `cf` can name another
  program and logout depends on config root, profile, and OAuth/Node env). It names `CLOUDFLARE_API_KEY` and `CF_API_KEY` as
  Cloudflare's global key, which has no placeholder, and the `.env` import
  refuses `CF_API_KEY` as it refuses `CLOUDFLARE_API_KEY`.
- ~~`proxy/PRODUCT.md` "CLIs" names Wrangler only.~~ It names `cf` beside
  Wrangler.
- ~~`scro doctor` misses cloudflared's origin certificate,
  `~/.cloudflared/cert.pem`, which holds an `apiToken`.~~ Fixed (C318):
  `scro doctor` names it by path.
- A Cloudflare credential stored before C316 keeps C99's deny rules, the
  zone Access service token route open among them, until the person edits
  its rules or replaces it (C317).

## 5. Summary of the gate

The design review (`docs/reviews/cloudflare-gate-design-2026-11-28.md`,
cited as R§) shaped this revision; each section names the findings it takes.

1. **One gate, `cloudflare`, on the preset `cloudflare`,** for every
   operation under `api.cloudflare.com/client/v4`. The credential stays a
   bearer API token (C99), so custody does not change.
2. **The preset's deny rules are the floor** (C99, C316, C317). With the
   gate, the floor narrows to the routes the gate locks or denies; reads
   and removals in it move to gate rows (§7.2, C355).
3. **The classifier reads Cloudflare's OpenAPI**, trimmed into a vendored
   copy at a pinned commit and generated into one file. A request matches
   one operation by method and path template, or it is denied. Hand rows
   add the routes `cf` and Wrangler call that the OpenAPI lacks.
4. **Defaults:** configuration reads `allow`; Workers AI inference, upload
   sessions and file or tag cache purges `allow`; analytics, data reads and
   reads that answer a secret `ask`; writes `ask`; minting or answering a
   credential, granting access and destroying a whole store locked;
   anything neither the OpenAPI nor a hand row names `deny`.
5. **Rules name accounts by id, zones by name, R2 buckets by jurisdiction
   and name.** The gate looks up a zone's name, a DNS record and a Worker's
   bindings through the read-through fetch.
6. **An ask holds 50 s**, under the 60 s `cf` waits, then answers in
   Cloudflare's error envelope, naming the approval. A deploy's approval
   preselects a short grant on that one Worker, since a rerun's body
   differs (§8.7).
7. **Upload-token routes pass.** Workers asset uploads and Pages uploads
   carry a JWT that Cloudflare minted for one upload session. The proxy
   process forwards them with the client's own `Authorization` and attaches
   nothing (§7.3).

## 6. Scope and the host

- **Host** `api.cloudflare.com`, paths `/client/v4/**`: the OpenAPI's one
  server (verified).
- **Operations:** the OpenAPI's 3,951, each with a unique `operationId`
  (verified). 138 of them, under `/{account_or_zone}/{account_or_zone_id}/…`,
  are generated (`operationId` `generated:…`) and each has a literal
  `/accounts/…` twin, 133 also a `/zones/…` one: 271 twins (R§13, verified).
  The generator drops the 138.
- **Out of scope:**
  - Every operation of the R2 S3 API but the five that upload one object
    (§7.8).
  - AI Gateway (`gateway.ai.cloudflare.com`).
  - Tail, live-tail and DevTools WebSockets: the proxy process carries no
    WebSocket for a credential with a gate, nor on `api.cloudflare.com`
    (`proxy/docs/design/websocket.md` §10). The calls that open one are gate
    rows (`worker.tail`); the tail's socket itself goes through a blind
    tunnel, as this file's §10 tests.
  - FedRAMP's API host: `cf` takes another base URL from
    `CLOUDFLARE_API_BASE_URL` (`raw-fetch.ts`, verified); the host is
    unverified.
  - The global API key: refused (C105), and `cf` refuses it too (§1).

## 7. Custody and the proxy path

### 7.1 The credential and its choice

- A bearer API token, user-owned or account-owned: the preset `cloudflare`
  (C99), the `bearer` injection, the placeholders `CLOUDFLARE_API_TOKEN` and
  `CF_API_TOKEN`. `cf` and Wrangler read the placeholder before any OAuth
  login (§1).
- The preset names the gate `cloudflare`, so a new credential on
  `api.cloudflare.com` carries it (C4). A credential stored before the gate
  carries none under its record MAC. It keeps working ungated until the
  person replaces it, and the vault page shows a notice on it (C315).
  Built (step 3, C358, C367, C368): the credential's row says
  "Skips the gate `cloudflare`. Edit rules or Replace stores it with the
  gate." Its Replace carries the gate and the preset's current rules, and
  its Edit rules opens on those rules and adds the gate with one tap,
  keeping the token (`skippedGate`, `upgradeRules` in
  `proxy/internal/admin/assets/dotenv.js`, `fillCredentialDialog`,
  `fillRulesDialog`; `setRules` in `proxy/internal/admin/mutate.go`;
  `TestReplaceBeforeGate`, `TestSetRulesGate`). Either tap shows the old
  floor's deny rules it drops in red with the second confirmation.
- **The choice by placeholder** (R§12, C348): the authorize call carries no
  `Authorization`, so the gate cannot see a placeholder; the proxy process
  chooses, as G§3 step 1 does. On `api.cloudflare.com`, of several matching
  credentials, gated or not, the one whose placeholder the request carries
  as its bearer is the one candidate, and with none or several carried the
  request is refused; one match is the candidate whatever the request
  carries (C93). So the gate always sees one candidate, and a token that
  holds a gated and an ungated Cloudflare credential still reaches each
  (`proxy/internal/proxy` `match`, `byPlaceholder`). Built (step 1);
  `TestCloudflareGatedBesideUngated` drives a credential of the preset and
  one stored before the gate through one token (step 3).
  `chooseCredential` takes the one candidate and denies a call with
  several, as the gate `gcp` does (C331; built in step 3,
  `cloudflareCredentialChoice`). A call with several that needs a lookup is
  unclassified before any lookup (`classifyCloudflareWithLookups`). The
  gate's lookups for the call read with the one candidate, so a lookup
  never reaches a zone the call's own token cannot. *(Planned change: §16
  lifts C348 and C414's `409 name_taken` for `cloudflare` so one machine
  token may hold several Cloudflare credentials under shared placeholder
  names and route by account or zone.)*

### 7.2 The floor

The floor is the preset's deny rules: C99's with C316's and C317's, narrowed
with the gate to the routes the gate locks or denies, method by method
(C355, `proxy/internal/presets/services.go` `Cloudflare`). Each stored
credential keeps the rules it was stored with (C317), so a credential
stored before the gate keeps the wider floor, which denies more.

- **Reads leave the floor** and become `read`, or `secret.read` where the
  sweep flags them: `GET` on members, roles, IAM groups, invites,
  organizations, service tokens, billing, subscriptions and the AI Gateway
  top-up configuration.
- **Removals leave the floor** and ask: user and account token, member,
  Access service token and deploy hook deletes, in `credential.revoke` and
  `access.revoke`, since a removal hands out nothing (C34). An Images
  signing key delete stays: it answers the keys left, so it is
  `credential.mint`. An IAM user group's member delete stays too: it is
  `access.grant`.
- **Billing, subscription and user profile writes stay** in the floor and
  classify to the `billing.write` and `user.write` deny rows.
- **Moved into ask or allow rows:** `GET …/pages/projects/*/upload-token`
  into `assets.upload` and `POST …/containers/registries/*/credentials`
  into `worker.deploy` (§8.5); `POST …/stream/*/token` into
  `app.secret_mint`. `wrangler pages deploy` needs the first and a Worker
  with containers the second (R§11 c, verified in Wrangler's
  `containers-shared/src/login.ts`). The classifier had put the registry
  credentials in `credential.mint`; step 3 moved them to `worker.deploy`,
  as §8.5 has it, with their answer on the reviewed list (§8.6).
- `decisions.test.ts` checks both directions: every floor route classifies
  to a locked or deny row, and every `credential.mint` operation is in the
  floor but the repository creates that answer a Git token, which no path
  rule tells apart.

### 7.3 Upload-token routes

These operations take an **upload token**, a JWT Cloudflare minted for one
upload session, not the API token (their `security` in the OpenAPI,
verified, and Wrangler's source, R§10):

- `POST /accounts/{account_id}/workers/assets/upload` (`assets_jwt`), and
  `POST …/workers/assets/upload/{hash}`, which Wrangler's single-asset mode
  sends (absent from the OpenAPI, verified in Wrangler's `assets.ts`);
- `POST /pages/assets/check-missing`, `/pages/assets/upload` and
  `/pages/assets/upsert-hashes` (`pages_upload_token`).

The client gets the token through the proxy, from an `assets-upload-session`
or `upload-token` call (`assets.upload`). Today `Inject` deletes the
client's `Authorization` and attaches the API token on every allowed request
(`proxy/internal/proxy/inject.go`, `Inject`, verified), so before step 1
these uploads reached Cloudflare with the wrong credential. Step 5 runs
`wrangler deploy` with new static assets and `wrangler pages deploy`
through the pass routes to the fake, whose upload routes take only the
session's JWT.

The fix is a **pass route**: a method and path the proxy process forwards
with the client's own `Authorization`, attaching no credential and asking no
gate. It carries only what the client already holds, so it widens nothing.

**Built** (step 1, C340): `proxy/internal/passroute`, one table of the
Cloudflare routes and the Storage resumable continuations of C330.

- **One mechanism.** A row names the host, the methods, the escaped path and
  the query it takes, and the headers it forwards besides the forwarded set:
  `authorization` on the upload-token routes, `content-range` and the
  declared headers of the gate `gcp` on an upload session.
- **Exact rows.** `POST …/accounts/{32 hex}/workers/assets/upload` with the
  query exactly `base64=true`, `…/upload/{32 hex}` with none (the hash
  Wrangler's `hashFile` cuts to 32 hex), and the three Pages routes with
  none. A path with a percent-encoding in a fixed segment, another query or
  another method is no pass route, so it goes the credentialed path; there
  the gate refuses it as `pass-route` (C323).
- **A host table, not a record field:** a credential record's rules sit
  under its record MAC (`proxy/docs/ARCHITECTURE.md`), and a pass route
  reaches no stored credential, so it lives in the proxy's host table, as
  the sigv4 table does.
- **Only for a token that may use a credential naming the host**, whatever
  that credential's rules say: any other token gets the refusal it got
  before, no allow rule. On Google's hosts the session is terminated only
  for such a token anyway (C332).
- **It follows the vault lock** like every request: a locked vault refuses
  it, fail closed.
- The request log names the route, `upload token` or `upload session`; the
  token's value never reaches a log.
- The deploy itself, the version that uses the uploaded assets, goes through
  the gate.

Three operations need no credential at all: the Pages deploy hook trigger
and the two alerting unsubscribe operations (`security: []`, verified).
`GET /ips` is `[{}]`, `triggerDeployHook` takes an optional token, and the
billing address check and rate plan reads take none (R§13). Each classifies
as any other row; the proxy attaching the token there grants nothing more.

### 7.4 The deny answer and the flow's statuses

The gate answers in Cloudflare's v4 envelope, status `403` (C346; built on
the proxy side in step 1):

```json
{"success":false,
 "errors":[{"code":9428,"message":"scro: dns.record_delete on api.example.com (example.com) is waiting for approval (approval apr_…); run scro wait apr_…, then send the request again","meta":{"approval":"apr_…"}}],
 "messages":[{"code":9428,"message":"scro: approve at https://…/approvals/apr_…"}],
 "result":null}
```

- **Two codes.** `9403` for every deny and every proxy refusal, `9428` for
  an ask refusal, whose one error names the approval in `meta`, as Google's
  `SCRO_APPROVAL_PENDING` does in its metadata. Neither appears in the
  OpenAPI at the pin, nor in Wrangler's or `cf`'s code checks (verified:
  Wrangler checks 9106 and 10000 for authentication and the `/memberships`
  fallback, 9109 in `whoami`, and 1000, 10006, 10007, 10021 and others in
  single commands; `cf`'s `lib` checks none). Cloudflare's schema gives a
  code `minimum: 1000`.
- **Printed by both.** `cf` prints each `errors[]` and `messages[]` entry
  (`packages/cli/src/lib/errors.ts`, verified). Wrangler prints each
  `errors[]` entry as `message [code: N]` and each `messages[]` entry as a
  note after them (`workers-utils` `cfetch/index.ts` `throwFetchError`,
  verified), and hoists `errors[0].meta`.
- **Every message starts `scro: `**, the notes too, so no line reads as
  Cloudflare's.
- **The flow's `409`, `429` and `5xx` answer `403`** in the envelope, as
  G§3 does: Wrangler retries `5xx`, `429` and timeouts (`retryOnAPIFailure`,
  verified, R§12), and a retry would open a second approval. The proxy
  process accepts a deny of the gate `cloudflare` only at `400` to `499`
  but `429`, in exactly this envelope; any other deny gets `503`
  (`proxy/internal/gate` `checkCloudflareDeny`).
- **The proxy process's own refusals** on `api.cloudflare.com` (vault
  locked, a token expired, no allow rule, the header refusals of §7.6) take
  the same envelope with `9403` and keep their own statuses, as on Google's
  hosts: a `503` such as the vault lock gets Wrangler's three quick retries,
  which open nothing, since a locked vault never asks the gate.
- The vectors are `proxy/docs/testdata/cloudflare_denies.json`:
  `proxy/docs/formats.md` "Deny shapes", Cloudflare.
- **What the gate writes** (built in step 3,
  `gate/apps/web/src/server/cloudflare/answers.ts`): the deny message's
  first line is the error and each other line a note. An ask refusal's
  error line gains `(approval apr_…); run scro wait apr_…, then send the
  request again`, since Wrangler prints the error first. Each message drops
  control characters and is cut to 4,096 code points. `answers.test.ts`
  writes every accepted vector byte for byte from its reason, and mirrors
  `checkCloudflareDeny` on every deny it writes.

### 7.5 The hold

`holdMillis` is 50,000. `cf` aborts an API call after 60 s
(`API_TIMEOUT_MS`, `packages/cli/src/lib/api-constants.ts`, verified), and
Cloudflare's Stainless-generated SDKs default to 60 s (inference). An
approval within 50 s lets the command finish in place, as on GitHub.
Otherwise the agent gets §7.4's answer, runs `scro wait`, and sends the
request again; §8.7 says when the retry joins the approval. Built (step 3,
`gate/apps/web/src/server/cloudflare/gate.ts`).

### 7.6 Headers

The proxy sends upstream only the forwarded set and a gate's declared
headers (C5; `inject.go`, `forwardedHeaders`, `extraHeaders`). Dropping a
Cloudflare header can change what a request does (R§3, verified), so these
are declared.

**Built** (step 1, C341 to C344): on `api.cloudflare.com` a credential with
the gate `cloudflare`, or with none, sends the forwarded set and these
headers (`proxy/internal/cloudflare` `DeclaredNames`, pinned to
`proxy/docs/testdata/cloudflare_headers.json`, which the gate's list must
equal); a credential with no gate there no longer sends the provider
headers, which name no Cloudflare API. They hold for today's gateless
preset too, where dropping `cf-r2-jurisdiction` lets
`wrangler r2 bucket delete x --jurisdiction eu` delete the default `x`.

- `cf-r2-jurisdiction`, read into the R2 bucket target
  (`bucket/eu/assets`), and `cf-r2-storage-class`: dropped, an EU bucket's
  call reaches the default jurisdiction's bucket of the same name (39
  operations take the header; Wrangler sets it for `--jurisdiction`);
- `cf-r2-data-catalog-check`, which Wrangler sends on every `r2 object put`
  and `delete` without `--force` (`putRemoteObject`, `deleteR2Object` in
  `r2/helpers/object.ts`, verified), though the OpenAPI lists it only on
  the bulk object delete and the bucket job create. It only makes
  Cloudflare refuse more, so the gate takes it on any R2 bucket route
  (C323) and the proxy forwards it (C341);
- `cache-control`, `content-disposition`, `content-language` and `expires`,
  the R2 object metadata `wrangler r2 object put` sends beside
  `content-type` and `content-encoding` (`putHeaderKeys`, verified): dropped,
  the stored object loses them. The AWS gate declares the same four for S3
  (C342). The OpenAPI lists none of them on `r2-put-object`, so the gate
  takes them there by name, as it takes `cf-r2-data-catalog-check`;
- `cf-worker-body-part` and `cf-worker-main-module-part`, read, since they
  pick the code part of a content `PUT`;
- `tus-resumable`, `upload-length` and `upload-metadata` for Stream's TUS
  upload, and `upload-creator`, the creator a video records, which the
  OpenAPI lists on the TUS start, `stream/copy` and `stream/direct_upload`
  (C343);
- `cf-preview-upload-config-token` for `worker.preview`. It is a credential:
  it reaches no log, no intent and no page. The proxy forwards it and the
  request hash covers it, and the request record keeps its name with the
  value `[scro:redacted]`, since the vault page shows the record's headers
  (C344, `proxy/internal/cloudflare` `CredentialNames`).

The gate's list is `cloudflareDeclaredHeaders` (`read.ts`), which
`classify.test.ts` checks against the file; it takes `content-encoding` on
`r2-put-object` alone, whose body it does not read (C342). The gate takes
each other declared header only on an operation whose OpenAPI lists it: elsewhere it cannot tell whether Cloudflare reads it, so
it refuses it rather than name the wrong target. The proxy refuses any
other `cf-*`, `tus-*` or `upload-*` header with `400` and a `scro:`
message, as it refuses `x-amz-copy-source` (`seam.md` §1) and method
overrides (D129), rather than drop it. `cf-async-upload` is one: the
OpenAPI lists it only on the indicator feed snapshot `PUT`, whose one
security scheme is the global API key, which scro refuses (C105), so it
fails there whatever the proxy does (C343). `r2-access-key-id` and
`r2-secret-access-key`, R2 keys that `logs/list` and `logs/retrieve` take
as headers, are never declared: the proxy refuses them with `400`, so those
two operations are not available through scro.

### 7.7 Paths and encodings

- **One decoding, the proxy's** (R§4, as A§3 and C40): the classifier
  decodes each segment once, as `allowlist.decodeSegment` does, and refuses
  an encoded `.`, `\`, `%` or control character. So `pro%64` is `prod`, and
  a rule on `worker/prod` matches it.
- **`%2F`:** built (step 1, C345). The proxy sets `EncodedSlash` on
  `api.cloudflare.com` with C40's edge rules, since Wrangler encodes KV keys
  (`kv/helpers.ts`, `encodeURIComponent`, verified): a `%2F` passes inside
  one segment, never at its edge, doubled or beside a dot part. The gate
  keeps a `%2F` only in a `{key_name}` segment and refuses it elsewhere.
  A credential with no gate has only its deny rules, and whether Cloudflare
  decodes a `%2F` before it routes is unverified (§15), so on every host
  with `EncodedSlash` a deny rule also matches the path with each `%2F` read
  as a `/`: `POST /client/v4/user%2Ftokens` meets the token create's deny
  rule. An allow rule still reads a `%2F` inside its segment only.
- **Greedy templates** where the value holds a raw `/`:
  `ai/run/{model_name+}` (Workers AI's documented call is
  `…/ai/run/@cf/meta/llama-3.1-8b-instruct`) and the R2
  `objects/{object_key+}` routes (Wrangler sends keys raw, verified), as
  A§3's `{Key+}`.
- **`Content-Encoding`** is refused on `api.cloudflare.com` with `400`, as
  on Google's hosts (G§3), but on an R2 object put,
  `PUT …/r2/buckets/{bucket_name}/objects/{object_key+}`, whose body is the
  object itself and whose `content-encoding` is the object's metadata
  (C342). The gate reads no such body, so no encoding hides a member from
  it, and the gate takes the header on `r2-put-object` alone. The proxy
  matches the escaped path, with no percent-encoding in the account or the
  bucket.

### 7.8 The R2 S3 host

`api.cloudflare.com` takes an R2 object only as one request, and the proxy
process holds at most 64 MiB of a body. A larger object goes through R2's S3
API, `{account}.r2.cloudflarestorage.com`, or its `eu` or `fedramp`
jurisdiction's host (C-r2-s3-uploads, issue #156).

**Custody.** The preset `cloudflare-r2` holds the S3 key pair of an R2 API
token, for one account, as `{access key id}:{secret access key}`, 32 and 64
lowercase hex digits. It carries the gate `cloudflare` and signs with `sigv4`,
the region `auto` and the service `s3` (`internal/sigv4` `LookupR2`). The hosts
are not on the sigv4 host table, so the AWS gate, the mint guard and the
read-through fetch never apply to them. The agent holds a placeholder in
`R2_ACCESS_KEY_ID` and `R2_SECRET_ACCESS_KEY`; whatever key signed the agent's
request, the proxy process drops that signature and signs with the vaulted
pair. It refuses the R2 key headers of §7.6 here too, query authentication,
`aws-chunked` framing, and any `x-amz-*` header outside
`proxy/docs/testdata/r2_headers.json`, which the gate's list must equal.

**Operations.** The gate classifies five requests, path style, by method and
query, and refuses every other one, object reads, lists, copies and deletes
among them:

| S3 operation | Request | Action |
|---|---|---|
| `PutObject` | `PUT /{bucket}/{key}` | `r2.object_create` |
| `CreateMultipartUpload` | `POST …?uploads` | `r2.upload_start` |
| `UploadPart` | `PUT …?partNumber=N&uploadId=…` | `r2.upload_part` |
| `CompleteMultipartUpload` | `POST …?uploadId=…` | `r2.object_create` |
| `AbortMultipartUpload` | `DELETE …?uploadId=…` | `r2.upload_abort` |

- **Create-only.** `PutObject` and `CompleteMultipartUpload` need
  `If-None-Match: *`, so R2 answers `412` where the key holds an object. No
  request on this host replaces or deletes one.
- **Bound to one upload.** The signed intent names the account, the bucket
  with its jurisdiction, the object key and the upload id. A grant exists only
  for `r2.upload_part`, at the width `exact`: any part of that upload id,
  1 h and 1,000 uses. No grant reaches another upload, object or bucket.
- **Streamed bodies.** A `PutObject` or `UploadPart` with a `Content-Length`
  and its body's SHA-256, in `x-amz-content-sha256` or
  `x-amz-checksum-sha256`, streams: the proxy process asks the gate before it
  reads the body and holds none of it, so the 64 MiB limit and the body budget
  do not apply. It signs the declared digest, hashes the bytes as they pass,
  and withholds the last of them unless they match, so R2 gets a request
  shorter than its `Content-Length` and stores nothing. The agent gets `400`.
- **Buffered bodies.** With no digest (`UNSIGNED-PAYLOAD`) the body is held and hashed as any other, up to 64 MiB; a larger one
  gets `413`, which says how to send the digest. The preset's setup lines set
  `AWS_REQUEST_CHECKSUM_CALCULATION=when_required`: without it the AWS clients
  frame the body as `aws-chunked`.
- **What the approval shows.** The object, the upload id, the part's number,
  and the digest of a streamed body. A digest is public information about a
  body, which elsewhere the gate keeps only as an HMAC; here the request
  record's HMAC covers no body, so the signed intent names the digest the
  proxy process enforces.
- **What scro does not check.** The parts list a completion names, and the
  whole object's size and digest: each part's bytes are checked, and the
  completion has its own approval.
- **Refusals** on this host, the gate's and the proxy process's, are S3's
  error XML in the AWS shape, with the codes `AccessDenied`,
  `ScroApprovalPending` and, for the proxy process's own `5xx`,
  `ServiceUnavailable` (`proxy/docs/formats.md` "Deny shapes").

Tests, not a TLA+ model, cover this: the digest check reads one request's
bytes in order, and which upload a request may act on is a field comparison.
No property depends on the order of several requests.

## 8. The gate

### 8.1 Model data

`generate-cloudflare-models.ts` follows the `gcp` generator's shape (G§4.1):

- `--vendor <openapi.json> --commit <sha>` trims Cloudflare's OpenAPI into
  `gate/packages/core/vendor/cloudflare/operations.json`: the commit, and
  one line per operation with its `operationId`, method, path template and
  parameter names, query parameter names, header parameters,
  `x-api-token-group`, `security`, the request's content types and
  top-level JSON members, and §8.5's sweep hits. The full 30 MB file is not
  vendored.
- Without `--vendor`, it writes `gate/packages/core/src/cloudflare/models.gen.ts`
  from the vendored copy, byte-identical at the pin, so CI regenerates and
  compares with no download.
- **The weekly model job**, `.github/workflows/cloudflare-models.md`, is
  built (C354, C373): a GitHub Agentic Workflow like `aws-models.md` (C34,
  C38), weekly and on dispatch, never on a push. Its plain job reads the
  newest commit of `cloudflare/api-schemas` `main` with `git ls-remote` and
  runs `--diff <sha> --report <path>`, which fetches `openapi.json` at that
  commit, trims it in memory and compares it with `models.gen.ts`. The
  report (`upkeepReport` in `src/cloudflare/upkeep.ts`) lists each new,
  changed and removed operation with the action `operationAction` gives it
  now, a change of token groups alone in one line, then the trim's problems
  and each upkeep check that fails on the newer model. A diff whose only
  changes are token groups writes no report, since no gate code reads them.
  The job keeps one open issue per pin: it writes the raw diff to the open
  issue whose title starts with `[cloudflare models] api-schemas <pin> to `,
  retitled `… to <newest>`, or opens one; with `OPENCODE_API_KEY` set, a
  model then replaces that issue's body with its drafted
  `operation-actions.ts` entries and the diff, through the `update-issue`
  safe output. It writes nothing when there is no report or the open
  issue's title already names the newest commit. A PM bumps the pin with
  `--vendor`. Runtime: about the AWS job's (estimate).
- `openapi.json` sits at the root of `cloudflare/api-schemas`: 29,886,184
  bytes at the pin. `main` took 64 commits in the week to the pin, and that
  week added 22 operations and changed 139, 130 of them in token groups
  alone (verified 2026-11-28).

### 8.2 Classifier

1. **Path:** strip `/client/v4`, then §7.7. An empty, `.` or `..` segment
   is `Unclassified`.
2. **Match:** each template matches segment by segment: a `{param}` takes
   one segment, a `{param+}` the rest of the path, and a literal must equal
   the decoded segment. Two templates put parameters inside a segment
   (`{scan_id}.png`, `{event_t}.{event_n}`), which matches as a pattern. Where two templates match, the one with a literal at
   the first segment where they differ wins: 401 same-method pairs overlap
   and need the rule, and 82 of them cross (verified, R§13). Where a crossed
   pair's parameter is a name the person picks, such as an Images custom id
   `variants` or a Workflow named `concurrency`, Cloudflare's router order
   decides (unverified), so the gate takes the stricter action of the two.
   No match is `Unclassified`, which is a deny.
3. **Reviewed lists,** kept as commented rule groups in
   `gate/packages/core/src/cloudflare/operation-actions.ts`, each with its
   reason (R§7). An unlisted `POST` stays `write.other`, which asks, so the
   lists only ever loosen a clear read; active probes such as a traceroute
   stay writes:
   - the `POST`s that only read, such as Radar and registrar `domain-check`;
   - the `GET`s that write, such as `…/alerting/v3/destinations/pagerduty/connect/{token_id}`,
     which links PagerDuty to the account.
4. **Hand rows** add routes the OpenAPI lacks that `cf` or Wrangler call
   (verified absent; paths from Wrangler at `12e6b5a3`, R§10):
   - `POST /graphql`, the GraphQL Analytics API;
   - the previews of `wrangler dev --remote`:
     `GET /accounts/{account_id}/workers/scripts/{script_name}/subdomain/edge-preview`
     and `GET /zones/{zone_id}/workers/edge-preview`, and the preview
     upload that carries `cf-preview-upload-config-token`;
   - route and custom domain publishing:
     `PUT /accounts/{account_id}/workers/scripts/{script_name}/routes`,
     `POST …/scripts/{script_name}/domains/changeset`,
     `PUT …/scripts/{script_name}/domains/records`,
     `GET` and `DELETE /accounts/{account_id}/workers/domains/records/…`,
     `GET /accounts/{account_id}/workers/services/{service_name}/environments/{environment_name}/routes`;
   - `GET /accounts/{account_id}/workers/services/{service_name}`, the
     service read every `wrangler deploy` starts with (step 5, C359);
   - `GET /accounts/{account_id}/workers/subdomains/{subdomain}`, the
     workers.dev name check before `wrangler deploy` registers the account's
     subdomain, `read` (step 6, C374);
   - `wrangler delete`'s reads `GET …/workers/scripts/{script_name}/references`
     and `GET …/workers/tails/by-consumer/{script_name}`, `read`, and its
     `DELETE /accounts/{account_id}/workers/services/{service_name}` with
     `force`, `worker.delete` with the script delete's split (step 6, C377);
   - `GET /accounts/{account_id}/containers/me`, the containers account
     `wrangler deploy` reads before it pushes a container image, `read`
     (Wrangler 4.169.0, C389);
   - `POST …/workers/assets/upload/{hash}`, a pass route (§7.3);
   - Workers AI's OpenAI-compatible routes,
     `POST /accounts/{account_id}/ai/v1/chat/completions` and
     `/ai/v1/embeddings` (paths from Cloudflare's docs, inference).

   The dogfood (§10) recorded every path the common commands send and added a
   row for each one the OpenAPI lacks.
5. **Targets** come from the path parameters, the declared headers (§7.6)
   and the lookups (§8.3).

### 8.3 Parser spec

As A§3 "Parser spec", R§5:

- **JSON** is strict, as proxy D40: no duplicate key, only the matched
  operation's top-level members where the OpenAPI lists them, but on
  Workers AI's `ai/run/{model_name+}`, whose body is the model's input and
  takes any object (C388). On an
  operation that takes JSON, the gate reads the body as JSON whatever its
  `Content-Type`, but a non-JSON type the operation lists (the SQL text of
  `analytics_engine/sql`): Wrangler sends JSON strings with undici's
  default `text/plain;charset=UTF-8`, the Workflows `PUT` of every
  `wrangler deploy` with Workflows among them (`triggers/deploy.ts`,
  verified), and Cloudflare reads them as JSON (inference). So the gate
  reads what Cloudflare would, and a `Content-Type` check would refuse
  Wrangler. A body on an operation that takes none is refused, but those a
  client sends that the OpenAPI omits: Wrangler's tail filters
  (`createTail.ts`, verified). A member a client sends that the OpenAPI
  omits is read the same way: a container application's `affinities` and
  `scheduling_policy`, which Wrangler sends on create and on modify
  (Wrangler 4.169.0, C444).
- **Query:** each key must be a query parameter of the matched operation.
  `force=true` on a delete makes it `store.destroy` where Cloudflare
  documents a cascade: a Worker delete removes the Durable Object namespaces
  it implements, a Secrets Store delete removes every secret in the store
  (verified, R§5); the Pages deployment, dispatch script and Workers v2
  deletes take `force` too. Any `force` but `force=false` counts, and a
  key the classifier reads may not repeat; others may, since Cloudflare's
  array parameters repeat their key. A raw `+` reads as a space, as
  `URLSearchParams` writes it.
- **Truncation:** the seam carries the first 64 KiB (`proxy/docs/seam.md`).
  A body a row must read that runs past it is `Unclassified` on an `allow`
  row, and asks with the finding "body not read past 64 KiB" on an `ask`
  row (as G§4.2 and C56, C69). It is `Unclassified` too where the cut could
  hide what the gate refuses or locks: a GraphQL document, `tunnel_secret`
  on a tunnel create or update, a SaaS Access app.
- **Multipart** (Worker uploads): exactly one `metadata` part, no
  `filename*` parameter, no transfer encoding. Wrangler puts `metadata`
  after every `wasm_module`, `text_blob` and `data_blob` part (verified,
  R§5), so it can lie past 64 KiB. Then the bindings, `keep_bindings` and
  `migrations` are unknown, never "none": the intent says so, and a rule
  condition on them counts it as doubt. A `metadata` part before the cut is
  read but `partial`, since a second could follow. A settings `PATCH`
  reads its `settings` part the same way, and a Workers v2 version its
  JSON body.
- **Zone settings:** the single-setting `PATCH` reads `{setting_id}` from
  the path, and the bulk `PATCH /zones/{zone_id}/settings` reads each
  `{items: [{id, value}]}` item. Each id picks its row: `ssl`, `security_level`,
  `min_tls_version`, `always_use_https`, `waf` and the other protections
  `security.write`, the rest `zone.settings_write`. A bulk `PATCH` gives one
  action per item. An id on neither list (`cloudflareSecuritySettings`,
  `cloudflareOtherSettings` in `classify.ts`) is `security.write`, and so
  is a bulk `PATCH` the cut hides.
- **DNS records:** create and update read `name`, `type`, `content`,
  `proxied`. A write by id matches a rule on the record's name and type both
  before (the lookup) and after (the body), so a `PATCH` cannot move a
  record out of a rule's name or retype it past `recordType`. Names compare
  as Cloudflare stores them: lower case, Punycode, no trailing dot, the
  zone suffix included. The gate takes printable ASCII only, so a name in
  Unicode is refused rather than converted by a second IDNA reading; the
  zone lookup adds the suffix to a relative name, and `@` is the apex.
- **Batches:** `dns_records/batch` and `scan/review` `POST` (`accepts` and
  `rejects`, which add and delete records permanently, verified) give one
  action per item. By-id items look the record up, at most 50 per call;
  more is denied with "send several smaller requests". KV bulk is one
  action per request, with the key count and the first ten keys, since
  Wrangler sends 1000 keys per request (`BATCH_KEY_MAX`, verified).
- **GraphQL:** the document's operation types; a `mutation` or a
  `subscription` is `Unclassified`, and a non-null non-string
  `operationName` or non-null non-object `variables` is refused as
  `bad-value`. The executed query operation's
  `accounts(filter: { accountTag | accountTag_in })` and
  `zones(filter: { zoneTag | zoneTag_in })` selections (at root or under
  `viewer`, through named and inline fragments, walking all selections even
  when annotated with `@skip`/`@include`) resolve statically from string
  literals, `variables`, and declared defaults against canonical lowercase
  32-hex IDs (`/^[0-9a-f]{32}$/`). Direct selections under `accounts` and
  `zones` are walked too (expanding fragments per level across `root`,
  `viewer`, `account`, and `zone`): nested `zones` or `accounts` under either
  scope leave `account` and `zone` unknown. One valid `accountTag` sets
  `account` with `unknown: []` only when every direct field under `accounts`
  is in the strictly non-zone allowlist (`accountTag`, `__typename`,
  `d1QueriesAdaptiveGroups`, `d1AnalyticsAdaptiveGroups`,
  `d1StorageAdaptiveGroups`); any other direct field (such as
  `httpRequests*`, `firewallEvents*`, or `workersInvocationsAdaptive`) leaves
  `"zone"` in `unknown` so `zone`-scoped `deny`/`ask` rules still match and
  timed grants stay disabled while account-scoped allows still match. One
  valid `zoneTag` sets `zoneId` and triggers a zone lookup. Ambiguous
  operations, mixed anonymous and named operations, non-executable
  definitions, fragment cycles or unknown/duplicate fragments, duplicate
  variable definitions or AST object fields, enum literals, unknown root or
  `viewer` fields, mixed `accounts` and `zones` selections,
  `OR`/`AND`/negated/empty/dynamic filters, non-canonical tags, extra
  arguments, excessive nesting, missing selection sets, and multiple distinct
  tags leave `account` and `zone` unknown.
- **Other reads:** account update `settings.enforce_twofactor`; R2 public
  access `enabled`; Logpush `destination_conf`'s scheme and host; email
  routing `actions[]` of type `forward` and their addresses; tunnel
  configuration `ingress[]` `hostname` and `service`; tunnel create and
  update `tunnel_secret`; route patterns and custom domain hostnames.

### 8.4 Targets, lookups and rule scope

- **Account:** `account_id` from the path, or the zone's account. The
  policy names accounts by id. User routes (`/user/…`, the `/zones` list)
  carry none.
- **Zone:** `zone_id` from the path, named by `GET /zones/{zone_id}`
  (`result.name`, `result.account.id`) through the read-through fetch
  (`SCRO_PROXY_GATE_CLOUDFLARE_FETCH_PATHS`). A zone id names one zone for
  life (inference: a zone deleted and added again gets a new id), so the
  gate caches it for the process's lifetime, keyed by the credential and
  its credential stamp, at most 10,000 zones.
- **DNS record:** a write by id looks up
  `GET /zones/{zone_id}/dns_records/{dns_record_id}` (`name`, `type`,
  `content`, `proxied`); not cached.
- **Worker:** `script_name` from the path; a Workers v2 route's `worker_id`
  looks up `GET /accounts/{account_id}/workers/workers/{worker_id}`. A
  deploy that keeps bindings, and every delete, looks up
  `GET …/scripts/{script_name}/settings`: the secrets the new code can read,
  and whether the Worker implements Durable Objects. A Workers for
  Platforms script reads
  `…/dispatch/namespaces/{namespace}/scripts/{script}/settings` and a
  service environment `…/services/{service}/environments/{environment}/settings`.
  A `404` whose every error is code `10007` ("This Worker does not exist")
  or `10222` ("This Worker has no versions", the Worker a first deploy's
  assets upload session creates) means no live Worker (verified, C375): a
  deploy keeps no binding, and a delete destroys no Durable Object. A Durable
  Object the Worker implements is a `durable_object_namespace` binding with
  no `script_name`, or with its own (inference). Built (step 3,
  `lookup.ts`).
- **D1 database name (advisory, ask-only):** on `ask` when opening an
  approval with a single asked D1 action (`d1.query`, `d1.write`, `d1.delete`)
  whose `resource` starts with `d1/`, with one candidate credential, a
  non-empty credential stamp, a 32-hex account id and a plain-segment
  database id, the gate fetches
  `GET /accounts/{account_id}/d1/database/{database_id}` through
  `stampedResolver` and caches valid names for 5 minutes (at most 1,000
  entries, keyed by credential, credential stamp, account and database id).
  It requires `result.uuid === database_id`, non-empty text of at most 128
  characters, and no control or invisible format characters. A failure,
  mismatch or invalid name soft-fails silently to the UUID alone: it never
  sets `lookupFailed`, adds to `unknown`, changes `action.resource`, enters
  `cloudflareSignedKeys`, or runs on allowed, grant-covered, or joined calls.
  The name is kept as the signed advisory fact `cloudflare:d1-name`, shown as
  "Name from Cloudflare" under `Resource` on the approval view, and replaces
  `d1/<uuid>` inline in single-action approval summaries (`d1.query on
  d1/app-db`) (C-cloudflare-target-widening).
- **R2 bucket:** `bucket/{jurisdiction}/{name}`, the jurisdiction from
  `cf-r2-jurisdiction`, `default` when absent.
- **Fetch budget:** a call needs at most one zone lookup and 50 record
  lookups. `SCRO_PROXY_GATE_CLOUDFLARE_FETCH_GET_PER_MINUTE` defaults to
  60, the seam's default (D117; C356 amends C347's 240,
  `proxy/internal/config` `DefaultFetchGetPerMinute`), so a 50-record batch
  still fits. Cloudflare's limit is 1,200 requests per 5 minutes per user,
  counted across the dashboard, API keys and API tokens; past it every call
  of the user gets `429` for the next 5 minutes (verified, Cloudflare's API
  limits page, 2026-11-28). 240 a minute held for 5 minutes spent the whole
  limit, which the person's agents and dashboard share; 60 spends a quarter.
- **Fetch paths:** `SCRO_PROXY_GATE_CLOUDFLARE_FETCH_PATHS` lists
  `cloudflareFetchPaths` (`gate/packages/core/src/cloudflare/lookup.ts`):
  the seven lookups, `/client/v4/zones/*`,
  `/client/v4/zones/*/dns_records/*`,
  `/client/v4/accounts/*/workers/workers/*`,
  `/client/v4/accounts/*/workers/scripts/*/settings`,
  `/client/v4/accounts/*/workers/dispatch/namespaces/*/scripts/*/settings`,
  `/client/v4/accounts/*/workers/services/*/environments/*/settings`
  and `/client/v4/accounts/*/d1/database/*`;
  and `/client/v4/accounts`, which no call reads: the store choice reads a
  new key's accounts there (§9, C370).
  The generic fetch `GET` serves them with the chosen credential's bearer
  token, with no query and no `%2F` (`proxy/internal/fetch`
  `TestCloudflareFetch` checks the first four lookups, the D1 database
  metadata lookup, and the accounts path). The
  proxy process refuses the variable while no preset names the gate
  `cloudflare`, so the list
  joined `gate/deploy/proxy-gate.env.example` with the preset's gate (step
  3, `broker-env.ts`), and `deploy/run-local.sh` and `deploy/fly/deploy.sh`
  pass it on.
- **Doubt fails closed** (G§4.3): a zone, record or binding the lookups
  cannot tell matches only `*` in an `allow` rule, and matches in an `ask`
  or `deny` rule. Built (step 3): a failed lookup leaves its target
  unknown, and an `ask` that needs it is denied as unreviewable, with no
  approval opened, naming the token permission the lookup needs (Zone
  Read, DNS Read, Workers Scripts Read). A delete whose settings scro could
  not read counts as `store.destroy`, which is locked.

A rule is `{action, account, zone, resource, when, mode}`:

- `account`: an account id glob; `zone`: a zone name glob. A glob is
  every gate's: `*`, `prefix*` or exact. `*.example.com` is not one, so a
  rule names a zone (`example.com`) or a prefix (`example*`), and a record
  by name or a name prefix (`record/dev-*`).
- `resource`: `{kind}/{name}`: `record/api.example.com`, `worker/api`,
  `bucket/default/assets`, `kv/{namespace id}`, `d1/{database id}`,
  `project/{Pages project}`, `queue/{queue id}`, `tunnel/{tunnel id}`,
  `app/{Access app id}`, or `access/{name}` for the create of an Access app on
  an account, which has no id yet; also `worker/{dispatch namespace}/{script}` for a
  Workers for Platforms script, `store/{Secrets Store id}`, `model/{Workers
  AI model}`, `container/{container application id}`, `registry/{image
  registry domain}`, `setting/{zone setting id}`, and path-parameterized
  resources such as `ruleset-phase/{ruleset phase}`,
  `ruleset-rule/{ruleset id}/{rule id}`, `ruleset/{ruleset id}`,
  `snippet/{snippet name}`, `route/{route id}`, `logpush/{job id}`,
  `custom-hostname/{custom hostname id}`, `gateway-rule/{rule id}`, and
  `firewall-rule/{rule id}`. The first collection in the path that names one
  gives it; any other path carrying extra path parameters beyond
  `{account_id}` and `{zone_id}` falls back to `{prefix}/{param...}` so no
  parameterized target collapses to `""`. Only a path with no extra path
  parameters and no body-named resource gives `""`
  (C-cloudflare-path-resource-scoping).
- `when`: `agent`, `recordType` (`A`, `CNAME`, `MX`, …) and
  `secretBindings` (`false` matches a deploy whose code can read no secret,
  as far as the body and the lookup show).

Grants scope by action, account, zone and resource, as G§4.4. A D1 database
create also offers `teardown`, only the delete of the database it makes
(C-tracked-create-teardown). The other widths are: `exact`, this operation on these targets; `anyOperation`,
any operation of the same action on the same targets (including
`recordType` on `dns.record_write` and `dns.record_delete`, where
type-changing or renaming writes offer `exact` only, and no approval offers
`anyOperation` on a delete), or on several Workers
the person picks (§8.7, C-observed-values), offered only where
the action names a resource. A bundle member of the same Worker actions, but
`worker.delete`, may
name `worker/<prefix>*` instead, every Worker of the pinned account whose name
starts with the prefix, and a `worker.route_write` member may name its zone without the zone id
(C-cloudflare-worker-prefix-grants). Two widths reach the siblings of a target
in its one verified zone: `recordPrefix`, DNS records of
the approved type whose name starts with a prefix (`record/<prefix>*`, never
the zone's own name), and `anyInZone`, every DNS record of that type
(`record/*`) (C-cloudflare-zone-widths), every security setting and every
ruleset, phase, rule and version (`*`, or one kind as `setting/*` or
`ruleset*`), every other zone setting (`setting/*`) or every DNS setting
(`*`). On DNS records both take the action's cap; `anyInZone` is capped at
15 min and 5 uses on `security.write` and `dns.settings_write`, and at 15 min
and 20 uses on `zone.settings_write`. A bundle member of those three at
`anyOperation` that names an account and a zone and leaves the resource out
covers the same, at the same cap, and without the zone id it covers every zone
of that name in the account. On `security.write` neither covers firewall
rules, rate limits, bot management or the create of a new ruleset
(C-cloudflare-zone-settings-width). `anyResource` is offered on the four v1 data-plane
actions (`d1.query`, `d1.write`, `kv.write`, `r2.object_write`) with a
pinned account and a kind- and jurisdiction-pinned wildcard resource
(`d1/*`, `kv/*`, or `bucket/<jurisdiction>/*`), capped at 15 min and 25
uses (`d1.write`: 15 min and 10 uses), never preselected, never covering
empty-resource creates (`d1-create-database`,
`workers-kv-namespace-create-a-namespace`), and excluding
`d1-time-travel-restore` (C-cloudflare-target-widening); and, for
`ai.invoke` model calls with a pinned account (`resource` starting with
`model/`), `modelFamily`
(`targets.resource` set to `model/@cf/<vendor>/*` or
`model/@hf/<vendor>/*`, derived structurally with no static catalog) and
`anyModel` (`targets.resource` omitted, matching only `model/*` calls
via `isCloudflareModelAction` — never `/browser-rendering/*`,
`/ai/websearch`, or unknown-resource calls). `ai.invoke` enforces
explicit per-width caps (`exact`, `anyOperation`, and `modelFamily` at
8 h, 50,000 uses; `anyModel` at 4 h, 10,000 uses). On `ai.invoke` model
widths, `anyOperation`, `modelFamily`, and `anyModel` disclose
`"any ai.invoke op"` in the grant text (`anyOperation` on non-model
calls keeps `"any operation"`). `ai.invoke` model Stop-asking drafts
use `resource: "model/*"` for `anyModel` rules.
`POST /accounts/{account_id}/ai/run`, `/ai/v1/chat/completions`, and
`/ai/v1/embeddings` extract `model/<body.model>` under one anchored
grammar and fail closed with `unknown: ["resource"]` on cut, empty,
non-object (OpenAI-compat routes), missing, non-string, or invalid
`body.model` (duplicate and case-variant keys, and non-object `/ai/run`
bodies, are refused as `Unclassified`). Path-route
`/ai/run/{model_name+}` validates the decoded `{model_name}` against the
same pinned model grammar, failing closed with `resource: undefined` and
`unknown: ["resource"]` when invalid (URL decoding already refuses
`%2e`, empty segments, and encoded control characters). Built (step 3,
`classify.ts`, `policy.ts`, `grant.ts`, `ai-model.ts`).

### 8.5 Action table

**H** marks a high-impact action: a proposal making it `allow` must carry
only that one edit, shows in red and requires confirmation before signing. A
grant cap is minutes and uses; `none` offers no grant. A row whose operations
the floor denies says so.

| Action | Default | Grant cap | Operations | Targets |
|---|---|---|---|---|
| `read` | allow | 1 h, 100 | Every `GET` no row below names; the reviewed `POST` reads (§8.2) | account, zone, resource |
| `ai.invoke` | allow | 8 h, 50,000 (`anyModel`: 4 h, 10,000) | `ai/run`, `ai/run/{model_name+}`, the OpenAI-compatible hand rows; Browser Rendering's `browser-rendering/*` `POST`s | model |
| `assets.upload` | allow | 15 min, 5 | `assets-upload-session` for Workers and Workers for Platforms, Pages `upload-token`: each answers an upload token that writes content-addressed assets and nothing live (the pass routes carry the uploads) | worker, project |
| `cache.purge` | allow | 1 h, 100 | `purge_cache` naming only `files` or `tags` | zone |
| `cache.purge_broad` | ask | 1 h, 20 | `purge_cache` with `purge_everything`, `hosts` or `prefixes`: every visitor's next request for them reaches the origin (R§11 e) | zone |
| `analytics.query` | ask | 8 h, 200 | `POST /graphql` with `query` operations; `analytics_engine/sql`, `analytics/sql`. Loophole warning: answers can hold visitor addresses, paths and user agents (`firewallEventsAdaptive`, verified, R§6) | account, zone |
| `secret.read` | ask, H | 15 min, 5 | The reads whose answer holds a secret (§8.6): Access apps and identity providers, Turnstile widgets, secondary DNS TSIGs, Stream live inputs and their outputs (`streamKey`), RealtimeKit meetings, recordings and livestreams (`stream_key`), MoQ relay tokens, origin TLS client certificates, Logpush job reads, Workers observability destinations (`headers`) | resource |
| `data.read` | ask | 1 h, 100 | KV `values/{key_name}` `GET`, `metadata/{key_name}`, `bulk/get`; R2 object `GET`s; D1 `export` and its polls; Queues `pull`, `peek`, `preview`; `logs/received`, `logs/rayids/{ray_id}`; AI Gateway logged requests and responses; email security `raw` and `preview`; packet capture downloads; Images `blob`; Workflows instance reads; Workers Logs `telemetry/query`; Vectorize `query` and `get_by_ids`; AI Search `search` (R§6) | resource |
| `d1.query` | ask | 1 h, 100 (`anyResource`: 15 min, 25) | `query`, `raw`: SQL may read or write | database |
| `d1.write` | ask | 1 h, 20 (`anyResource`: 15 min, 10; excludes create and `time_travel/restore`) | Database create, `PATCH`, `PUT`, `import` (with its `init`, `ingest` and poll steps), `time_travel/restore` (finding: overwrites), `undelete` | database |
| `d1.delete` | ask | 1 h, 5 | Database `DELETE`: `undelete` brings it back (verified) | database |
| `kv.write` | ask | 1 h, 100 (`anyResource`: 15 min, 25; excludes create) | `values/{key_name}` `PUT`, `bulk` `PUT`; namespace create and rename | namespace |
| `kv.delete` | ask | 1 h, 20 | `values/{key_name}` `DELETE`, `bulk` `DELETE`, `bulk/delete` | namespace |
| `r2.object_write` | ask | 1 h, 100 (`anyResource`: 15 min, 25) | `objects/{object_key+}` `PUT` | bucket, object |
| `r2.object_create` | ask | none | On the R2 S3 host (§7.8): `PutObject` and `CompleteMultipartUpload`, each with `If-None-Match: *` | bucket, object, upload |
| `r2.upload_start` | ask | none | On the R2 S3 host: `CreateMultipartUpload` | bucket, object |
| `r2.upload_part` | ask | `exact` only: 1 h, 1,000 | On the R2 S3 host: `UploadPart` | bucket, object, upload |
| `r2.upload_abort` | ask | none | On the R2 S3 host: `AbortMultipartUpload` | bucket, object, upload |
| `r2.object_delete` | ask | 1 h, 20 | `objects` `DELETE`, `objects/{object_key+}` `DELETE` | bucket, object |
| `r2.bucket_write` | ask | 1 h, 20 | Bucket create and `PATCH`, CORS, lock, local uploads, event notifications, Sippy, migration jobs | bucket |
| `r2.bucket_delete` | ask | 1 h, 5 | Bucket `DELETE`: "the bucket must have no objects" (verified) | bucket |
| `r2.lifecycle_write` | ask | 1 h, 5 | `lifecycle` `PUT`; finding: a rule that deletes objects | bucket |
| `r2.public_write` | ask, H | none | `domains/managed` (the `r2.dev` URL), `domains/custom`, `custom_domains`: anyone can read the bucket | bucket |
| `queue.write` | ask | 1 h, 100 | Queue create, update and delete, consumers; `messages`, `messages/batch`, `ack`, `purge` | queue |
| `worker.deploy` | ask, H | 15 min, 20 | Script `PUT`, `content` `PUT`, `deployments` `POST`, `versions` `POST`, the Workers v2 versions and deployments, the legacy environment `content` and `settings`, the Workers for Platforms dispatch script `PUT`, `content`, `secrets` and `settings`; container registry credentials (§7.2); container applications `POST` and `PATCH` and their rollouts (C389); `workflows/{workflow_name}` and `triggers/{script_name}` `PUT` (R§9) | worker; bindings |
| `worker.preview` | ask | 1 h, 200 | The `dev --remote` previews (§8.2): each save uploads a preview that runs with the Worker's bindings | worker |
| `worker.settings_write` | ask, H | 15 min, 5 | `settings`, `script-settings` `PATCH` (bindings, tail consumers, Logpush, observability), `schedules` `PUT`, `subdomain` `POST` and `DELETE`, `tags`, `usage-model`: a settings `PATCH` can give live code a new secret or store (verified, R§11 d) | worker |
| `secret.write` | ask | 1 h, 20 | Worker `secrets` `PUT`, `secrets-bulk` `PATCH`, `secrets/{secret_name}` `DELETE`; Secrets Store secret writes; AI Search tokens, Workers Builds tokens and vulnerability scanner credentials, each a credential the request carries for the product to use | worker, store |
| `worker.route_write` | ask, H | 15 min, 5 | Zone `workers/routes` writes; account `workers/domains`; the route and custom domain hand rows (§8.2). Finding: a pattern such as `*example.com/*` takes the whole zone | zone, worker |
| `worker.delete` | ask | 1 h, 5 | Script, dispatch script, service (the hand row `wrangler delete` sends) and Workers v2 `DELETE` of a Worker that implements no Durable Object, without `force` | worker |
| `worker.tail` | ask | 1 h, 20 | `tails` `POST` for Workers and Pages deployments and the `DELETE` that closes one, Workers Logs `live-tail`: each answers a WebSocket URL that streams live logs without the proxy | worker |
| `pages.deploy` | ask, H | 15 min, 5 | `deployments` `POST`, `retry`, `rollback` | project |
| `pages.write` | ask | 1 h, 20 | Project create and `PATCH` (environment variables, secrets among them), domains | project |
| `pages.delete` | ask | 1 h, 5 | Project `DELETE`, deployment `DELETE` | project |
| `build.trigger` | ask | 1 h, 20 | The deploy hook triggers (§7.3), Workers Builds triggers | worker, project |
| `zone.code_write` | ask, H | 15 min, 5 | Snippets, Zaraz configuration, custom pages: code or HTML on every page of the zone (R§11 d) | zone |
| `dns.record_write` | ask, H | 1 h, 20 | `dns_records` `POST`, `PATCH`, `PUT`; the batch's posts, patches and puts; `import`; `scan/review` accepts | zone, record |
| `dns.record_delete` | ask, H | 1 h, 20 | `dns_records/{dns_record_id}` `DELETE`; the batch's deletes; `scan/review` rejects | zone, record |
| `dns.settings_write` | ask, H | 15 min, 5 | `dnssec` `PATCH` and `DELETE`, zone and account `dns_settings`, secondary DNS, custom nameservers: they change who answers for the zone | zone |
| `zone.write` | ask, H | 15 min, 5 | `/zones` `POST`, zone `PATCH` (pause, type, vanity nameservers; one that names a `plan` also asks as `spend.commit`), activation check | zone |
| `zone.settings_write` | ask | 1 h, 20 (`anyInZone`: 15 min, 20) | `settings/**` items §8.3 does not send to `security.write` | zone |
| `security.write` | ask, H | 15 min, 5 | Rulesets, firewall, WAF, rate limits, bot management, Page Shield, API Shield, and the protection settings of §8.3: each can turn a protection off | zone, account |
| `ssl.write` | ask | 1 h, 20 | Custom certificates (their body holds a private key), certificate packs, keyless, custom hostnames, mTLS certificates, Origin CA certificates (`/certificates` `POST`: it serves only someone who controls the origin or the DNS, which the gate already asks for, R§11 c) | zone |
| `traffic.write` | ask, H | 15 min, 5 | Load balancers, pools and monitors, Spectrum, page rules, redirect lists, origin rules: they send a zone's traffic elsewhere | zone, account |
| `email.routing_write` | ask, H | 15 min, 5 | Zone email routing (`enable`, `disable`, `dns`, `rules`, `catch_all`), account destination addresses: a forward receives the domain's password resets | zone |
| `logs.export_write` | ask, H | 15 min, 5 | Logpush jobs create and update, `logpush/ownership`: request logs, with visitor addresses and headers, go to a destination outside | zone, account |
| `tunnel.write` | ask, H | 15 min, 5 | Tunnel create and update without `tunnel_secret`, delete, `configurations` `PUT` (each ingress hostname and the internal service it reaches), `connections` `DELETE`, private network routes, WARP connectors | tunnel |
| `access.app_write` | ask, H | 15 min, 5 | Self-hosted Access app create and update, app and reusable policies, bookmarks, MCP server portals (`access/ai-controls`). Findings: an include of `everyone`, an email domain, an IP range or `any_valid_service_token` (R§11 a) | app (by name on an account create), account |
| `access.app_delete` | deny, H | none | Access app `DELETE`: the hostname it protected opens to anyone | app |
| `access.revoke` | ask | 1 h, 20 | Access `revoke_tokens`, `revoke_user`, seat removal, Access user, MFA authenticator and passkey deletes, IdP federation grant deletes, removing a user from a population, member removal: they take access away (§7.2) | app, account |
| `access.grant` | **locked** | none | Identity providers and IdP federation grants, SCIM, Access users and user populations, SAML certificate rotation, Access groups and organizations, short-lived certificate CAs (`apps/{app_id}/ca`), the Gateway SSH CA (`access/gateway_ca`), mTLS roots (`access/certificates`), members and roles create and update, invites (`/user/invites/**`), account organizations (`/organizations/**`), IAM user groups, resource groups and permission policies: each decides who the account trusts | account |
| `zerotrust.write` | ask, H | 15 min, 5 | Gateway rules, lists, locations and proxy endpoints; device settings, posture, profiles and managed networks; DLP, CASB, DEX, email security: each can turn a filter off on the person's devices | account |
| `network.write` | ask, H | 15 min, 5 | Magic Transit and WAN (`magic/**`), BYOIP `addressing/**`, CNI, network monitoring, DNS firewall: the routing of the person's networks | account |
| `account.write` | ask | 1 h, 5 | `/accounts/{account_id}` `PUT` (finding: `enforce_twofactor` off), account create, alerting, audit log settings; the reviewed `GET` writes | account |
| `credential.mint` | **locked** | none | Every operation whose purpose is a credential that works without the proxy, mint or read: API tokens create, update and roll; Access service tokens create, update, rotate and refresh, account and zone; OAuth clients create and `rotate_secret`; SaaS Access app create (`client_secret`); tunnel create or update with `tunnel_secret`, tunnel and WARP connector tokens, tunnel management tokens; IPsec `psk` and `psk_generate`; R2 `temp-access-credentials`; Stream signing keys; Images signing keys, read, create and delete (a delete answers the keys left); Artifacts tokens, and Artifacts repo creates, forks and imports, each of which answers a Git token; the vulnerability discovery repo upload tokens; WARP override codes, read and create; Workers Builds deploy hooks, read and create; zone client certificates; the network monitoring flow token; Instant Logs jobs | account, zone |
| `credential.revoke` | ask | 1 h, 20 | Token, service token, OAuth client, signing key and deploy hook deletes: a removal hands out nothing (C34) | account |
| `app.secret_mint` | ask | 1 h, 20 | Turnstile widget create and `rotate_secret`, Calls apps and TURN keys, RealtimeKit participant tokens and livestreams, Stream signed playback tokens (§7.2), Stream live input writes (each answers its stream keys) and the Stream webhook secret, MoQ relays and their tokens, Workflows subscribe tokens, the network quality token: each secret reaches one app's end users, not the account | resource |
| `store.destroy` | **locked** | none | Zone `DELETE`; KV namespace `DELETE`; account `DELETE`; Vectorize index `DELETE`; AI Search instance `DELETE`; Artifacts repo `DELETE`; Secrets Store `DELETE` with `force`; a Worker `DELETE` with `force` or of a Worker that implements Durable Objects; a deploy whose `migrations` carry `deleted_classes`: each destroys a whole store irreversibly (C34, R§11 b) | resource |
| `spend.commit` | ask, H | none | Registrar registrations, renewals and transfers (not the sandbox), certificate pack orders, a zone `PATCH` that names a `plan` or whose body is not read in full (beside `zone.write`), a change of Argo smart routing or Cache Reserve, by its own route or in a `PATCH …/smart_shield`. Loophole warning: it can start a charge on the account | account, zone |
| `billing.write` | deny | none | The floor's billing and subscription routes (C99, C317), the Stripe setup intent and AI Gateway top-ups | account, zone |
| `user.write` | deny | none | `PATCH /user`: the person's own profile, outside any account (C99) | — |
| `write.other` | ask | 1 h, 20 | Any other operation in the OpenAPI, keyed `write.other:{operationId}` | the names it carries |
| *(not in the table)* | **deny** | — | A path no operation or hand row names; a refusal of §7.6 or §7.7; a body the parser refuses; a GraphQL mutation | — |

Locks follow `gate/AGENTS.md` "Locking an action":

- `credential.mint` hands out access that works without the proxy. Its
  purpose test is C212's: a read that answers a secret beside its
  configuration is `secret.read`, not a lock.
- `access.grant` decides whom the account trusts: principals, federation
  and trust roots, as G§4.3 locks `iam.policy_grant` and
  `iam.federation_write`. Access app policies are resource policies, which
  ask (as A§2 and G§4.3 `bucket.policy_write`).
- `store.destroy` destroys a whole store irreversibly. D1 has `undelete`,
  and R2 refuses to delete a bucket that holds objects, so those two ask.
- `access.app_delete` is `deny`, not locked: it is also legitimate cleanup,
  and its loophole warning names the risk.
- **Two credentials ask instead of locking.** An upload token (`assets.upload`)
  reaches one upload session's content-addressed assets, which nothing serves
  until a deploy the gate asks for; container registry credentials
  (`worker.deploy`) are short-lived push and pull credentials a Worker with
  containers needs to deploy (verified, Wrangler `containers-shared/src/login.ts`).
  Locking either would stop every `wrangler deploy` with assets or containers
  and `wrangler pages deploy`, which sends people around scro (`gate/AGENTS.md`).

### 8.6 Findings, loophole warnings and the secret sweep

**Findings** mark facts on the approval:

- **DNS:** an `NS` record (it hands a subdomain to other nameservers), `MX`
  (it receives the domain's mail), `CAA` (it decides who may issue
  certificates); a write at the zone apex or a wildcard name; `proxied`
  turned off (it shows the origin's address); a proxied `A`, `AAAA` or
  `CNAME` whose `content` changes ("traffic for {name} goes to {content}").
- **Workers:** each secret binding the new code can read and each bound
  store; bindings the gate could not read (§8.3).
- **Stores:** an R2 lifecycle rule that deletes objects; R2 public access
  turned on; a D1 restore.
- **Access:** the broad includes of `access.app_write`.
- **Account:** `enforce_twofactor` off.
- **Exports and routes:** a Logpush destination's host; an email forward's
  addresses; a tunnel ingress's internal service; a route pattern that
  takes the whole zone.

**Loophole warnings** show when a rule makes one of these `allow`:

- `worker.deploy`, `worker.settings_write`: the code can read every secret
  binding and every bound store. Narrower: `when: {secretBindings: false}`,
  or one Worker by name.
- `dns.record_write`, `dns.record_delete`: a record change can send a
  domain's traffic or mail elsewhere. Narrower: one zone, one record name
  or a name prefix such as `record/dev-*`, or `recordType`.
- `analytics.query`: visitor addresses.
- `spend.commit`: a charge on the account. Narrower: one zone, which leaves
  domain registrations out, since those name no zone.
- `email.routing_write`, `logs.export_write`, `tunnel.write`,
  `r2.public_write`, `security.write`, `zone.code_write`,
  `access.app_write`: each names what it exposes.
- `secret.read`: the secret works without the proxy.

**The secret sweep** (R§1): the generator flags each operation whose 2xx
answer holds, outside a `writeOnly` member,

- a member named `secret`, `client_secret`, `password`, `private_key`,
  `token`, `jwt`, `passphrase`, `psk`, `secretAccessKey`, `sessionToken`,
  `credentials_file`, `streamKey`, `stream_key`, `disable_for_time`,
  `deploy_hook_uuid`, `destination_conf`, `pem`, `jwk` or `plaintext`, or
  `value` under `keys` and `headers` under `configuration`;
- or a `result` of type string (38 operations, verified);

and each `GET` whose token groups are all Write groups (18, verified). A
boolean or a number with one of these names says whether something is
secret, not what it is, and is skipped. 181 operations at the pin. Each hit
sits in `credential.mint`, `secret.read`, `app.secret_mint`, `data.read`,
`assets.upload`, a locked or deny row, or on the reviewed list
(`reviewedSecretAnswers` in `operation-actions.ts`) with its reason: a
write that echoes the secret its request sets, a delete that answers a dead
secret, a bare-string status, or the container registry credentials that
`worker.deploy` asks for (§8.5). A flagged `GET` no row names is
`secret.read`, never `read`, but one on the reviewed list: a Workers v2
version's or preview deployment's read, whose one hit is `assets.jwt`, is
`read`, as its scripts route twin is, and the real answers hold no `jwt`
(C378). `writeOnly` members,
which "the API never returns", are skipped: Hyperdrive's `password` and the
alerting webhooks' `secret` ask for nothing (verified, R§1).

### 8.7 Asks, retries, grants and the presenter

- **Retries:** the fingerprint is A§7's: method, URL, declared headers and
  body. `retryRequest` leaves out `user-agent` and `wrangler-session-id`,
  which name the client's run, and keeps every other header. It hashes a
  readable JSON body as canonical JSON, whatever its key order and whitespace,
  and a readable multipart body's parts in order under a fixed boundary. It
  leaves out `metadata.assets.jwt`, the upload session's completion token,
  fresh on every run (inference, R§9). Any other body keeps `body_sha256`: one
  past the preview cap, or one that is not strict JSON. A rerun of a form past
  the cap never matches, since its boundary is random per run (inference).
- **So a deploy's approval page opens with a grant picked** on that one
  Worker at the row's cap (15 min, 20 uses), at the width `anyOperation`; the
  vault page shows what the page stored, so a link the agent writes approves
  once (C287, C386, C-cloudflare-worker-deploy-uses). A late approval then lets the rerun through,
  and the other steps of one `wrangler deploy`, the triggers and the
  Workflows `PUT`, pass under the same grant where they share its action.
  A Worker with containers adds steps on other resources, each opening with
  its own grant picked: the registry credentials on `registry/{domain}`,
  and the application's `PATCH` and rollout, under one grant, on
  `container/{application id}` (C461). A first deploy's
  `POST …/containers/applications` names no application yet, so it offers
  only `exact`. No grant spans the Worker and its containers: the container
  calls do not name the Worker.
  The approval page shows the grant and the person can narrow it to this
  request (C192). `worker.settings_write` and `worker.route_write` preselect
  `anyOperation` on the same Worker at their rows' cap (15 min, 5 uses) so a
  deploy's script-settings, workers.dev and schedules steps share one
  settings grant, and its route and custom-domain steps share one route
  grant; the account-level Worker route and custom-domain routes (`PUT
  …/routes`, `POST …/domains/changeset`, `PUT …/domains/records`, and `PUT
  …/workers/domains` by its body's `service`) scope their grants to
  `{account, resource}` when they carry no zone id (C519). The scope then also
  holds `zone: "(unknown)"`, and a bundle member for such a call must too.
  A `worker.tail` approval preselects the same width at its
  row's cap (1 h, 20 uses), so `wrangler tail`'s `DELETE` of its session on
  exit passes under it (C379).
- **One grant for several Workers (C-observed-values).** The approval of a
  `worker.deploy`, `worker.settings_write`, `worker.route_write`,
  `assets.upload`, `secret.write`, `worker.tail` or `worker.delete` that names `worker/<name>`
  offers the account's other Workers scro knows: the ones the person signed
  for, and the ones the same agent's waiting requests name. The request's own
  Worker is always part of the grant, the others start unticked, and the
  account and zone stay pinned. The scope then holds
  `resources: ["worker/api","worker/web"]`, sorted, 2 to 16, in place of
  `targets.resource`. A waiting request the grant covers settles with it.
  A Worker that waits to be deleted is offered beside another delete only, and
  approving a delete adds no name to the ones scro knows.
- **D1 export polls** (a `POST` with `current_bookmark`) and import steps
  (`action` `poll`) match their start's action and target, and the start's
  approval preselects a grant at the row's cap and the width `exact`, since
  Cloudflare cancels an export that is not polled continuously (verified,
  R§9).
- **R2 upload parts** (§7.8): the approval of an `r2.upload_part` opens with
  the `exact` grant picked at the row's cap. It holds the upload id, so the
  upload's other parts pass whatever their bytes, and no other upload does.
  The start, the completion and the abort offer no grant, and none of the
  four offers "from now on". A signed policy rule may still name them.
- **Per-width cap negotiation:** `GET /api/health` advertises
  `capabilities: ["choice_cap_v1", "teardown_v1", "grant_durations_v1", "grant_group_v1"]` alongside legacy
  `choice_cap_v1: true`, and `approval.begin` accepts optional
  `supports_choice_cap?: boolean` (mapped strictly to `choice_cap_v1`, never
  `teardown_v1`) and `client_capabilities?: string[]` (up to 32 entries matching
  `^[a-z0-9_]{1,64}$`; unknown names are ignored). Clients without
  `choice_cap_v1` receive no `anyResource` choice, no per-choice `cap` field,
  no `chosen.uses` field, and `offer.cap` lowered to the elementwise minimum of
  kept choices' effective caps; clients without `teardown_v1` receive no
  `teardown` choice, and clients without `grant_durations_v1` no
  `grant.durations` (C-policy-grant-durations). Clients without
  `grant_group_v1` receive `grant: null` for a request of a session group or a
  run. A stored pick whose width was omitted (or whose `minutes`
  or `uses` exceeds the lowered legacy `offer.cap`) drops to `chosen: null`
  (or `grant: null` if no other choice remains), and an omitted picked width
  prepends an unsigned info context line explaining the approve-once fallback,
  kept before context truncation. The vault page sends `supports_choice_cap:
  true` and `client_capabilities: ["choice_cap_v1", "teardown_v1", "grant_durations_v1", "grant_group_v1"]`, falling
  back on `400 bad_request` to `supports_choice_cap: true` alone and then to
  the bare body during rolling upgrades. `approval.finish`
  (`checkedCloudflareGrant`) enforces `widthCaps` unconditionally
  (C-cloudflare-target-widening, C-explicit-client-capabilities).
- **The presenter** points into the signed intent, as A§4: the zone and
  record before and after, the Worker and its secret bindings, the
  findings. The vault page needs no Cloudflare-specific code (C15).
- **The policy page** gains a Cloudflare tab and `CloudflarePolicyPanel`,
  after the Google Cloud one. Both edit the policy as JSON in
  `JsonPolicyPanel`. Once scro knows a Worker, the Cloudflare tab also shows
  "Rules for several Workers" (`WorkerRulesCard`): the person ticks known
  Workers, types others, and reviews one rule for each. The card offers no
  `worker.delete`.
- Built (step 3): `intent.ts`, `present.ts`, `grant.ts` and the web gate's
  `pages.ts`. The approval page offers every gate's approval options
  (`docs/design/gate-parity.md` G1, G2; C386). `gate.test.ts`
  drives a late deploy approval through the grant its page picks to the
  rerun, the version upload and the Workflows `PUT`.

### 8.8 What `decisions.test.ts` checks

- Every operation in `models.gen.ts` classifies to a row; none is
  `Unclassified`.
- The floor and the locked and deny rows agree in both directions (§7.2).
- Every sweep hit sits where §8.6 says.
- Every upload-token operation is a pass route, and no other is.
- Every overlapping template pair resolves to the winner the test names;
  every crossed pair whose parameter the person picks takes the stricter
  action.
- On a regenerate, a new `GET` falls to `read` and a new write to
  `write.other`, unless the sweep flags it, its path falls under a locked
  row's prefix (`/tokens`, `/members`, `/access/`, `/iam/`), or a path
  segment is `token`, `tokens`, `keys`, `credentials`, `psk`,
  `override_codes`, `ca` or `certificates`: then the test fails until a row
  decides it.

`src/cloudflare/upkeep.ts` holds each of these checks that reads the model,
with the reviewed reads, the reach of every action, the hand rows the
OpenAPI now has and the zone settings lists. The weekly model job (§8.1)
runs them on the newest commit, and `decisions.test.ts` runs each at the pin,
so the two never hold different checks; `upkeep.test.ts` tests the job's
report.

## 9. Preset, vault page and CLI

- **The preset `cloudflare`** names the gate `cloudflare`, and its floor
  narrows as §7.2 says. Built (step 3, C355). The secret page is built
  (C311).
- **The preset `cloudflare-r2`** (§7.8) is the R2 S3 key pair of one account,
  under the same gate. The vault page and `scro key add cloudflare-r2
  --account ACCOUNT_ID` ask for the account id and the pair's two parts.
- **The proxy's host table** gains the pass routes (§7.3), the declared and
  refused headers (§7.6) and `EncodedSlash` (§7.7).
- **The vault page:** before showing the store choice for a new Cloudflare
  key, `POST /v1/check-key` reads the token's account and, for a single-account
  token when a gate process is configured, queries
  `GET /v1/internal/cloudflare/store-choice` for the account's active policy
  state (C-cloudflare-store-choice-policy-state). When the active policy
  already allows every store-choice action on that account, the store screen
  and credential form state that directly with a link to `/policy?gate=cloudflare`
  to narrow rules, omit the radio choice, and skip the post-store asks warning
  and sign button. Otherwise they show the current policy state when known and
  offer **Ask me before changes**, the default, which leaves gate setup to the
  defaults and real asks (§8.7), or **Let agents do what this token allows**
  (C365), with its account-wide, all-machines scope, denied exceptions, and
  `/policy?gate=cloudflare` link stated directly on the choice. With the
  second, once the key is stored, the page goes on to the gate app's
  `/onboarding/cloudflare/<credential id>`, which reads the token's
  accounts with `GET /accounts`, has the person pick one when it lists
  several, and hands off the version that adds one `allow` rule per action
  on that account, never `*`, which would tie with each default; the
  `deny` rows stay denied, and GraphQL analytics queries whose target scro
  cannot read, user routes and other accounts keep their defaults (C369 to
  C372, C-cloudflare-graphql-targets, `docs/design/service-onboarding.md`
  §6.7). A Cloudflare
  credential with no gate gets a notice: it skips the gate, and Edit rules
  or Replace stores it with the gate and the preset's current rules (C315,
  C366). The `.env` import and the intake store a Cloudflare token on its
  own, through the Cloudflare flow, since `credential.put_many` refuses its
  gate (D134). Built (step 3, C357, C358; then C367, C368).
- **The CLI:** built: `scro cloudflare token-url` and
  `scro request-key cloudflare --permission` (C312, C313), and
  `scro doctor`'s `cf` and Wrangler logins (C314) and cloudflared's origin
  certificate (C318).
- **The skill** gains "Work on Cloudflare": the 50 s hold, the `scro:`
  messages in Cloudflare's envelope, `scro wait` and the retry, and the
  deploy grant.

## 10. End to end and dogfood

**Built** (step 5, C359 to C361). `gate/agent_docs/e2e.md` "Cloudflare" has
each scenario.

- **The fake Cloudflare,** `gate/e2e/src/fake-cloudflare.ts`, beside the fake
  AWS and the fake Google, in process: zones, DNS records with batch, a
  multipart Worker upload whose `metadata` follows a wasm part, an assets
  upload session and an assets upload that checks its JWT, route
  publishing, KV values with an encoded `/`, an R2 object with a nested key
  and a jurisdiction, a D1 query and an export with polls, whose signed URL
  it serves on loopback outside scro, as R2's presigned host is, GraphQL, an
  Access policy create, a token create, and a Turnstile widget read that
  answers a secret. Its R2 S3 host (`fake-r2.ts`) computes each request's
  SigV4 signature with the vaulted key pair, and keeps parts, uploads and
  objects. It takes only the vaulted API token on the API and only
  an upload token it minted on the upload routes, so an upload with the API
  token fails there.
- **The joint run,** `gate/e2e/src/cloudflare.test.ts`, drives `cf`
  1.0.0-rc.6 and Wrangler 4.169.0, pinned in `gate/e2e/cloudflare-clients`
  and installed for the run only (C361), through the proxy and gate test
  builds under the default policy: `cf` DNS record list, create and delete;
  `wrangler deploy` of a service-worker Worker with a wasm module, static
  assets and a route; `wrangler kv key put` and `get` with a `/` in the key;
  `wrangler r2 object put` with a nested key and `--jurisdiction eu`;
  `wrangler d1 execute --remote`, held past the 50 s hold, then `scro
  approvals`, `scro wait` and the retry; `d1 export` with the grant its
  approval preselects; `d1 insights`, whose GraphQL query asks; `wrangler
  pages deploy`; `wrangler whoami` with no account id; and with `cf` the
  Turnstile widget read, the Access policy create and the token create,
  which the floor refuses. Each call gets its row's decision, the uploads
  pass with their JWT, and no API token appears on the agent side: not in
  its files, its processes' environments and command lines while a call
  holds, its output, a request record, a signed intent or a log.
- **Every connection through the proxy.** Each `cf` and Wrangler call loads
  `gate/e2e/src/connections.js` through `NODE_OPTIONS`, which records each
  TCP connection the client opens. A call that connects to a host off the
  test machine fails, naming the client, its version and the hosts, so a
  pin bumped to a client that goes around `HTTPS_PROXY` fails the run.
- `cf` runs headless with only `CLOUDFLARE_API_TOKEN`, the placeholder: it
  reads no stored login first (`auth-token.ts`), starts no update check
  when stderr is not a terminal, and `CF_SEND_TELEMETRY=false` stops its
  telemetry. It needs no API base override: the proxy's test build sends
  `api.cloudflare.com` to the fake. It uses Node's own fetch, so it reaches
  the proxy through `NODE_USE_ENV_PROXY`, as Wrangler does through its own
  `EnvHttpProxyAgent`. Both refuse a proxy line whose host is an IP
  address, since Node's fetch sends it as the TLS server name; the e2e
  names the proxy `localhost`, and the vault page's line names the proxy
  host, a name.
- **What the real clients showed:**
  - `GET /accounts/{account_id}/workers/services/{service_name}`, the first
    call of every `wrangler deploy`, was in no operation: a hand row, `read`
    (C359, §8.2).
  - The Worker upload's `excludeScript=true` was no query parameter of the
    operation: the classifier takes it there, and reads it not (C359).
  - The agent's read of a Cloudflare approval, behind `scro wait` and `scro
    approvals`, answered `500`: the Cloudflare intent keeps an action's
    targets beside it, not in `targets`. The agent's view takes them from
    there (C360).
  - Every `wrangler deploy` also sends `POST …/subdomain`, which asks as
    `worker.settings_write`, and its routes ask as `worker.route_write`: a
    deploy with a route takes three taps, each with its own preselected
    `anyOperation` grant on the Worker (C519; before C519 only the upload
    preselected a grant). `cloudflare-deploys.md` lists every step of a
    deploy and proposes one approval per deploy.
  - `wrangler kv key get` prints a refusal as `403: Forbidden` with no
    message, so the agent learns no approval id from it; the skill points
    it at `scro approvals --pending`.
  - Headers the proxy drops (§15): Wrangler's
    `Cloudflare-Workers-Script-Api-Date` on the subdomain `POST`, and `cf`'s
    `x-cf-cli-mode` and `x-cf-cli-agent`.
- `seam-e2e.yml` runs it, with the clients' install as its own step.

**Built** (step 6, C374 to C379): the dogfood, run 2026-11-29 on a
throwaway account. The same pinned `cf` and Wrangler ran through
`deploy/run-local.sh start` with `PROXY_BUILD=test` and no test upstream, so
`api.cloudflare.com` was the real one. The vault held an account API token
of the preset `cloudflare` (Workers Scripts, Workers KV Storage, D1 and Pages
Edit, Account Settings and Zone Read, DNS Edit); `scro-proxy-testkit` played
the person, approving each ask with the grant the vault page preselects; the
clients ran under `scro run` with only a minted machine token's setup
lines. Each route below is from the proxy's request log and the gate's audit
log. Paths are under `/client/v4`; `…` is `/accounts/{account_id}`, `{kv}`
is `…/storage/kv/namespaces/{id}`, `{db}` is `…/d1/database/{uuid}`, `{w}`
is `…/workers/scripts/{name}` and `{p}` is `…/pages/projects/{name}`.

| Command | Routes | Gate |
|---|---|---|
| `wrangler whoami` | `GET /user/tokens/verify`, `/user`, `/memberships`, `/accounts` | `read`; Cloudflare answers an account token `401`, `403`, `400` and `200` |
| `cf accounts get`, `accounts list`, `zones list`, `workers list`, `get`, `versions list`, `deployments list`, `secrets list`, `kv namespaces list`, `get`, `kv keys list`, `d1 list`, `get` | one `GET` each | `read`; `versions list`, `GET …/workers/workers/{name}/versions`, asked as `secret.read` before C378 |
| `wrangler kv namespace create` | `POST …/storage/kv/namespaces` | `kv.write`, asks |
| `wrangler kv key put`, `get`, `list`, `delete` of `config/prod` | `PUT`, `GET`, `DELETE {kv}/values/config%2Fprod`; `GET {kv}/keys` | `kv.write`, `data.read`, `kv.delete` ask; the list `read` |
| `wrangler kv namespace delete` | `DELETE {kv}` | `store.destroy`, locked |
| `wrangler d1 create`, `execute --remote`, `export`, `delete` | `POST …/d1/database`; `GET …/d1/database/{name}`; `POST {db}/query`; `POST {db}/export` twice; `DELETE {db}` | `d1.write`, `d1.query`, `data.read`, `d1.delete` ask, the poll under the preselected `exact` grant; the read by name `read` |
| `wrangler deploy` of a module Worker with static assets to workers.dev | `GET …/workers/services/{name}`, `…/workers/subdomain`, `{w}/deployments`; `POST {w}/assets-upload-session`; `POST …/workers/assets/upload` twice; `GET {w}/settings`; `POST {w}/versions`, `{w}/deployments`; `PATCH {w}/script-settings`; `GET …/workers/workers/{name}`; `POST {w}/subdomain` | reads `read`, the session `assets.upload`, the uploads pass routes with its JWT; `worker.deploy` asks once, and its preselected grant takes the deployment; `worker.settings_write` asks twice. Denied as unreviewable before C375 |
| Wrangler's registration of the account's workers.dev subdomain, sent with `curl` under `scro run`, since Wrangler asks for the name only on a terminal | `GET …/workers/subdomains/{name}`; `PUT …/workers/subdomain` | `read`, unclassified before C374; `write.other`, asks |
| `wrangler tail`, 30 s | `POST {w}/tails`; a WebSocket to `tail.developers.workers.dev` through a blind tunnel; `DELETE {w}/tails/{id}` on exit | `worker.tail` asks; the close asked again before C379, and now passes under the grant. The events streamed |
| `wrangler secret put`, `list`, `delete` | `PUT {w}/secrets`; `GET {w}/secrets`; `DELETE {w}/secrets/{secret}` | `secret.write` asks; the list `read` |
| `wrangler versions list`, `deployments list` | `GET {w}/versions`; `GET {w}/deployments`, `{w}/versions/{id}` | `read` |
| `wrangler delete` | `GET {w}/references`, `…/workers/tails/by-consumer/{name}`, `…/workers/durable_objects/namespaces`; `DELETE …/workers/services/{name}?force=false`; `GET …/storage/kv/namespaces` | reads `read`; the delete `worker.delete`, asks, with the settings lookup. The references read and the delete were unclassified before C377 |
| `wrangler pages project create`, `pages deploy`, `pages deployment list`, `pages project delete` | `POST …/pages/projects`; `GET {p}` and `{p}/upload-token`, twice each; `POST /pages/assets/check-missing`, `upload`, `upsert-hashes`; `POST {p}/deployments`; `GET {p}/deployments/{id}`; `GET {p}/deployments?`; `DELETE {p}` | `pages.write`, `pages.deploy`, `pages.delete` ask; the upload token `assets.upload`, the asset routes pass routes with it; the list's empty query was a bad URL before C376 |

- **Skipped:** `cf dns records list`, `create` and `delete`: `cf zones
  list` names no zone the token reads.
- **Stays denied:** `wrangler kv namespace delete`, `store.destroy`
  (C349): it destroys a whole store, so the person deletes the namespace
  outside scro.
- **Left as the table has it:** the account's workers.dev subdomain create
  and delete are `write.other` and ask. A D1 read takes the database's name
  in place of its id, but a query by name gets Cloudflare's `400` "Invalid
  uuid", so a name gets around no rule on `d1/{uuid}`.
- **Taps:** the deploy took three, the version upload, whose grant took
  the deployment, the `script-settings` `PATCH` and the subdomain `POST`;
  a tail one.
- **Cloudflare's own answers:** the first `pages project create` got `500`
  with code `8000000`, and the rerun passed.
- **Verified on the real Cloudflare:** the upload routes take the session
  JWTs the pass routes carry, for Workers assets and Pages (§7.3); a `%2F`
  in a KV key's segment names the key `config/prod` (§7.7); a `?` with no
  query reads as none; the settings codes of C375; Workers v2 version
  answers hold `assets.config` and no `jwt`, and a secret binding as its
  name and type only (C378); the tail's WebSocket and the D1 export's
  signed URL on `r2.cloudflarestorage.com` work through blind tunnels.
- No file of the run held the API token: not the agent's home, the proxy's
  and the gate's logs, the gate's database or the intents the person
  signed. The logs, the database and the intents held no Worker secret's
  value either.

## 11. Telemetry

- `credentials_by_gate` gains the key `cloudflare`.
- `decisions`, `approvals` and `deny_reasons` key by gate id and action
  name, and `grants_created` and `grants_active` by grant width, so they count
  the gate `cloudflare` with no new counter.
- `credentials_by_preset` gains `cloudflare-r2`, and `proxy_refusals` gains
  `cloudflare_r2_credential`, `cloudflare_r2_digest` and
  `cloudflare_r2_body_too_large` (§7.8).
- `credentials_skipping_gate` counts the Cloudflare credentials stored
  before the gate that still skip it (C358).
- `store_choices` counts the versions signed from "Let agents do what this
  token allows", by gate (C365).

## 12. Decisions and glossary

Decisions to log, each numbered at the rebase of the step that lands it:

- ~~The action table, defaults, grant caps and locks of §8.5, with R§11's
  calibration.~~ C349; the rule scope and the lookups, C350.
- ~~The floor's narrowing when the gate lands (§7.2); partly supersedes
  C99.~~ C355; the fetch budget of 60, C356; the import's single-key flow,
  C357; Replace with the gate and the notice, C358; Replace with the
  preset's current rules, C367; Edit rules with the gate, C368.
- ~~Pass routes, one mechanism with the `gcp` continuation (§7.3).~~ C340.
- ~~The declared and refused headers, `EncodedSlash` and the decoding rule
  (§7.6, §7.7).~~ C341 to C345; the decoding rule is the classifier's,
  C323.
- ~~The 50 s hold and the flow's statuses as `403` (§7.4, §7.5).~~ C352.
  Cloudflare's envelope for every refusal: C346.
- ~~The deploy and D1 export grants the approval preselects (§8.7).~~ C351.
- The policy tab: C353.
- Step 5's: the service read hand row and `excludeScript`, C359; the
  agent's view of a Cloudflare approval, C360; the pinned clients and the
  fake, C361.
- Step 6's: the workers.dev name check, C374; the settings code `10222`,
  C375; the empty query, C376; `wrangler delete`'s routes, C377; the Workers
  v2 version reads, C378; the tail's preselected grant, C379.

Glossary terms: **pass route** (one term with the `gcp` continuation) and
**upload token** (Cloudflare's `assets_jwt` and `pages_upload_token`), both
added in step 1; "gate" names `cloudflare` when the preset carries it. A
pass route lives in the proxy's table, not in a preset (§7.3), so "preset"
gains nothing.

## 13. Owner questions

1. **Cloudflare credentials stored before the gate.** Answered (C315): they
   keep working ungated, with a notice, until the person replaces them.
   An install or import never stores such a key: `credential.put` refuses
   it (C4), so C315 and C317 are upgrade rules (C320). Keys stored before
   any later gate follow C315 too, and Edit rules may add the gate (C366,
   built as C368). `docs/design/service-onboarding.md` §7 lists what
   the gate broke for such a key: Replace, Edit rules and a gated key beside
   it work (C358, C367, C368, C348).

## 14. Build plan

Each step lands on `main` with its folder's check green.

0. **Wait for the `gcp` gate module** (branch `gcloud`). It makes the gate
   registry, the policy page's tabs and the two-gate tests take a third
   gate, and it carries the continuation forwarding §7.3 reuses; the
   Cloudflare module copies its shape.
1. **Proxy:** built (C340 to C348). Pass routes as one host table with the
   `gcp` continuation (`proxy/internal/passroute`, §7.3); `EncodedSlash` on
   `api.cloudflare.com` with C40's edge rules, and deny rules that also read
   a `%2F` as a `/` (§7.7); the declared and refused headers, the R2 object
   metadata and Stream's `upload-creator` among them, and the preview token
   kept out of the request record (§7.6); `Content-Encoding` refused but on
   an R2 object put (§7.7); the Cloudflare envelope for the proxy's
   refusals, its check of the gate's denies, and its vectors in
   `proxy/docs/formats.md` (§7.4); the fetch budget's default and a test of
   the four fetch paths (§8.4); and the choice by placeholder among gated
   and ungated credentials (§7.1), which the gate cannot make. Everything
   holds for the gateless preset as well. The gate's side: its declared
   list must equal `cloudflare_headers.json`, it takes the four R2 metadata
   headers and `content-encoding` on `r2-put-object` and `upload-creator`
   where the OpenAPI lists it, its deny answers must produce the accepted
   bodies of `cloudflare_denies.json`, and the gate's tests that read those
   files put them in `gate-ci.yml`'s `paths`.
2. **Gate models and classifier:** built
   (`gate/packages/core/src/cloudflare/`): the generator, the vendored copy
   and `models.gen.ts` (3,813 operations, 181 sweep hits at the pin); the
   matcher with greedy and pattern templates (`match.ts`); the hand rows;
   the action table (`actions.ts`); the operation rules and the reviewed
   secret answers (`operation-actions.ts`); `decisions.test.ts` but its
   regenerate checks, the reviewed `POST` reads and `GET` writes; and the
   classifier of §8.3 (`read.ts`, `classify.ts`): the declared and refused
   headers, query keys checked against the operation, strict JSON, the
   multipart reader for Worker uploads, every split, the body readers, the
   findings of §8.6 the request alone shows, and the lookups each call still
   needs (zone, DNS record by id, Workers v2 name, Worker settings) as
   explicit unresolved targets (C323 to C326). `classify.test.ts` classifies
   a request for every operation and a real one for every action, and
   refuses the hostile inputs (an empty segment, `%2F` outside a key, an
   encoded `.`, a second `metadata` part, an unknown query key, a GraphQL
   mutation, a batch over the 50 by-id cap, a cut body on an `allow` row).
   Since built: the weekly model job, `cloudflare-models.md` (C354, §8.1),
   with the upkeep checks that read the model in `upkeep.ts`, reading a
   GraphQL document's single canonical `zoneTag` or `accountTag`
   (`classify.ts`), which resolves `analytics.query` targets for scoped rules
   (and timed grants on `zoneTag` queries or `accounts` queries limited to the
   five allowlisted non-zone fields; unlisted `accounts` fields keep
   `unknown: ["zone"]`, and nested `zones`/`accounts` leave both unknown), and
   reading an account-level route publish's `zone_id` (lookup) or display-only
   `zone_name` (leaving `zone` unknown) from its body (`accountRoute` in
   `classify.ts`).
3. **Gate module:** built (`gate/packages/core/src/cloudflare/`
   `lookup.ts`, `policy.ts`, `grant.ts`, `intent.ts`, `present.ts`,
   `recheck.ts`, `policy-diff.ts`, `proposal.ts`;
   `gate/apps/web/src/server/cloudflare/`): the gate registered beside the
   others, the rule scope, the lookups over the read-through fetch with the
   zone cache, `chooseCredential`, the findings and loophole warnings in the
   intent, the presenter, the deny answer and the flow's statuses, the hold,
   `retryRequest`, the preselected grants, the policy tab, and the gate's
   side of step 1's headers and vectors. `policy.test.ts` and `gate.test.ts`
   decide a real request of every row at its default, deny each lock under
   a policy that allows `*`, and check each grant cap; `lookup.test.ts`
   fails each lookup closed. Built in its integration commit (C355 to
   C358): the preset's gate and narrowed floor (§7.2), with the container
   registry credentials moved to `worker.deploy`; the fetch paths in
   `gate/deploy/proxy-gate.env.example` and the fetch budget of 60 (§8.4);
   what the gate broke on the day it shipped
   (`docs/design/service-onboarding.md` §6 and its gaps table): the `.env`
   import and the intake send a Cloudflare token down the single-key flow
   (G13), Replace stores a credential stored before the gate with the gate
   and the vault page shows C315's notice on it (G15, its Replace half),
   and `TestCloudflareGatedBesideUngated` proves a token that holds a gated
   and an ungated Cloudflare credential reaches each by placeholder (C348).
   Built after it: Replace stores the preset's current rules with the gate
   (C367), and Edit rules adds the gate with those rules and keeps the
   token (C366, C368), G15's other half.
4. **CLI, skill, telemetry:** "Work on Cloudflare", §11. Built:
   `scro doctor`'s cloudflared certificate (C318); in step 3, the skill's
   "Work on Cloudflare" and its gate message rows, and
   `credentials_by_gate`'s key `cloudflare`; the skill's rows for the proxy's
   three Cloudflare refusals. §11 needs no other counter.
5. **e2e:** built (C359 to C361): §10's fake and joint run, in
   `seam-e2e.yml`, and the fixes for what the real clients showed: the
   service read hand row and `excludeScript` (C359), and the agent's view
   of a Cloudflare approval (C360).
6. **Dogfood:** built (C374 to C379): §10's run with a real account, and
   the fixes for what it showed: the workers.dev name check and
   `wrangler delete`'s routes as hand rows (C374, C377), the settings code
   that denied every first deploy with static assets (C375), the empty
   query of `wrangler pages deployment list` (C376), the Workers v2 version
   reads as `read` (C378) and the tail's preselected grant (C379).

## 15. Open and unverified

- Whether Cloudflare rejects an API token on the upload-token routes (§7.3).
  The dogfood showed they take the session's JWT, which the pass routes
  carry (§10).
- The lifetime and reach of the assets JWT and the Pages upload token.
- Cloudflare's router order for the crossed template pairs (§8.2).
- Whether Logpush job reads answer `destination_conf` with its keys, and
  whether origin TLS client certificate and Access SaaS app reads answer
  the secrets their schemas declare.
- Whether Cloudflare decodes `%XX` in a path segment as the proxy does, and
  whether it reads a `%2F` as a `/` before it routes (§7.7 makes deny rules
  hold either way). In a KV key's segment it routes the `%2F` inside the
  key, which it names `config/prod` (the dogfood, §10).
- The Stainless SDKs' 60 s default (§7.5).
- Whether Cloudflare reads a JSON body sent as `text/plain` as JSON, as
  Wrangler's Workflows `PUT` needs (§8.3).
- ~~What step 1 does with the R2 object metadata headers and Stream's
  `upload-creator` and `cf-async-upload`.~~ Decided (C342, C343, §7.6,
  §7.7). Still inference: that Cloudflare stores an R2 put's body as sent
  and keeps its `content-encoding` as metadata.
- `wrangler r2 object get` of an object stored with a `content-encoding`:
  the proxy's transport asks only for gzip and decodes it, as undici would,
  but an object stored as `br` or `zstd` answers `502`, since the scrub
  cannot read it; the object read relay of C63 covers S3 only.
- Request headers the OpenAPI lists that are neither declared nor refused,
  so the proxy drops them: `idempotency-key` (the registrar registration
  writes, a Stream live input create, two Cloudforce One messages),
  `prefer`, `cloudflare-version`, `api-version` and
  `x-magic-new-hc-target` (Magic Transit's health check format). Whether
  dropping one changes an effect is unchecked. The joint run (step 5) saw
  three more the clients send: Wrangler's
  `Cloudflare-Workers-Script-Api-Date: 2025-08-01` on the subdomain `POST`,
  which may pick how Cloudflare reads `previews_enabled` (unchecked), and
  `cf`'s `x-cf-cli-mode` and `x-cf-cli-agent`, which name the client.
- Wrangler's other raw reads besides `kv key get`, such as `r2 object get`:
  whether they print a refusal's message (§10).
- Why Wrangler sent API calls around `HTTPS_PROXY` on 2026-11-30. Deploying
  a team Worker through scro with Wrangler 4.162.0, one process
  connected partly through the proxy and partly straight to
  `api.cloudflare.com` (strace, and Cloudflare's answer from the box's own
  colo), which answered the placeholder with `9106`. `deployments list` did
  so in 2 runs of 6. The same deploy with 4.169.0 went through the proxy and
  the gate. No cause is found, and the version is not it so far: the same
  day, 4.162.0 passed `cloudflare.test.ts`, deploy included, and 20 runs of
  `deployments list` through scro on the same box connected only to the
  proxy, 8 of them with the team Worker's own pnpm install. Since then
  `cloudflare.test.ts` records every TCP connection `cf` and Wrangler open
  and fails a call that connects anywhere but the test machine (§10).
- ~~How Wrangler prints `messages[]`, and which error codes trigger its
  hints.~~ Verified (§7.4).
- The paths of Workers AI's OpenAI-compatible routes.

## 16. Multiple credentials under one placeholder name (planned)

Today `presets.GatePicks` excludes `cloudflare` (C348, C414), so adding a
second Cloudflare credential to a machine token under the default
placeholder names (`CLOUDFLARE_API_TOKEN`, `CF_API_TOKEN`) fails with
`409 name_taken`. This section designs lifting that limit so one token can hold
several Cloudflare credentials under shared placeholder names — for example,
two tokens for different Cloudflare accounts — while keeping disjoint-`--env`
selection (such as `CLOUDFLARE_WORKERS_AI_API_TOKEN` for a second token on the
same account) and C315 gated-beside-ungated tokens working. Google Cloud's
companion design is in `docs/design/google-cloud.md` §11.

### 16.1 Proxy path and `GatePicks`

1. **`GatePicks` (`proxy/internal/presets/setuplines.go`):** return `true` when
   both credentials carry `gate: "cloudflare"`. `NameHolder` (`setuplines.go`)
   and `checkNamesOnce` (`proxy/internal/admin/mutate.go`) then allow two gated
   Cloudflare credentials on one machine token to share
   `CLOUDFLARE_API_TOKEN` and `CF_API_TOKEN`. A gated Cloudflare credential
   colliding with an ungated C315 credential or a custom credential still fails
   with `409 name_taken`. `SetupLines` (`setuplines.go`) and `setupLinesFor`
   (`proxy/internal/admin/assets/dotenv.js`) emit the first credential's
   placeholder for the shared env name, as for `GH_TOKEN`.
2. **Candidate selection on `api.cloudflare.com`
   (`proxy/internal/proxy/terminated.go`):** add a Cloudflare-specific
   `hitPick` mode (leaving default `byPlaceholder` unchanged) with hybrid
   matching:
   - One matching credential → send `[c]` (C93 unchanged).
   - Several matching credentials, and the request's bearer matches one
     credential `c` that is either ungated (C315) or shares no placeholder name
     with any other matching gated credential → narrow to `[c]`. This preserves
     `TestCloudflareGatedBesideUngated` and explicit `--env` selection when a
     token holds two Cloudflare keys for the same account under distinct
     variable names.
   - Otherwise, when every matching gated credential belongs to one credential
     group (`oneGroup`, which `credentialGroup("cloudflare", …)` already sets
     to `"cloudflare"`) → send all matching gated candidates to the
     `cloudflare` gate so the gate chooses by account or zone.
   - Otherwise → refuse (`refSeveralCredentials`).

### 16.2 Learning each credential's accounts and zones

Cloudflare tokens do not have one fixed scope shape: an account-owned token or
a user token with account permissions lists its accounts at
`GET /client/v4/accounts` (already in `cloudflareFetchPaths` via
`readCloudflareAccounts`, C365), whereas a zone-only user token can return `[]`
or `403` there while listing its zones — each carrying `account.id` — at
`GET /client/v4/zones`. In `proxy/internal/keycheck/keycheck.go`,
`checkCloudflare` already calls `GET /client/v4/accounts?per_page=5`
unconditionally, and calls `GET /client/v4/zones?per_page=1` inside
`runCFPermCheck` only when `SecretPage` asks for `zone` or `dns` (parsing
`result[].id`, not `account.id`).

**Choice 1 — Where the credential-to-target map lives:**

- **Option 1A — Signed `credentials` map in `CloudflarePolicy`, prefilled by
  discovery (recommended):** add
  `credentials?: Array<{ credential: CredentialId, accounts: Array<AccountId>, zones?: Array<ZoneId> }>`
  and optional `readCredential?: CredentialId` to `CloudflarePolicy`, matching
  GitHub (`Policy.credentials`, D181) and AWS (`AwsPolicy.credentials`).
  `store.Credential`, its record MAC, and `AuthorizeRequest` stay
  provider-agnostic. Adding `/client/v4/zones` to `cloudflareFetchPaths` lets
  the gate's policy page and the post-store link to the gate app (reusing
  C365's `/onboarding/cloudflare/<id>` pattern) auto-discover a new token's
  account ids (and zone ids when `GET /accounts` is empty) so the person
  confirms and signs without typing 32-hex ids by hand.
- **Option 1B — Signed scope field on `store.Credential` in the credential
  record:** extend `checkCloudflare` to read `account.id` from `/zones` when
  `/accounts` is empty before the store tap, show editable account/zone chips
  on the vault page's store screen, and seal both the secret and its scope
  under `credential.put` / `credential.add` in one passkey tap. Saves one
  passkey tap on add, at the cost of extending `store.Credential`'s record MAC
  and `AuthorizeRequest` (or moving account/zone routing into the proxy) and
  splitting credential routing across the vault page (Cloudflare/Google) and
  the gate policy page (GitHub/AWS).

### 16.3 Resolving zone routes (`/client/v4/zones/{zone_id}/…`)

Account routes (`/client/v4/accounts/{account_id}/…`) and `POST /zones` bodies
already extract `account` in `classifyCloudflareCall`
(`gate/packages/core/src/cloudflare/classify.ts`), and adding `?account.id=`
extraction on `GET /zones` lets `cf zones list --account-id …` route by account
before any lookup too. Zone routes (`/client/v4/zones/{zone_id}/…`) name only
the 32-hex `zone_id`, not `account_id`. Today `classifyCloudflareWithLookups`
runs `GET /zones/{zone_id}` inside `classify`, before `chooseCredential`, and
refuses calls with `classified.lookups.length > 0` whenever
`credential_ids.length !== 1` (calls without lookups reach
`cloudflareCredentialChoice`).

Under this design, the gate chooses the credential before running per-request
lookups (`dns_records/{id}`, Worker settings):

1. If `zone_id` is explicitly mapped on an offered candidate, or already cached
   in `CloudflareZoneCache` under an offered candidate's
   `(credentialId, stamp, zoneId)` key (preserving the credential-stamp check;
   a zone id belongs to one account for life), resolve directly with zero extra
   fetch.
2. **Choice 2 — Uncached `zone_id` across multiple candidates:**
   - **Option 2A — Probe `GET /zones/{zone_id}` and verify against the signed
     map (recommended):** probe `GET /client/v4/zones/{zone_id}` across the
     offered mapped candidates in sorted id order (within the fetch budget)
     until one returns `200` with `{id, name, account: {id}}`. Still choose the
     credential strictly from the signed map for `account.id` (never blindly
     from whichever token answered `200`), cache `{name, account}` under the
     chosen candidate's `(credentialId, stamp, zoneId)` key, and run all
     further lookups (`dns_records/{id}`, etc.) only with that chosen
     credential. Works automatically for newly created zones without re-signing
     the policy.
   - **Option 2B — Require explicit `zone_id` entries, never probe across
     candidates:** avoids sending one account's `zone_id` under another
     account's token, but breaks for any zone added after the policy was signed
     until the person re-syncs and re-signs, and hits pagination on large
     accounts.

### 16.4 Unrouted requests and overlapping credentials

**Unrouted requests** name neither an account nor a zone:
`GET /client/v4/user/tokens/verify`, `GET /client/v4/user`,
`GET /client/v4/accounts` (which `wrangler whoami` and `wrangler` without
`account_id` call), `GET /client/v4/zones` without `account.id`,
`GET /client/v4/memberships`, and `POST /client/v4/graphql` queries whose
`account` and `zone` scro cannot determine from the document and variables.

- **Single-candidate fallback:** when `candidates.length === 1` and that
  credential is not mapped to a different account/zone, allow as today —
  existing single-token setups need no mapping.
- **Unrouted writes:** always refused (`403`) when `candidates.length > 1`,
  naming why and pointing to `CLOUDFLARE_ACCOUNT_ID` / `--account-id` or a
  dedicated `--env` placeholder.
- **Choice 3 — Unrouted reads when `candidates.length > 1`:**
  - **Option 3A — Optional `readCredential` in `CloudflarePolicy`, absent by
    default (recommended):** mirrors GitHub's `Policy.readCredential`. With no
    `readCredential` set, unrouted reads such as `GET /accounts` or
    `GET /user/tokens/verify` fail closed (`403`) with a message telling the
    agent to set `CLOUDFLARE_ACCOUNT_ID` / `account_id`, use a dedicated
    `--env` placeholder, or ask the person to set a `readCredential` on the
    Cloudflare policy page — avoiding silent single-account results. If the
    person sets `readCredential`, unrouted reads route there when it is among
    the offered candidates.
  - **Option 3B — Always refuse unrouted reads when `candidates.length > 1`
    (no `readCredential`):** simpler policy schema, but `wrangler whoami` and
    `/user/tokens/verify` always fail on a multi-account token unless run with
    a distinct `--env` placeholder.
  - *(Rejected: merging JSON responses across credentials for `GET /accounts` or
    `GET /zones` breaks pagination, ETags and the proxy/gate boundary.)*

**Overlapping credentials** occur when two credentials both cover the same
account (or zone) — for example, a read-only token and a Workers deploy token
on the same account.

- **Choice 4 — Overlapping account/zone entries:**
  - **Option 4A — Allow in policy, fail closed at authorize time when ≥2
    offered candidates match (recommended):** lets different machine tokens
    each hold a different narrow credential for the same account without
    conflict. If one machine token holds two overlapping credentials under
    shared placeholder names, the gate refuses (`403`), names both credential
    ids, and tells the person to give one its own placeholder name
    (`scro key names` / `--env`) or remove one from the token. Once given a
    distinct `--env`, §16.1 picks it by placeholder before the gate.
  - **Option 4B — Reject overlapping accounts/zones in policy validation
    (strict 1-to-1, as GitHub does for owners):** catches overlap at policy
    edit time, but prevents two different machines from holding different
    scoped tokens for the same Cloudflare account.

### 16.5 Vault page and CLI copy

Generalize C456's `updateSecondGithubWarning` (`proxy/internal/admin/assets/app.js`,
currently on the store screen and credential form without placeholder-name
overlap checks) to check placeholder-name overlap and wire it into the store
screen, credential form, and token credential picker whenever a second
Cloudflare credential sharing placeholder names is added to a machine token
that already holds one:

- **Warning banner:** "`<agents>` already has a Cloudflare credential. With
  more than one under the same placeholder name, requests route by account or
  zone mapped in the Cloudflare policy. To rotate a key instead, use Edit
  secret under its pencil in Credentials." (Not shown when the new credential
  uses a disjoint `--env` name.)
- **Post-store step (Option 1A):** on `#key-done` / stored result, show a
  direct button to map the credential on the Cloudflare policy page (alongside
  or combined with C365's `/onboarding/cloudflare/<id>` page, which already
  reads `GET /accounts`). Under Option 1B, show editable account/zone chips
  prefilled by `keycheck` directly on the store screen before the single tap.
- **Name conflict (`409 name_taken`):** kept only when a gated Cloudflare
  credential collides with an ungated C315 credential or a custom credential.

### 16.6 Open product choices (awaiting sign-off before build)

1. **Where the mapping lives (Choice 1):** Gate policy map (`CloudflarePolicy.credentials` / `GcpPolicy.credentials`) with discovery prefill (1A, recommended) vs signed scope on `store.Credential` in the credential record (1B).
2. **Cloudflare uncached zone routes (Choice 2):** Probe `GET /zones/{zone_id}` across offered mapped candidates and verify `account.id` against the signed map (2A, recommended) vs require explicit `zone_id` entries with no cross-candidate probe (2B).
3. **Unrouted reads when >1 candidate (Choice 3):** Optional `readCredential`, absent by default so unrouted reads fail closed unless opted in (3A, recommended) vs always refuse unrouted reads with no `readCredential` (3B).
4. **Overlapping account/project mappings (Choice 4):** Allow in policy across different machine tokens and fail closed when ≥2 offered candidates on one token match (4A, recommended) vs strict 1-to-1 uniqueness in policy (4B).
5. **Google Cloud Storage routes without a path project (Choice 5, `docs/design/google-cloud.md` §11.3):** Allow `x-goog-user-project` / `?userProject=` plus optional `buckets` mapping (5A, recommended) vs require explicit bucket mapping or distinct `--env` without trusting `x-goog-user-project` (5B).

[cf-beta]: https://developers.cloudflare.com/changelog/post/2026-09-28-cloudflare-cli-beta/
[cf-launch]: https://blog.cloudflare.com/cloudflare-cf-cli-launch/
[cf-auth]: https://github.com/cloudflare/cf/blob/main/packages/cli/src/lib/auth-token.ts
[wa-cred]: https://github.com/cloudflare/workers-sdk/blob/main/packages/workers-auth/src/credentials.ts
[wa-agents]: https://github.com/cloudflare/workers-sdk/blob/main/packages/workers-auth/AGENTS.md
[cf-create]: https://developers.cloudflare.com/fundamentals/api/get-started/create-token/
[cf-schemas]: https://github.com/cloudflare/api-schemas
[cf-tpl]: https://developers.cloudflare.com/fundamentals/api/how-to/account-owned-token-template
