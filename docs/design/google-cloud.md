# Google Cloud through scro: the gate `gcp`

**Status: built** on branch `gcloud`: the proxy half (`proxy/internal/gcp`,
the request path, the preset `gcp`), the gate (`gate/packages/core/src/gcp/`),
the CLI and the vault page (C327 to C337). The joint e2e (§6) is next. Both halves in one doc: the proxy process
(§2, §3), the gate process (§4), the CLI and the vault page (§5), e2e (§6).
It follows the AWS design (`gate/docs/design/aws-gate.md`, cited as A§;
`proxy/docs/design/aws-proxy.md`, cited as P§) wherever Google allows, and
says where it departs. Terms are in `GLOSSARY.md`; §8 lists the ones this
doc adds. The product owner's decisions of 2026-11-28 are §8's C entries.

"Verified" means read or run this session: google-auth 2.56.3 and
google-genai 2.32.0 in a pydantic-ai dev environment, Google Cloud SDK 592.0.0
on this box, or the discovery documents fetched 2026-11-28 from
`https://www.googleapis.com/discovery/v1/apis/{api}/{version}/rest` and, for
Vertex AI, `https://aiplatform.googleapis.com/$discovery/rest?version={v}`.
"Inference" marks the rest.

## Summary

1. **The real token never reaches the machine.** The vault holds a
   **Google root**: an `authorized_user` file from
   `gcloud auth application-default login`, or a `service_account` key file.
   The proxy process exchanges it at Google's token endpoint for a **Google
   access token**, keeps that token in memory, and attaches it as
   `Authorization: Bearer` after the gate allows. The machine holds only the
   credential's placeholder. This supersedes `proxy/PRODUCT.md`'s accepted
   leak of an access token (C327).
2. **The proxy answers the token endpoint itself.** google-auth refreshes
   the placeholder ADC file at `https://oauth2.googleapis.com/token`; the
   proxy process answers with the placeholder as the access token and never
   forwards the request (the **token endpoint answer**). gcloud reads the
   placeholder from `auth/access_token_file`.
3. **One gate, `gcp`, and one preset, `gcp`,** for Vertex AI (`v1` and
   `v1beta1`), Cloud Speech-to-Text (`v2`), Cloud Storage's JSON API, IAM and
   Resource Manager (`v1`, `v3`). The minting APIs, IAM Credentials and STS,
   stay out of the **Google host table**, so the proxy never attaches there.
4. **The classifier reads the discovery documents**, trimmed into one
   generated file at a pinned revision. A request matches one method by host,
   HTTP method and path template, or it is denied. A test fails on any method
   no row or verb rule decides.
5. **Defaults:** reads `allow`, Vertex inference and Speech recognition
   `allow`, data reads `ask` (Storage downloads and each `gs://` URI a Vertex
   or Speech call reads), writes `ask`, credential minting and project or
   service account IAM grants locked, anything the models do not name `deny`.
6. **A `gcp` ask does not hold**, as on AWS: it answers at once with a 403
   in Google's error shape, naming the approval, and the agent sends the
   request again once the person approved.

## 1. Scope and the Google host table

| API | Versions | Methods (verified) | Host |
|---|---|---|---|
| Vertex AI | `v1`, `v1beta1` | 1159, 1610 | `aiplatform.googleapis.com` (global), `{l}-aiplatform.googleapis.com`, and the multi-region hosts `aiplatform.us.rep.googleapis.com` and `aiplatform.eu.rep.googleapis.com`, which google-genai and the Anthropic Vertex client use for `us` and `eu` |
| Cloud Speech-to-Text | `v2` | 26 | `speech.googleapis.com` (global), `us-speech.googleapis.com`, `eu-speech.googleapis.com`, and `{l}-speech.googleapis.com` |
| Cloud Storage JSON API | `v1` | 86 | `storage.googleapis.com`, paths `/storage/v1/`, `/upload/storage/v1/`, `/download/storage/v1/` |
| IAM | `v1` | 137 | `iam.googleapis.com` |
| Resource Manager | `v1`, `v3` | 38, 92 | `cloudresourcemanager.googleapis.com` |
| Token endpoint | — | — | `oauth2.googleapis.com`, `POST /token` only, answered by the proxy (§2.3); shared with the gate `googleworkspace` (C-shared-google-token-host) |

- `{l}` is a Google Cloud location, `^([a-z]+-[a-z]+[0-9]+|us|eu)$`
  (`us-central1`, `europe-west4`, `northamerica-northeast1`, `us`, `eu`). It
  is a host param, as AWS's `{r}` (GLOSSARY "host template"), starting a
  label before the literal suffixes `-aiplatform` and `-speech`, which host
  templates allow (C330); the vault page fills it from the locations the
  person picks.
- google-genai calls Vertex at `v1beta1` by default
  (`google/genai/_api_client.py`, verified), so both versions are in.
- **Out of the table:** IAM Credentials (`iamcredentials.googleapis.com`:
  `generateAccessToken`, `signJwt`, `signBlob`, `generateIdToken`), STS
  (`sts.googleapis.com`), Secret Manager, Compute, Cloud Run, Service Usage,
  Billing, the Storage XML API (`{bucket}.storage.googleapis.com` and
  `storage.googleapis.com/{bucket}/…`), Storage batch (`/batch/storage/v1`),
  and every gRPC endpoint. For a token holding a `gcp` credential, an
  HTTP/1.1 request (including an Upgrade) carrying a `gcp` placeholder (in any
  `Authorization` header under any scheme, or in an `access_token` or
  `oauth_token` query parameter) to any `*.googleapis.com` host absent from
  the credential's rules is refused by the proxy in Google's error shape (403
  `SCRO_DENIED` while unlocked, or `503` vault-locked when locked) instead of
  forwarding the placeholder upstream (C-gcp-speech-and-unlisted-hosts): a
  host outside the table names the unlisted host, and a table host omitted
  from the credential's rules (such as an unconfigured regional host) names
  both credential and host and directs the person to Edit rules and How the
  secret is sent. Anonymous requests, requests with another credential,
  non-placeholder HTTP/1.1 upgrades (spliced only after upstream returns `101
  Switching Protocols`), and `h2`-only ALPN connections (such as gRPC) whose
  SNI matches the CONNECT host or is absent pass through unchanged. Each API
  can join later as one more table row with classifier rows.
- **REST only on the Google host table.** The proxy process speaks HTTP/1.1
  upstream and to the client on listed Google hosts; a gRPC client (the
  `google-cloud-aiplatform` GAPIC default) cannot pass there (unlisted
  `*.googleapis.com` hosts blind-tunnel `h2`-only ALPN as above). google-genai,
  the Anthropic Vertex client, gcloud and the Storage JSON clients speak REST
  (inference for the last three; gcloud verified to reach Google through the
  proxy).

## 2. Custody

### 2.1 The Google root

The credential's secret is the JSON file Google issued, at most 8 KiB:

- `authorized_user`: `client_id`, `client_secret`, `refresh_token`, optional
  `quota_project_id`. The proxy process sends the refresh-token grant.
- `service_account`: `client_email`, `private_key` (PKCS #8 RSA PEM),
  `private_key_id`, `token_uri`. The proxy process signs an RS256 JWT
  (`iss` and `sub` the client email, `aud` the token URI, `scope`
  `https://www.googleapis.com/auth/cloud-platform`, one hour) with Go's
  `crypto/rsa` and sends the JWT-bearer grant. No new dependency.

Checks at `credential.put` and each `credential.put_many` item, after the
proxy opens the ciphertext: `type` is one of the two; the members above are
present and strings; `token_uri`, when present, is exactly
`https://oauth2.googleapis.com/token`; `universe_domain`, when present, is
`googleapis.com`; no other `type` (`external_account`,
`impersonated_service_account`) is taken. The proxy process always sends
grants to that fixed URI, never to one the file names, so a planted
`token_uri` cannot carry the root to another host.

`authorized_user` refresh tokens of a Workspace account can be bound by the
organization's reauthentication policy (inference: Google Cloud session
control). A refresh that Google refuses gives every `gcp` request a `403`
with `scro: Google refused the stored root`, and the person stores a new
root. A service account key has no such limit.

### 2.2 The Google access token

- The proxy process gets one per credential and credential stamp on first
  use and again five minutes before `expires_in` runs out, one exchange at
  a time per credential. It lives in memory only and is dropped whenever
  the vault's window closes (`Vault.OnClose`, `Proxy.DropGoogleTokens`).
  The drop never waits for an exchange in flight; the token such an
  exchange brings back is zeroed and the request refused as vault locked
  (C338).
- The exchange is the proxy process's own call to Google, outside the
  allowlist and the gate. It never logs the request, the response or the
  token. A refusal gives the agent's request `403`, a malformed answer `502`,
  and neither is retried before 30 s.
- Scope is always `cloud-platform`. The gate and the identity's IAM roles
  narrow it, not the scope.
- The scrub takes `Bearer {token}`, the token, and an `authorized_user`'s
  client secret and refresh token. A service account's private key is left
  out: it never leaves the proxy process, and its newlines would make the
  scrub hold back about 1.7 KB of every streamed answer (C333).

### 2.3 The token endpoint answer

`oauth2.googleapis.com` is a credentialed host of the preset, terminated
only for a token that may use a `gcp`, `google-workspace`, or
`google-search-console` credential (C332, C-shared-google-token-host,
C-presets-fishaudio-scaleway-meta-gsc); every other token
gets a blind tunnel. The answer runs before §3, since the refresh carries no
`Authorization`. On the host the proxy process answers, and forwards
nothing:

- `POST /token` with a form body whose `grant_type` is `refresh_token` and
  whose `refresh_token` equals the placeholder of one of the machine
  token's `gcp`, `google-workspace`, or `google-search-console` credentials: `200`,
  `{"access_token": "<placeholder>", "expires_in": 3599, "token_type": "Bearer"}`.
  No `scope`, `id_token` or `refresh_token` member. google-auth reads only
  `access_token` and `expires_in` from it (`google/oauth2/_client.py`,
  verified) and no longer checks granted scopes (verified: no scope check in
  `google/oauth2/credentials.py`).
- The answer needs the vault unlocked, as attaching does, so a locked vault
  answers `scro: vault locked` here first.
- A refresh whose `refresh_token` is no placeholder of the token: `400`,
  naming a real Google credential on the machine. The form is one of the
  few request bodies bound upstream that the proxy process parses (amends
  C7; `GLOSSARY.md`, "proxy process", lists them); the body is zeroed
  and the refresh token never logged.
- Any other request on the host: `403`, `scro: the proxy process answers
  only the refresh of a scro placeholder`.
- Refusals here take OAuth's error shape, `{"error": "invalid_request" or
  "temporarily_unavailable", "error_description": "scro: …"}`, which
  google-auth reads.

### 2.4 Placeholders on the machine

One placeholder per credential, `scro-gcp-{credential id}` (C107), carried
two ways, both written by `scro setup gcloud` (§5.3):

- **The placeholder ADC file** at gcloud's ADC path,
  `~/.config/gcloud/application_default_credentials.json`: `type`
  `authorized_user`, `client_id` and `client_secret` `scro`, `refresh_token`
  the placeholder, and `quota_project_id` when the person sets a project.
  Whatever the root's kind, the machine's file is this one, so every SDK
  that reads ADC refreshes through §2.3.
- **gcloud's bearer token**: the setup lines' `CLOUDSDK_AUTH_ACCESS_TOKEN`,
  which gcloud reads before its own credentials
  (`googlecloudsdk/core/credentials/store.py` `ACCESS_TOKEN_ENV_VAR_NAME`;
  verified: Google's refusal names the variable), and for a shell without
  the env file, gcloud's `auth/access_token_file`, a file holding the
  placeholder. gcloud sends either as its bearer token and never refreshes
  (verified through the proxy with both).

## 3. The proxy request path

A host of the Google host table is terminated only for a token that may
use a `gcp` credential naming it; for any other token it is a blind tunnel
(C332). On a terminated one, in order:

0. **No credential asked for.** A request with no `Authorization`, such as a
   download of a public object, goes upstream as a blind tunnel would carry
   it: no credential, no gate call (C332).
1. **Choose by placeholder.** The request's `Authorization` must be
   `Bearer <placeholder>` of one of the token's `gcp` credentials, even when
   one credential matches; that one is the only candidate, chosen before the
   credential group (C331). Anything else gets `401` in Google's error shape
   and no credential. *(Planned change: §11 lifts C331's single-candidate
   narrowing and C414's `409 name_taken` for `gcp` so one machine token may
   hold several Google roots under shared placeholder names and route by
   project.)*
2. **Refuse before the gate:** a query that carries `access_token`, `key`,
   `oauth_token` or `upload_id` on any path but the Storage resumable upload
   path (below); `alt=proto`; a query `url.ParseQuery` refuses, such as one
   with `;`; a system parameter starting with `$` other than `$alt`, which
   GAPIC REST clients send and the gate reads as `alt`; `alt` and `$alt`
   together, or either twice (C338). Google reads `$ct`, `$key` and the
   other `$` forms as their plain names
   ([system parameters](https://docs.cloud.google.com/apis/docs/system-parameters)).
   Also refused: a request `content-encoding`; a gRPC or
   protobuf request (`content-type` `application/grpc*` or
   `application/x-protobuf`); a customer-supplied encryption key header
   (`x-goog-encryption-*`, `x-goog-copy-source-encryption-*`), a secret.
   Every other `x-goog-` header outside the declared headers is dropped, as
   any header outside the forwarded set is: google-genai sends
   `x-goog-api-client` on every call.
3. **Declared headers** (C5, C333): `x-goog-user-project` (the quota
   project, a target fact the gate shows), `x-goog-request-params`,
   `x-upload-content-type`,
   `x-upload-content-length`, and `anthropic-beta`, so Claude on Vertex keeps
   its betas. Not the `x-goog-upload-*` headers of the Gemini API's file
   upload, which no host of the table takes (C338). Never `x-goog-api-client`, which
   holds the SDK and Python version (inference: constant per process, but
   it identifies nothing the gate needs), and never `x-goog-api-key`.
   Names from google-genai and google-auth (verified).
4. **Authorize, then attach** the Google access token in place of the
   placeholder.
5. **Storage resumable uploads.** The start, a `POST` to
   `/upload/storage/v1/b/{b}/o` or gcloud's `/resumable/upload/storage/v1/b/{b}/o`
   with `uploadType=resumable`, is classified as `object.write`. Google
   answers with a session URI carrying `upload_id`, which "can be used by
   anyone to upload data to the target bucket without any further
   authentication" and "expires after one week"
   ([resumable uploads](https://docs.cloud.google.com/storage/docs/resumable-uploads),
   read by the design review). A request on either path whose query
   carries `upload_id` is forwarded with no credential and no gate call,
   with its `content-range` (C330): a pass route of the proxy's table,
   `proxy/internal/passroute` (C340). The approval covers the start's
   metadata, not the bytes. `scro setup gcloud` sets gcloud's
   `storage/upload_chunk_size` to `32Mi`, under the proxy's 64 MiB body
   limit.
6. **Mint guard.** On `iam.googleapis.com` the proxy process buffers each
   answer up to 8 MiB and withholds one that carries a JSON key
   `privateKeyData`, `clientSecret`, `securityToken`, `signedJwt` or
   `signedBlob`. On
   `storage.googleapis.com`, it does the same for
   `/storage/v1/projects/*/hmacKeys` answers carrying `secret`, and on Vertex
   for `:generateFetchAccessToken` and `:generateAccessToken` answers
   carrying `accessToken`.
   `proxy/internal/gcp` `mintGuarded` lists the markers. It matches the
   decoded path, as the gate reads it, so `%68macKeys` is guarded too
   (C338). A backstop behind the locked actions of §4.
7. **Refusal body.** Every `gcp` refusal, the proxy's and the gate's, is
   Google's error shape, `application/json`:
   `{"error": {"code": 403, "message": "scro: …", "status": "PERMISSION_DENIED", "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "SCRO_APPROVAL_PENDING", "domain": "scro.dev", "metadata": {"approval": "apr_…"}}]}}`.
   `reason` is `SCRO_DENIED`, `SCRO_APPROVAL_PENDING` or `SCRO_LOCKED`. The
   proxy checks each gate deny against this template, as P§ summary item 5
   does for AWS. google-genai and google-auth do not retry a 403 (inference:
   their retry lists name 408, 429 and 5xx).

**Seam change:** none beyond the gate id, its declared headers and its
deny template. `signing` stays `null` for `gcp`; the gate classifies by host
and path.

## 4. The gate

Built in `gate/packages/core/src/gcp/` and `gate/apps/web/src/server/gcp/`
(C329, C334, C337).

### 4.1 Model data

`gate/packages/core/scripts/generate-gcp-models.ts` reads the vendored,
trimmed discovery documents in `gate/packages/core/vendor/gcp/` and writes
`models.gen.ts`: per method its `id`, `httpMethod`, `flatPath` (`path` for
Storage, which has none), its path parameters, and its request and response
schemas' members the decisions test reads. The pins are the documents'
revisions: aiplatform `v1` and `v1beta1` 20261124, speech `v2` 20261217, storage 20261114, iam
20261125, cloudresourcemanager `v1` and `v3` 20261115. Regenerating from the
vendored copies is byte-identical. A weekly refresh job like `aws-models.md`
is not built.

### 4.2 Classifier

1. Host to API; any regional or multi-region Vertex AI or Speech-to-Text host
   must name the location the path names. The path's version prefix picks one
   document.
2. Match `flatPath` with the `:verb` split off first, `{x}` as `[^/:]+`,
   and a literal segment beating a variable; the only overlap left is
   Resource Manager v3 `tagKeys.get` and `tagValues.get` against their
   `getNamespaced`, where the literal wins. Verbs on the version segment
   (`v1:evaluateInstances`) and the media paths match too. The query is
   read as Go's `url.ParseQuery` reads it; `$alt` reads as `alt`, and any
   other `$` name, `alt` twice, a `;` or a bad escape is `Unclassified`
   (C338). No match, or a
   `%2F` outside a Storage object name (`{object}`, `{sourceObject}`,
   `{destinationObject}`), is `Unclassified` (C336).
3. Classify by method id, never by HTTP method: a verb rule on the id's
   last segment gives `read` or `write.other`, and the rows of
   `method-actions.ts` `methodRows` override it. Every vendored method is
   decided, and `decisions.test.ts` fails on one that is not.
4. Read path parameters as targets: project, location, bucket, object,
   service account, model, endpoint.
5. Walk JSON bodies at any depth, member names folded as Google reads a
   proto field name, `service_account` as `serviceAccount`; one object
   holding both forms is a duplicate key (C339). On Vertex AI and
   Speech-to-Text, any string that folds to `gs://` is an `object.read` beside
   the method's action, or an `object.write` for an output member (marking
   `gcsOutputConfig` URIs as `resourceSet: true`). A body cut at the seam's 64
   KiB asks, with the finding "body not read past 64 KiB" (as A§3, C56, C69),
   adding unknown `object.read` on Vertex AI and Speech `:recognize` (plus
   unknown `object.write` on Speech `:batchRecognize`).
6. Beside rules: `iam.act_as` beside every write whose body names a
   `serviceAccount`; `bucket.policy_write` beside any Storage write that
   sets an ACL query parameter or body member, with a finding for a public
   member; `bucket.export_write` beside a bucket write that sets `logging`;
   `vertex.data_read` beside `generateContent`, `streamGenerateContent`,
   `askContexts`, `asyncRetrieveContexts`, `cachedContents` create and
   patch, and `agents` create and patch for each RAG corpus or Vertex AI Search data store or engine
   `tools[].retrieval` names, and one with no resource for a retrieval
   member it does not know; and beside `retrieveContexts` and
   `augmentPrompt` for each corpus of `vertexRagStore` (C339).
7. Multipart uploads: the boundary comes from exactly one `Content-Type`;
   the metadata part is one `application/json` part, followed by one data
   part and the close delimiter. Any other multipart body is not read, so
   its object is unknown and the call asks with no grant (C339).

### 4.3 Action table

Rule scope is project, location and resource name pattern; a Storage
bucket carries no project, since the gate looks nothing up. Most actions
keep exact-only grants, and nothing that names a set of objects or an
unread target gets one. `vertex.invoke` offers composable multi-axis
widths (`exact`, `exactAnyOp` at `480m/50,000`; `exactAnyLocation` and
`anyModel` at `240m/10,000`; `anyModelAnyLocation` at `60m/2,000`) with
`project` always pinned, endpoint-only calls keeping only `exact` and
`exactAnyOp`, and honest `(model × location)` Stop asking drafts (no
`"whole project"` or `"whole account"` mislabels, with `"any model"` allow rules
requiring a model target so they never match custom endpoints). Caps marked 60m/20 allow a grant of 60
minutes or 20 uses.

| Action | Default | Methods |
|---|---|---|
| `read` | allow, 60m/20 | the verb rule's reads (`get`, `list`, `getIamPolicy`, `testIamPermissions`, `search`, …), Storage `objects.get` without `alt=media` |
| `vertex.invoke` | allow, 480m/50,000 | 86 methods: `generateContent`, `streamGenerateContent`, `countTokens`, `computeTokens`, `embedContent`, the predict family with `rawPredict` and `streamRawPredict`, `explain`, `predictLongRunning`, `chat.completions`, `openapi.*` |
| `vertex.data_read` | ask, 60m/20 | 33 methods that read what a Vertex store holds: `retrieveContexts`, `asyncRetrieveContexts`, `askContexts`, `augmentPrompt`; memories `retrieve`, `retrieveProfiles`; example store `searchExamples`, `fetchExamples`; feature view `fetchFeatureValues`, `streamingFetchFeatureValues`, `searchNearestEntities`; featurestore `readFeatureValues`, `streamingReadFeatureValues`; index endpoint `findNeighbors`, `readIndexDatapoints`; and beside rule 6 (including `agents` create and patch) |
| `vertex.cache_write` | ask, 60m/20 | `cachedContents` create, patch, delete |
| `vertex.job_create` | ask, loophole warning | job creates, `schedules.create`, `evaluateDataset`, `rebaseTunedModel` |
| `vertex.spend_commit` | ask | `deployModel`, `mutateDeployedModel`, `deployIndex`, resource pools, persistent resources, Model Garden deploy, notebook runtime assign and start |
| `vertex.token_mint` | **locked** | `generateFetchAccessToken`, notebook runtime and execution job `generateAccessToken` |
| `speech.recognize` | allow, 480m/50,000 | Speech-to-Text v2 `recognizers.recognize` and `recognizers.batchRecognize`; `gs://` inputs add `object.read` and `gcsOutputConfig` outputs add `object.write` |
| `speech.write` | ask | Speech-to-Text v2 `config.update` and `recognizers`, `customClasses` and `phraseSets` create, patch, delete and undelete |
| `resource.policy_write` | ask | every Vertex `setIamPolicy` |
| `object.read` | ask, 60m/20 | `alt=media` and `/download/`, copy, rewrite and compose sources, Vertex downloads, `gs://` inputs |
| `object.write` | ask, 60m/20, loophole warning (an upload session's URI uploads without the proxy for a week) | insert, patch, update, restore, copy, rewrite, compose, move, `bulkRestore`; `gs://` outputs |
| `object.delete` | ask | delete, a move's source, `folders.deleteRecursive` |
| `bucket.write` | ask | bucket insert, patch, update, delete, lock, relocate |
| `bucket.policy_write` | ask | `setIamPolicy` on buckets, managed folders and objects, ACL writes, and beside rule 6 |
| `bucket.export_write` | ask | `notifications.insert`, and beside rule 6 |
| `storage.hmac_key_write` | **locked** | HMAC key create, and update unless it only sets `INACTIVE` |
| `iam.credential_write` | **locked** | service account keys create, upload, enable; `signJwt`, `signBlob`; OAuth client credentials create and patch; SCIM tokens create |
| `iam.credential_read` | ask | OAuth client credentials get and list, which return the client secret |
| `iam.credential_remove` | ask | key delete and disable |
| `iam.policy_grant` | **locked** | `setIamPolicy` on projects, folders, organizations, tags (v1 and v3), service accounts and identity pools; custom role patch and undelete |
| `iam.role_create`, `iam.role_delete` | ask | custom role create, delete |
| `iam.principal_write` | ask, loophole warning on enable and undelete, which revive existing keys | service account writes |
| `iam.act_as` | ask | beside rule 6 |
| `iam.federation_write` | **locked** | 34 methods: workload and workforce pool and provider writes, attestation rules, namespaces, managed identities, OAuth clients, SCIM tenants |
| `iam.federation_remove` | ask | their deletes |
| `project.write` | ask | project, folder, tag and lien writes |
| `project.org_policy_write` | deny, loophole warning | `setOrgPolicy`, `clearOrgPolicy`: can lift key-creation or domain-sharing constraints |
| `project.delete` | deny, loophole warning | project and folder delete |
| `write.other` | ask | every other write, by the verb rule: 1244 methods, among them Vertex `responses` and reasoning engine `query` |
| *(not in the table)* | **deny** | any host, version or path the documents do not name |

`decisions.test.ts` also fails on a `setIamPolicy` outside a policy row and
on any method whose response holds `privateKeyData`, `secret`,
`clientSecret`, `securityToken`, `accessToken` or `signedJwt` outside a
locked row, but for the reviewed exceptions in `upkeep.ts`
`reviewedMarkers` and `reviewedMarkerMethods`.

### 4.4 Asks, retries and the presenter

- `holdMillis` is 90 000, as GitHub's (C334). After the hold the ask
  answers §3's 403 with `SCRO_APPROVAL_PENDING` and the approval, and a
  message naming `scro wait`. The flow's 409, 429 and 5xx answer 403, so no
  client retries into a second approval.
- The retry fingerprint is A§7's.
- The intent signs top-level body member names, never their values:
  Vertex bodies can carry tool tokens. The presenter points into it, as
  A§4; the vault page needs no new code (C15).
- The policy page has a Google Cloud tab and `GcpPolicyPanel`.

## 5. Preset, vault page and CLI

### 5.1 The preset `gcp`

| Member | Value |
|---|---|
| `Name`, `Gate` | `gcp`, `gcp` |
| hosts | the table of §1, `{l}-aiplatform` and `{l}-speech` per location the person picks, `oauth2.googleapis.com` |
| allow | `* /**` on the API hosts; `POST /token` on `oauth2.googleapis.com` |
| inject | `google_oauth` on every host, `oauth2.googleapis.com` included, since every allow host needs one injection; the proxy process answers that host itself |
| `Env`, `Placeholder` | `CLOUDSDK_AUTH_ACCESS_TOKEN`, `GOOGLE_OAUTH_ACCESS_TOKEN`; the default `scro`, so a credential's is `scro-gcp-…` (C107) |
| `Setup` | `export CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE="$SSL_CERT_FILE"` |

`google_oauth` is a new value of `scheme` with no `name`, so the record
MAC's canonical form and its vectors stay (as P§6 for `sigv4`). A
credential on a table host carries the gate `gcp` (C4).

### 5.2 The vault page

The credential form takes the JSON file (pasted or chosen), shows its
`type` and its client email or client id, and refuses any other `type`
next to the field before a tap. Locations are a multi-select checked
against `{l}`; the global host is always on.

### 5.3 The CLI

- `scro add-key gcp FILE --for AGENT [--location L]…` checks the file by
  `ParseRoot`'s rules, seals it as it is (`-` reads stdin), and sends the
  locations in the offer's `regions` and the root's kind and client id or
  email as `google_root`, which the vault page shows, since it cannot open
  the seal. `credential.add` stores the key only when it parses as that same
  root (C335).
- `scro import` support for gcloud files is deferred. The person stores
  the root from their own computer with `scro add-key gcp`, and
  `scro doctor` on the machine names any real Google token left there.
- `scro setup gcloud [--project P]` writes the placeholder ADC file and the
  token file from this machine's `GOOGLE_OAUTH_ACCESS_TOKEN`, and sets the
  gcloud properties `auth/access_token_file`, `core/custom_ca_certs_file`,
  `storage/upload_chunk_size` (`32Mi`), `storage/resumable_threshold`
  (`0`, so every upload is resumable: gcloud's simple upload sends a
  multipart body with LF line ends that the gate does not read, C339) and,
  when given, `core/project` in
  the active configuration: `CLOUDSDK_ACTIVE_CONFIG_NAME`, else the
  `active_config` file, else `default`, which it writes so gcloud's first
  run does not rebuild it (C335). It refuses a real ADC file.
- `scro doctor` reports a real Google token: an ADC file or
  `GOOGLE_APPLICATION_CREDENTIALS` file whose secret members are not a scro
  placeholder, gcloud's login store when it holds an account, and the
  variables `GOOGLE_OAUTH_ACCESS_TOKEN` and `CLOUDSDK_AUTH_ACCESS_TOKEN`
  when not a placeholder; the existing `AIza` prefix check covers API keys.
  It reads gcloud's SQLite login store from the file itself, with no SQLite
  library (`gate/apps/cli/src/sqlite-rows.ts`).
- The agent skill gains "Work on Google Cloud": the error reasons of §3.7,
  and `scro wait` then retry for `SCRO_APPROVAL_PENDING`.

## 6. End to end

- A fake Google in `gate/e2e` serves the token endpoint (only to prove the
  proxy never forwards), Vertex `generateContent`, `streamGenerateContent`
  with `alt=sse`, `countTokens`, publisher `rawPredict`, Storage objects
  with a resumable upload, IAM `serviceAccounts.keys.create`, and
  Resource Manager `setIamPolicy`.
- The joint run drives the real gcloud (`gcloud storage cp`,
  `gcloud projects get-iam-policy`) and google-genai with the placeholder
  ADC file through the proxy and gate test builds. Done when every call
  gets its row's decision and no root or access token appears on the agent
  side, its files or its output.
- `seam-e2e.yml` gains the paths of the new code and one step; its runtime
  goes in the report.

## 7. Telemetry

- `credentials_by_gate` gains the key `gcp`. `credentials_by_preset` takes
  `gcp` from the preset list without a change.
- No counter for the root's kind. The kind lives only inside the sealed
  secret, and the record has no member for it; adding one changes the
  record MAC. Revisit when reauthentication failures (§2.1) show up.

## 8. Decisions and glossary

Decisions to log when the first step lands, numbered at the final rebase:

- **C327** Google access tokens stay in the proxy process: the machine
  holds only the placeholder, and the proxy answers the token endpoint
  itself. Supersedes `proxy/PRODUCT.md`'s accepted access-token leak for
  `gcloud`, as the AWS signer did for STS (the product owner's decision,
  2026-11-28).
- **C328** The vault takes both Google root kinds, `authorized_user` and
  `service_account`; no `external_account` or impersonation (product
  owner, 2026-11-28).
- **C329** The first Google Cloud PR carries the gate `gcp` for Vertex AI,
  Cloud Storage, IAM and Resource Manager, not a gateless preset (product
  owner, 2026-11-28; a Vertex call reads `gs://` URIs, as C76 found for
  Bedrock).

Glossary terms: **Google root**, **Google access token**, **token endpoint
answer**, **Google host table**, **placeholder ADC file**; `google_oauth`
joins "wire form" and "injection"; "preset" and "host template" name `gcp`.

## 9. Build plan

Each step lands on the branch with its folder's check green.

1. **Proxy custody:** the root checks, the exchange for both kinds, the
   token cache and its drop at lock, the token endpoint answer, choice by
   placeholder, the scrub. Done when unit tests cover both grants against a
   local fake token endpoint, a planted `token_uri`, a lock mid-refresh,
   and a request with a non-placeholder bearer.
2. **Proxy table and refusals:** the Google host table, §3's refusals,
   declared headers, the resumable upload pass, the mint guard, the deny
   template, the preset. Done when each refusal has a test and the preset's
   setup lines match `setup_lines.json`.
3. **Gate models and classifier:** the generator, `models.gen.ts`, the path
   matcher, the body walk. Done when every vendored method classifies to a
   row, `decisions.test.ts` passes, and the hostile path cases (double
   slashes, encoded `/` in a segment, a `:verb` on the wrong method) are
   `Unclassified`.
4. **Gate module:** the action table, defaults and locks, the presenter,
   the ask refusal, the policy panel. Done when the authorize tests cover
   each row's default and each lock.
5. **CLI:** `add-key gcp`, the `gcloud` import source, `setup gcloud`,
   `doctor`, the skill section. Done when the CLI tests cover each.
6. **e2e:** §6. Done when the joint run passes in CI.
7. **Dogfood:** record pydantic-ai's Vertex cassettes through scro with a
   real root, from a pydantic-ai worktree. Done when the cassettes hold only
   the placeholder.

## 10. Open and unverified

- Whether gcloud trusts the proxy CA through `core/custom_ca_certs_file`
  alone, or also needs `REQUESTS_CA_BUNDLE` (step 6 checks).
- Whether Vertex reads a `gs://` URI with the caller's credentials or its
  service agent's (inference: the service agent). Either way the gate asks.
- Storage resumable upload session URIs without a bearer token (§3 item 5):
  from Google's upload doc, unread this session.
- Workspace reauthentication on `authorized_user` refresh tokens (§2.1).

## 11. Multiple credentials under one placeholder name (planned)

Today `presets.GatePicks` excludes `gcp` (C331, C414), so adding a second
Google Cloud credential to a machine token under the default placeholder
names (`CLOUDSDK_AUTH_ACCESS_TOKEN`, `GOOGLE_OAUTH_ACCESS_TOKEN`) fails with
`409 name_taken`. This section designs lifting that limit so one token can hold
several Google roots under shared placeholder names — for example, separate
service accounts or logins for different GCP projects — using the single
placeholder ADC file and access token file that `scro setup gcloud` writes,
while keeping C331's real-token rejection and disjoint-`--env` selection.
Cloudflare's companion design and the shared choice summary live in
`docs/design/cloudflare.md` §16.

### 11.1 Proxy path, `oauth2.googleapis.com/token`, and `GatePicks`

1. **`GatePicks` (`proxy/internal/presets/setuplines.go`):** return `true` when
   both credentials carry `gate: "gcp"`. `NameHolder` (`setuplines.go`) and
   `checkNamesOnce` (`proxy/internal/admin/mutate.go`) then allow several `gcp`
   credentials on one machine token to share `CLOUDSDK_AUTH_ACCESS_TOKEN`
   and `GOOGLE_OAUTH_ACCESS_TOKEN`. `SetupLines` (`setuplines.go`) and
   `setupLinesFor` (`proxy/internal/admin/assets/dotenv.js`) emit the first
   credential's placeholder for the shared names, and `scro setup gcloud` needs
   no change: it still writes one placeholder ADC file and one
   `access_token_file`.
2. **Google's token endpoint (`POST https://oauth2.googleapis.com/token`,
   `serveGoogleToken`):** **no change needed.** `serveGoogleToken` already uses
   `pickGoogleAll`, validates the `refresh_token` against any of the token's
   `gcp` placeholders, and returns `TokenAnswer(placeholder)` locally without
   calling Google or the gate (C327). Because the real OAuth/JWT exchange
   happens later in `serveCredentialed` after `gate.Authorize` returns the
   chosen `credential_id`, the token endpoint needs no project at all.
3. **Google host table hosts (`proxy/internal/proxy/terminated.go`):** keep
   C331's anti-real-token guard — any request with an `Authorization` header
   must still carry `Bearer <placeholder>` matching one of the token's `gcp`
   credentials, else `401` in Google's error shape (a real Google token on disk
   is still refused). Today `byGoogleBearer(hits, header)` checks only `hits`
   (credentials whose allow rules match the request's host), which would reject
   calls to a second credential's regional Vertex AI host
   (`{l}-aiplatform.googleapis.com`) when `SetupLines` emitted the first
   credential's placeholder. The bearer check must therefore validate against
   the token's `gcp` credentials (or shared-env peers on the token), while
   restricting offered candidates to `hits`. Once that check passes:
   - If the carried placeholder belongs to a `gcp` credential `c` whose
     placeholder names are disjoint from every other matching `gcp` credential
     on the token (and `c` is in `hits`) → narrow to `[c]` (explicit `--env`
     selection).
   - Otherwise (shared placeholder names, including the default ADC and gcloud
     placeholders), when all `hits` belong to one credential group (`oneGroup`,
     `"gcp"`) → offer all `hits` to the `gcp` gate so it chooses by project.

### 11.2 Learning each credential's projects

Unlike Cloudflare, the `gcp` gate currently performs no read-through fetches
(§4), and a Google principal's JSON root does not enumerate every project it
can reach:

- A `service_account` JSON always contains `project_id` (its owning project),
  though IAM bindings may grant it roles on additional projects.
- An `authorized_user` ADC JSON carries only an optional `quota_project_id`,
  and a user login often has IAM visibility across many projects that an agent
  should not route to by accident.
- Projects may appear in requests as either a **project id** (`my-app-prod`) or
  a **project number** (`123456789012`).

**Where the mapping lives (shared Choice 1 in `docs/design/cloudflare.md` §16.2):**

- **Option 1A — Signed `credentials` map in `GcpPolicy`, pre-suggested from
  root metadata (recommended):** add
  `credentials?: Array<{ credential: CredentialId, projects: Array<ProjectId>, buckets?: Array<Glob> }>`
  and optional `readCredential?: CredentialId` to `GcpPolicy`. When the person
  adds a Google root (`scro key add gcp FILE` or the vault page form), the
  existing non-secret `google_root` metadata also reads `project_id` or
  `quota_project_id` if present (never secret fields) so the vault page and
  post-store link to the Google Cloud policy page pre-suggest that project; the
  person confirms or adds any other project ids/numbers (and optional bucket
  patterns) and signs the policy. No new `gcp` read-through fetch or
  `store.Credential` record MAC change is required.
- **Option 1B — Signed scope field on `store.Credential`:** the vault page
  prefills editable project chips from `project_id` / `quota_project_id` on the
  store screen and seals them under `credential.put` / `credential.add` in one
  passkey tap. Same trade-offs as `docs/design/cloudflare.md` §16.2 Option 1B.

### 11.3 Request project extraction, unrouted requests, and overlaps

1. **Path and query projects (already extracted by `classifyGcpCall`):**
   - `projects/{p}` in the path on Vertex AI, IAM, and Resource Manager
     (`pathTargets`, where `projects/-` is marked `unknown: ["project"]`), and
     `projectId` in `storage()` on Storage HMAC keys and
     `storage.projects.serviceAccount.get` (`action.targets.project`).
   - `?project=P` in the query on `storage.buckets.insert` and
     `storage.buckets.list` (`action.targets.project`).
2. **Cloud Storage bucket and object routes (`/storage/v1/b/{bucket}/o/…`,
   `/storage/v1/b/{bucket}`):** these paths carry no project, only the globally
   unique `{bucket}` name, and the gate looks nothing up on Google (§4.3).
   **Choice 5 — Routing Storage routes that carry no path project:**
   - **Option 5A — Use optional `buckets` mapping, else `x-goog-user-project`
     / `?userProject=` (recommended):** if the bucket matches a credential's
     mapped `buckets`, pick that credential; else if the request carries the
     declared `x-goog-user-project` header (set by `gcloud` / ADC
     `quota_project_id`) or `?userProject=` query parameter, route by that
     project against `credentials[].projects`. The agent already controls path
     `projects/{p}` on Vertex/IAM, routing picks only among credentials this
     token may already use, and policy evaluation / passkey approvals still
     apply unchanged. If neither matches, fall through to the unrouted-request
     rule below.
   - **Option 5B — Ignore `x-goog-user-project` / `?userProject=` for routing:**
     require explicit `buckets` entries in the map or a distinct `--env`
     placeholder for Storage calls on multi-credential tokens. Avoids routing a
     Storage call by an agent-set billing header, at the cost of requiring
     per-bucket mapping for `gcloud storage cp` / `google-cloud-storage`.
3. **Unrouted requests** (`cloudresourcemanager` `projects.list` /
   `projects.search`, `folders/*`, `organizations/*`, `iam.roles.list`,
   `projects/-/…`, and Storage calls with no bucket/project signal):
   - **Single-candidate fallback:** `candidates.length === 1` and the
     credential is not mapped to another project → allow as today.
   - **Unrouted writes:** always refused (`403`) when `candidates.length > 1`.
   - **Unrouted reads (shared Choice 3 in `docs/design/cloudflare.md` §16.4):**
     optional `readCredential` in `GcpPolicy`, absent by default (3A,
     recommended) vs always refuse unrouted reads with no `readCredential`
     (3B). Refusal tells the agent to target a project (or set
     `x-goog-user-project` / `gcloud --billing-project` under 5A), use a
     dedicated `--env` placeholder, or ask the person to configure a
     `readCredential`.
4. **Multi-project requests** (for example, a Vertex AI call in `proj-a` whose
   body reads a RAG corpus in `proj-b`): allowed when every named project maps
   to the same single offered candidate; refused (`403`) when they map to
   different candidates.
5. **Overlapping credentials (shared Choice 4 in `docs/design/cloudflare.md`
   §16.4):** allow two credentials to map to the same project in policy so
   different machine tokens can hold different service accounts on one
   project, and fail closed (`403`) at authorize time when ≥2 offered
   candidates on one token match the target, naming both ids and pointing to
   `scro key names` / `--env` (4A, recommended) vs strict 1-to-1 project
   uniqueness in policy (4B).

## Payload visibility (`GcpPolicy` and Vertex AI inference)

`GcpPolicy` accepts optional person-only `payloadVisibility` (`"summary" | "redacted" | "full"`), excluded from `GcpPolicyEdit` and preserved verbatim by `applyGcpEdits`. `gatherGcpIntent` takes the in-force `GcpPolicy` explicitly from every caller, and `gcpPolicyDiff` treats reduced visibility (`full → summary → redacted`) as loosening. The Google Cloud policy editor exposes the `Summary | Redacted | Full` segmented control and marks **`Redacted`** as the default when absent.

When absent, GCP defaults to `"redacted"` (`defaultGcpPayloadVisibility`). For covered Vertex AI inference methods (`generateContent`, `streamGenerateContent`, `rawPredict`, `streamRawPredict`, `countTokens` under `publishers.models` or `endpoints`, matched strictly by `isLlmVertexMethod`), `"redacted"` mode is count-only for agent-supplied strings: it emits allowlisted numeric/boolean `llm:params` (including Vertex-scoped `candidateCount`/`candidate_count`, not added to AWS Bedrock's allowlist), allowlisted role flow and char/`functionCall`/`functionResponse` counts in `llm:turns` (mapping Gemini `"model"` to `"assistant"` and `"function"` to `"tool"`; unknown roles render as `"role"`), allowlisted media-class attachment counts/bytes (no raw MIME strings or `fileUri`), and tool count (no tool or function names), plus gate-computed high-risk tool findings (`code_execution`, `computer_use`, `remote MCP server (mcp_servers)`) above the fold and `request:policy-redacted` (`Withheld by policy (redacted)`). Once a person explicitly signs `"summary"` or `"full"`, approvals show tool names, `llm:latest-user` before `llm:system`, omitted-turn position caveats in `request:policy-redacted`, truncated fields in `request:truncated`, and credential-scrubbed paths in `request:unshown` (truncation and non-JSON bodies fail closed to `request:unshown: the body`). Uncovered Vertex AI methods and non-inference GCP methods (`storage.*`, `iam.*`, `cloudresourcemanager.*`, `vertex.job_create`) keep the existing `gcp:body-members` path unchanged. `retrieval` tools stay `vertex.data_read` classification only without duplicating a high-risk finding.

### 11.4 Vault page and CLI copy

Matches `docs/design/cloudflare.md` §16.5 for `gcp`:

- **Warning banner** (generalizing `updateSecondGithubWarning` to check
  placeholder-name overlap across the store screen, credential form, and token
  credential picker when adding/ticking a second Google Cloud credential
  sharing placeholder names on a machine token that already holds one):
  "`<agents>` already has a Google Cloud credential. With more than one under
  the same placeholder name, requests route by project mapped in the Google
  Cloud policy. To rotate a key instead, use Edit secret under its pencil in
  Credentials."
- **Post-store step (Option 1A):** on `#key-done` / stored result, show a link
  to the Google Cloud policy page to map its project(s), displaying any
  non-secret `project_id` / `quota_project_id` read from the JSON file. Under
  Option 1B, prefill editable project chips directly on the store screen before
  the single tap.
