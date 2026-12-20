# Cloudflare gate design review, 2026-11-28

Reviewed at `origin/main` `d3f39e3`:

- the design, `docs/design/cloudflare.md` §5 to §15, cited as CF§;
- against the Google Cloud design on `gcloud` (`0969291`), `docs/design/google-cloud.md`, cited as G§, with its decisions C313 to C321 there; `gate/docs/design/aws-gate.md`, cited as A§; `proxy/docs/design/aws-proxy.md`; `gate/AGENTS.md` "Locking an action" and "Security invariants";
- the code it depends on: `gate/packages/core/src/gate-module.ts` (`gcloud`), `proxy/docs/seam.md`, `proxy/docs/ARCHITECTURE.md`, `proxy/internal/proxy/inject.go` (`Inject`, `forwarded`, `extraHeaders`), `proxy/internal/proxy/terminated.go` (`match`), `proxy/internal/allowlist/allowlist.go` (`pathSegments`, `decodeSegment`), `proxy/internal/presets/services.go` (`Cloudflare`), `gate/packages/core/src/github/actions.ts`; C4, C5, C34, C40, C99, C105 and proxy D16, D23, D117, D129.

"Verified" means one of these, done this session:

- read in Cloudflare's OpenAPI, `cloudflare/api-schemas` `openapi.json` at `904c5434`, with `python3 -I` scripts that resolve every `$ref`, `allOf`, `anyOf` and `oneOf`. Each claim names the path or `operationId`;
- read in `cloudflare/workers-sdk` at [`12e6b5a3`](https://github.com/cloudflare/workers-sdk/tree/12e6b5a3015b4dfe4d525ed64fa85eb70fcf9d46), `cloudflare/cf` at [`90aaf73a`](https://github.com/cloudflare/cf/tree/90aaf73ac72f5c57d4c544afb451e5b25e06be76) and `cloudflare/cloudflared` at [`ead8b814`](https://github.com/cloudflare/cloudflared/tree/ead8b814f22d9014581c8de40be8b175426d5e86), through `gh api`;
- read in this repo at the commits above;
- read on developers.cloudflare.com, three pages, linked where used.

"Inference" marks the rest. No request reached Cloudflare. The scripts are not committed; each finding names the operation, path or file that rechecks it.

**Top findings.**

- `read`, which allows, answers credentials the secret sweep cannot see: Images signing keys, WARP override codes, deploy hook secrets, third-party stream keys, Logpush destinations (§1).
- Mints the action table never places fall to `write.other`, which an agent proposal can make `allow`; one of them, the zone-level Access service token, passes the gateless preset today (§2).
- The gate declares no request headers, so the proxy drops `cf-r2-jurisdiction` and sends an EU bucket's call to the default bucket of the same name (§3).
- The proxy refuses every `%2F` on `api.cloudflare.com`, Workers AI and R2 send raw slashes the one-segment templates miss, and the gate's percent-decoding is unspecified, which lets a narrow `deny` lose to a wide default (§4).
- No parser spec: a truncated body on an `allow` row, a second `metadata` part past 64 KiB, `force=true` on deletes, the bulk zone settings `PATCH` and a DNS rename by id are all undecided (§5).
- The floor and the locked rows cannot agree as §8.7 states: reads and removals become locks, billing has no locked row, and the `GET /memberships` lock breaks Wrangler's account lookup (§8).
- A Worker deploy passes only when approved inside the 50 s hold, since every rerun's body differs; one `wrangler deploy` asks several times; D1 export polling, KV bulk and `dev --remote` cannot finish (§9).
- `wrangler deploy` publishes routes and custom domains through routes the OpenAPI lacks, so a deploy with routes half-lands (§10).

## 1. `read` answers credentials the sweep cannot see

CF§8.4 makes every `GET` no row names `read`, `allow`. CF§8.5's sweep finds secret answers by member name. Several `GET`s answer a credential under a name the sweep does not list, or as a bare string.

- **Verified:** `GET /accounts/{account_id}/images/v1/keys` (`cloudflare-images-keys-list-signing-keys`) answers `result.keys[].value`, "Key value.": the key that signs URLs for private images.
- **Verified:** `GET /accounts/{account_id}/devices/{device_id}/override_codes` and `GET /accounts/{account_id}/devices/registrations/{registration_id}/override_codes` answer `result.disable_for_time.{1,3,6,12,24}`, each an "Override code that is valid for 1 hour" and so on. An agent on a machine enrolled in the person's Zero Trust could switch its own WARP filtering off with one (inference: the agent machine is enrolled).
- **Verified:** `GET /accounts/{account_id}/builds/workers/{script_name}/deploy_hooks` (`listDeployHooks`) and its `{deploy_hook_uuid}` get answer `deploy_hook_uuid`. `triggerDeployHook` says "the deploy_hook_uuid acts as a secret token". CF§8.4 locks `build.hook_mint` because "a hook URL deploys without the proxy", yet reading an existing hook is `read`.
- **Verified:** `GET /accounts/{account_id}/stream/live_inputs/{live_input_identifier}/outputs` answers `streamKey`, "used to authenticate against an output's target": a third party's stream key. Five RealtimeKit livestream reads answer `stream_key`, e.g. `get-v2-livestream-session-livestream-id`. CF§8.4's `secret.read` names Stream live inputs, which the sweep finds by `passphrase`, not their outputs.
- **Verified:** the six Logpush job reads (`get-zones-zone_id-logpush-jobs`, the `job_id`, dataset and account variants) answer `destination_conf`, and their only `x-api-token-group` is `Logs Write`: Cloudflare itself treats reading a job as a write. `GET /zones/{zone_id}/logpush/edge/jobs` answers it too. An S3-compatible destination puts `access-key-id` and `secret-access-key` in `destination_conf` ([Logpush docs](https://developers.cloudflare.com/logs/logpush/logpush-job/enable-destinations/s3-compatible-endpoints/)). **Inference:** that a read returns them unredacted; the docs' create example echoes the string.
- **Verified:** `GET /accounts/{account_id}/workers/observability/destinations` (`destination.list`) answers `configuration.headers`, with no `writeOnly` mark. **Inference:** an OTLP destination carries its API key there.
- **Verified:** four token answers are a bare string `result`, which no member name can match: `GET …/cfd_tunnel/{tunnel_id}/token`, `GET …/warp_connector/{tunnel_id}/token`, `POST …/cfd_tunnel/{tunnel_id}/management` and `POST …/mnm/vpc-flows/token`. CF§8.4 names the first two by hand. §8.7's rule for a regenerate cannot see the next one. 38 operations answer a bare-string `result`.
- **Verified:** 18 `GET`s carry only Write token groups: the Logpush reads, both tunnel tokens, `upload-token`, and `GET …/alerting/v3/destinations/pagerduty/connect/{token_id}`, which "Links PagerDuty with the account": a `GET` that writes.
- **Verified, the other direction:** 8 sweep hits are members marked `writeOnly`, which "the API never returns": the Hyperdrive config operations (`password`, `access_client_secret`) and the alerting webhook reads (`secret`: "Secrets are not returned in any API response body"). Placed in `secret.read`, `wrangler hyperdrive list` would ask for nothing.

**Fix:**

- The Images keys read, both override code reads, the deploy hook reads, the live input outputs read, the RealtimeKit livestream reads, the Logpush job reads and the observability destination reads join `secret.read`.
- The sweep also flags every 2xx `result` of type string, every `GET` whose token groups are all Write groups, and the names `value` under `keys`, `streamKey`, `stream_key`, `disable_for_time`, `deploy_hook_uuid`, `destination_conf`, `headers`, `pem`, `jwk` and `plaintext`. It skips members marked `writeOnly`.
- Each hit sits in a row or on the reviewed list with its reason, and §8.7 fails on an unreviewed one.

## 2. Mints the table never places

These operations answer, or let the agent set, a credential that works without the proxy. CF§8.4 names none of them, so each falls to `write.other`. That row is not H, so an agent proposal can make `write.other:{operationId}` `allow`.

- **Verified:** `POST /accounts/{account_id}/stream/keys` (`stream-signing-keys-create-signing-keys`) "Creates an RSA private key in PEM and JWK formats … every key can sign any video". It reaches the whole account's private videos, so `app.secret_mint`'s reasoning, one app's end users, does not fit.
- **Verified:** `PUT /accounts/{account_id}/images/v1/keys/{signing_key_name}` creates a key and answers every key's `value`.
- **Verified:** `POST /accounts/{account_id}/artifacts/namespaces/{namespace}/tokens` (`artifacts_tokens_create`) "Creates a scoped Git token for a repository" and answers it as `plaintext`. CF§8.4 locks Artifacts repo creates, forks and imports for their token, not this route.
- **Verified:** `POST /accounts/{account_id}/devices/override_codes` (`create-override-code`) answers an uninstall protection override code.
- **Verified:** `POST /accounts/{account_id}/cfd_tunnel/{tunnel_id}/management` answers a "short-lived management token … Treat the token as a secret." `POST /accounts/{account_id}/mnm/vpc-flows/token` answers an export token.
- **Verified:** `POST /accounts/{account_id}/magic/ipsec_tunnels/psk` sets the IPsec pre-shared keys: the twin of `psk_generate`, which CF§8.4 locks.
- **Verified:** `POST /accounts/{account_id}/access/gateway_ca` adds an SSH CA for Access. CF§8.4 names the short-lived certificate CAs `apps/{app_id}/ca` only. `POST /zones/{zone_id}/client_certificates` makes a client certificate under Cloudflare's CA for API Shield mTLS; `ssl.write`'s "mTLS certificates" leaves it ambiguous.
- **Verified:** `POST /zones/{zone_id}/logpush/edge/jobs`, Instant Logs, answers `wsUrl`, a WebSocket that streams the zone's live request logs. Its only token group is `Logs Read` (§7).
- **Verified:** tunnel create (`cloudflare-tunnel-create-a-cloudflare-tunnel`) answers no secret, which settles part of CF§15's third item. Its request's `tunnel_secret` "Sets the password required to run a locally-managed tunnel": with it, the agent picks the credential.
- **Verified:** `POST /zones/{zone_id}/access/service_tokens` answers `client_secret`. C99's deny rule is `/accounts/*/access/service_tokens/**` only (`presets.Cloudflare`), so **the gateless preset lets an agent mint an Access service token today**. Under CF§13 Q1's second option, a credential stored before the gate keeps only this floor. The floor also lacks OAuth clients, the WARP connector token, `psk_generate` and every route above.

**Fix:**

- A `credential.mint` row for each, or `app.secret_mint` with its reach stated. Tunnel create is `credential.mint` only when its body carries `tunnel_secret`, and `tunnel.write` otherwise.
- Add the routes a path names to the preset's deny rules now, the zone-level service tokens first.
- §8.7 checks both directions: every floor route classifies to a locked or deny row (§8), and every locked mint a path names is in the floor.
- §8.7's regenerate rule also fails on a new operation with a path segment `token`, `tokens`, `keys`, `credentials`, `psk`, `override_codes`, `ca` or `certificates`, besides the four prefixes it names.

## 3. Request headers the proxy drops

CF§8.6: "The gate declares no extra headers (C5)". With a gate, the proxy sends upstream only the forwarded set plus the gate's declared headers and drops the rest (`inject.go` `forwardedHeaders` and `extraHeaders`; `proxy/docs/ARCHITECTURE.md` step 7).

- **Verified:** `cf-r2-jurisdiction` is a header parameter of 39 operations, `r2-delete-bucket` among them. Wrangler sets it for `--jurisdiction` ([`r2/helpers/object.ts`](https://github.com/cloudflare/workers-sdk/blob/12e6b5a3015b4dfe4d525ed64fa85eb70fcf9d46/packages/wrangler/src/r2/helpers/object.ts) `getR2Object` and the others). Dropped, a call for an EU bucket reaches the default jurisdiction's bucket of the same name: the gate classifies, and the person approves, `bucket/x` while the agent meant the EU `x`. `wrangler r2 bucket delete x --jurisdiction eu` would delete the default `x` if it is empty.
- **Verified:** `CF-WORKER-BODY-PART` and `CF-WORKER-MAIN-MODULE-PART` name the code part on the three content `PUT`s; `cf-r2-storage-class` is required on one of its three operations; `tus-resumable` and `upload-length` are required on `POST /accounts/{account_id}/stream`.
- **Verified:** Wrangler sends `cf-preview-upload-config-token` on every `dev --remote` upload ([`dev/create-worker-preview.ts`](https://github.com/cloudflare/workers-sdk/blob/12e6b5a3015b4dfe4d525ed64fa85eb70fcf9d46/packages/wrangler/src/dev/create-worker-preview.ts) `createPreviewToken`). Without it the upload fails (inference).
- **Verified:** `r2-access-key-id` and `r2-secret-access-key` are required headers on `GET /accounts/{account_id}/logs/list` and `/logs/retrieve`: secrets in headers.
- Precedent: the proxy refuses rather than drops where dropping changes the effect: `x-amz-copy-source` (`seam.md` §1), method overrides (D129).

**Fix:** list the declared headers, as G§3 step 3 does:

- `cf-r2-jurisdiction`, read into the bucket target (`bucket/eu/x`), and `cf-r2-storage-class`;
- the two `cf-worker-*-part` headers, read, since they pick the code part;
- `cf-preview-upload-config-token` only if previews are kept (§9). It is a credential, so it reaches no log and no header list on the vault page;
- the proxy refuses any other `cf-*`, `tus-*` or `upload-*` header with a message instead of dropping it, and the two `r2-*` secret headers are never declared.

## 4. Path decoding

- **Verified:** the proxy refuses any `%2F` on `api.cloudflare.com` before the gate sees it. `allowlist.pathSegments` refuses it unless `EncodedSlash` is set, and `terminated.go`'s one caller of `match` sets it only for the AWS rest-json rows (C40, D16). Wrangler encodes KV keys ([`kv/helpers.ts`](https://github.com/cloudflare/workers-sdk/blob/12e6b5a3015b4dfe4d525ed64fa85eb70fcf9d46/packages/wrangler/src/kv/helpers.ts), `encodeURIComponent`), so `wrangler kv key get 'a/b' --remote` never reaches the gate. CF§8.2 step 1's `{key_name}` exception needs the proxy change C40 made for AWS and C320 makes on `gcloud` for Storage; §14 step 1 does not list it.
- **Verified:** Wrangler sends R2 object keys raw. `validateAndReturnBucketAndKey` keeps the key's `/`, and `getR2Object` puts the key in the path unencoded ([`r2/helpers/object.ts`](https://github.com/cloudflare/workers-sdk/blob/12e6b5a3015b4dfe4d525ed64fa85eb70fcf9d46/packages/wrangler/src/r2/helpers/object.ts)). `objects/dir/file.txt` has three segments; `{object_key}` takes one, so every nested key is `Unclassified`.
- **Verified:** Workers AI's documented call is `…/ai/run/@cf/meta/llama-3.1-8b-instruct`, slashes raw ([REST API](https://developers.cloudflare.com/workers-ai/get-started/rest-api/)). `{model_name}` takes one segment, so `ai.invoke`'s main route is `Unclassified`. `cf ai run` posts the model in the body to `/ai/run` ([`commands/_generated/_operations/ai/run.ts`](https://github.com/cloudflare/cf/blob/90aaf73ac72f5c57d4c544afb451e5b25e06be76/packages/cli/src/commands/_generated/_operations/ai/run.ts)), which matches.
- **Not specified:** whether the classifier decodes other `%XX`. The proxy decodes each segment once before its deny rules (`decodeSegment`). If the gate compares raw segments, `PUT …/workers/scripts/pro%64` has target `pro%64`, which a rule on `worker/prod` does not match, so a narrow `deny` or `ask` on `worker/prod` loses to a wider default. **Inference:** Cloudflare decodes `%64` to `d`.

**Fix:**

- One decoding rule, the proxy's, as A§3 has it ("the readers decode a path as the proxy's allowlist and signer read it", C40): decode each segment once; refuse an encoded `.`, `\`, `%` or control character.
- Greedy templates where the value holds `/`: `{model_name+}` on `ai/run/{model_name}` and `{object_key+}` on the R2 object routes, as A§3's `{Key+}`.
- §14 step 1 sets `EncodedSlash` on `api.cloudflare.com` with C40's edge rules, and the gate keeps a `%2F` only in `{key_name}`.

## 5. No parser spec for bodies and queries

- **Truncation.** CF§8.2 step 5 says what happens past 64 KiB for multipart only. `cache.purge` and `analytics.query` are `allow` rows that read the body; DNS writes and batches put their targets in it. Precedent: A§3 step 4 makes such a body `Unclassified`; G§4.2 step 5 asks with the finding "body not read past 64 KiB" (C56, C69).
- **Multipart.** The gate sees the first 64 KiB, so it cannot know that a body holds only one `metadata` part. Which part Cloudflare reads when a harmless `metadata` comes first and a second follows past 64 KiB is unknown (inference). **Verified:** Wrangler sets `metadata` after every `wasm_module`, `text_blob` and `data_blob` part ([`create-worker-upload-form.ts`](https://github.com/cloudflare/workers-sdk/blob/12e6b5a3015b4dfe4d525ed64fa85eb70fcf9d46/packages/deploy-helpers/src/deploy/helpers/create-worker-upload-form.ts) `createWorkerUploadForm`), so a service-worker deploy with a wasm module puts it past 64 KiB. That settles CF§15's last item for Wrangler.
- **`content-encoding`** is forwarded (`forwardedHeaders`). G§3 step 2 refuses it on Google's hosts; A§3 never gunzips, while the generic flow's `plainBody` does.
- **Query.** CF never says the classifier reads the query. **Verified:** `worker-script-delete-worker`'s `force`: "Durable Object namespaces implemented by the deleted Worker are deleted even if other Workers reference them"; `secrets-store-delete-by-id`: "Pass `force=true` to cascade-delete all secrets in the store". The Pages deployment, dispatch script and Workers v2 deletes take `force` too.
- **Zone settings.** **Verified:** `PATCH /zones/{zone_id}/settings` takes `[{id, value}]`, and `{setting_id}` on the single-setting `PATCH` has no enum. CF§8.4 moves `ssl`, `security_level`, `min_tls_version` and `always_use_https` into `security.write` (H). Unless the classifier reads the path value and each bulk item, a bulk `PATCH` with `ssl: off` is `zone.settings_write`.
- **DNS by id.** **Verified:** the `PATCH` and `PUT` by id take `name` and `type`. A rule on `record/dev.example.com` that reads only the looked-up name lets a `PATCH` move a record out of that name, or retype it past a `recordType` condition. The name's normalization (case, trailing dot, Punycode, the zone suffix) is unspecified; the API calls `name` the "Complete DNS record name, including the zone name, in Punycode".

**Fix:** a "Parser spec" section that mirrors A§3:

- strict JSON as proxy D40: no duplicate key, only the matched operation's members, the content type required;
- a truncated body on a body-reading row: `Unclassified` on an `allow` row, an ask with the finding on an `ask` row;
- multipart: exactly one `metadata` part, no `filename*` and no transfer encoding; when truncated, the bindings, `keep_bindings` and `migrations` are unknown, never "none";
- the proxy refuses `content-encoding` on `api.cloudflare.com`, as on Google's hosts;
- each query key must be a member of the matched operation, and `force=true` moves a delete to the store-destroy row (§11 b);
- `{setting_id}` and each bulk item pick the settings action;
- a DNS rule matches the name and type both before and after, normalized as Cloudflare stores them.

## 6. Data reads that `allow`

- **Verified:** GraphQL's `firewallEventsAdaptive` answers `clientIP`, `clientRequestPath`, `clientRequestQuery` and `userAgent` ([tutorial](https://developers.cloudflare.com/analytics/graphql-api/tutorials/querying-firewall-events/)). CF§8.4 puts `logs/received` in `data.read` for "visitor addresses", and GraphQL queries in `analytics.query`, `allow`.
- `analytics_engine/sql`, `POST /accounts/{account_id}/analytics/sql` and `POST /analytics/sql` read what the person's Workers wrote.
- **Verified,** `GET`s that fall to `read`: AI Gateway's logged bodies, `…/ai-gateway/gateways/{gateway_id}/logs/{id}/request` and `/response`; `…/email-security/investigate/{investigate_id}/raw`, the raw message, and `/preview`; `…/pcaps/{pcap_id}/download`; `…/images/v1/{image_id}/blob`; `…/workflows/{workflow_name}/instances/{instance_id}`; `…/storage/kv/namespaces/{namespace_id}/metadata/{key_name}`; `…/logs/retrieve`.
- **Verified,** `POST` reads that land in `write.other`, so they ask, under a name that hides what they read: Workers Logs `…/workers/observability/telemetry/query` and `live-tail`, Vectorize `query` and `get_by_ids`, AI Search `search`.

**Fix:** `analytics.query` asks by default, with a loophole warning that names visitor addresses. The `GET`s and `POST`s above join `data.read`; `live-tail` joins `worker.tail`.

## 7. `POST` reads and `GET` writes

- CF§8.4 lists `dns_records/scan/review` among `read`'s `POST` reads, and `scan/review` `POST` under `dns.record_write`. **Verified:** `dns-records-for-a-zone-apply-dns-scan-results`: "Accepted records will be permanently added to the zone, while rejected records will be permanently deleted."
- "the `POST` reads the generated table marks" has no definition. If the mark is the token group, 12 `POST`s carry only Read groups (verified), and one is Instant Logs create (§2).
- `GET …/pagerduty/connect/{token_id}` writes (§1).

**Fix:** the generator takes the `POST` reads from a reviewed list. `scan/review` `POST` is `dns.record_write`, one action per item of `accepts` and `rejects`, as for the batch.

## 8. The floor and the locked rows cannot agree

CF§8.7: "Every route of the preset's deny rules classifies to a locked row." C99's rules deny any method under `/accounts/*/members/**`, `/accounts/*/roles/**`, `/accounts/*/iam/**`, `/memberships/**`, `/user/invites/**`, `/organizations/**`, `/accounts/*/access/service_tokens/**` and the billing paths, `PATCH /user`, and `PUT` and `DELETE` on tokens (`presets.Cloudflare`).

- **Reads become locks:** `GET /memberships`, `GET /accounts/{account_id}/members`, `GET /accounts/{account_id}/roles`, `GET /accounts/{account_id}/access/service_tokens` (only create and rotate answer `client_secret`, verified in the sweep), the billing reads. A read hands out nothing; "Locking an action" does not justify a lock on it.
- **Removals become locks:** token `DELETE`, member delete, service token delete. C34, as `gate/packages/core/src/github/actions.ts` records it: removals of keys, tokens and access "hand out nothing, so `credential.remove` and `access.remove` ask".
- **No locked row fits** billing, subscriptions or `PATCH /user`, so the test cannot pass as written.
- **Verified, Wrangler breaks:** [`workers-auth/src/core/factory.ts`](https://github.com/cloudflare/workers-sdk/blob/12e6b5a3015b4dfe4d525ed64fa85eb70fcf9d46/packages/workers-auth/src/core/factory.ts) `fetchAllAccounts` calls `/accounts` and `/memberships` together and falls back to `/accounts` only on codes 9106 and 10000; any other refusal throws. `wrangler whoami` reaches it through `getAccounts` ([`user/whoami.ts`](https://github.com/cloudflare/workers-sdk/blob/12e6b5a3015b4dfe4d525ed64fa85eb70fcf9d46/packages/wrangler/src/user/whoami.ts)), and, by that file's comment, so does the account prompt every command without an account id reaches. With `GET /memberships` locked, or denied by the floor as today, those commands fail. `cf` tolerates the same refusal ([`lib/auth.ts`](https://github.com/cloudflare/cf/blob/90aaf73ac72f5c57d4c544afb451e5b25e06be76/packages/cli/src/lib/auth.ts)). This settles CF§15's fourth item.

**Fix:** narrow C99's floor to the writes, method by method, as it already is for tokens. The reads become `read`; the removals ask, in an `account.revoke` row beside `access.revoke`; billing writes join `spend.commit` (§11 f), the floor keeping them as a `deny` row. §8.7 then reads "every floor route classifies to a locked or deny row". The decision partly supersedes C99, which §12 already plans for the two moved routes.

## 9. Late approvals and asks that repeat

CF§7.5: "Otherwise the agent gets §7.4's answer, runs `scro wait`, and sends the request again." A retry joins only on an equal fingerprint (A§7). A truncated body keeps `body_sha256` (`RetryRequest`, `gate-module.ts`).

- **Verified:** the Worker upload's metadata carries `assets.jwt`, the completion token of this run's upload session (`createWorkerUploadForm`; [`deploy/helpers/assets.ts`](https://github.com/cloudflare/workers-sdk/blob/12e6b5a3015b4dfe4d525ed64fa85eb70fcf9d46/packages/deploy-helpers/src/deploy/helpers/assets.ts) returns the session's `jwt` or the last upload's). **Inference:** Cloudflare issues a new JWT each session, so a rerun's body differs.
- **Inference:** most Worker bundles pass 64 KiB, and the form boundary is random per run (undici), so `body_sha256` changes on every run. §8.6's fixed-boundary rehash cannot reach past 64 KiB.
- So a Worker deploy passes only when the person approves inside the 50 s hold. A late approval is never consumed, and each rerun asks again.
- **Verified:** one `wrangler deploy` asks several times: `assets-upload-session` (`worker.deploy`), the script `PUT`, the schedules write, `PUT /accounts/{account_id}/workflows/{workflow_name}` and `PUT /accounts/{account_id}/triggers/{script_name}`, both `write.other` ([`triggers/deploy.ts`](https://github.com/cloudflare/workers-sdk/blob/12e6b5a3015b4dfe4d525ed64fa85eb70fcf9d46/packages/deploy-helpers/src/triggers/deploy.ts)). The upload session changes nothing live.
- **Verified:** `d1-export-database`: "an in-progress export must be continually polled or will automatically cancel". Each poll is a `POST` with a new `current_bookmark`, so a new `data.read` ask, and the export cancels while it waits. `d1-import-database` runs `action` `init`, `ingest` and a poll, each a `d1.write` ask.
- **Verified:** Wrangler sends 1000 keys per KV bulk request (`BATCH_KEY_MAX = API_MAX / 10` in `kv/helpers.ts`). CF§8.2 step 6 denies over 100 items. The API takes 10,000 keys and 100 MB, so these bodies also pass 64 KiB.
- `wrangler dev --remote` uploads a preview on every save: a `worker.deploy` ask, H, each time.

**Fix:**

- §8.4 gains a grant cap column, as G§4.3 has, and the deploy approval offers a short grant on one Worker, minutes and a few uses, so the rerun and the other steps of one deploy pass.
- `assets-upload-session` rides the deploy's approval, or becomes its own `allow` action: it reveals no secret and changes nothing live.
- `retryRequest` drops `metadata.assets.jwt` when the metadata part is readable.
- The D1 polls (`current_bookmark`, `action: poll`) classify as covered by their start's approval.
- KV bulk is one action per request, with the count and a sample of keys.
- Previews get their own action, `worker.preview`, with a grant cap, or are denied with a message.

## 10. Wrangler calls the table cannot classify

- **Verified, absent from the OpenAPI,** from [`triggers/publish-routes.ts`](https://github.com/cloudflare/workers-sdk/blob/12e6b5a3015b4dfe4d525ed64fa85eb70fcf9d46/packages/deploy-helpers/src/triggers/publish-routes.ts) and `triggers/deploy.ts`: `PUT /accounts/{account_id}/workers/scripts/{script_name}/routes` ("PUT will delete previous routes on this script"), `POST …/scripts/{script_name}/domains/changeset?replace_state=true`, `PUT …/scripts/{script_name}/domains/records`, `DELETE /accounts/{account_id}/workers/domains/records/{id}`, `GET /accounts/{account_id}/workers/domains/records` and `GET /accounts/{account_id}/workers/services/{name}/environments/production/routes`. Each is `Unclassified`, after the script upload succeeded, so a deploy with `routes` or custom domains half-lands. CF§8.4's `worker.route_write` names the zone routes and `workers/domains`, which Wrangler does not write.
- **Verified:** `createPreviewSession` `GET`s `/accounts/{account_id}/workers/scripts/{name}/subdomain/edge-preview` or `/zones/{zone}/workers/edge-preview`. CF§8.2 step 3's hand rows name `POST /accounts/{account_id}/workers/subdomain/edge-preview` and `POST /zones/{zone_id}/workers/edge-preview`. The session's `token` is a credential.
- **Verified:** in single-asset mode, which the JWT's `wrangler_single_asset_uploads` claim turns on server side, `assets.ts` posts each file to `/accounts/{account_id}/workers/assets/upload/{hash}` with the JWT. That path is not a pass route, so the gate gets it, and it is `Unclassified`.
- **Verified:** the legacy environment routes `PUT /accounts/{account_id}/workers/services/{service_name}/environments/{environment_name}/content` and `PATCH …/settings`, and the Workers for Platforms dispatch script `PUT`, `content`, `secrets`, `secrets-bulk`, `settings` and `assets-upload-session` are in the OpenAPI but in no worker row, so `write.other`, not H.

**Fix:** hand rows in `worker.route_write`, H, with body readers for patterns and hostnames: a pattern such as `*example.com/*` takes the whole zone, a finding. Correct the edge-preview rows. Add `upload/{hash}` to the pass routes. Put the environment and dispatch routes in the worker rows.

## 11. Lock calibration: decisions for the maintainer

a. **Access: create locked, delete only `deny`.** A self-hosted app create puts Access in front of a hostname: it narrows. A SaaS app create answers `client_secret` (verified in the sweep): a mint. A delete opens the hostname, by CF§8.4's own words. Precedent: resource policies ask with findings in A§2 (`bucket.policy_write`, `secret.policy_write`) and G§4.3 (`bucket.policy_write`, `resource.policy_write`); principal and federation grants lock (`iam.policy_grant`, `iam.federation_write`). Proposed: a self-hosted app create asks, H; a SaaS app create is locked; app updates and app and reusable policies ask, H, with a finding for an `everyone`, email domain, IP range or `any_valid_service_token` include, or stay locked with the reason written down; identity providers, SCIM, groups, organizations, CAs and mTLS roots stay locked.

b. **Whole-store destroys left open,** which C34 locks: Artifacts repo delete ("Deletes a repository and schedules cleanup of its backing data", the analog of `repo.delete`), Vectorize index delete, AI Search instance delete ("all its indexed data permanently"), Secrets Store delete with `force=true`, a Worker delete that implements Durable Objects (with `force=true` "Durable Object namespaces implemented by the deleted Worker are deleted"; inference: a plain delete takes them when no other Worker references them) and a deploy whose `migrations` carry `deleted_classes` (inference: deletes that class's storage). Lock them, or record why not.

c. **Locks that send people around scro:**
   - container registry credentials: **verified,** Wrangler's container build mints push and pull credentials through `generateImageRegistryCredentials` ([`containers-shared/src/login.ts`](https://github.com/cloudflare/workers-sdk/blob/12e6b5a3015b4dfe4d525ed64fa85eb70fcf9d46/packages/containers-shared/src/login.ts) `dockerLoginImageRegistry`), so a Worker with containers cannot deploy. They are short-lived and scoped, the reasoning that moved `upload-token` to an ask;
   - tunnel create without `tunnel_secret` (§2);
   - Origin CA, `POST /certificates`: its certificate serves only someone who controls the origin or the DNS, which the gate already asks for;
   - token `DELETE` (C34, §8).

d. **Live-code writes without H:** **verified,** `worker-script-patch-settings` "Patch Worker script metadata or config, such as bindings": `worker.settings_write` can give live code a new secret or store, a deploy's effect, so H with the binding findings. Snippets (`PUT /zones/{zone_id}/snippets/{snippet_name}`), Zaraz (`PUT /zones/{zone_id}/settings/zaraz/config`, which can load custom HTML on every page, inference) and custom pages sit in `zone.settings_write` without H.

e. **`cache.purge` allows `hosts` and `prefixes`,** which "Targets all content cached for these hostnames" (verified, `zone-purge`): `purge_everything`'s effect on those hosts. Ask for them, or record why not.

f. **`spend.commit` misses** zone plan purchases (`POST` and `PUT` `/zones/{zone_id}/subscription` and `/subscriptions`), `POST /accounts/{account_id}/bulk/subscriptions`, `POST /accounts/{account_id}/pay-invoice`, `POST` and `PUT` `/user/subscriptions` and the AI Gateway spending limit delete. The floor covers none of these.

## 12. Interface and build plan gaps

- **`chooseCredential`.** `gate-module.ts` requires it. CF§8.3 says neither how the gate picks among several Cloudflare credentials nor which one a zone lookup reads with. G§3 step 1 picks by placeholder (C315 on `gcloud`).
- **Flow statuses.** **Verified:** Wrangler retries 5xx, 429 and timeouts ([`workers-utils/src/retry.ts`](https://github.com/cloudflare/workers-sdk/blob/12e6b5a3015b4dfe4d525ed64fa85eb70fcf9d46/packages/workers-utils/src/retry.ts) `retryOnAPIFailure`). C321 on `gcloud`: "The flow's 409, 429 and 5xx answer 403", so no client retries into a second approval. CF§7 needs the same.
- **Fetch budget.** A `dns_records/batch` of 100 by-id items needs 100 record lookups. The gate's fetch budget defaults to 60 `GET`s a minute (`seam.md` §2, D117), and a fetch `GET` takes no query string, so no list filter (D116). Cap the by-id items a call may look up, or set `SCRO_PROXY_GATE_CLOUDFLARE_FETCH_GET_PER_MINUTE`.
- **Pass routes.** C314 on `gcloud` already forwards Storage resumable continuations "with no credential and no gate call", and C316 a request with no `Authorization`. Name one mechanism once in the glossary. "Allow rules, deny rules, injection, gate and credential group are part of the credential record" (`proxy/docs/ARCHITECTURE.md`), so pass routes on a preset reach no stored credential: say whether they are a record field under the record MAC or a proxy host table, and whether they run while the vault is locked (step 4 runs nothing then).
- **Envelope check.** G§3 item 7 has the proxy check each gate deny against its template; CF§7.4 does not. Add it, with vectors, to `proxy/docs/formats.md` "Deny shapes".
- **§14 step 1** lacks `EncodedSlash` (§4), the declared and refused headers (§3) and the floor changes (§2, §8). **Step 2** lacks the weekly model job of §8.1 and where the 30 MB `openapi.json` lives: G§4.1 vendors trimmed documents, and a byte-identical regenerate in CI needs the source. Name the job and its runtime, per the root `AGENTS.md` "CI". **Step 4** lacks §9's CLI items (`scro cloudflare token-url`, `request-key --permission`, `scro doctor`), §3's secret page and the `proxy/PRODUCT.md` "CLIs" fix of §4.
- **`scro doctor`** should also find cloudflared's origin certificate: `~/.cloudflared/cert.pem` holds an `apiToken` (verified, [`credentials/origin_cert.go`](https://github.com/cloudflare/cloudflared/blob/ead8b814f22d9014581c8de40be8b175426d5e86/credentials/origin_cert.go) `OriginCert`).
- **Glossary.** "session token" collides with the gate app's "session" and with the STS session tokens the glossary's "mint guard" names. Cloudflare calls them `pages_upload_token` and `assets_jwt`: "upload token" names both.

## 13. Claims marked verified that are off

- CF§6 "271 of them … are generated copies": 138 operations sit under `/{account_or_zone}/{account_or_zone_id}`, each with an `operationId` `generated:…`. They have 271 literal twins: 133 have both an `/accounts/` and a `/zones/` twin, 5 an `/accounts/` twin only.
- CF§7.3 "`security: []`": that holds for the Pages deploy hook trigger and the two `alerting/v3/policies/{policy_id}/email/unsubscribe` operations. `GET /ips` is `[{}]`, `triggerDeployHook` is `[{api_token}, {}]`, and `billing-validate-address` and `billing-get-rate-plan` also take no credential.
- CF§8.2 step 2 "82 template pairs need that rule": 401 same-method pairs overlap and need the literal-first rule; 82 of them cross, the loser holding a literal where the winner holds a parameter. Where the parameter is a name the person picks, Cloudflare's router order decides (unverified): an Images custom id `variants` against `images/v1/variants/{variant_id}`, a Workflow named `concurrency`. Take the stricter action of a crossed pair, or deny.
- CF§8.2 step 3: the edge-preview rows (§10). CF§8.4 "Pages deploy hook creates": the OpenAPI has no such operation.
- Can be raised to verified: R2 refuses to delete a bucket that holds objects (`r2-delete-bucket`: "The bucket must have no objects"); tunnel create answers no secret (§2); `wrangler whoami` fails under the memberships deny (§8); Wrangler's part order (§5).

Not reviewed: CF§1 to §4, the study, except where §9 and §14 depend on them.
