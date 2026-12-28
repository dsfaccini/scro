# LLM API keys through the proxy process

Status: built: phases 1 to 4 of the phased plan, phase 4 as `aws-proxy.md`
designs it. Bedrock has no preset of its own: the `aws` preset carries it,
signed with the AWS key, so the `bedrock` preset of section 2 was not built.
Terms are in `../GLOSSARY.md`. "Verified" below means
read in this repo's code, in an SDK's installed source
(the pydantic-ai dev environment), or on the linked
official page. "Inference" marks a claim that was not checked.

## Summary and recommendation

The person develops pydantic-ai with a `.env` of a dozen provider keys. The
machine should hold placeholders for all of them, the way it holds
`GH_TOKEN=scro` today.

1. **Fix streaming first.** The terminated path streams the response through
   the scrub, but holds it in a 4 KiB write buffer that is flushed only at the
   end of the response, and holds back the last `len(longest wire form) − 1`
   bytes of every read. Server-sent events reach the SDK in 4 KiB bursts and the
   last event of a burst waits for the next. Flush after every scrubbed chunk and
   hold back only a suffix that could start a secret.
2. **Ship provider presets** for OpenAI, Anthropic, Gemini, Groq, Mistral,
   Cohere, OpenRouter, Hugging Face, DeepSeek and Bedrock (with a Bedrock API
   key). The existing `bearer` and `header` injections serve all of them. No
   provider in the list needs a query-parameter key. AWS SigV4 is the only
   scheme the proxy process cannot serve.
3. **Forward provider headers** on credentials with no authorizer.
   `anthropic-version` is required by every Anthropic call and is not in the
   forwarded header set today.
4. **Bulk import** with a new action `credential.put_many`: two taps for N
   keys (read the vault key, sign one action that names every credential and
   its ciphertext hash). The page parses the `.env`; plaintext never leaves it.
5. **Setup lines from the credentials.** A credential gains an `env` member,
   the placeholder variable names. The setup lines after mint print one
   placeholder per name, plus the CA lines each SDK needs. No base URL changes.

No new glossary term is needed. "The set of keys used together" is already a
machine token's credential list: it is chosen at mint, kept at renew (D122),
and the proxy picks the credential per request by host. A stored named set
would be a second place to keep that list. The one new concept is a
credential's placeholder names, which extends the `placeholder` entry.

LLM credentials take no authorizer (section 6). Spend is bounded at the
provider, per key.

## 1. Does the proxy work for LLM APIs?

### What the code does

- **Response body: streamed, not buffered.** `writeUpstream`
  (`internal/proxy/terminated.go`) wraps the upstream body in `newScrubReader`
  (`internal/proxy/scrub.go`) and writes it chunked. There is no size cap on a
  proxied response. The 8 MiB cap (D70) applies to `/v1/fetch` only.
- **But it does not reach the client as it arrives.** Two holds:
  - `serveTerminated` writes through `bufio.NewWriter(tconn)` (4096 bytes) and
    calls `bw.Flush()` only after `serveRequest` returns. Go's
    `transferWriter.writeBody` flushes after each chunk only for requests, not
    responses (`net/http/transfer.go`, `!t.IsResponse`; verified in Go 1.27.3).
    So events under 4 KiB pile up until the buffer fills or the response ends.
  - `scrubReader.Read` keeps `keep = len(longest secret form) − 1` bytes back
    from every read (`scrub.go`). For an OpenAI project key in `Bearer …` form
    that is on the order of 170 bytes (inference from key length). The tail of
    each read, usually the end of the latest event, waits for the next read.
- **Effect.** Responses complete and are correct. Token streaming is batched:
  OpenAI and Anthropic delta events are a few hundred bytes each (inference),
  so the SDK sees nothing until about 4 KiB of events arrive. Anthropic's
  `ping` events and long tool-call or reasoning pauses produce no bytes at the
  client. Nothing breaks inside the SDK default read timeouts (600 s for
  `openai` and `anthropic`, `DEFAULT_TIMEOUT` in their `_constants.py`,
  verified), but an agent's UI stalls and any idle timeout between the
  machine and the proxy process sees an idle connection (inference; none is
  configured on the proxy process side once the connection is hijacked,
  `handleConnect` clears the deadline).
- **Timeouts.** The upstream transport has no overall timeout and
  `ResponseHeaderTimeout: 5 * time.Minute` (`proxy.New`,
  `internal/proxy/proxy.go`). A streaming response sends headers at once. A
  non-streaming call whose answer takes over 5 minutes (long reasoning output)
  gets `502` "the upstream request failed" while the SDK would still wait up to
  10 minutes (inference about provider behavior: headers arrive with the
  body).
- **gzip.** The transport asks for gzip and decodes it before the scrub (D59).
  If a provider gzips an event stream, events reach the scrub as deflate blocks
  flush. Whether any provider here compresses `text/event-stream` was not
  checked (unverified); the phase 1 run against real providers settles it.
- **Request body.** Buffered up to 64 MiB, else `413` (D55,
  `proxy.DefaultMaxBodyBytes`). Inline multimodal requests fit. Large uploads do
  not: OpenAI `files.create` takes up to 512 MB, and an Uploads part is "at most
  64 MB" (`openai/resources/files.py`, `uploads/parts.py`, verified), which sits
  at the cap once multipart overhead is added. google-genai uploads files in
  8 MiB chunks (`CHUNK_SIZE`, `google/genai/_api_client.py`, verified), so Gemini
  file uploads fit.
- **HTTP/2.** Not needed. The terminated side offers only `http/1.1` (ALPN in
  `serveTerminated`); httpx and httpx2 default to HTTP/1.1. Upstream, a custom
  `DialContext` and `TLSClientConfig` disable HTTP/2 in Go's transport
  (`ForceAttemptHTTP2` doc, verified). Every provider here serves HTTP/1.1 REST.
- **Websockets.** Out of scope here; `websocket.md` carries them since. The
  proxy process carries a WebSocket on a socket route of a credential without
  a gate, such as OpenAI Realtime and Gemini Live, and still none for a gated
  credential. Their token-minting routes stay denied (section 2), except
  those whose request names the token's lifetime, which pass under the
  lifetime cap (`websocket.md` §8).

### Streaming design

Keep the scrub backstop and fail closed; change only when bytes leave.

1. **Flush per chunk.** `writeUpstream` flushes `bw` before each read of the
   scrubbed body (`flushBeforeRead`), so the headers and every chunk leave
   before the proxy waits on upstream again. An SSE event leaves when the scrub
   releases it.
2. **Hold back only the unfinished line.** After replacing every complete
   occurrence, hold back the bytes after the data's last `\n`, at most the
   fixed `keep` bytes. A secret never contains `\n`: `Inject` refuses a secret
   with a control character (`validHeaderValue`, `inject.go`), and no wire form
   adds one. So an occurrence that starts at or before the last `\n` ends before
   it and was already replaced; the backstop is unchanged. An event ends in
   `\n\n`, so at an event boundary nothing is held. Holding back exactly the
   longest suffix that is a prefix of a scrubbed form was rejected: the held
   length would depend on the secret's content, and a response the agent
   shapes could probe a secret byte by byte through chunk sizes or timing
   (D141). When a secret does contain `\n` (an authorizer secret, scrubbed on
   the agent host path, is only checked for length), the scrub keeps the fixed
   `keep`.
3. **Failure stays closed.** An upstream read error mid-stream ends the chunked
   body without its terminating chunk and closes the connection; the client sees
   a truncated stream, never unscrubbed bytes. That is today's behavior.
4. **Raise `ResponseHeaderTimeout`** to 10 minutes, the `openai` and
   `anthropic` SDK default. A fixed value, no new setting.
5. **Test.** A fake upstream writes one SSE event and blocks; the test reads
   that event through the proxy before releasing the upstream. A second test
   splits a secret across two upstream writes and checks it is redacted.

Decided in D141 (flush and hold-back) and D142 (timeout).

## 2. Provider presets

### Injection coverage

| Scheme today (`store.Scheme*`) | Providers |
|---|---|
| `bearer` | OpenAI, Groq, Mistral, Cohere, OpenRouter, Hugging Face, DeepSeek, Bedrock API key |
| `header` (`x-api-key`) | Anthropic |
| `header` (`x-goog-api-key`) | Gemini |

- **Query parameter.** D53 removed the `query` scheme; a custom credential with
  fields may use one (C-multifield-custom-credentials). Gemini accepts the key
  as `?key=` or as `x-goog-api-key`; google-genai sends the header
  (`_api_client.py`: `headers['x-goog-api-key'] = self.api_key`, verified). No
  provider in the list needs the query form.
- **AWS SigV4.** Not servable. A signature is computed per request from the
  secret access key; the proxy process would have to re-sign, a new injection scheme.
  PRODUCT.md already calls a short-lived STS credential on the machine an
  accepted leak until the proxy re-signs. For Bedrock there is a way around it
  today: a **long-term Bedrock API key** is sent as `Authorization: Bearer`, is
  an IAM service-specific credential for `bedrock.amazonaws.com`, works only in
  the region it was made in, and expires on a date the person picks
  ([AWS: Bedrock API keys](https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html),
  verified). AWS labels long-term keys "for exploration only"; short-term keys
  are generated from SigV4 credentials, so they need SigV4 too.
  pydantic-ai's Bedrock provider reads `AWS_BEARER_TOKEN_BEDROCK` and switches
  boto3 to `signature_version='bearer'` (`providers/bedrock.py`, verified).
  `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` in the `.env` stay
  unsupported, and stay a leak while they are on the machine.
- **Vertex AI** (`GOOGLE_APPLICATION_CREDENTIALS`) is OAuth and comes with the
  `gcloud` phase of PRODUCT.md. Out of scope.

### Presets

Allow rules are broad per API prefix; deny rules carry the control, as for
GitHub (D34, D46). Each deny rule covers a route that returns a credential,
mints a token usable without the proxy process, or manages keys, members or billing.
A standard key is usually refused by those routes anyway; the deny rule holds
when it is not (an Anthropic personal key "has the same permissions as the
linked account" on the Admin API, below).

| Preset | Host | Injection | Allow | Deny | `env` | Docs |
|---|---|---|---|---|---|---|
| `openai` | `api.openai.com` | `bearer` | `* /v1/**`; `WEBSOCKET` on the realtime and Responses sockets (`websocket.md` §9) | `* /v1/organization/**` (admin keys, project and service-account keys, users, invites, spend); `* /v1/realtime/sessions/**`, `* /v1/realtime/transcription_sessions/**` (mint ephemeral keys; `client_secrets` passes under the lifetime cap, `websocket.md` §8.1); the SIP and undocumented call routes (a WebRTC call's create and hangup pass, the create with a mint note, `websocket.md` §8.4); `* /v1/chatkit/sessions/**` (returns a `client_secret`); built (D145): `* /v1/projects/**` (project roles), `* /v1/webhook_endpoints/**` (returns the signing secret, sends events anywhere), `* /v1/fine_tuning/checkpoints/*/permissions/**` (shares a model with other projects) | `OPENAI_API_KEY` | [Admin API](https://platform.openai.com/docs/api-reference/administration), [Realtime client secrets](https://platform.openai.com/docs/api-reference/realtime-sessions) |
| `anthropic` | `api.anthropic.com` | `header` `x-api-key` | `* /v1/**` | `* /v1/organizations/**` (Admin API); `* /v1/tunnels/**` (`rotate_token` returns a tunnel token, "Treat as a credential"); `* /v1/environments/*/work/**` (polled work carries a `secret` "credential payload"); built (D145): `* /v1/oauth/**` (token endpoint) | `ANTHROPIC_API_KEY` | [Admin API](https://platform.claude.com/docs/en/manage-claude/admin-api) |
| `gemini` | `generativelanguage.googleapis.com` | `header` `x-goog-api-key` | `* /v1/**`, `* /v1beta/**`, `* /v1alpha/**`, `* /upload/**`; `WEBSOCKET` on the Live API (`websocket.md` §9) | `* /*/auth_tokens/**` (ephemeral tokens, `POST /v1beta/auth_tokens`); built (D145): `* /*/tunedModels/*/permissions/**`, `* /*/corpora/*/permissions/**` (grant another account access) | `GEMINI_API_KEY`, `GOOGLE_API_KEY` | [Ephemeral tokens](https://ai.google.dev/gemini-api/docs/ephemeral-tokens), [API keys](https://ai.google.dev/gemini-api/docs/api-key) |
| `groq` | `api.groq.com` | `bearer` | `* /openai/v1/**` | none known | `GROQ_API_KEY` | [Groq API](https://console.groq.com/docs/api-reference) |
| `mistral` | `api.mistral.ai` | `bearer` | `* /v1/**` | none known | `MISTRAL_API_KEY` | [Mistral API](https://docs.mistral.ai/api/) |
| `cohere` | `api.cohere.com` | `bearer` | `* /v1/**`, `* /v2/**` | none known | `CO_API_KEY` | [Cohere API](https://docs.cohere.com/reference/about) |
| `openrouter` | `openrouter.ai` | `bearer` | `* /api/v1/**` | `* /api/v1/keys/**` (create, update, delete keys); `* /api/v1/auth/**` (`POST /api/v1/auth/keys` exchanges an OAuth code for a key) | `OPENROUTER_API_KEY` | [Key management](https://openrouter.ai/docs/features/provisioning-api-keys), [OAuth PKCE](https://openrouter.ai/docs/guides/overview/auth/oauth) |
| `huggingface` | `router.huggingface.co`, `huggingface.co` | `bearer` on both | router: `* /**`; hub: `GET /api/**`, `GET /*/*/resolve/**`, `GET /datasets/*/*/resolve/**` | hub: `* /oauth/**` | `HF_TOKEN` | [Inference Providers](https://huggingface.co/docs/inference-providers/index), [User access tokens](https://huggingface.co/docs/hub/security-tokens) |
| `deepseek` | `api.deepseek.com` | `bearer` | `* /**` | none known | `DEEPSEEK_API_KEY` | [DeepSeek API](https://api-docs.deepseek.com/) |
| `bedrock` | `bedrock-runtime.{region}.amazonaws.com`, `bedrock-mantle.{region}.api.aws` | `bearer` on both | `* /**` | none (the runtime hosts mint nothing; the key works only for Bedrock) | `AWS_BEARER_TOKEN_BEDROCK` | [Bedrock API keys](https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html) |

Sources and notes:

- OpenAI and Anthropic route lists come from the installed SDKs: every
  `/organization/…`, `/realtime/…` and `/chatkit/…` path in
  `openai/resources`, and `AdminAPIKeyCreateResponse.value`,
  `chatkit/chat_session.py` `client_secret` (verified). Anthropic:
  `BetaTunnelToken.tunnel_token`, `BetaSelfHostedWork.secret`, and the
  Admin API page: an Admin API key, an `org:admin` OAuth token, "or a personal
  key or service account key that isn't scoped to a specific workspace"
  (verified).
- Hosts come from SDK defaults: `cohere/environment.py`
  (`https://api.cohere.com`), `mistralai/client/sdkconfiguration.py`
  (`https://api.mistral.ai`, plus `api.eu.mistral.ai` and `api.us.mistral.ai`),
  `groq/_client.py`, pydantic-ai `providers/deepseek.py` and
  `providers/openrouter.py`, `huggingface_hub/constants.py`
  (`INFERENCE_PROXY_TEMPLATE = "https://router.huggingface.co/{provider}"`)
  (verified).
- Allowlist hosts are exact (`allowlist.CanonicalHost`), so the Bedrock preset
  takes a region and the page fills `{region}` before the put. The Mistral EU
  and US hosts are separate presets if wanted.
- Hugging Face is read-only on the hub because pydantic-ai needs inference,
  not repo writes; hub writes (repos, Spaces, Jobs, webhooks under
  `/api/settings/webhooks`) would run code or open a channel the proxy process cannot
  see. Widening it is a person's edit.
- Pages fetched this session: AWS Bedrock API keys, OpenRouter key management
  and OAuth, Gemini ephemeral tokens, Anthropic Admin API. The Groq, Mistral,
  Cohere, DeepSeek and Hugging Face links are their reference roots, not read
  this session; their rows rest on the SDK sources.
- "None known" means no key or credential route was found in the SDK or the
  linked reference. It is not a search of every route (inference).
- Bedrock model ids given as ARNs carry `%2F`, which the allowlist refuses
  (`decodeSegment`, D16). Plain model ids and inference-profile ids such as
  `us.anthropic.…` pass (inference from botocore's encoding).

Built (D156, D157): the six phase-2 presets are in `internal/presets/llm.go`,
summarized in `docs/ARCHITECTURE.md` "LLM presets", with routes checked against
each API reference and SDK. They differ from the table above: Groq also allows
`/v1/fine_tunings/**`; Mistral also allows `/v2/**` and denies its Admin API,
service accounts and library and connector sharing; OpenRouter also denies
OAuth token exchange, BYOK, vault, guardrails, organization, workspaces, SCIM,
external users, private endpoints, credits and observability destinations;
Hugging Face also allows Space and single-name model downloads and denies Xet
tokens, repository and registry JWTs.

### Forwarded headers

The forwarded header set (`forwardedHeaders`, `internal/proxy/inject.go`) is
fixed and owned by the seam contract
(`../gate/docs/broker-contract.md`, "The forwarded header set is fixed").
LLM SDKs need more:

| Header | Why | Source |
|---|---|---|
| `anthropic-version` | Required on every Anthropic call; the SDK sends `2023-06-01` | `anthropic/_client.py` (verified) |
| `anthropic-beta` | Every beta feature (files, skills, tunnels) | `anthropic/resources/beta` (verified) |
| `openai-organization`, `openai-project` | Select the org or project when `OPENAI_ORG_ID` or `OPENAI_PROJECT_ID` is set | `openai/_client.py` (verified) |
| `openai-beta` | Assistants and other beta routes | inference |
| `x-goog-upload-protocol`, `x-goog-upload-command`, `x-goog-upload-offset`, `x-goog-upload-header-content-length`, `x-goog-upload-header-content-type` | Gemini resumable file upload | `google/genai/_extra_utils.py`, `_api_client.py` (verified for protocol, command, offset) |
| `http-referer`, `x-title` | OpenRouter attribution, optional | pydantic-ai `providers/openrouter.py` (verified) |
| `idempotency-key` | Safe retries, optional | `anthropic/_base_client.py` (verified) |

Recommendation: a second fixed list, **provider headers**, forwarded only when
the attached credential names no authorizer. D23's rule exists so the
authorizer sees every header upstream sees; with no authorizer there is no one
to differ from, and the contract's set stays as it is. The duplicate-header
check (`forwarded`) applies to both lists. A `DECISIONS.md` entry amends D23.
If an LLM credential ever needs an authorizer, the contract changes first.

Built (D143): the list is `providerHeaders` in `internal/proxy/inject.go`,
`docs/ARCHITECTURE.md` "Forwarded headers". It adds `anthropic-workspace-id`,
`anthropic-user-profile-id` and `x-goog-upload-file-name`, which the SDKs send
(verified). It leaves out `idempotency-key`, which none of the three SDKs
sends (`_idempotency_header` is `None` in both `_base_client.py`, verified),
and the OpenRouter headers, which wait for that preset.

Built (D158): the OpenRouter attribution headers `http-referer`, `x-title`,
`x-openrouter-title` and `x-openrouter-categories`, and Hugging Face's
`x-hf-bill-to`.

## 3. Bulk import

Goal: N keys for 2 taps, with D72 and D73 intact.

### Why two taps and not one

The signed action must name each ciphertext's SHA-256, and the page can seal
only after it has the vault key, which comes from the PRF output of an
assertion. The challenge of that assertion is fixed before the assertion runs,
so one tap cannot both read the vault key and sign hashes that do not exist
yet. One tap would need the action to commit to a salted hash of each
plaintext instead, which puts a hash of every secret in the audit log. Not
recommended: two taps for N keys is already the win over 2N.

### Flow on the approver device

1. The person picks a `.env` file or pastes its text into the import view. The
   page reads it with the File API; nothing is uploaded.
2. The page parses `NAME=value` lines (optional `export `, single or double
   quotes, `#` comments, blank lines). It maps each name to a preset through the
   presets' `env` lists (`GET /v1/presets`, which gains `env`).
   - Names that map to one preset with the same value become one credential
     with all those names (`GEMINI_API_KEY` and `GOOGLE_API_KEY`).
     Different values for one preset are a conflict the person resolves by
     unticking one.
   - Names with no preset, and the AWS SigV4 names, are listed as "not
     imported" with the reason. They stay a leak on the machine until the
     person removes them.
   - Values are never shown, not even in part; the review shows each value's
     length (D155).
3. The page proposes a credential id per row (`openai`, `anthropic`, …), from
   the preset; the person can edit ids and untick rows. A row whose id exists
   is marked "replaces".
4. Tap 1 of 2: `get()` with PRF, unwrap the vault key, seal every secret with
   `sealCredential(vaultKey, id, secret)` (AAD binds each id, `docs/formats.md`),
   zero the vault key.
5. Tap 2 of 2: sign `credential.put_many` (below). The page drops the parsed
   values and clears the file input.

JavaScript strings cannot be zeroed. The page keeps each parsed value as a
`Uint8Array` from the file bytes and seals from that, so the only copies it can
not clear are the textarea's text and the file input (best effort, as D84 says
of Go strings). Built as D155: the review zeroes the values as soon as it has
their names and lengths, and the store flow parses again after tap 1 and
zeroes them right after sealing.

### Action

Built as D148 and D149, which differ from the sketch below: each item carries
`replaces` (`true` exactly when its id is stored). Items and `credential.put`
carry `env` since D160, whose names follow the D150 rule, so lower case is
allowed. `docs/formats.md` holds the built shape.

```
credential.put_many: {
  "kind": "credential.put_many",
  "credentials": [ { "id", "ciphertext_sha256", "allow", "deny", "inject",
                     "authorizer", "group", "env" }, … ]
}
```

- `credentials`: 1 to 32 items, sorted by `id`, ids unique. Each item has
  exactly the members of `credential.put` minus `kind`, plus `env`, and passes
  the same `check` (`credentialPutAction.check`).
- An item whose allow rules name a GitHub preset host is refused. D80, D92 and
  D112 make that a single-credential flow with its own confirmation; bulk import
  is for keys without that floor.
- Request members besides `action` and `nonce`: `assertion` and `ciphertexts`,
  a list in the same order as `credentials`, each base64url without padding.
- Canonical form and challenge: unchanged (`docs/formats.md`, "Actions and
  challenges"). The action is an ordinary canonical action; nesting depth is 4.
- The admin request body cap (`admin.MaxBodyBytes`, 64 KiB) is too small for 32
  items with deny lists. `credential.put_many` gets 512 KiB; every other kind
  keeps 64 KiB.
- New `env` member on `credential.put` too: a list of 0 to 8 environment
  variable names, each `^[A-Z_][A-Z0-9_]{0,63}$`, unique, sorted. It is part of
  the credential record and its canonical record; an empty list is absent from
  `state.json` and the canonical record, so stored credentials keep their record
  MAC (the D108 pattern).

### Proxy process apply (`internal/admin`)

All or nothing, under the one admin mutation lock:

1. Redeem the nonce and verify the assertion over the action (as every kind).
2. Require unlocked. For each item: authorizer configured, `SHA-256(ciphertext)`
   equals `ciphertext_sha256`, `CheckCiphertext(id, ciphertext)` opens to a
   non-empty secret.
3. Build the next credential list with every item put, and run
   `store.CheckGroups` over it once.
4. Compute each record MAC.
5. Append one audit record of kind `credential.put_many` holding the action
   (ids, hashes and rules; no ciphertext, as for `credential.put`).
6. One `commit`: put every credential, one `state_seq` increment, one state MAC.

Any failure in steps 2 to 4 rejects the whole action before the audit append;
`state.json` is written once (D3), so a crash leaves either none or all.
`audit verify` learns the kind: it re-checks the assertion like any action, and
the vault page shows the record as "N credentials stored: id, id, …".

### Tap dialog (D73)

- Red block first, as `credentialDiff` does for one put: per replaced
  credential, any authorizer removed, group changed, deny rules removed, allow
  rules added. Any red row needs the second-confirmation checkbox (D92).
- Then a table, one row per credential: id, hosts, injection (`bearer`, header
  name), placeholder names, "new" or "replaces", ciphertext SHA-256 (first 8 hex
  characters, full value on expand).
- The full canonical action under a fold, as today.
- "Passkey tap 2 of 2. This signs all N credentials at once."

## 4. Machine setup

### What each SDK needs

The proxy process terminates TLS for the real host, so no SDK needs a base URL
change. Each needs `HTTPS_PROXY`, the CA bundle, and a non-empty placeholder.

| SDK | HTTP client | Proxy from env | CA from env | Source |
|---|---|---|---|---|
| `openai`, `anthropic` | httpx2 | yes (`get_environment_proxies`, `trust_env` default true) | `SSL_CERT_FILE`, for the origin and for the TLS proxy (`httpcore2/_ssl.py` `default_ssl_context`) | verified |
| pydantic-ai's own client | httpx2 (`pydantic_ai/_http.py`) | yes | `SSL_CERT_FILE` | verified |
| `groq`, `mistralai`, `cohere`, `huggingface_hub` | httpx 0.28 | yes | `SSL_CERT_FILE` for the origin (`httpx/_config.py` `create_ssl_context`); the TLS proxy uses `ssl.create_default_context()` plus certifi (`httpcore/_ssl.py`), and OpenSSL's default verify paths read `SSL_CERT_FILE` | origin verified; proxy path is OpenSSL behavior (inference) |
| `google-genai` | httpx, or aiohttp | yes (`trust_env=True`) | `SSL_CERT_FILE` (`_ensure_httpx_ssl_ctx`: "httpx … does not automatically pull in … SSL_CERT_FILE", so it does) | verified |
| `boto3` / botocore | urllib3 | yes (`HTTPS_PROXY`) | **not** `SSL_CERT_FILE`: certifi unless `AWS_CA_BUNDLE` (`botocore/httpsession.py` `get_cert_path`, `configprovider.py`); urllib3 verifies the TLS proxy with the same bundle | origin verified; proxy path inference |

`SSL_CERT_FILE` replaces the default roots, so it must be the bundle of system
roots plus the proxy CA, as the setup lines already build (D95).

### Setup lines

Built as D161 and D163: a preset carries `setup` lines and a `placeholder`
value, applied to any credential on one of its hosts; Bedrock's lines wait for phase 4.

`showMinted` (`internal/admin/assets/app.js`) prints a fixed list ending in
`GH_TOKEN=scro`. It becomes:

```
export HTTPS_PROXY=https://{machine name}:{token}@{proxy host}:8080
roots=/etc/ssl/certs/ca-certificates.crt; [ -f "$roots" ] || roots=/etc/ssl/cert.pem
(scro_bundle="$HOME/.config/scro/ca-bundle.pem"; scro_ca="$HOME/.config/scro/ca.pem"; scro_t=$(mktemp "$scro_bundle.XXXXXX") && { { { [ ! -r "$roots" ] || cat "$roots"; } && [ -s "$scro_ca" ] && cat "$scro_ca"; } >| "$scro_t" && chmod 644 "$scro_t" && [ ! -d "$scro_bundle" ] && mv -f "$scro_t" "$scro_bundle" || rm -f "$scro_t"; }) || :
export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"
export GIT_SSL_CAINFO="$SSL_CERT_FILE"            # when a credential names a GitHub preset host
export GIT_PROXY_SSL_CAINFO="$SSL_CERT_FILE"      # ditto
export GIT_HTTP_PROXY_AUTHMETHOD=basic            # ditto
export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"
export AWS_CA_BUNDLE="$SSL_CERT_FILE"             # when a credential uses the bedrock preset
export AWS_REGION={region}                        # ditto
# one line per placeholder name of each of the token's credentials:
export GH_TOKEN=scro
export OPENAI_API_KEY=scro
export ANTHROPIC_API_KEY=scro
…
```

- Placeholders come from each of the token's credentials' `env`, not from the
  preset at mint time, so what the person signed at put is what is printed.
- Preset-specific lines (`AWS_CA_BUNDLE`, `AWS_REGION`, the git lines) come
  from a `setup` list on the preset, chosen when one of the token's credentials
  was put from that preset. The page decides by matching the credential's
  hosts to a preset's hosts; a mismatch prints only the placeholders.
- Two placeholders for one Gemini key are fine: google-genai warns when both
  `GOOGLE_API_KEY` and `GEMINI_API_KEY` are set and uses `GOOGLE_API_KEY`
  (`_api_client.py`); pydantic-ai reads `GOOGLE_API_KEY` first
  (`providers/google.py`). The preset's default `env` is `GEMINI_API_KEY`
  alone; the person adds the other name if a tool wants it.
- The final step text changes from "`gh auth logout`" to "remove the real
  values from the machine: `gh auth logout`, and delete the keys from
  every `.env`". Because those keys sat on the machine, the page also
  says to rotate them at the provider (see open questions).
- A "Show setup lines" button on each token row prints every line except
  `HTTPS_PROXY`, which needs the token the page never keeps. That is what a
  person runs after adding a credential to a token (section 5).

pydantic-ai specifics: its providers raise when the key variable is missing,
so the placeholder must be set even though the proxy process attaches the real key.
pydantic-ai's VCR-recorded tests need no keys; live runs use the proxy process.

## 5. Selecting, renewing and adding

- **Select at mint.** As today: the person ticks credentials in the mint form.
  The page warns when two ticked credentials share an allow-rule host outside
  one credential group, since every request there would get `403` "several
  credentials match" (D15).
- **Renew.** `token.renew` keeps the credential list (D122). Nothing changes on
  the machine.
- **Add a key to a token later.** Today the credential list is fixed at mint,
  so adding a key means a new token and a new `HTTPS_PROXY` line, the cost D122
  removed for expiry. Proposal: `token.set_credentials` (`id`, `credentials`)
  replaces a stored token's credential list and keeps its id, secret hash,
  machine name, CIDRs and expiry. Unlocked vault, record MAC recomputed, one tap.
  The dialog shows added credentials in red with the second confirmation (a
  widening, D92) and removed ones in plain text. The machine then adds
  only placeholder lines, which hold no secret. Whether a live token may widen,
  or widening must mean a fresh token, is David's call (open questions).
  Decided by D135 and built as D162.

## 6. Authorizer

- **Recommendation: no authorizer on LLM credentials.** The GitHub gate's policy
  is GitHub's: owners, repos, writes that need approval
  (`../gate/docs/broker-contract.md`, D106, D111). D80 and D112 apply only
  to GitHub preset hosts (`githubPresetHosts`, `internal/admin/actions.go`), so
  an LLM credential with no authorizer needs no opt-out. Routing each model call
  through the GitHub gate would add a round trip before every streamed response and an
  approval surface with nothing to decide.
- **Fail closed, unchanged.** Locked vault → `503` (D17); no allow rule or a
  deny rule → `403`; record MAC fails → `503`; scrub on every response; refusal
  bodies stay JSON (D115), which the SDKs surface as API errors. Streaming adds
  one case: an upstream failure mid-stream truncates the response, it never
  falls back to anything.
- **Spend.** The proxy process cannot see cost and does not count tokens. An agent
  holding a machine token can spend freely during a window, as it can use
  `gh` freely within the allowlist. The control is at the provider, per key:
  OpenAI project spend limits (the Admin API exposes
  `/organization/projects/{id}/spend_limit`, verified in the SDK), Anthropic
  workspace limits (unverified), OpenRouter per-key credit limits (unverified),
  Bedrock IAM policy on the key's IAM user (verified, AWS page above), Google
  project quotas (unverified). The import view says so in one line. A proxy-side request
  budget per credential, built like the fetch budget (D117), is possible later;
  it is not proposed now.

## Phased plan

Each phase ends with `make check` green and lands on `main` (D125).

1. **Streaming and three presets.**
   - Flush per chunk and minimal hold-back in the scrub (section 1), with the
     two tests. `ResponseHeaderTimeout` to 10 minutes.
   - Provider headers forwarded for credentials with no authorizer.
   - Presets `openai`, `anthropic`, `gemini` with deny rules and doc links, in
     `internal/presets` with tests like `presets_test.go`.
   - The vault page's preset picker loads any preset, not only GitHub
     (`loadPreset` is GitHub-only today).
   - Manual per-key `credential.put` (2 taps each).
   - Run the real `openai`, `anthropic` and `google-genai` SDKs through the
     proxy process, streaming and not: confirms SSE latency, gzip, and the CA path.
   - `DECISIONS.md`: streaming flush and hold-back; provider headers (amends
     D23); LLM presets need no authorizer.
2. **Remaining presets and bulk import.**
   - Presets `groq`, `mistral`, `cohere`, `openrouter`, `huggingface`,
     `deepseek`. Bedrock waits for phase 4.
   - `env` on presets and credentials (record MAC unchanged when empty).
   - `credential.put_many`: action, request member, 512 KiB cap, apply,
     audit kind, `audit verify`, page import view and dialog,
     `docs/formats.md` row and a test vector, `docs/ARCHITECTURE.md` Admin API
     table and taps-per-flow line.
   - `brokeradmin` and `scro-proxy-testkit` learn `put_many` for e2e.
3. **Setup lines and adding keys.**
   - Setup lines from the token's credentials' `env` and the presets' `setup`
     lines; "Show setup lines" on each token row.
   - `token.set_credentials` (D135).
4. **SigV4 re-signing for Bedrock** (D138). The proxy process holds the AWS secret
   access key, verifies nothing from the client's signature, and signs each
   allowed request itself. Needs its own design pass: which headers are signed,
   body hashing for streaming uploads, region and service from the host, and
   boto3 through the proxy process with `AWS_CA_BUNDLE`.
5. **Docs and CE.** `../GLOSSARY.md`: extend `placeholder` with a credential's
   placeholder names (`env`); add "provider headers". `README.md` and
   `docs/deploy.md`: the LLM flow. `AGENTS.md` and `agent_docs/`: point to the
   presets and the import flow if the next agent would otherwise rediscover
   them.

## Decisions

Taken on 2026-10-24; each is in `DECISIONS.md`.

- D134: bulk import refuses GitHub preset hosts; they keep the single `credential.put` with its second confirmation.
- D135: `token.set_credentials` exists, on by default, and the VM's environment can turn it off.
- D136: the import view advises rotation, with a link per provider to regenerate the key with the same scopes where the provider offers that. Regenerating through provider OAuth from the vault page is deferred.
- D137: the Hugging Face preset is read-only.
- D138: Bedrock goes through SigV4 re-signing by the proxy process, not a Bedrock API key.
- D139: no proxy-side request budget on LLM credentials; provider-side spend limits bound spend.
- D140: the 64 MiB request body cap stays.
