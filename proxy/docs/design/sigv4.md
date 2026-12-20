# Bedrock through SigV4 re-signing

Status: built as `aws-proxy.md` designs it (`internal/sigv4`); its live smoke
against real AWS is still to run. Phase 4 of `docs/design/credential-sets.md`,
decided in principle by D138. Terms are in `../GLOSSARY.md`.
Taken over by `aws-proxy.md`, the proxy half of scro's phase 5 AWS gate,
which keeps the verified facts here unless it says otherwise.

"Verified" means read in this repo's code, in the installed source in a
pydantic-ai dev environment (boto3 and botocore 1.42.63, urllib3 2.8.0,
pydantic-ai at `pydantic_ai_slim`), run there this session, or read on the
linked AWS page. "Inference" marks a claim that was not checked. Paths below
starting `botocore/` are in that venv's `site-packages`.

## Summary and recommendation

1. **Machine:** placeholder key pair `AWS_ACCESS_KEY_ID=scro`
   and `AWS_SECRET_ACCESS_KEY=scro`. boto3 signs with it; the proxy process
   drops that signature and signs again. Works for every AWS SDK and CLI and
   for pydantic-ai unchanged.
2. **Proxy process:** new injection scheme `sigv4`. The proxy process signs the request it is
   about to send: `host`, `x-amz-date` and every header it forwards except
   `user-agent`, payload hash `hex(SHA-256(body))` over the buffered body, its
   own clock. No `x-amz-content-sha256`, no chunked signing.
3. **Scope from the host, never from the client.** A fixed table maps the
   Bedrock hosts to region and service `bedrock`. A `sigv4` injection on any
   other host is refused at `credential.put`, so the proxy process can never sign for
   STS or IAM. That is the deny rule for `sts:GetSessionToken` and
   `iam:CreateAccessKey`.
4. **Credential record:** the secret is `{access key id}:{secret access key}`,
   long-term `AKIA…` keys only. No new member; record MACs unchanged.
5. **Preset `bedrock`:** `bedrock-runtime.{region}.amazonaws.com`, all routes
   but the bidirectional stream; no authorizer; the control-plane host is left
   out.
6. **Scrub:** the secret access key, the access key ID and each request's
   signature.

## 1. What the machine holds and sends

The proxy process ignores whatever the client signed: it drops `Authorization` always
(D23) and every client `x-amz-*` header, since none is a forwarded or provider
header (`internal/proxy/inject.go` `forwarded`). So the choice below is only
about which clients work, not about proxy process logic.

Run this session against a local listener with boto3 1.42.63 and
`BedrockProvider` (throwaway scripts, not committed):

| Machine | boto3 sends | pydantic-ai `BedrockProvider()` | Notes |
|---|---|---|---|
| `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` placeholders | `Authorization: AWS4-HMAC-SHA256 Credential=scro/…`, `X-Amz-Date` | works (verified) | botocore checks no key shape. `EnvProvider` is first in the default chain (`botocore/credentials.py` 138, 1185–1194). |
| `AWS_BEARER_TOKEN_BEDROCK` placeholder | `Authorization: Bearer scro`, no `X-Amz-Date` | works (verified) | pydantic-ai switches to `signature_version='bearer'` (`providers/bedrock.py` 775–783). Plain boto3 also prefers bearer for signing name `bedrock` when nothing is set in code (`botocore/handlers.py` 1420–1440, `utils.py` 3626). Wins over the key pair when both are set (verified). Bedrock only. |
| `credential_process` in an `AWS_CONFIG_FILE` | as the key pair | works (inference) | Runs a process on the machine. PRODUCT.md "Machine": "runs no credential process". Rejected. |
| Static placeholder keys in `AWS_SHARED_CREDENTIALS_FILE` | as the key pair | works (inference) | Same as env, plus a file. Needed only by code that passes `profile_name=`: an explicit profile removes `EnvProvider` from the chain (`credentials.py` 95, 154–170). |
| `Config(signature_version=botocore.UNSIGNED)` | no `Authorization` | only with `BedrockProvider(bedrock_client=…)` (verified) | No environment or config-file switch for a non-S3 client; UNSIGNED drops credentials in code (`botocore/session.py` 959–960). Every caller changes code. Rejected. |
| nothing | — | `NoCredentialsError` (verified) | Only `AWS_ACCESS_KEY_ID`: `PartialCredentialsError` (verified). |

**Recommendation: the placeholder key pair.** It is what "normal AWS
credentials" means in D138: every SDK, CLI and version signs with it, for
Bedrock and for any AWS service added later (PRODUCT.md "CLIs", AWS line). The
bearer placeholder works too and the proxy process accepts it unchanged, but only for
Bedrock and only in SDKs that know `AWS_BEARER_TOKEN_BEDROCK`. The setup lines
print the pair only.

What boto3 sends on `Converse` and `InvokeModel` (verified, captured):
`Content-Type`, `Accept` (InvokeModel), `User-Agent`, `X-Amz-Date`,
`Authorization`, `amz-sdk-invocation-id`, `amz-sdk-request`,
`Accept-Encoding: identity`, `Content-Length`, and on InvokeModel the
`X-Amzn-Bedrock-*` headers it was given. `X-Amz-Security-Token` when a session
token is set (`botocore/auth.py` 455–467).

## 2. Re-signing

### Signed request (Authorization header form)

Per [Create a signed AWS API request](https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html)
(verified):

```
CanonicalRequest = METHOD \n CanonicalURI \n CanonicalQuery \n CanonicalHeaders \n SignedHeaders \n hex(SHA-256(body))
StringToSign     = "AWS4-HMAC-SHA256" \n {x-amz-date} \n {YYYYMMDD}/{region}/bedrock/aws4_request \n hex(SHA-256(CanonicalRequest))
SigningKey       = HMAC(HMAC(HMAC(HMAC("AWS4"‖secret, YYYYMMDD), region), "bedrock"), "aws4_request")
Authorization    = AWS4-HMAC-SHA256 Credential={key id}/{scope}, SignedHeaders={…}, Signature={hex}
```

- **Method:** the request's, already exact uppercase (D79).
- **Canonical URI:** the path exactly as the client sent it (the proxy process
  reproduces the request-target, `exactURL`), dot and empty segments removed
  as botocore does (`botocore/utils.py` `remove_dot_segments` 297), then every
  byte but unreserved characters and `/` percent-encoded once more. For
  non-S3 services botocore encodes the already-encoded path again
  (`auth.py` 385–387; S3 overrides it, 538–540), so model id
  `us.anthropic.…-v1:0` is sent as `…-v1%3A0` (`serialize.py` 838–855) and
  signed as `…-v1%253A0` (verified in source).
- **Canonical query:** each name and value percent-decoded, `UriEncode`d with
  the unreserved set and uppercase hex, sorted by name then value. A query the
  proxy process cannot decode unambiguously is refused. Only `ListAsyncInvokes` takes
  a query on the runtime host (service model, verified); a botocore-generated
  vector pins it.
- **Signed headers:** `host` (the CONNECT host, no `:443`, `proxy.go`
  `urlHost`), `x-amz-date`, and every forwarded and provider header the proxy process
  sends except `user-agent`. AWS requires `host`, `content-type` when present,
  and every `x-amz-*` header; it advises against `user-agent` and other
  headers that change in transit (page above). `Accept-Encoding` and
  `Content-Length`, which Go's transport adds after signing, stay unsigned; AWS
  accepts unsigned headers outside that list (inference from the page's
  "only the host and any x-amz-* headers are required").
- **Header values:** trimmed, runs of spaces collapsed; the proxy process sends one
  value per header (a duplicate is already `400`).
- **Payload:** `hex(SHA-256(body))` of the buffered body (D55), the empty-string
  hash for no body. No `x-amz-content-sha256` header: botocore sends it for a
  non-S3 service only when payload signing is off (`auth.py` 334–358,
  455–467), and no Bedrock operation turns it off (no `unsignedPayload` or
  `httpChecksum` trait in either service model, verified). `UNSIGNED-PAYLOAD`
  is never used.

### Streaming

- **Requests are whole bodies.** Every Bedrock runtime operation but
  `InvokeModelWithBidirectionalStream` has a normal JSON or blob request body
  (service model, verified). The proxy process always has the full body (D55), so it
  never needs `aws-chunked` or `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` framing.
- **Bidirectional stream: denied.** Its input is an event stream whose events
  are signed one by one, so the proxy process would have to re-frame and re-sign
  every event (inference). botocore removes the method from the client
  (`handlers.py` 1065). The preset denies the route.
- **Responses** of `converse-stream` and `invoke-with-response-stream` are
  `application/vnd.amazon.eventstream`: binary messages with a 12-byte prelude
  and a CRC32 (`botocore/eventstream.py` 15–21, 281–287). They pass through
  the scrub unchanged. Two effects (inference, phase 3 measures them):
  - A message seldom ends in `\n`, so the scrub holds back up to
    `len(longest wire form) − 1` bytes of every read (D141): the last event of
    a read waits for the next one. With the `sigv4` forms below that is 63
    bytes, about one delta event.
  - A redaction inside a message breaks its CRC, and the SDK raises a
    checksum error: fail closed.

  If the lag shows, release whole messages for this content type, holding
  back only an incomplete one by its prelude length. The held length then
  follows framing, not secret content, which keeps D141's reason.

### Region and service

From the CONNECT host, by a fixed table in a pure package (`internal/sigv4`):

| Host | Region | Service |
|---|---|---|
| `bedrock-runtime.{r}.amazonaws.com`, `bedrock-runtime-fips.{r}.amazonaws.com`, and both on `api.aws` (dual stack) | `{r}` | `bedrock` |
| `bedrock.{r}.amazonaws.com`, `bedrock-fips.{r}.amazonaws.com`, and both on `api.aws` | `{r}` | `bedrock` |

- Host templates from `botocore/data/{bedrock-runtime,bedrock}/*/endpoint-rule-set-1.json.gz`
  (verified). The signing name of both services is `bedrock`, not
  `bedrock-runtime` (`metadata.signingName` in `service-2.json.gz`, verified).
- `{r}` is `[a-z]{2}(-[a-z]+)+-[0-9]+` (inference from region names). China
  (`amazonaws.com.cn`) and `bedrock-mantle` are left out.
- The client's own `Credential=` scope is never read.

### Clock

- `x-amz-date` and the scope date come from one reading of the proxy process clock
  (`proxy.Config.Now`, the test hook), UTC, `YYYYMMDDTHHMMSSZ`.
- "In most cases, a request must reach AWS within five minutes of the time
  stamp in the request" ([SigV4](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html),
  verified). The VM needs NTP; `docs/deploy.md` says so.
- A skew error is an ordinary upstream response relayed to the client. boto3
  may retry with its own clock correction, which changes nothing, since the
  proxy process signs again (inference). The proxy process does not adjust its clock from
  AWS's `Date` header.

### Temporary credentials

**Recommendation: long-term IAM user keys only.** `credential.put` refuses a
key id that does not start `AKIA` ("Access key IDs beginning with `ASIA` are
temporary", [GetAccessKeyInfo](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetAccessKeyInfo.html),
verified).

- An STS credential expires in hours, so the person would re-store it with two
  taps each time (inference for durations).
- A proxy process that refreshes STS or SSO credentials needs a long-lived source
  credential anyway, plus a call to a route that mints credentials, which the
  allowlists exist to deny.
- Session tokens run to hundreds of bytes (inference), which would raise the
  scrub's hold-back.
- PRODUCT.md accepts an STS credential on the machine only "until the
  proxy re-signs requests itself"; with this design Bedrock needs none.

`x-amz-security-token` is therefore never sent. The person scopes the IAM user
with a policy allowing only the Bedrock invoke actions, ideally with an
`aws:SourceIp` condition on the proxy VM's egress address (inference: not
fetched this session). That policy, not the proxy process, bounds what a signed
request can do.

## 3. Allow and deny rules for the `bedrock` preset

| Host | Allow | Deny |
|---|---|---|
| `bedrock-runtime.{region}.amazonaws.com` | `* /**` | `* /model/*/invoke-with-bidirectional-stream` |

- Runtime routes (`service-2.json.gz`, verified): `POST /model/{id}/converse`,
  `/converse-stream`, `/count-tokens`, `/invoke`,
  `/invoke-with-response-stream`, `/invoke-with-bidirectional-stream`;
  `POST /guardrail/{id}/version/{v}/apply`; `GET`/`POST /async-invoke…`.
  pydantic-ai calls Converse, ConverseStream and CountTokens
  (`models/bedrock.py` 1090, 1391, 1394) and InvokeModel for embeddings
  (`embeddings/bedrock.py` 671).
- No runtime route returns a credential. `StartAsyncInvoke` writes output to
  an S3 URI the caller names (`s3Uri`, `bucketOwner`); IAM governs it (open
  question).
- Model ids given as ARNs carry `%2F` and are refused by the allowlist (D16),
  as `credential-sets.md` notes.

**Control plane (`bedrock.{region}.amazonaws.com`): left out.** pydantic-ai
does not call it. It has no route that returns a credential: Bedrock API keys
are IAM service-specific credentials on the IAM host, and short-term keys are
presigned locally from SigV4 credentials
([Bedrock API keys](https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html),
read for `credential-sets.md`). Its writes are the risk (service model,
verified): `CreateModelCustomizationJob`, `CreateModelImportJob`,
`CreateModelInvocationJob`, `CreateEvaluationJob` and `CreateCustomModel` pass
a `roleArn` for Bedrock to assume; `PutModelInvocationLoggingConfiguration`
sends every prompt and response to a bucket; `PutEnforcedGuardrailConfiguration`
and the guardrail routes change account guardrails;
`CreateFoundationModelAgreement`, `PutUseCaseForModelAccess`,
`CreateProvisionedModelThroughput` and marketplace endpoints commit spend. If
it is wanted, it is a second host with `GET /**` only, as the Hugging Face hub
(D157).

**STS and IAM need no deny rule.** They are not credentialed hosts, and the
host table refuses a `sigv4` injection on them, so the proxy process cannot sign for
them. A request the agent sends there goes through a blind tunnel signed with
the placeholder and fails at AWS. A test pins that `credential.put` refuses
`sigv4` on `sts.amazonaws.com`, `sts.{r}.amazonaws.com` and
`iam.amazonaws.com`.

## 4. Forwarded headers

| Header | Fate | Why |
|---|---|---|
| `Authorization`, `X-Amz-Date`, `X-Amz-Security-Token`, `X-Amz-Content-Sha256` | dropped, replaced by the proxy process's own (no token, no content hash) | D23; the client's values are placeholders |
| `Content-Type`, `Accept`, `User-Agent` | forwarded headers, as today | `Accept` and `Content-Type` carry InvokeModel's `contentType`/`accept` |
| `X-Amzn-Bedrock-Accept`, `-Trace`, `-GuardrailIdentifier`, `-GuardrailVersion`, `-PerformanceConfig-Latency`, `-Service-Tier` | **added to the provider headers** | InvokeModel and InvokeModelWithResponseStream header members (service model, verified); none carries a credential |
| `amz-sdk-invocation-id`, `amz-sdk-request`, `X-Amzn-Trace-Id` | dropped | SDK retry and tracing metadata; nothing in the service model reads them (inference) |

With an authorizer the provider headers are dropped (D143), so a Bedrock
credential with an authorizer loses the `X-Amzn-Bedrock-*` options. The preset
takes no authorizer (D144). The seam contract is unchanged: the signature
is attached after the decision, as every injection is.

## 5. The credential record

- **Secret:** the bytes `{access key id}:{secret access key}`. Key ids are
  `[\w]` only ([GetAccessKeyInfo](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetAccessKeyInfo.html),
  verified) and secret keys are base64 characters (inference), so the first
  `:` splits them. One ciphertext per credential, `docs/formats.md`
  unchanged. Region is not in the secret; it comes from the host.
- **Injection:** `{host, scheme: "sigv4"}`, `name` absent.
- **`credential.put` checks** (and each `credential.put_many` item): every
  injection of the credential is `sigv4` or none is; each `sigv4` host is in
  the host table; `name` is empty; the opened secret is `AKIA[A-Z0-9]{12,124}`,
  `:`, then 1–128 of `A-Za-z0-9/+=` (inference for the secret's alphabet). The
  proxy process already opens the ciphertext at put (`CheckCiphertext`), so a bad
  shape fails at put, not at the first request.
- **Record MAC:** no impact. `sigv4` is a new value of the existing `scheme`
  member; `name` stays absent; no member is added, so stored credentials keep
  their MAC and the canonical record shape is the same.
- **Is the key id a secret?** Not in AWS's model: anyone with AWS credentials
  gets its account id from `sts:GetAccessKeyInfo` (page above), and a
  presigned URL carries it in the clear (`X-Amz-Credential=AKIA…`,
  [create-signed-request](https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html)).
  **Recommendation: keep it in the ciphertext anyway.** It costs nothing,
  keeps account identifiers out of `state.json`, admin reads and the audit
  log, and keeps the injection shape. The tap dialog shows the ciphertext
  hash as for every credential.
- **Page form:** the preset asks for a region (text, checked by the region
  pattern) and fills the host; two secret fields, "Access key ID" and
  "Secret access key", joined with `:` into one secret before sealing; a key
  id starting `ASIA` is refused next to the field before any tap.
- **Scrub wire forms** (`WireForms`): the request's signature (64 hex), the
  secret access key, the access key id. Longest is 64, so `keep` is 63, below
  today's bearer forms. AWS error bodies can echo a key id (inference), so it
  is scrubbed although it is not a secret.
- **Fetch:** `internal/fetch` calls `Inject`, which refuses a scheme it cannot
  attach there; a `sigv4` credential is never fetched with (fail closed).

## 6. Setup lines

The preset carries (D163):

- `env`: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`; placeholder
  `scro` (accepted by boto3, verified).
- `setup`:

```
export AWS_CA_BUNDLE="$SSL_CERT_FILE"
export AWS_DEFAULT_REGION={region}
export AWS_REGION={region}
```

- `AWS_CA_BUNDLE`: botocore ignores `SSL_CERT_FILE` and uses certifi unless
  it is set (`botocore/configprovider.py` 59, `httpsession.py` 103–110), and
  urllib3 verifies the TLS proxy with the same bundle when no proxy bundle is
  configured (`urllib3/connection.py` 943–966, verified). `SSL_CERT_FILE` is
  the system-roots-plus-proxy-CA bundle (D95), so blind tunnels to other AWS
  hosts still verify.
- `AWS_DEFAULT_REGION`: botocore 1.42.63 reads the region only from it
  (`configprovider.py` 56). With only `AWS_REGION`, `BedrockProvider()` raises
  `UserError` "You must provide a `region_name`" (verified).
  `credential-sets.md` printed `AWS_REGION` alone, which boto3 ignores.
  `AWS_REGION` is for other SDKs (inference).
- `{region}` is new: the page fills it from the credential's `sigv4` host.
  When a token's Bedrock credentials name several regions, the page prints
  neither region line, plus a comment saying to pass `region_name`.
- `HTTPS_PROXY` with the machine token as password works: botocore builds
  `Proxy-Authorization: Basic` from the proxy URL (`httpsession.py` 252–258).
- Real `AWS_SESSION_TOKEN`, `AWS_BEARER_TOKEN_BEDROCK` or `~/.aws/credentials`
  left on the machine are a leak until sequester removes them; the
  final step text names them. Setup lines cannot `unset` (D163 shapes).

## 7. Tests

- **Signer vectors** (`internal/sigv4`, pure): inputs and expected
  `Authorization` generated once with botocore's `SigV4Auth` at a fixed time
  with the AWS documentation example key, committed as testdata like
  `docs/testdata/vectors.json`: `Converse` with `%3A` in the path, a body,
  `ListAsyncInvokes` with a query needing re-encoding, `InvokeModel` with
  `X-Amzn-Bedrock-*` headers, an empty body. Plus host-table and secret-parse
  tables: every rejected host (`sts`, `iam`, a wrong suffix, a bad region),
  `ASIA`, no `:`, empty parts.
- **Fake upstream** (integration, `httptest.NewTLSServer`): recomputes the
  canonical request **from the bytes it received** with the generated test
  key, and fails on a mismatch, a missing signed header, a client
  `Authorization`, `X-Amz-Date` or `X-Amz-Security-Token` reaching it, a scope
  other than `{region}/bedrock`, or a date off the injected clock. Its
  answers carry the key id, secret and signature, which must come back
  redacted. A `converse-stream` answer is real event-stream frames written
  one at a time; the test reads the first through the proxy before the
  upstream writes the second (the D141 test, binary framing).
- **Real boto3 and pydantic-ai through the test build** (`e2e/testkit`, as the
  local e2e): `SCRO_PROXY_TEST_UPSTREAM` maps `bedrock-runtime.us-east-1.amazonaws.com`
  to a fake Bedrock that verifies with botocore's own `SigV4Auth` (an
  implementation independent of the Go signer). The agent side is a Python
  with boto3 and pydantic-ai, given by a variable and skipped when absent (as
  `test-js` without `node`), with the setup lines' environment only:
  `converse`, `converse_stream`, `invoke_model` with headers, `count_tokens`,
  `BedrockConverseModel` streaming; the bidirectional route → `403`; locked
  vault → `503`; no key, signature or header value in the log or the client's
  output. Never a real credential (`agent_docs/testing.md`).
- **Live smoke**, manual: one `converse` and one `converse_stream` against
  real Bedrock with a scoped IAM user, measuring the event-stream lag.

## 8. Phased build plan

Each phase ends with `make check` green and lands on `main` (D125).

1. **Signer and scheme.** `internal/sigv4` (canonical request, host table,
   secret parse; standard library only, so no dependency entry); `store.SchemeSigV4`;
   `credential.put`/`put_many` checks; `Inject` takes the body hash and clock
   for `sigv4`; `WireForms` adds the signature; `X-Amzn-Bedrock-*` provider
   headers; vectors and fake-upstream tests. `DECISIONS.md`: scheme and
   record, scope from host, long-term keys only, headers, placeholder key pair.
2. **Preset and page.** `bedrock` preset with a `{region}` host template in
   `GET /v1/presets`; credential form region field and two secret fields;
   setup lines with `{region}`; `brokeradmin` and `scro-proxy-testkit`
   learn `sigv4`.
3. **End to end.** The boto3 and pydantic-ai run of section 7; measure the
   event-stream hold-back and, if it lags, message-aligned release.
4. **Live smoke** with a real key, by David.
5. **Docs and CE.** `../GLOSSARY.md`: `injection` and `wire form` name `sigv4`
   and the signature. `docs/ARCHITECTURE.md`: injection table, presets,
   forwarded headers. `docs/deploy.md`: IAM policy and NTP.
   `credential-sets.md`: its `bedrock` bearer row points here. PRODUCT.md's
   AWS line is David's to amend.

## Open questions for David

1. Control-plane host: leave out (recommended), or add it `GET`-only?
2. Placeholder key pair only (recommended), or also print `AWS_BEARER_TOKEN_BEDROCK`?
3. Long-term `AKIA` keys only, refusing `ASIA` at put (recommended)?
4. Ship with the line-based scrub and measure (recommended), or build message-aligned event-stream release first?
5. Key id inside the ciphertext (recommended) or in plain text as the injection `name`?
6. `StartAsyncInvoke`, which writes to an S3 URI the caller names: allow under `* /**` (recommended, IAM governs) or deny?
7. `.env` import: pair `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (and region) into one Bedrock credential now, or later?
8. Live smoke: which AWS account and IAM user?
