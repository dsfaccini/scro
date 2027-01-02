# Seam contract

What the gate process needs from the proxy process: the seam. This file owns
the wire format. The proxy PM owns this file, and the gate PM signs off each
change. Change both sides in the same commit (C10).

## 1. Authorize call

A credential may carry a gate, which its preset names (C4). For every
request that matches that credential's allowlist, the proxy process asks the
gate before it attaches the credential. One gate process runs every gate: the
proxy process reads its base URL from `SCRO_PROXY_GATE_URL` and the seam
secret from `SCRO_PROXY_SEAM_SECRET` or `SCRO_PROXY_SEAM_SECRET_FILE`.
Credentials that carry the same gate may
form a credential group (proxy D106): when several members match one request,
the proxy process offers them all in one call and the gate picks the one to
attach. The byte-level formats are in `proxy/docs/formats.md` ("Request
hash", "Deny shapes"); this section mirrors them.

```
POST {SCRO_PROXY_GATE_URL}/v1/authorize
Authorization: Bearer {seam secret}
Content-Type: application/json

{
  "request_id": "req_…",            // proxy-generated, unique
  "gate": "github",                 // the gate the candidates share
  "agent_id": "laptop-claude",      // from the machine token
  "agent_addr": "203.0.113.7",      // the agent connection's peer IP: unmapped, no port, no zone
  "credential_ids": ["github-acme", "github-alice"],   // the candidates: sorted, distinct, at least one
  "credential_stamps": { "github-acme": "…", "github-alice": "…" },   // each candidate's credential stamp
  "method": "PUT",
  "url": "https://api.github.com/repos/o/r/pulls/12/merge",   // https://{host}{request-target}, exactly as sent upstream
  "headers": { "content-type": "…", "accept": "…" },        // the forwarded set plus the gate's declared headers, lower-case names
  "body_b64": "…",                  // first 64 KiB of the body by default (1 MiB on github, azure and ssbroker), or up to body_preview_limit when configured, base64url without padding
  "body_truncated": false,
  "body_sha256": "…",               // lower-case hex SHA-256 of the full body; "" when streamed
  "body_streamed": false,           // true only on a stream route: the body is not read yet
  "body_preview_limit": 262144,     // optional: effective preview cap in bytes (4 KiB to 4 MiB) when configured away from the gate's built-in default
  "signing": null                   // or { "service": "bedrock", "region": "us-east-1", "service_model": "bedrock-runtime" }
}
```

- `gate` is a gate id, `^[a-z][a-z0-9]{0,31}$`: the gate every candidate
  carries. The gate process routes the call on it alone, never on the URL's
  host.
- `credential_ids` has one element when no group applies.
- `credential_stamps` maps each candidate, and nothing else, to its
  credential stamp: lowercase hex of the first 16 bytes of SHA-256 over the
  credential record's sealed secret (`ciphertext`, `proxy/docs/formats.md`),
  32 characters. Every seal draws a fresh nonce, so the stamp changes exactly
  when the secret is sealed and stored again, the same secret included, and
  stays through a change that keeps the sealed secret. Equal stamps mean the
  same sealed secret. The proxy process attaches the record whose stamp it
  sent: the stamps and the secret it opens come from one read of the store.
  It lets the gate notice a secret stored again, such as an AWS key pair
  replaced by one in another account. It is not part of `request_hash`,
  which covers what goes upstream.
- `agent_addr` is a hint: behind an L4 proxy it is the proxy's address.
  The gate stores it with an approval and warns on the approval page when the
  person approves from the same address (gate D222): in red when only one machine
  has that address or the browser is a desktop one, quietly when a phone
  shares a home network's public address with the agent.
- Every field is required. A call the gate process cannot decode, such as one
  without `gate`, `credential_ids` or `agent_addr`, with a `gate` that is
  not a gate id, or with a header name that is not a lower-case HTTP token,
  is denied with 502, `pending_approval` `false` (the `malformed` deny).
- A call for a gate the gate process does not run is denied with `status`
  403, `content_type` `text/plain`, `body` exactly
  `scro: this gate process runs no gate <id>` and `pending_approval`
  `false`, and recorded in the gate audit
  log as a decision with reason `no-gate` (C13). A gate the gate process runs
  answers for any URL; its classifier denies a host it does not serve.
- `body_preview_limit` is optional: present when the proxy process configured
  the gate's request-body preview cap away from its built-in default (`1 MiB`
  on `github`, `azure` and `ssbroker`, `64 KiB` on every other gate), via
  `SCRO_PROXY_BODY_PREVIEW_LIMIT` or `SCRO_PROXY_GATE_{ID}_BODY_PREVIEW_LIMIT`
  (C-configurable-body-preview-cap). It is an integer in bytes from `4096`
  (`4 KiB`) to `4194304` (`4 MiB`). When absent, the gate process uses the
  gate's built-in default. The gate process refuses any call whose
  `body_preview_limit` is out of range, whose decoded `body_b64` exceeds the
  effective cap, or whose `body_truncated` is `true` with a decoded length
  different from the effective cap (except streamed calls, mail previews, and
  trimmed `mcp` calls), and bounds the HTTP authorize request body to
  `1 MiB + ceil(4 MiB * 4 / 3)`. It is not part of `request_hash`. Shared
  contract vectors: `proxy/docs/testdata/body_preview_limits.json`.
- `signing` is the row of the sigv4 host table for the URL's host
  (`proxy/docs/design/aws-proxy.md` §3): the signing name as `service`, the
  region, and the service model, botocore's service name. Each of
  `service`, `region` and `service_model` matches `^[a-z0-9-]{1,64}$`. It is
  non-null exactly when the gate is `aws`, and `null` for every other gate. The gate
  classifies by `service_model` and never parses the host for it. It is not
  part of `request_hash`, since it is a function of the URL's host.
- `ask_rule` is optional: present when a credential without a service gate
  matched one of its ask rules and routed the call to the generic gate
  `route` (`docs/design/credential-prompts.md` §6),
  holding the matched rule formatted as `METHODS HOST/path`. It is not part of
  `request_hash`.
- `google_account` is optional: present on every call of the gate
  `googleworkspace`, the email address of the account the credential signed
  in as, from its record (`google_grant`, `proxy/docs/formats.md`). It is not
  part of `request_hash`.
- `mail` is optional: the mail preview, present on every call of the gate
  `googleworkspace` whose request carries a message. `body_b64` is then `""`
  and `body_truncated` `true`, while `body_sha256` still covers the exact
  upstream bytes. It is not part of `request_hash`. "Mail preview" below gives
  its shape.
- `instance_id` is optional: present when the proxy process verified an
  immutable instance identity under `agent_id` (`fleet_id`), either
  `jwt:<trust_id>:<key>` from a `jwt_trust` exchange (`docs/design/jwt-trust.md`
  §3) or `fw:<token_id>:g_<group>` / `fw:<token_id>:g_<group>/m_<member>` from
  a verified `Scro-Key-Proof` on a key-bound forwarder connection
  (`docs/design/hardware-machine-identity.md`). The gate persists it on
  approvals and audit records, uses its group prefix (`fw:<token_id>:g_<group>`)
  for group grants, and matches exact or group blocks with it (§7). It is not
  part of `request_hash`.
- `display_hint` is optional: sanitized, untrusted display text (a WAG
  `nickname`, `sandbox_name`, or local session label from `scro run --label` /
  `SCRO_SESSION_LABEL`), at most 80 Unicode code points with no control or
  invisible characters. The gate shows it boxed as untrusted display-only text
  on approvals and History and never matches it in policy rules, grants, or
  blocks. It is not part of `request_hash`.
- The forwarded header set is fixed: `accept`, `content-type`,
  `content-encoding`, `user-agent`, `x-github-api-version`, `graphql-features`,
  `git-protocol`, `if-match`, `if-none-match`, `if-modified-since`, `range`.
  Never `Authorization`. Every name in `headers` is a lower-case HTTP token,
  so an `x-amz-meta-*` name with `_` or `.` passes. A gate may add declared
  headers (C5); the call carries those the request has, and `request_hash` covers them, with the
  label unchanged (C10). The gate `gcp` declares `anthropic-beta`,
  `x-goog-request-params`, `x-goog-user-project`,
  `x-upload-content-length` and `x-upload-content-type`
  (`proxy/internal/gcp` `DeclaredNames`); its `signing` is `null`, and it
  classifies by host and path. The gate `googleworkspace` declares
  `x-goog-request-params`, `x-goog-user-project`, `x-upload-content-length`
  and `x-upload-content-type` (`proxy/internal/workspace` `DeclaredNames`,
  `proxy/docs/testdata/googleworkspace_headers.json`); its `signing` is
  `null`. The gate `azure` declares `commandname`,
  `parametersetname` and `x-ms-client-request-id` (`proxy/internal/azure`
  `DeclaredNames`), which `az` sends; the last differs on every request, so
  the gate leaves the three out of what identifies a retry. Its `signing` is
  `null`. The gate `mcp` declares `last-event-id`,
  `mcp-protocol-version` and `mcp-session-id` (`proxy/internal/mcp`
  `DeclaredNames`, `proxy/docs/testdata/mcp_headers.json`); `mcp-session-id`
  is redacted in request records (§5). A `gate: "route"` call on
  `registry.npmjs.org` carries `npm-otp` and `npm-auth-type`
  (`proxy/internal/npm` `DeclaredNames`); `npm-otp` is redacted in request
  records (§5). On `gate: "mcp"` calls, two optional
  fields are excluded from `request_hash`: `mcp_schema_sha256` (passively
  observed canonical `inputSchema` SHA-256 from `tools/list` on the same
  `(credential_id, stamp, toolName)`) and `mcp_trimmed_fields`
  (`[{ path, bytes, sha256 }]`, sorted RFC 6901 pointers, at most 256, when
  Go's `mcp.PreparePreview` structurally trimmed oversized string leaves out
  of a `POST` body over the gate's preview cap (`64 KiB` by default) while keeping `body_sha256` over the exact
  raw upstream bytes). The gate `cloudflare` declares the names of
  `proxy/docs/testdata/cloudflare_headers.json` (`proxy/internal/cloudflare`
  `DeclaredNames`), which a credential with no gate on `api.cloudflare.com`
  sends too; its `signing` is `null`. On an R2 S3 host it declares the names
  and the prefix `x-amz-meta-` of `proxy/docs/testdata/r2_headers.json`
  instead (`proxy/internal/sigv4` `R2DeclaredNames`), where
  `x-amz-content-sha256` is present only on a streamed call and holds the
  body's declared SHA-256; `signing` is `null` there too
  (`docs/design/cloudflare.md` §7.8). One of the former,
  `cf-preview-upload-config-token`, carries a preview session's token: the
  call carries it whole and `request_hash` covers it, and the request record
  keeps it by name only (section 5). The AWS gate declares the names and the
  one prefix in `proxy/docs/testdata/aws_headers.json`. They are
  `x-amz-target`, then every input member of the service models at the
  gate's pinned botocore version whose `location` is `header` or `headers`,
  less the forwarded set, `content-length`, the S3 Object Lambda headers
  (`x-amz-fwd-*`, `x-amz-request-route`, `x-amz-request-token`), and the
  header members that are secret members on the gate's reviewed list: the
  SSE-C key headers (`x-amz-server-side-encryption-customer-*`,
  `x-amz-copy-source-server-side-encryption-customer-*`), `x-amz-mfa` and
  `x-amz-bucket-object-lock-token`. The rule reads that list, never the
  models' `sensitive` flag. At botocore 1.44.15 that is 84 names and the
  prefix `x-amz-meta-*`; `internal/sigv4` `DeclaredNames` holds the names.
  The proxy process signs each one it sends. A forwarded or declared header
  that appears more than once, but User-Agent, whose lines are joined with a
  space (C89), is refused with `400`; for the prefix, each
  distinct name under it is checked.
- On a sigv4 host the proxy process offers one AWS candidate. When several
  credentials match or the token holds another under distinct access key
  placeholder names, the SigV4 access key ID in `Authorization` must pick
  exactly one token-held credential that matches the request. The proxy signs
  an allowed request with the candidate (C-aws-placeholder-selection).
- On a sigv4 host the proxy process refuses, before the call, a request that
  carries an `x-amz-*`, `x-amzn-*` or `smithy-protocol*` header that is not
  declared and not one the proxy replaces (`x-amz-date`, `x-amz-content-sha256`,
  `x-amz-security-token`) or drops (`x-amz-user-agent`, `x-amzn-trace-id`). It
  also refuses with `400` any `smithy-protocol` header, `x-amz-target` off a
  `json` row, an `Accept` media range naming `application/cbor` or `+cbor` on
  any AWS row, a `Content-Type` naming `application/cbor` or `+cbor` off S3,
  and any path other than `/` on a `query`, `ec2` or `json` row. It refuses the
  request rather than drop the header: without `x-amz-copy-source`, a
  `CopyObject` becomes a `PutObject` of an empty body. Other headers outside
  the set are dropped, as with any gate (proxy D23, D143).
- On `api.cloudflare.com` the proxy process refuses, before the call, any
  `cf-*`, `tus-*` or `upload-*` header that is not declared, the R2 key
  headers `r2-access-key-id` and `r2-secret-access-key`, and a
  `content-encoding` on any request but an R2 object put
  (`docs/design/cloudflare.md` §7.6, §7.7). A pass route
  (`proxy/internal/passroute`), such as Cloudflare's upload-token routes and
  a Storage upload session, or Slack's `POST` to an upload URL,
  `files.slack.com/upload/v1/*`, never reaches the gate. Of several matching
  Cloudflare credentials, the proxy process offers only the one whose
  placeholder the request carries (C348), so the gate `cloudflare` sees one
  candidate.
- On `backboard.railway.com` the gate `railway` sees one candidate: a
  token's one Railway credential, whatever credential header the request
  carries or lacks, or of several, the one whose placeholder the request
  carries; a request with no credential header gets the one under
  `RAILWAY_TOKEN`, else `RAILWAY_API_TOKEN`, and any other request is
  refused before the call
  (`docs/design/railway.md` §7.1). The gate
  `railway` declares no header: `x-source` and the CLI's other attribution
  headers are dropped (§7.4).
- On `api.fly.io`, `api.machines.dev`, `registry.fly.io` and `fly.io` the gate `fly`
  declares the names of `proxy/docs/testdata/fly_headers.json`
  (`proxy/internal/fly` `DeclaredNames`): `fly-machine-lease-nonce`,
  `fly-force-instance-id` and `content-range`; flyctl's other headers are
  dropped. Of several matching Fly credentials, the proxy process offers
  only the one whose placeholder the request carries, after `FlyV1` or
  `Bearer` (`docs/design/fly.md` §5.1), so the gate `fly` sees one
  candidate.
- On `slack.com` and `files.slack.com` the gate `slack` declares no header.
  Of several matching Slack credentials, such as a bot's and a user's token,
  the proxy process offers only the one whose placeholder the request
  carries; one match is the candidate, whatever the request carries. So the
  gate `slack` sees one candidate. Every verb reaches it, and the path and
  the query as sent: the allowlist ignores case, a trailing slash, a repeated
  slash and percent-encoding, so the gate matches `/api/{method}` exactly and
  denies any other spelling.
- On `api.polar.sh` the gate `polar` declares the names of
  `proxy/docs/testdata/polar_headers.json` (`proxy/internal/polar`
  `DeclaredNames`): `polar-version`, which picks the API version. The gate
  allows a webhook endpoint read only from the version whose answer leaves
  the signing secret out.
- The gate `ssbroker` has no fixed host: each credential of the preset
  `ss-broker` names its own broker's admin host. The gate declares no header.
  It gets the ten admin routes of `proxy/internal/ssbroker` `Routes`, sees one
  candidate, and refuses any other method or path, and a body that arrives cut.
- On `api.hetzner.cloud`, on `api.polar.sh`, on a broker's admin host (`ssbroker`), on Tier-1 direct LLM hosts (`llm`), on remote MCP
  hosts (`mcp`), and on any future HTTP gate, the proxy process likewise
  selects one candidate by placeholder when several credentials match
  (`docs/design/credential-selection.md`) (C-placeholder-selection-default),
  including `scro-mcp-<credential_id>` for `mcp_oauth` credentials; one match
  is the candidate whatever the request carries. Named PostgreSQL operations
  (`pg`) route on `pg.scro.agent/mcp/<target_id>` by target contract and
  operation kind and always send one candidate. Only `github` sends multiple
  credential-group members to the gate process.
- On a sigv4 host the proxy process also refuses query authentication, an
  `aws-chunked` body, a `content-encoding` on any host but S3, an S3 bucket
  name with a reserved suffix, a query string on a query, ec2 or json protocol
  host, and a path, query or signed header value with no single canonical
  form (`aws-proxy.md` §4). The gate never sees such a request.
- For the AWS gate, `body_b64` carries the Query protocol's form body
  (`Action=…&Version=…`) and the JSON protocols' body, the bytes the agent
  sent. The proxy process parses neither. A body over the gate's preview cap
  (`64 KiB` by default) arrives with `body_truncated: true`.
- `body_streamed` is `true` exactly for a request on a stream route: on a row
  of `proxy/internal/streamroute`, a registry blob upload's `PATCH` or `PUT`
  on `registry.fly.io`, `/v2/{app}/blobs/uploads/{upload id}`
  (`docs/design/fly.md` §7), or a `PUT` of an object on an R2 S3 host that
  declares its body's length and SHA-256, whose digest the call carries in
  `x-amz-content-sha256` and the proxy process checks as the bytes pass
  (`docs/design/cloudflare.md` §7.8). The proxy process asks before it reads the body
  and on `allow` streams it upstream, with no 64 MiB cap. Such a call carries
  `body_b64` `""`, `body_truncated` `true` and `body_sha256` `""`, and its
  `request_hash` and body HMAC take `-` in place of the body SHA-256. The
  gate allows a streamed call only on a route its classifier marks
  streamed, and denies any other. Every other call carries `false` and the
  body fields as above. A gate process built before the field ignores it and
  refuses a streamed call's empty `body_sha256`, so a streamed call fails
  closed there.
- The seam secret is sent raw as the bearer token.

Response, `200 OK` always, at most 1 MiB:

```
{ "decision": "allow", "credential_id": "github-acme", "request_hash": "…" }
{ "decision": "allow", "credential_id": "fly-main", "request_hash": "…", "created_id_path": ["id"] }
{ "decision": "deny", "status": 403, "content_type": "application/json", "body": "…", "pending_approval": false }
```

- `credential_id` must be one of `credential_ids`. The gate picks it from the
  policy's credential map (gate D182): the credential mapped to the one owner the
  request acts on, the read credential for a read it cannot route, or the only
  candidate when the map does not name it. Otherwise it denies.
- `request_hash` is lower-case hex of
  `SHA-256("egress-broker/v2/request" ‖ LF ‖ credential_id ‖ LF ‖ METHOD ‖ LF ‖ url ‖ LF ‖ (name ":" value LF for each header, sorted by name) ‖ LF ‖ body_sha256)`,
  with `-` in place of `body_sha256` on a streamed call.
  The proxy process recomputes it over what it is about to send with that
  credential; a missing or different hash, or a `credential_id` that is
  missing or not a candidate, fails closed with 503. Test vectors:
  `proxy/docs/testdata/request_hash.json`, which the gate's tests read in
  place.
- `created_id_path` is optional, on an `allow` only: one to four member names
  that lead to the id of what this create makes, in the service's JSON answer.
  The gate sends it for a create approved with a teardown grant. The proxy
  process then reports the outcome ("Create outcome" below). A proxy process
  built before the field ignores it and reports nothing, so no delete goes
  through on the grant.
- `deny` needs `status` 400 to 599 and a `content_type` that is a valid header
  value. The proxy process returns `status`, `content_type` and `body` to the agent
  verbatim and never contacts upstream.
- Two denies may carry `status` 200, so the agent's client prints the reason
  (proxy D111, gate D187):
  - `POST` to the path `/graphql`: `content_type` exactly `application/json`,
    `body` a strict JSON object whose only key is `errors`, a non-empty array
    of objects each with a string `message`. `gh` prints it.
  - `POST` to a path ending in `/git-receive-pack`: `content_type` exactly
    `application/x-git-receive-pack-result`, `body` at most 64 KiB of
    pkt-lines ending in the only flush: a report-status of `unpack ok` and one
    or more `ng <ref> <reason>`, no `ok` line, inside side-band-64k band 1 when
    the push asked for it. git prints `[remote rejected] … (<reason>)`.

  The gate answers every deny of these two requests this way, except a push
  whose ref updates it cannot read or whose rejection would pass 64 KiB,
  which keeps its 403.
- `pending_approval` is required on every `deny` and absent from every
  `allow`. It is the JSON boolean `true` when a pending approval names this
  call as its request id, because the deny opened that approval or joined
  it: an AWS ask refusal, a GitHub hold that ended while its approval was
  still pending (reason `waiting` in
  `gate/apps/web/src/server/authorize/flow.ts`), or a hold the proxy process
  aborted while its approval was still pending (reason `abandoned`), whose
  answer the proxy process never delivers. Otherwise it is `false`, on every
  other deny path too: the `403` `no-gate` plain-text deny, the `502`
  `malformed` deny and the `503` internal deny included.
  A deny without it, with any value but `true` or `false`, or an `allow`
  that carries it is an invalid answer: the proxy process denies with 503
  and attaches nothing. The proxy process reads it only to order its request
  table (§5).
- A deny for a call whose `signing` is not null is never status 200. Its
  `status` is 400 to 499 but not 429, which botocore's default retry mode
  retries. Its `content_type`, `body` and code follow the protocol of the
  host's table row exactly, and its body is at most 64 KiB of valid UTF-8
  (`proxy/docs/formats.md` "Deny shapes"):

  | Protocol | `content_type` | `body` | `{code}` |
  |---|---|---|---|
  | query | `text/xml` | `<ErrorResponse xmlns="{xmlNamespace}"><Error><Type>Sender</Type><Code>{code}</Code><Message>{message}</Message></Error><RequestId>{request_id}</RequestId></ErrorResponse>` | `AccessDenied` or `ScroApprovalPending` |
  | ec2 | `text/xml` | `<Response><Errors><Error><Code>{code}</Code><Message>{message}</Message></Error></Errors><RequestID>{request_id}</RequestID></Response>` | `AccessDenied` or `ScroApprovalPending` |
  | json | `application/x-amz-json-{jsonVersion}` | a strict JSON object whose only members are the strings `__type` = `{code}` and `message` | `AccessDeniedException` or `ScroApprovalPending` |
  | rest-json | `application/json` | the same object | `AccessDeniedException` or `ScroApprovalPending` |
  | rest-xml | `application/xml` | `<Error><Code>{code}</Code><Message>{message}</Message><RequestId>{request_id}</RequestId></Error>` | `AccessDenied` or `ScroApprovalPending` |

  `{xmlNamespace}` is the row's and `{request_id}` the call's own. A message
  is 1 to 4096 Unicode code points once decoded (XML entities, or JSON
  string escapes), with no control character (Unicode `Cc`: C0, DEL and C1)
  but LF. In XML it is text with `&`, `<` and `>` written as `&amp;`, `&lt;`
  and `&gt;`, and no other entity: quotes go raw, and `&quot;` or `&apos;`
  is refused. The AWS gate's `answers.ts` escapes exactly those three, then
  cuts the message to at most 4096 characters, never inside an entity
  (`gate/docs/design/aws-gate.md` §5). Its output is within the bound, since
  decoding only shortens it.
- Any other deny for such a call fails closed with 503. That includes the
  gate process's `no-gate` deny (`text/plain`, `scro: this gate process runs
  no gate aws`) from a gate process that does not run `aws`, and its `502`
  for a call it cannot decode. A `HEAD` deny is sent without its body. The
  vectors are `proxy/docs/testdata/aws_denies.json`, which the AWS gate's
  `answers.ts` vectors must match.
- A deny for a call of the gate `gcp` or `googleworkspace` is never status 200. Its `status` is
  400 to 499 but not 429, which Google's clients retry; its `content_type`
  is `application/json`; its `body`, at most 64 KiB of valid UTF-8, is
  Google's error object and nothing else:
  `{"error":{"code":{status},"message":"scro: …","status":"{name}","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"{reason}","domain":"scro.dev"}]}}`,
  where `{name}` is the google.rpc code name of `{status}` (`gcp.StatusName`)
  and `{reason}` is `SCRO_DENIED`, `SCRO_LOCKED` or `SCRO_APPROVAL_PENDING`.
  An ask refusal, and only one, adds `"metadata":{"approval":"apr_…"}` to the
  detail. The message follows the AWS rules above and starts `scro: `. Any
  other deny for such a call fails closed with 503
  (`proxy/internal/gate/gcpdeny.go`, `docs/design/google-cloud.md` §3). The
  vectors are `proxy/docs/testdata/gcp_denies.json` and
  `googleworkspace_denies.json`.
- A deny for a call of the gate `azure` has the `status` 403, which the Azure
  SDKs never retry; its `content_type` is `application/json`; its `body`, at
  most 64 KiB of valid UTF-8 with no key twice, is Azure's error object and
  nothing else: `{"error":{"code":"{code}","message":"scro: …"}}`, where
  `{code}` is `ScroDenied`, `ScroLocked`, or `ScroApprovalPending` for an ask
  refusal. The message follows the AWS rules above and starts `scro: `. Any
  other deny for such a call fails closed with 503
  (`proxy/internal/gate/azuredeny.go`). The vectors are
  `proxy/docs/testdata/azure_denies.json`, which the gate's deny answers must
  match.
- A deny for a call of the gate `cloudflare` to an R2 S3 host takes the AWS
  shape of the rest-xml protocol above, with its rules, though the call's
  `signing` is `null`. To any other host it is never status 200. Its
  `status` is 400 to 499 but not 429, which Wrangler retries; its
  `content_type` is `application/json`; its `body`, at most 64 KiB of valid
  UTF-8 with no key twice, is Cloudflare's v4 envelope and nothing else:
  `{"success":false,"errors":[{"code":{code},"message":"scro: …"}],"messages":[…],"result":null}`,
  where `{code}` is `9403`, or `9428` for an ask refusal, whose one error,
  and only it, adds `"meta":{"approval":"apr_…"}`. Each entry of `messages`
  is `{"code":{code},"message":"scro: …"}`. Every message follows the AWS
  rules above and starts `scro: `. Any other deny for such a call fails
  closed with 503 (`proxy/internal/gate/cloudflaredeny.go`,
  `proxy/docs/formats.md` "Deny shapes", `docs/design/cloudflare.md` §7.4).
  The vectors are `proxy/docs/testdata/cloudflare_denies.json`, which the
  gate's deny answers must match.
- A deny for a call of the gate `railway` takes the shape the Railway CLI
  prints on the call's route, and is never status 200
  (`proxy/internal/gate/railwaydeny.go`, `proxy/docs/formats.md` "Deny
  shapes", `docs/design/railway.md` §7.2). On `railway up`'s upload,
  `POST /project/{id}/environment/{id}/up`, `status` is `400` and `body`
  exactly `{"message":"scro: …"}`. On any other route `status` is 400 to 499
  but not 429, and `body` is GraphQL's error envelope and nothing else:
  `{"data":null,"errors":[{"message":"scro: …","extensions":{"code":"SCRO_DENIED"}}]}`,
  whose `code` is `SCRO_APPROVAL_PENDING` for an ask refusal, whose
  extensions, and only its, add `"approval":"apr_…"`. Both: `content_type`
  `application/json`, at most 64 KiB of valid UTF-8 with no key twice, and
  a message that follows the AWS rules above, starts `scro: ` and holds
  neither `not authorized` nor `project token not found` in any case, which
  the CLI reads as a login or token failure. Any other deny for such a call
  fails closed with 503. The vectors are
  `proxy/docs/testdata/railway_denies.json`, each with the method and URL
  that pick its shape, which the gate's deny answers must match.
- A deny for a call of the gate `fly` takes the shape flyctl prints on the
  call's route (`proxy/internal/gate/flydeny.go`, `proxy/docs/formats.md`
  "Deny shapes", `docs/design/fly.md` §5.3). On `POST
  https://api.fly.io/graphql`, `status` is `200` and `body` GraphQL's error
  envelope and nothing else, as the gate `railway`'s with its codes. On
  `registry.fly.io`, `status` is `403` and `body`
  `{"errors":[{"code":"DENIED","message":"scro: …"}]}`, whose one error adds
  `"detail":{"approval":"apr_…"}` for an ask refusal and only for it. On
  any other route, `status` is `403` and `body`
  `{"error":"scro: …","status":"scro_denied"}`, or for an ask refusal, and
  only it, `{"error":"scro: …","status":"scro_approval_pending","approval":"apr_…"}`.
  All: `content_type` `application/json`, at most 64 KiB of valid UTF-8 with
  no key twice, and a message that follows the AWS rules above and starts
  `scro: `. Any other deny for such a call fails closed with 503. The vectors
  are `proxy/docs/testdata/fly_denies.json`, each with the method and URL
  that pick its shape, which the gate's deny answers must match.
- A deny for a call of the gate `hetzner` takes Hetzner Cloud's v1 error
  envelope (`proxy/internal/gate/hetznerdeny.go`, `proxy/docs/formats.md`
  "Deny shapes"): `status` 400 to 499 except `429`, `content_type`
  `application/json`, at most 64 KiB of valid UTF-8 with no key twice, and
  `{"error":{"code":"scro_denied"|"scro_approval_pending","message":"scro: …"}}`
  with a message that follows the AWS rules above and starts `scro: `. Any
  other deny for such a call fails closed with 503.
- A deny for a call of the gate `slack` takes the Web API's error shape
  (`proxy/internal/gate/slackdeny.go`, `proxy/docs/formats.md` "Deny
  shapes"): `status` `200` on `slack.com` and `403` on `files.slack.com`,
  `content_type` `application/json`, at most 64 KiB of valid UTF-8 with no
  key twice, and
  `{"ok":false,"error":"scro_denied","response_metadata":{"messages":["[ERROR] scro: …"]}}`,
  whose `error` is `scro_approval_pending` for an ask refusal and only for
  it. The one message, after `[ERROR] `, follows the AWS rules above and
  starts `scro: `. Any other deny for such a call fails closed with 503. The
  vectors are `proxy/docs/testdata/slack_denies.json`, each with the URL that
  picks its status, which the gate's deny answers must match.
- A deny for a call of the gate `ssbroker` takes the broker's error shape
  (`proxy/internal/gate/ssbrokerdeny.go`, `proxy/docs/formats.md` "Deny
  shapes"): `status` 400 to 499 except `429`, `content_type`
  `application/json`, at most 64 KiB of valid UTF-8 with no key twice, and
  `{"error":"scro_denied"|"scro_approval_pending","message":"scro: …"}` with a
  message that follows the AWS rules above and starts `scro: `. Any other deny
  for such a call fails closed with 503.
- A deny for a call of the gate `polar` takes Polar's error shape
  (`proxy/internal/gate/polardeny.go`, `proxy/docs/formats.md` "Deny
  shapes"): `status` 400 to 499 except `429`, `content_type`
  `application/json`, at most 64 KiB of valid UTF-8 with no key twice, and
  `{"error":"ScroDenied","detail":"scro: …"}`, whose `error` is
  `ScroApprovalPending` for an ask refusal and only for it. `detail` follows
  the AWS rules above and starts `scro: `. Any other deny for such a call
  fails closed with 503. The vectors are
  `proxy/docs/testdata/polar_denies.json`, which the gate's deny answers must
  match.
- A deny for a call of the gate `mcp` (`proxy/internal/gate/mcpdeny.go`,
  `proxy/docs/testdata/mcp_denies.json`) takes `content_type`
  `application/json`, at most 64 KiB of valid UTF-8 with no key twice, and
  either: HTTP `200` strict JSON-RPC 2.0 `CallToolResult`
  (`{"jsonrpc":"2.0","id":…,"result":{"isError":true,"content":[{"type":"text","text":"scro: …"}]}}`)
  on JSON-RPC requests, or HTTP `400` to `499` (except `429`) JSON-RPC 2.0
  error object (`{"jsonrpc":"2.0","id":null,"error":{"code":…,"message":"scro: …"}}`)
  on malformed or transport refusals. Every message follows the AWS rules
  above and starts `scro: `. Any other deny fails closed with 503.
- For the gate `mcp`, `body_b64` stays within the gate's effective preview cap
  (`64 KiB` by default, or `SCRO_PROXY_BODY_PREVIEW_LIMIT` /
  `SCRO_PROXY_GATE_MCP_BODY_PREVIEW_LIMIT` up to `4 MiB`). On `POST` bodies
  larger than that cap (up to `64 MiB`), the proxy validates the entire body strictly as a
  single JSON-RPC 2.0 object (rejecting batch arrays, duplicate keys at any
  depth, trailing bytes, depth `> 64`, or missing `jsonrpc`/`method` with
  `403`) and structurally trims oversized string leaves outside `/jsonrpc`,
  `/id`, `/method`, `/params/name`, and `/params/uri` to `""` largest-first
  (`proxy/internal/mcp/preview.go`). It sets `body_truncated: true` and lists
  each trimmed leaf in optional `mcp_trimmed_fields`
  (`[{ path, bytes, sha256 }]`, sorted by RFC 6901 pointer, at most 256,
  excluded from `request_hash` because `body_sha256` commits to the exact raw
  bytes). Declared headers are `last-event-id`, `mcp-protocol-version` and
  `mcp-session-id` (`proxy/docs/testdata/mcp_headers.json`), and
  `mcp_schema_sha256` is optional: the passively observed canonical
  `inputSchema` SHA-256 from `tools/list` on the same
  `(credential_id, stamp, toolName)`, excluded from `request_hash`.
- The gate may hold the call. The proxy process waits up to
  `SCRO_PROXY_GATE_TIMEOUT` (default 120 s, must exceed the gate's hold of
  90 s).
- When the agent's connection or the unlock window closes, the proxy process
  aborts the call and never forwards an `allow` that arrives after the close
  (proxy D120, C-recheck-before-attach).
  The gate then stops holding, consumes no approval and spends no grant, so
  approving later lets one retry through.
- The gate process keeps an idle connection open for 5 s. The proxy process
  closes its idle connections to the gate process after 2 s, so no call goes
  out on a connection the gate process is closing: the transport would not
  resend the POST.
- Timeout, connection error, non-200, a body over 1 MiB or one that fails to
  parse → the proxy process denies with 503 and never attaches the credential.
- The proxy process buffers the full request body before it calls the gate,
  and forwards exactly the bytes it buffered.
- Without `SCRO_PROXY_GATE_URL` the proxy process has no gate process. A
  credential with a gate is still stored, and each request that would use it
  gets `503` without a call (proxy D113).

### Create outcome

After a create whose `allow` carried `created_id_path`, the proxy process
reports what came back, before the agent reads the service's answer:

```
POST {SCRO_PROXY_GATE_URL}/v1/create-outcome
Authorization: Bearer {seam secret}
Content-Type: application/json

{ "request_id": "req_…", "status": 201, "resource_id": "148e…" }
{ "request_id": "req_…", "status": 201, "ambiguous": true }
```

- `status` is the service's, or 0 when no answer arrived.
- `resource_id` is the string at the path, or the whole number above 0 there,
  as text. The proxy process reads it only from an answer of status 200 or
  201, in at most 64 KiB of one JSON object, with no non-empty `errors` and no
  `success` other than `true`.
- `ambiguous` is `true` when such an answer holds no such id, when the proxy
  process cannot read its encoding, and when no answer arrived.
- The report carries nothing else of the answer, which can hold a secret. It
  changes nothing in what the agent gets.
- The gate process answers `200` with `{"state": …}`: `tracked`, `untracked`
  (also for a `resource_id` that does not match
  `^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`), or `unknown` for a request it waits for no report of, a second report
  included. It answers `400` to a report it cannot read, `401` to a wrong seam
  secret and `503` with none set.
- The proxy process tries once, for at most 5 s, and logs a failure. When
  the gate process stored no report, the delete asks the person.

### Mail preview

The gate `googleworkspace` and the person read a message from the `mail`
member, which the proxy process parses from the request's body
(`proxy/internal/workspace` `ParseMail`). The agent's exact bytes go upstream.

```
{
  "draft_id": "r-1",                // absent when the request names none
  "thread_id": "…",                 // absent when the request names none
  "label_ids": [],
  "message": {                      // null when drafts.send names a draft and no content
    "from": [{ "name": "Ana", "address": "ana@example.com" }],   // name absent when empty
    "to": [], "cc": [], "bcc": [], "reply_to": [],
    "subject": "…",
    "text": "…", "text_truncated": false,       // the inline text/plain parts
    "html_text": "…", "html_truncated": false,  // the visible text of the inline text/html parts; html_text absent with none
    "link_hosts": ["example.com"],              // hosts the HTML parts link to or load from, sorted, unique
    "attachments": [{ "name": "r.pdf", "type": "application/pdf", "bytes": 4821, "sha256": "…" }]
  },
  "fingerprint": "…"                // lowercase hex SHA-256; "" when message is null
}
```

- The requests are `POST` `/gmail/v1/users/{userId}/` + `messages`,
  `messages/send`, `messages/import`, `drafts` and `drafts/send`, and `PUT`
  `drafts/{id}`; each as JSON with the message base64url-encoded in `raw`, or
  under `/upload` with `uploadType=media` or `uploadType=multipart`.
- The whole `mail` member is at most 64 KiB of JSON. Only the two texts are
  ever cut. A message whose addresses, subject, link hosts and attachments do
  not fit is refused.
- An attachment is every part that is not inline `text/plain` or `text/html`,
  a calendar invitation in a `multipart/mixed` among them; `bytes` and
  `sha256` are of its decoded content and `name` may be `""`. An inline text
  part with a name is in both the text and the attachments, as mail clients
  show it.
- `link_hosts` holds the host of every address the HTML parts open or load:
  links, forms, `<base href>`, a `Content-Base` or `Content-Location` header,
  images and other remote resources, a meta refresh and style sheets.
  `html_text` holds the content of `textarea`, `title`, `xmp` and `plaintext`
  as text, tags included.
- `fingerprint` covers what a recipient gets: every header but `Date`,
  `Message-ID`, `MIME-Version`, the transfer encoding and the MIME boundary,
  and each part's type,
  name, disposition and decoded content. Two builds of one message share it.
  It leaves out the draft, thread and label ids.
- The proxy process refuses, before the call and with the next step, a message
  two readers could read two ways: a repeated address, subject or MIME
  header, a CR alone anywhere or an LF alone among CRLF headers (lines that all
  end in LF pass), a header line that is not UTF-8 or holds a control
  character, an address that does not parse or is not ASCII, a name that reads
  as a list of addresses, a transfer encoding it does not read, MIME that
  does not parse, a charset other than UTF-8, US-ASCII, ISO-8859-1 or
  windows-1252, a JSON member or query parameter it does not know, and `raw`
  beside an upload. It also refuses a resumable Gmail upload, whose message
  would arrive after the decision, and:
  - a `boundary` or `charset` in RFC 2231 form (`boundary*`, `boundary*0`), a
    parameter given twice or both plain and in that form, one that does not
    decode, and a backslash before anything but `"` or `\`;
  - text before the first or after the last MIME boundary, except the note
    "This is a multi-part message in MIME format." or "This is a multipart
    message in MIME format." before the first;
  - a `multipart/alternative` version whose body is not `text/plain` or
    `text/html`, such as XHTML, AMP or a calendar;
  - an attachment whose `filename` and `name` differ, or whose name is empty,
    does not decode or holds a bidirectional override; a disposition other
    than `attachment` and `inline`; and `message/external-body` and
    `message/partial`, whose content is not in the message;
  - in HTML, a link whose host scro cannot read, a `srcdoc` attribute, and a tag or comment that starts inside a
    conditional comment, a `noscript`, or a raw text element of a part with
    `svg` or `math`, and ends after it;
  - a header that changes who gets the message, an answer, a bounce or a
    receipt, or that offers a link: `Sender`, `Return-Path`, `Errors-To`,
    `Resent-*`, `Disposition-Notification-*`, `Return-Receipt-To`,
    `Mail-Followup-To`, `List-*`, `Archived-At` and their kin (`notShown` in
    `proxy/internal/workspace/message.go`).
- Any other header passes, and neither the gate nor the person sees it:
  `In-Reply-To`, `References`, `Importance`, `X-Mailer`, `Thread-Topic`, an
  `X-*` header scro does not know. All of them count in `fingerprint`.
- The vectors, requests with their preview or refusal, are
  `proxy/docs/testdata/googleworkspace_mail.json`.

## 2. Read-through fetch

The gate reads GitHub with the vaulted token through the proxy process: what a GraphQL
node id names, a PR's base and head, labels, the default branch, and for the
approval page a PR's changed files, CI at a commit, and a branch compared with
a commit, tree by tree, names and object ids only (`Resolver`,
`gate/packages/core/src/github/resolver.ts`). The AWS gate reads account
configuration the same way (`gate/docs/design/aws-gate.md` §8).
`proxy/docs/ARCHITECTURE.md` ("Gate and read-through fetch") owns the
details; this section mirrors them.

```
POST {fetch listener}/v1/fetch
Authorization: Bearer {seam secret}
{"credential_id": "github-acme", "method": "GET" | "POST", "url": "https://…", "body_b64": "…", "x_amz_target": "…", "expected_bucket_owner": "…"}
→ 200 {"status": 200, "headers": {…}, "body_b64": "…", "credential_stamp": "…"}
```

- The fetch listener has its own port (`SCRO_PROXY_FETCH_ADDR`, default `:8082`)
  on an internal network. The bearer is the seam secret, raw. Without a gate
  process there is no seam secret, and every fetch gets `401`.
- The named credential must carry a gate, or else carry no service gate and
  at least one `ask` rule (which uses the generic gate `route`, whose default
  fetch paths are `/api/v2/device/*` and `/v1/servers/*` and the Polar item paths in `route.DefaultFetchPaths`,
  `GET` only). The
  `hetzner` gate's default fetch path is `/v1/servers/*` (`GET` only), and
  the `polar` gate's are the single items in `polar.DefaultFetchPaths`. A
  Polar fetch carries no `polar-version`. The
  fetch uses that gate's fetch shape and fetch budget:
  `SCRO_PROXY_GATE_{ID}_FETCH_QUERIES`, `_FETCH_PATHS` and
  `_FETCH_GET_PER_MINUTE`, and for the AWS gate `_FETCH_OPERATIONS` and
  `_FETCH_SUBRESOURCES` instead of `_FETCH_QUERIES`, with `{ID}` the gate id
  in uppercase, e.g. `SCRO_PROXY_GATE_GITHUB_FETCH_PATHS` or
  `SCRO_PROXY_GATE_ROUTE_FETCH_PATHS`. The gate `slack` takes the budget
  alone, since its lookups are fixed (below). `{ID}` must be a gate some preset names,
  `route`, or `llm`, or the proxy process does not start. When
  `SCRO_PROXY_GATES_FILE` is set instead of `SCRO_PROXY_GATE_*` environment
  variables, the proxy process reads those lists from that file at start and
  reloads them on `SIGHUP`, keeping the previous lists if the file does not
  parse (`docs/design/upgrade-robustness.md` §3.3, Q7).
- `credential_id` follows the policy's credential map (gate D185): a lookup in a
  repo reads with the credential of the repo's owner, else the read
  credential; a node, label or viewer lookup tries the read credential, then
  each mapped one. While the policy maps none, every lookup reads with
  `SCRO_GATE_PROXY_CREDENTIAL_ID`, else with the one credential with the
  GitHub gate the credential read (§8) names, else with none, and fails
  (C149).
- The envelope is strict JSON with no keys but these, all strings. `body_b64`
  is base64url without padding both ways. `url` is an absolute `https` URL in
  normal form. `x_amz_target` is present exactly when the URL host is a json
  protocol host of the sigv4 host table, and absent otherwise.
  `expected_bucket_owner` is optional, exactly 12 ASCII digits, and only on an
  S3 subresource `GET` (below); malformed, or on a fetch of any other shape,
  it is refused with `400`. The proxy process sends it as
  `x-amz-expected-bucket-owner`, signed, so S3 answers `403 AccessDenied`
  when another account owns the bucket. As a header value it reaches neither
  the log nor the audit record.
- `credential_stamp` in the `200` answer is the credential stamp (§1) of the
  record whose secret the fetch attached, read with that secret, for every
  gate.
- Off the sigv4 host table, `POST` goes only to the gate's GraphQL path,
  without a query string: `/graphql/v2` for the gate `railway`, `/graphql`
  for every other gate. Its body is a JSON
  object with `query` and optionally `variables` (object or null) and
  `operationName` (string or null), no other or duplicate keys. The SHA-256 of
  `query` must be in the gate's `SCRO_PROXY_GATE_{ID}_FETCH_QUERIES` (gate D44).
  The proxy process does not parse GraphQL and does not check variables.
- A `GET` path must match the gate's `SCRO_PROXY_GATE_{ID}_FETCH_PATHS`
  (path globs). An empty list refuses every `GET`. The globs match the path alone,
  so a `GET` URL carries no query string, not even a bare `?`: the proxy
  process answers `403` "a fetch GET URL carries no query string" (proxy
  D116), but for the S3 shape, the lookups of the gates `googleworkspace` and
  `slack` below, and the gate `azure`, whose `GET` carries
  exactly one `api-version` to `management.azure.com` and reads only the
  paths `azure.FetchAllowed` names. The gate builds each `GET` path from
  names it checked, and `brokerRest` refuses to send one with `?` or `#`.
- For the gate `googleworkspace` a fetch is one of two `GET`s, each checked as
  a whole URL and then against the credential's allow and deny rules; the
  gate has no fetch paths or queries to set:
  `https://www.googleapis.com/drive/v3/files/{fileId}?supportsAllDrives=true`
  and
  `https://www.googleapis.com/calendar/v3/calendars/{calendarId}/events/{eventId}`.
  The proxy process attaches the access token it exchanges the credential's
  Google root for, the same one an agent's request gets, never the root, and
  answers `503` when Google gives none. Each fetch spends the budget and
  leaves a `fetch.get` audit record. The gate `gcp` makes no fetch.
- The gate `slack` reads with a closed list of `GET`s on
  `https://slack.com`, each matched byte for byte (`proxy/internal/slack`
  `IsLookup`), and any other fetch gets `403`:
  - `/api/auth.test` and `/api/team.info`, with no query string;
  - `/api/conversations.info?channel={id}&include_num_members=true`, in that
    order, with `{id}` `[CDG][A-Z0-9]{8,}`;
  - `/api/users.info?user={id}`, with `{id}` `[UW][A-Z0-9]{8,}`;
  - `/api/files.info?file={id}`, with `{id}` `F[A-Z0-9]{8,}`.

  The credential's rules apply too. Slack answers its own errors with `200`
  and `"ok": false`, which goes back as it is, so the gate reads `ok`, not
  `status`. The `fetch.get` audit record names the path without the query.
- For the AWS gate the fetch signs with the credential's `sigv4`
  injection, and each shape names its service model
  (`proxy/docs/design/aws-proxy.md` §9). A host of the sigv4 host table takes
  only a credential with the gate `aws` whose every injection is `sigv4`, and
  the URL names it in lower case with no port:
  - an operation fetch, `POST /` with no query string, to a query or json
    protocol host. Its operation is on
    `SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS` (`iam:GetRole`,
    `sts:GetCallerIdentity`, `secretsmanager:GetResourcePolicy`, …). For
    query, the body is a strict form: `&`-separated `name=value` pairs whose
    names hold only `A-Z a-z 0-9 - . _ ~`, raw, each once in any case, and
    whose values hold those and `%XX` escapes, so no raw `+`, with that
    `Action` and the row's `Version`; other parameters are free. For json, the envelope's
    `x_amz_target` is `{target prefix}.{Operation}` and the body a strict
    JSON object;
  - a `GET` with no query string whose path matches an entry
    `{service model}:{glob}` of `SCRO_PROXY_GATE_AWS_FETCH_PATHS`, the service
    model a rest-json one (`bedrock:/logging/modelinvocations`);
  - an S3 `GET` whose query is exactly one bare key on
    `SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES`. Off the gate `slack`, this is the one
    query string a fetch `GET` may carry (amends proxy D116). Path style or
    virtual-hosted, on an S3 or bucket host the credential names; the path is canonical
    (`aws-proxy.md` §5) and names a bucket, and an object key only with
    `acl` (`GetObjectAcl`).

  The proxy sets the content type from the protocol and `X-Amz-Target` from
  the envelope. `serve` stops on an operation that is not a `Get`, `List` or
  `Describe` read, one that returns a secret, a credential or command output
  (`never_fetch` in `proxy/docs/testdata/aws_floor.json`, matched in any
  case), a subresource
  outside `acl`, `policy`, `policyStatus`, `publicAccessBlock` and
  `ownershipControls`, a path entry without a rest-json service model, and a
  `_FETCH_QUERIES` for the gate `aws`; the fetch listener checks the floor
  again on each fetch.
- Fetch `GET`s spend a fetch budget per gate:
  `SCRO_PROXY_GATE_{ID}_FETCH_GET_PER_MINUTE` (default 60, the gate
  `cloudflare`'s too, C356; the gate `railway`'s 20), refilled at that
  rate. An empty bucket answers `429` "fetch GET budget exhausted" with
  `Retry-After` in whole seconds (proxy D117). Before it forwards a
  budgeted `GET`, the proxy process appends a `fetch.get` record, which names
  the credential's `gate`, to its vault audit log; if that write fails it
  answers `503` "audit log unavailable" and sends nothing (proxy D118). A `POST` off the sigv4 host table is neither budgeted nor audited, but the gate `railway`'s: it reaches
  only the persisted GraphQL documents, which return no file contents.
- Every fetch of the gate `railway`, `POST` included, spends the gate's
  fetch budget, and before it sends, a `POST` appends `fetch.call` with the
  operation `graphql:{lowercase hex SHA-256 of query}`: its lookups are all
  `POST`s against Railway's hourly limit, which the person's own CLI and
  dashboard share (`docs/design/railway.md` §8.3). When an answer is a `429`
  or carries `x-ratelimit-remaining` under 50, the proxy process returns it
  and stops the gate's fetches for `retry-after` seconds, else until
  `x-ratelimit-reset`, else a minute, at most an hour; a fetch meanwhile
  gets `429` "fetch paused: the upstream rate limit is under the floor"
  with `Retry-After`, before the budget.
- Every AWS fetch, `POST` included, spends the gate's fetch budget, and
  before it sends, appends `fetch.call` (an operation fetch, with its
  `operation`) or `fetch.get` (a `GET`, with `subresource` for the S3 shape)
  to the vault audit log. The proxy withholds an IAM, STS or SSM answer that
  carries a new credential or is partial (the mint guard) and answers `502`
  "upstream answer withheld".
- Both must also pass the credential's allow and deny rules. Redirects are not
  followed. It works only while the vault window is open.
- The gate process ships the GitHub and AWS gates' lists in
  `gate/deploy/proxy-gate.env.example`, generated from
  `gate/packages/core/src/github/read-through.ts`,
  `gate/packages/core/src/aws/lookup.ts` (the AWS lookups,
  `gate/docs/design/aws-gate.md` §8) and
  `gate/apps/web/src/server/github/read-through/broker-env.ts`. The GitHub gate `GET`s a repo,
  `/repos/*/*`, for its default branch, which a push to any branch needs,
  and a pull request, `/repos/*/*/pulls/*`, for its state, auto-merge, head
  branch and labels, which every push to a frozen branch checks, so that a
  spent GraphQL quota does not block pushes (C182, C225); and otherwise only what
  GraphQL cannot read: a release by id, `/repos/*/*/releases/*`, since
  GraphQL has no release target; one Actions or agent variable, for its
  value now (gate D178); the compare of two commits, for a small PR's patch on
  the approval page (spar-07 H8); a workflow by its id, for its file path,
  since `gh workflow run` names a workflow by id (persona-02 §1); and the
  `.github/workflows/` listing and files of a repo's default branch, for
  chatops discovery (spar-07 H5).
- The compare path returns code (spar-08 §5). Whoever holds the seam secret
  alone can read the code and history of every repo any vaulted token
  sees, by comparing any two commits of it, up to GitHub's 300 files per
  compare. Every other fetch but the workflow files returns names, ids,
  metadata, a PR's title and body, release notes or variable values. What bounds the compare: no
  query string on a `GET`, so no paging; the `GET` budget; and the audit record per `GET`, so a leak shows as
  a spike in the vault audit log. The gate itself fetches a patch only when
  it opens an approval for a merge, an auto-merge or an approving review of
  at most 300 changed lines. The workflow paths return code too, but only
  `.github/workflows/` of the default branch: a leaked secret reads every
  workflow file the vaulted tokens see, within the same bounds. The gate reads
  them only when the signed-in person asks for chatops discovery, at most 31
  `GET`s a repo. A leaked secret is answered by rotating it
  (`gate/docs/deploy/vm.md`, "Operate").
- Errors are `{"error": "…", "code": "…"}` (`code` present on authenticated
  refusals): `400` malformed, `401` bad secret (no
  `code`), `403` refused (`credential_unknown`, `credential_retired`,
  `credential_without_gate`, `gate_not_configured`, `fetch_path_refused`,
  `fetch_query_refused`, `allowlist_refused`), `429` budget exhausted or fetches
  paused (`budget_spent`), `503` vault locked (`vault_locked`), credential or
  audit log unavailable, `502` upstream failed or answer withheld. The gate treats each, and any
  upstream status but `200`, as a failed lookup, and does not retry it
  inside one authorize call. A failed lookup never turns a decision into
  `allow` (`gate/docs/ARCHITECTURE.md`).
- One AWS exception: an upstream `404` on an S3 lookup reads as "none", not
  failed, when the XML error body's `<Code>` is the one its row names:
  `NoSuchBucketPolicy`, `NoSuchPublicAccessBlockConfiguration` or
  `OwnershipControlsNotFoundError` (`gate/docs/design/aws-gate.md` §8, C71).
  `NoSuchBucket` and every other code stay a failed lookup.

## 3. Agent identity

Each machine token carries a stable `agent_id` the person chose when minting
it. The proxy process sends it on every authorize call.

The CLI and MCP server reach the gate process at the proxy process's one agent
host (`SCRO_PROXY_AGENT_HOST`, e.g. `scro.agent`). The agent API belongs to the
gate process, not to one gate. The proxy process forwards `/v1/agent/` paths
to `SCRO_PROXY_GATE_URL`, except that `serveAgent` intercepts
`POST /v1/agent/mcp/authorize` and translates it into `POST /v1/authorize`
(recording the proxy request record so stdio approvals verify identically to
remote HTTPS MCP requests). It drops client `X-Scro-*` headers, and adds
`X-Scro-Agent-Id`, `X-Scro-Agent-Addr`, `X-Scro-Agent-Credentials`,
for an ephemeral token or forwarder session `X-Scro-Instance-Id`,
`X-Scro-Timestamp` and `X-Scro-Signature`. It serves the intake routes under
`/v1/intake/` and `POST /v1/mcp/enroll-intent` (in `serveKeys`) itself, and
forwards nothing under those routes: the gate process never sees an intake's
code, key or upload. Forwarder sessions (any connection carrying `instance_suffix` or an
explicit `allowed_credential_ids` subset in `Scro-Key-Proof`) are refused
`403 subsession_forbidden` on `/v1/intake/*` and non-GET `/v1/credential-*`,
`/v1/ssh-key-offers*`, `/v1/ssh-target-offers*`, and `/v1/pg-target-offers`,
and their `X-Scro-Agent-Credentials` carries only the intersection with
`allowed_credential_ids`. Any other path on an authenticated agent-host
connection gets `403`. On `CONNECT scro.agent:443` with
`Proxy-Authorization: Basic enroll:offer`, the proxy listener exposes only the
three unauthenticated `/v1/machine-offers/{challenge,status}` and
`POST /v1/machine-offers` endpoints (bounded, rate-limited; other paths get
`404`, wrong methods `405`, query strings `400`) for hosts that can reach only
`:8080`. `proxy/docs/formats.md`
("Agent signature") defines the HMAC; its key derives from the seam secret:

```
key = HMAC-SHA256(seam secret, "egress-broker/v1/agent-key")
msg = "egress-broker/v3/agent" ‖ LF ‖ machine name ‖ LF ‖ agent addr ‖ LF ‖
      agent credentials ‖ LF ‖ timestamp ‖ LF ‖ METHOD ‖ LF ‖
      path-and-query ‖ LF ‖ hex(SHA-256(body))
```

An ephemeral token's or forwarder session's call signs its instance id too,
under the label `scro/v1/agent-instance` with the same key, the instance id
after the machine name (`proxy/docs/formats.md`, "Agent signature";
`docs/design/jwt-trust.md` §3; `docs/design/hardware-machine-identity.md`).

`X-Scro-Agent-Credentials` carries the calling token's stored credentials that
carry a gate, plus `route:id` for stored ungated credentials with ask rules, as
sorted, unique `gate:id` pairs joined by `,`, or empty when none. The gate
process answers 401 to a call
without `X-Scro-Agent-Addr` or `X-Scro-Agent-Credentials`, and to a
missing, bad, repeated or more than 60 s old signature, and serves only the
signed agent's own proposals and approvals: an instance's own approvals for a
call with an instance id, and only approvals without one for a call without
it. It answers 503 "scro restarted
after this call was signed; send it again" to a valid signature whose
timestamp is before the gate process started: a previous process may have
seen it, and the proxy process signs in whole seconds, so a call in the
second the gate process started gets it too (C443).

## 4. Passkey list

The gate process verifies its ceremonies against the proxy process's one
passkey list (C2, `docs/design/ui-merge.md` §1). It reads the list from the
fetch listener, the passkey read:

```
GET {fetch listener}/v1/passkeys
Authorization: Bearer {seam secret}
→ 200 {"passkeys": [{"credential_id": "…", "name": "iPhone", "public_key": "…", "alg": -7, "kind": "unlocks", "backup_eligible": true, "ios_device_enrolled": true, "created_at": "2026-11-01T09:30:00Z"}]}
```

- The bearer is the seam secret, raw, as for `/v1/fetch`. A missing or wrong
  bearer, or no gate process, gets `401`. Only `GET`; any other method gets
  `405`.
- `credential_id` and `public_key` are base64url without padding.
  `public_key` is the passkey's SPKI DER, `alg` `-7` (ES256) or `-8`
  (Ed25519) (`docs/formats.md`). `kind` is `"unlocks"` or `"approves only"`,
  the passkey kind. `name` is the name the person gave the passkey, which the
  gate's pages show for it. `backup_eligible` is the BE flag its registration
  carried, `true` for a passkey that can sync and `false` for one on this
  device only, and absent for a passkey stored before the proxy process read
  it (C280). `app` is `true` for a scro app passkey, and `ios_device_enrolled`
  for one that paired or set up a known iPhone; each is absent otherwise.
  `created_at` is RFC 3339. The list is in
  `state.json` order, and holds no other member: no sign count, PRF salt,
  wrapped vault key or record MAC.
- On the review demo, the passkey read reports `"approves only"` for app
  passkeys added by the demo switch. The gate uses that kind from the same
  verified record it uses to check each assertion. Those passkeys can still
  unlock the vault (`docs/design/native-app.md` §8.3).
- **Only verified records.** A record MAC needs the vault key (proxy D48,
  D76), so the proxy process serves the list as last verified while unlocked.
  The first unlock since the process started checks every record MAC and the
  state MAC, and every later passkey change made while unlocked is verified
  too. While locked the proxy process serves that list, without a passkey
  removed while locked (C-cancel-while-locked). After a
  restart, or after `vault.setup`, and before the first unlock, it answers
  `503` `{"error": "passkey list not verified since the proxy process
  started; unlock the vault"}`. It never serves a record a `state.json`
  writer added, which would make that writer a signer of the gate's
  ceremonies.
- The read spends no fetch budget and writes no vault audit record. The
  proxy process logs one line per read: the status and the number of
  passkeys, never a key.
- **Fail closed:** the gate process treats any status but `200`, and a body
  it cannot decode, as a failed read, and then every verification that needs
  the list fails, approvals, policy signing and sign-in included.

## 5. Relay

The vault page runs the gate's ceremonies through the vault listener (C3).
[`docs/vault-relay.md`](vault-relay.md) fixes the relay names and the JSON the vault page and
the gate process exchange; this section fixes the transport.

```
POST {vault origin}/v1/relay/{name}              vault page → proxy process
Content-Type: application/json

POST {SCRO_PROXY_GATE_URL}/v1/vault/{name}       proxy process → gate process
Authorization: Bearer {seam secret}
X-Scro-Vault-Origin: {SCRO_PROXY_VAULT_ORIGIN}
Content-Type: {the vault page's}
```

- `{name}` must be on the proxy process's fixed list, the names of
  `vault-relay.md` §1; any other name gets `404`. A name is one path segment,
  `^[a-z][a-z0-9._-]{0,63}$`.
- **Request:** a `Content-Type` whose media type is `application/json`, else
  `415`, and a body of at most 64 KiB, the gate's own API bound, else `413`.
  Both are refused before anything is forwarded. Of the browser's headers the
  proxy process forwards only `Content-Type`: no cookie, `Origin` or
  `Authorization`. It adds the seam secret as the bearer and
  `X-Scro-Vault-Origin`, the configured vault origin; on
  `settings.skip_approval_done` it also adds `X-Scro-Vault-Principal` with the
  authenticated passkey's `EffectivePrincipalID` (never a header from the
  browser). Its HTTP client adds only `Content-Length`, `Accept-Encoding` and
  its own `User-Agent`.
- **Response:** the gate's status and body pass through unchanged when the
  body is `application/json` and at most 1 MiB, the gate's `{error, message}`
  refusals included. The proxy process sends them with `Content-Type:
  application/json` and the vault page's security headers
  (`docs/ARCHITECTURE.md`, "Admin API"). No header of the gate's reaches the
  browser, `Set-Cookie` included, and a redirect is not followed.
- Any other content type, a bigger body, a status outside 200 to 599, a
  connection error or a timeout gets `502`. The timeout is 30 s, above the
  15 s `approval.finish` may wait. Once the body is read, the vault listener
  holds the call's connection 40 s, past its usual 30 s read and write
  timeouts, so the page gets the answer or the `502`.
- Without a gate process (`SCRO_PROXY_GATE_URL` unset), a name on the list
  gets `503`.
- The relay's own refusals use the gate's error shape, `{"error": code,
  "message": text}`: `400 bad_request`, `401 read_tap_needed`,
  `401 device_proof_required`, `401 proof_expired`, `401 proof_replayed`,
  `403 device_proof_invalid`, `403 device_confirmation_required`,
  `403 passkey_removed`, `403 bad_assertion`, `403 ceremony_mac_invalid`,
  `403 ui_key_bind_required`, `403 ui_bind_nonce_mismatch`,
  `403 gate_key_mismatch`, `404 not_found`, `409 fence_mismatch`,
  `409 not_set_up`, `413 too_large`, `415 unsupported_media_type`,
  `502 gate_failed`, `502 gate_incompatible`, `503 fence_mismatch`,
  `503 fence_unavailable`, `503 fence_uncertain`, `503 no_gate_process`,
  `503 passkeys_unavailable`.
- In `fenced` and `reset_pending` modes, the relay returns `503 fence_mismatch`
  immediately without probing `GET /api/health` or forwarding. In `enforced`
  mode, the proxy process probes the gate process's `GET /api/health` before
  forwarding, forwards `X-Scro-Relay-Scope` on `approval.deny_scoped.begin`,
  and forwards `X-Scro-Enforcement-Generation` plus `X-Scro-Device-Auth` (on
  ordinary `.finish` calls) or `X-Scro-Scoped-Deny-Auth` (on
  `approval.deny_scoped.finish`, which sets no read cookie); ordinary `.begin`
  calls forward neither `X-Scro-Enforcement-Generation` nor
  `X-Scro-Relay-Scope`.
- The relay forwards the bodies unchanged (C3, proxy D26). For a successful
  finish, the proxy process verifies the request's assertion against
  the listed passkey before setting its read cookie (C302). The gate process
  verifies the ceremony and applies the change. The proxy
  process logs one line per call: the name (empty for a name not on the
  list), the status and a result code; a call the gate process failed adds a
  line with the error. No line carries a body or a header value.
- `/v1/vault/*` on the gate process takes only the seam secret. The gate
  process refuses a call whose `X-Scro-Vault-Origin` differs from its own
  `SCRO_GATE_VAULT_URL` origin, so a misconfiguration fails closed; then every
  assertion's `clientDataJSON.origin` must equal it, and its host is the RP ID.

### What the proxy process holds for the vault page

The vault listener serves these to the vault page, which checks the gate's
facts against them (`gate/docs/design/vault-page-rendering.md` §2).

- **Request record.** For every authorize call, the proxy process keeps every
  member of the call but the body, `body_sha256` and `credential_stamps`
  (section 1: `request_id`, `gate`, `agent_id`, `agent_addr`,
  `credential_ids`, `method`, `url`, `headers`, `body_truncated`,
  `signing`), plus the body HMAC (`formats.md`, "Body HMAC"), when the call
  went out and whether it is still held: held from the moment the
  call goes out until it returns, with an answer or an error. A declared
  header that carries a session's token or a one-time password,
  `cf-preview-upload-config-token` (`proxy/internal/cloudflare`
  `CredentialNames`), `mcp-session-id` (`proxy/internal/mcp`
  `CredentialNames`) or `npm-otp` (`proxy/internal/npm` `CredentialNames`), keeps its name with the
  value `[scro:redacted]`, since the vault page shows the record's headers
  (C344). `url` is kept byte for byte as sent
  upstream, so the page can compare it with intent version 3's
  `request.sentUrl` exactly (`vault-relay.md` §4). A call answered `allow`
  leaves the table when it returns: no pending approval needs it, since the
  allow either consumed the approval or had none.
  - The table lives in memory. Each record lives 1 h plus
    `SCRO_PROXY_GATE_TIMEOUT` from its call on both wall time and the
    suspend-aware continuous clock, so under monotonic wall time it outlives
    every approval the call opened (the gate opens one during the call, and a
    pending approval lives 1 h). Under a backward NTP step, however, the
    continuous clock can expire the record before the gate's wall-clock
    approval deadline passes; when that happens, the request record read (§11)
    answers `{"kept": false, "reason": "expired"}` so the gate expires the
    approval as a normal deadline expiry rather than claiming a proxy restart.
    When a later call joins the approval, the approval names that call instead
    (C21), whose record is younger. Records aged out by TTL in the current
    proxy process are remembered in a bounded in-memory FIFO ring of at most
    `MaxRecords` (16 384) expired request IDs so §11 distinguishes TTL expiry
    from a proxy restart; if more than 16 384 records age out by TTL before the
    gate polls an older expired ID, that ID rolls off the ring and falls back
    to `{"kept": false}` without `reason` (§11).
  - The table holds at most 16 384 records and 32 MiB of them, measured as
    the length of the URL, the header names and values, and the other
    strings, plus 256 bytes each. Past either bound it evicts the oldest
    record that is neither held nor answered with `pending_approval: true`,
    then the oldest of those. The newest record an approval names is the last
    of its calls to go. The count covers a gated call a second for the whole
    hour several times over; the byte bound caps the worst case, since one
    record's URL and headers may take a 64 KiB request head.
  - `GET /v1/requests/{request_id}` answers one record once the vault has
    verified its passkey list. The browser needs a vault read cookie or a
    direct TLS connection from a peer in the configured private approval
    range. The 128-bit `request_id` names the record.

    ```
    → 200 {"request_id": "req_…", "gate": "github", "agent_id": "…", "agent_addr": "203.0.113.7",
           "credential_ids": ["…"], "method": "PUT", "url": "https://…", "headers": {"accept": "…"},
           "body_hmac": "…", "body_truncated": false, "signing": {…} | null,
           "instance_id": "fw:AAECAwQFBgc:g_team/m_1", "display_hint": "reviewer",
           "arrived_at": "2026-11-01T12:00:00Z", "held": true, "viewer_addr": "198.51.100.4" | null}
    ```

    `instance_id` and `display_hint` are optional (omitted when empty).
    `arrived_at` is RFC 3339 in UTC. `held` is `false` once the call
    returned, so an AWS ask's record, which no hold keeps, reads "not
    waiting". `viewer_addr` is the address the vault listener sees for this
    read, by the rule below, or `null` when it cannot tell one.
    `pending_approval` stays in the proxy process: the record and its read
    do not serve it.
  - A record that is gone, after an eviction, its hour or a restart, and an
    id that is not `^req_[A-Za-z0-9_-]{22}$`, get `404 not_found`, and the
    page refuses the tap. The gate's restart check reads whether a record is
    kept (§11) and ends the approval of one that is gone.
  - A record is never logged: it holds a query string and header values.
- **Assertion check.** `POST /v1/verify-assertion` with `{"challenge",
  "assertion"}`, `challenge` the base64url SHA-256 the page computed from the
  base policy version's canonical change, 32 bytes, and `assertion` the base's
  stored assertion as the page got it, the `AuthenticationResponseJSON` of
  `vault-relay.md` §2 with `id` equal to `rawId` and an empty
  `clientExtensionResults`.
  - The browser needs a vault read cookie.
  - The body is strict JSON of at most 64 KiB, as every vault listener body
    (`413` past it); another shape gets `400 bad_request`.
  - It checks the assertion as the proxy process checks its own, against the
    passkey list as last verified under the vault key: type, challenge, the
    vault origin, RP ID hash, UP, UV and the signature. Before the first
    unlock since the process started it answers `503 passkeys_unverified`, as
    the passkey read does.
  - It checks no sign count, since an old assertion carries an old one, and
    changes nothing.
  - It answers `{"verified": true, "credential_id", "kind"}`, or
    `{"verified": false, "credential_id": null, "kind": null}`. A key since
    removed does not verify. The page treats any other answer as a base that
    does not verify.
  - The proxy process never parses the gate's change: the page sends the
    digest. It logs one line per check, with the result only.
- **The approver's address.** The page shows whether the person approves from
  the record's `agent_addr`. The vault listener takes the client address from
  the connection, or, when the peer is the address that
  `SCRO_PROXY_VAULT_TRUSTED_PROXY` names, a loopback or private one, from the
  rightmost `X-Forwarded-For` entry; from that peer with no entry that parses
  as an address, `viewer_addr` is `null`. Any other peer's `X-Forwarded-For` is
  ignored. The address is unmapped, without port or zone, as `agent_addr`.
  This mirrors the gate process (`gate/apps/web/src/server/client-address.ts`).
  The compose example sets it to Caddy.

## 6. Deployment

The proxy process and the gate process run as two services in one compose
file on one VM (`gate/deploy/compose.yml`). The proxy process reads
`SCRO_PROXY_GATE_URL` and `SCRO_PROXY_AGENT_HOST`. The processes share one seam
secret. Set `SCRO_PROXY_SEAM_SECRET` or `SCRO_PROXY_SEAM_SECRET_FILE` on the
proxy process, and `SCRO_GATE_SEAM_SECRET` or `SCRO_GATE_SEAM_SECRET_FILE` on
the gate process. See the [seam secret file format](deploy.md#read-the-seam-secret-from-a-file).

## 7. Vault state read

The gate process sends lock alerts (`gate/docs/design/github-actions.md`
§7). It polls the vault's state from the fetch listener, the vault state
read:

```
GET {fetch listener}/v1/vault-state
Authorization: Bearer {seam secret}
→ 200 {"vault": "unlocked", "since": "2026-11-24T09:30:00Z", "window_ends_at": "2026-11-24T21:30:00Z", "locked_by": null, "state_seq": 12, "audit_records": 40, "vault_id": "…", "security_changes": [{"id": "AAECAwQFBgcICQoLDA0ODw", "kind": "passkey.remove", "target_name": "YubiKey", "signer_name": "iPhone", "started_at": "2026-11-24T09:00:00Z", "earliest_finish_at": "2026-11-25T09:00:00Z"}], "blocks": [{"agent_id": "laptop-claude", "instance_id": "", "started_at": "2026-11-24T10:00:00Z", "ends_at": "2026-11-24T11:00:00Z"}]}
→ 200 {"vault": "locked", "since": "2026-11-24T21:30:00Z", "window_ends_at": null, "locked_by": "window", "state_seq": 12, "audit_records": 41, "vault_id": "…", "security_changes": [], "blocks": []}
```

- `vault` is `"uninitialized"`, `"locked"` or `"unlocked"`, as in
  `GET /v1/status`.
- `since` is RFC 3339 in UTC, in whole seconds: when the vault entered its
  state. That is the process start, `vault.setup`, an unlock, a lock, or the
  window's end. An extend leaves it unchanged.
- `window_ends_at` is the window's end while unlocked, in the same form; an
  extend moves it. It is `null` otherwise.
- `locked_by` is set only while locked, and `null` otherwise:
  - `"start"`: the process started with a vault set up and no planned-restart
    marker; every start locks it (proxy D5);
  - `"upgrade"`: the process started with a valid `planned-restart.json`
    marker from the host kit (Q8); `upgrade_version` names the target version;
  - `"setup"`: `vault.setup`;
  - `"passkey"`: a passkey's `vault.lock`;
  - `"local"`: a lock from the VM, `scro-proxy lock` or `SIGUSR1` to `serve`
    (proxy D45);
  - `"window"`: the window ended;
  - `"error"`: the proxy process locked after a failed write, an audit
    append (proxy D52) or the state commit after an unlock. A `vault.lock`
    whose audit append fails is `"error"`: the last lock wins.
- `upgrade_version` is present only while `locked_by` is `"upgrade"` and names
  the version from `planned-restart.json` (`^[A-Za-z0-9._+-]{1,64}$`).
- `build` is the proxy binary's build id (`-X main.build=…`, defaulting to `"dev"`
  in `cmd/scro-proxy`), omitted when empty, and `started_at` is when the proxy
  process started, in the form of `since`.
- `state_seq` is `state.json`'s `state_seq`, `0` before setup, and
  `audit_records` the number of records in `audit.jsonl`. Each only grows,
  so the gate process keeps the last of each and sends a lock alert when one
  goes down: a `state.json` rolled back or an audit log cut short, which the
  hash chain alone does not catch (proxy D52, D82, C281).
- `vault_id` is lowercase hex of SHA-256 over `state.json`'s `vault_check`
  (64 hex digits), or `null` while uninitialized. Every `vault.setup` seals a
  fresh vault key into a new `vault_check`, so `vault_id` changes on a
  start-over and stays through restarts, locks and unlocks. When the gate
  process sees `uninitialized` or a different `vault_id`, it ends every live
  grant and every pending or unused approved approval from the old vault.
- `security_changes` lists the passkey changes that wait the security delay
  (C289, `docs/formats.md`, "Security changes"), `[]` for none, without one
  cancelled while locked (C-cancel-while-locked): each one's
  `id`, `kind` (`passkey.add`, `passkey.remove`, `passkey.recovery_enable` or
  `passkey.recovery_disable`), the names of the passkey it changes and of
  the one that started it, `""` for one no longer on the list, and `started_at` and
  `earliest_finish_at` in the form of `since`. The gate process notifies
  every device at a change's start, 12 h before its earliest finish, at it,
  and when it leaves the list, and the ntfy topic without the names. While
  locked the list is unverified, as `GET /v1/status` is: a writer of
  `state.json` can make the gate process send a notice, no more.
- `blocks` lists the blocks in force (C-machine-block), `[]` for none: each
  one's `agent_id`, `instance_id` (`""` for a whole machine or cloud job,
  `fw:<token_id>:g_<group>/*` for an explicit session group block, or an exact
  run/member `instance_id`), and `started_at` and `ends_at` in the form of
  `since`. The proxy process refuses the requests; the gate process shows the
  blocks, and at one it has not seen denies the pending approvals under it and
  ends its unsent approved requests and, for a whole machine or cloud job, all
  of its grants (C226), or for an explicit group block
  (`fw:<token_id>:g_<group>/*`), only that group's grants
  (C-hardware-machine-identity). Blocking a single member or run leaves sibling
  grants intact. On a read without the member, from an earlier proxy process,
  the gate process keeps its copy unchanged.
- `recent_blocks` (omitted when empty) lists recent block start episodes —
  including blocks lifted within the last 2 hours — in the same shape as
  `blocks`. The gate process records processed `(agent_id, instance_id,
  started_at)` episodes so a rapid block-and-lift between `/v1/vault-state`
  polls still revokes pre-block grants without touching grants created after
  the lift.
- When `SCRO_PROXY_FENCE_PATH` is configured, the object also carries four
  optional known-device witness fields: `enforcement_mode`,
  `enforcement_generation`, `global_signout_epoch`, and `fence_seq`.
- No other member. The read reports what `GET /v1/status` already reports
  with no assertion (proxy D9), plus `since`, `vault_id`, `audit_records` and
  `blocks`. It
  reads no record MAC, so it answers while locked and before the first unlock.
- Auth and errors follow the passkey read (§4): the bearer is the seam
  secret, raw; a missing or wrong bearer, or no gate process, gets `401`.
  Only `GET`; any other method gets `405`. The read spends no fetch budget
  and writes no vault audit record. The gate process polls it every minute,
  so the proxy process logs only a refused read.
- **Fail closed:** the gate process treats any status but `200`, or a body
  it cannot decode, as a failed poll. A body whose members contradict its
  `vault` does not decode.

## 8. Credential read

The vault page assigns each credential id (C149), so no one types the id the
gate process reads GitHub with. The gate process reads the credentials that
carry a gate from the fetch listener, the credential read:

```
GET {fetch listener}/v1/credentials
Authorization: Bearer {seam secret}
→ 200 {"credentials": [{"id": "github-k3n9x2ab", "gate": "github", "group": "github", "label": "acme org"},
  {"id": "aws-main", "gate": "aws", "group": "", "label": "", "sts_regions": ["eu-west-1"], "stamp": "9f86d081884c7d659a2feaa0c55ad015", "agents": ["ci", "laptop"]}]}
```

- `id` is the credential id, `gate` the gate id, `group` the credential
  group or `""`, and `label` the display label or `""`. For an `aws`
  credential whose allowlist permits `POST /` on one or more regional
  `sts.<region>.amazonaws.com` hosts in the `sigv4` host table (`aws`
  partition regions matching `sigv4.RegionPattern`), `sts_regions` lists those
  regions in allowlist order without duplicates; it is omitted when empty and
  on every other gate. The list holds every stored credential that carries a
  gate, in `state.json` order. A credential without a gate is left out: the
  gate process never reads with it or picks it. No other member: no secret,
  placeholder, env name, raw rule or record MAC.
- **An `aws` credential also names its key pair and its holders**: `stamp` is
  the credential stamp, as `credential_stamps` carries it (§1), and `agents`
  the agent ids that may use the credential, sorted and without duplicates,
  `[]` when none does. An agent id is the machine name of a stored token
  that lists the credential, expired or not, or the agent id of a JWT trust
  that lists it. Both are absent on every other gate. The AWS gate reads them
  to check a proposed first account and to bind a bundle's AWS grant to one
  key pair, never to allow a request (C-aws-initial-map-proposal).
- **Only while unlocked.** The unlock verified every record MAC and the state
  MAC, and every later credential change is the proxy process's own. While
  locked, and before the first unlock, it answers `503`
  `{"error": "vault locked"}`, so it never serves a credential a `state.json`
  writer added.
- **A label decides nothing.** The gate process shows it beside its id, and
  never reads it for a decision, a policy, a lookup or a prefilled id.
- Auth and errors follow the passkey read (§4): the bearer is the seam
  secret, raw; a missing or wrong bearer, or no gate process, gets `401`.
  Only `GET`; any other method gets `405`. The read spends no fetch budget
  and writes no vault audit record. The gate process reads it for each
  decision while its policy maps no credential, so the proxy process logs
  only a refused read.
- **Fail closed:** the gate process treats any status but `200`, or a body
  it cannot decode, as an empty list. Its lookups then have no credential to
  read with, and every action that needs one is denied; onboarding offers no
  held credential.

## 9. Token expiry read

The gate process sends expiry alerts (C179): a notice when a machine
token reaches one of its alerts, with a link to its Renew on the vault page.
It polls the tokens that carry an alert from the fetch listener, the token
expiry read:

```
GET {fetch listener}/v1/token-expiries
Authorization: Bearer {seam secret}
→ 200 {"tokens": [{"id": "AAECAwQFBgc", "agent_id": "buildbox", "label": "Mac / zeppelin-claude", "expires_at": "2026-11-27T12:25:00Z", "alerts_s": [86400, 14400]}]}
```

- `id` is the token id, `agent_id` its machine name, `label` its token label or
  `""`, `expires_at` its expiry in RFC 3339 UTC whole seconds, and `alerts_s`
  its expiry alerts: 1 to 4, each how many seconds before the expiry, longest
  first (`docs/formats.md`). The list holds every stored token with at least
  one alert, in `state.json` order. No other member: no secret hash,
  credential, source CIDR or record MAC.
- **Only while unlocked**, as the credential read (§8): while locked, and
  before the first unlock, it answers `503` `{"error": "vault locked"}`, so it
  never serves a token a `state.json` writer added. A locked vault's tokens
  work nowhere, and the lock alerts already notify.
- Auth and errors follow the passkey read (§4): the bearer is the seam
  secret, raw; a missing or wrong bearer, or no gate process, gets `401`.
  Only `GET`; any other method gets `405`. The read spends no fetch budget
  and writes no vault audit record. The gate process polls it every minute,
  so the proxy process logs only a refused bearer or method, not a read
  while locked.
- **Fail closed:** the gate process treats any status but `200`, or a body
  it cannot decode, as a failed poll and sends nothing. Its memory of the
  alerts already sent stays, so an alert reached while locked goes out at
  the first read after the unlock.

## 10. Notice read

The gate process sends key notices (C221): a notice when a credential offer
waits on the vault page, with a link to its store screen
(`docs/design/key-onboarding.md` §4.5), and one when a passkey offer waits
(C412). It polls the notice read from the fetch listener:

```
GET {fetch listener}/v1/notices
Authorization: Bearer {seam secret}
→ 200 {"notices": [
    {"kind": "passkey_offer", "id": "BAQEBAQEBAQEBAQEBAQEBA", "code": "0584 9215", "expires_at": "2026-11-26T12:14:00Z"},
    {"kind": "machine_offer", "id": "CAkKCwwNDg8QERITFBUWFw", "code": "7310 4829", "key_tier": "secure_enclave", "expires_at": "2026-11-26T12:14:00Z"},
    {"kind": "credential_offer", "id": "AAECAwQFBgcICQoLDA0ODw", "preset": "deepseek", "title": "DeepSeek", "agent_id": "zeppelin-claude", "token_label": "Mac", "code": "4821 9930", "expires_at": "2026-11-26T12:14:00Z"},
    {"kind": "credential_request", "id": "EBESExQVFhcYGRobHB0eHw", "preset": "deepseek", "title": "DeepSeek", "agent_id": "buildbox", "token_label": "", "expires_at": "2026-11-26T13:03:00Z"}
  ]}
```

- `kind` is `passkey_offer`, `machine_offer`, `credential_offer` or
  `credential_request`; `id` the offer's or
  request's 16-byte id, base64url, which the vault page's `#machine-offer=`,
  `#offer=` or `#request=` opens; `preset` and `title` the preset's name and title;
  a batch offer (`scro key add-batch`) has the preset `batch` and a title that
  counts its credentials, such as `3 credentials`;
  `agent_id` and `token_label` the sender's token's, the label `""` for
  none; `code` an offer's code ("Seal key", `docs/formats.md`), absent for a
  request; `expires_at` when it closes, RFC 3339 UTC whole seconds. The list
  holds each offer that waits and each open request that no credential of
  the asking token answers yet, offers first. A `machine_offer` carries only
  `kind`, `id`, `code` (the 8-digit confirmation code shown by the CLI and
  vault page), `key_tier` (`secure_enclave`, `tpm2`, or `forwarder`), and
  `expires_at` — omitting `agent_id` and `replace_token_id` so notifications
  never surface unconfirmed caller-chosen text (C-offer-code-first). A names request, an
  agent's ask for new placeholder names of a credential its token uses,
  is a `credential_request` with `"names": true`, absent otherwise, whose
  `preset` and `title` are its credential's preset's. A rules request, an
  agent's ask to change a credential's route rules (`scro key rules propose`),
  is a `credential_request` with `"rules": true`, absent otherwise, whose
  `preset` and `title` are its credential's preset's (or `custom`). A delete
  request (`scro key delete`) is a `credential_request` with `"delete": true`,
  absent otherwise, whose `preset` and `title` are its credential's preset's;
  it never carries the agent's reason. A credential change
  request (`docs/design/credential-prompts.md` §3) is a `credential_request`
  with integer `add` and `remove` counts instead of `preset` and `title` (no
  credential ids); a credential release has `add` 0. No other member: no
  sealed bytes, token id, credential id, placeholder name or agent address.
- A `passkey_offer` comes first: the passkey offer the vault page's
  Passkeys view lists, once possessed and while open, on a proxy process
  with `SCRO_PROXY_PASSKEY_OFFERS=on` (`proxy/docs/design/ui-merge.md` §8).
  It has only `kind`, `id` (the offer's 16-byte id, base64url), `code` (the
  offer's code, `docs/formats.md`, "Passkey offers") and `expires_at`: no
  name, which whoever opened the offer wrote. It needs no agent host.
- **Only while unlocked**, as the token expiry read (§9): while locked it
  answers `503` `{"error": "vault locked"}`. A lock closes every offer and
  request. A proxy process with no agent host answers an empty list.
- Auth and errors follow the token expiry read (§9). The gate process polls
  it every 3 s, so the proxy process logs only a refused bearer or method.
- **Fail closed:** any status but `200`, or a body it cannot decode, is a
  failed poll; it sends nothing and keeps its memory of the ids it notified.
  A `503` counts as an empty list. The gate process sends each new id once,
  at most one notice per agent per minute, and each Web Push carries the
  ids the last read listed, so the service worker closes the notices of the
  ones that no longer wait. A passkey offer's notice is its own kind,
  `passkey_offer`, which a device mutes apart, outside every agent's
  minute, and opens the vault page's `#passkeys`.

## 11. Request record read

A pending approval has two halves: the gate's row, which names the
`request_id` of the latest call that opened or joined it, and the proxy
process's request record of that call (§5), which the vault page approves
against. The record lives in memory, so a proxy restart drops it and the
approval can no longer be approved. The gate's restart check reads, for each
pending approval, whether the proxy process still holds its record, the
request record read:

```
GET {fetch listener}/v1/request-records/{request_id}
Authorization: Bearer {seam secret}
→ 200 {"kept": true}
→ 200 {"kept": false, "reason": "expired"}
→ 200 {"kept": false}
```

- `kept` is whether the proxy process holds the record of `request_id`, as
  `GET /v1/requests/{request_id}` on the vault listener would find it (§5).
  `{"kept": false, "reason": "expired"}` means the current proxy process
  aged that record out by its wall-clock or continuous-clock TTL without
  restarting (for example across a backward NTP clock step). `{"kept": false}`
  with no `reason` means the record is missing, such as after a proxy restart
  or capacity eviction. No other member: the read serves nothing of the record.
- An id that is not `^req_[A-Za-z0-9_-]{22}$` gets `400`.
- **Only while unlocked**, as the token expiry read (§9): while locked, and
  before the first unlock, it answers `503` `{"error": "vault locked"}`. The
  person can approve only while the vault is unlocked, so the check needs no
  answer before.
- Auth and errors follow the passkey read (§4): the bearer is the seam
  secret, raw; a missing or wrong bearer, or no gate process, gets `401`.
  Only `GET`; any other method gets `405`. The read spends no fetch budget
  and writes no vault audit record. The gate process reads it for every
  pending approval each time it polls, so the proxy process logs only a
  refused bearer, method or id.
- **Fail closed:** the gate process ends an approval only on `200`
  `{"kept": false}` (with or without `"reason": "expired"`). Any other status,
  or a body it cannot decode, ends nothing, and the next poll reads again.
- The gate process polls every 15 s, and once at its start. On
  `{"kept": false, "reason": "expired"}`, it expires the pending approval as a
  normal deadline expiry (`approval.expire` with no `restart` reason), never
  claiming a restart occurred. On `{"kept": false}` without `reason`, it ends
  each pending approval whose record is gone with reason `restart`
  (`approval.expire`), unless a retry joined the approval since the read and
  names another request. The person and the agent read that scro restarted
  before the person decided, and the agent sends the request again, which
  opens a new approval (`gate/docs/ARCHITECTURE.md`, "Restart check").

## 12. Known-device confirmation, commit linearization, and security notices

When the external witness fence (`SCRO_PROXY_FENCE_PATH`) is configured, the
proxy process serves the known-device confirmation seam on the fetch listener
under `Authorization: Bearer {seam secret}` (`Cache-Control: no-store`):

- `POST /v1/devices/authorize-request` — verifies live Fence-witnessed device
  authority and a client `X-Scro-Device-Proof` (`http_v1`) supplied in the
  JSON body's `proof_header` field (required along with canonical
  `request_digest` for `gate.push_write`, which binds the resulting
  `decision_id` to that proved request digest for `commit-authorize`),
  returning a 15-second MAC-signed `VaultDeviceDecision`
  (`scro/v1/device-decision`).
- `POST /v1/devices/check-live` — post-gather protected-read publication check
  returning a MAC-signed `PublicationAllow` (`scro/v1/publication-allow`) bound
  to `snapshot_sha256`.
- `POST /v1/devices/check-live-commit` — Class 2 staged-effect publication
  check returning a 15-second MAC-signed `Class2PublishAllow`
  (`scro/v1/class2-publish-allow`) verified against the witnessed
  `authorized_commits` entry (`effect_digest` and `result_sha256`).
- `POST /v1/devices/check-ordinary-notify` — batched pre-send ordinary push
  check returning a 15-second MAC-signed `OrdinaryDispatchAllow`
  (`scro/v1/ordinary-notify-dispatch`) bound to `payload_sha256` and each
  recipient's `(subscription_id, subscription_revision, destination_sha256)`.
- `POST /v1/devices/commit-authorize` and
  `POST /v1/devices/commit-authorize-scoped-deny` — external-witness-verified
  commit linearization returning a MAC-signed `CommitAuthorizeReceipt`
  (`scro/v1/commit-receipt`) after external Fence CAS succeeds. Class 2
  `signin.finish` (`purpose: "gate.signin_finish"`, `relay_name: null`) pairs
  the Step 3 relay `auth_id` (verified with `gate_ceremony_mac` and anchored
  to Gate's internal MAC-authenticated `X-Scro-Signin-Handoff` Step 3 `200`
  response header, which Proxy strips from client responses and verifies
  against `auth_id`, `ceremony_id`, origins, `B32(SHA-256(code))`, and the
  Step 1 `signin_tx_binding_hash_b32` under `scro/v1/signin-handoff-witness`)
  with the final Gate `POST /api/signin/finish` raw `request_body`
  (`{ ceremony_id, code }`), `signin_tx_binding_id` (`B16`), and Type C
  `proof_header` (plus optional derived `handoff_binding_id` echo check,
  `request_method`, and `request_path_and_query`), verifying
  `B32(SHA-256(signin_tx_binding_id))` against the witnessed Step 3
  `signin_tx_binding_hash_b32`, the v12 derived
  `B32(SHA-256("scro/v1/signin-handoff\0" || ceremony_id || "\0" || code_hash_b32 || "\0" || signin_tx_binding_id))`
  binding, `body_sha256`, and the bound or Vault-rooted `ui_device_id` before
  binding keys/sessions or recording a commit (while Gate retains its
  `__Host-scro-signin` HttpOnly transaction-cookie and one-use code redemption
  checks); Class 2 `push.subscribe` and `push.apns`
  (`purpose: "gate.push_write"`, `relay_name: null`) verify
  `BuildRequestDigest("POST", route, body_sha256)` against the proved
  `request_digest` bound to `decision_id`.
- `POST /v1/devices/commit-status`, `POST /v1/devices/commit-abort-if-absent`
  (returning MAC-signed `TerminalGap`), `POST /v1/devices/commit-resolve-seq1`
  (guarded sequence-1 lookup or conditional abort for initial-setup recovery,
  taking `mode` `"lookup_only"` or `"abort_if_absent"`),
  `POST /v1/devices/commit-acked` (idempotent, immutable outcome validation),
  and `POST /v1/devices/commit-reconcile` (pre-serve bidirectional rollback
  check, above-gap verification, additive `next_commit_seq` and
  `fence_witness_hash`, and generation-boundary handoff returning MAC-signed
  `GenerationBoundary`).
- `POST /v1/devices/session-end`, `POST /v1/devices/signout-everywhere`,
  `GET /v1/devices/revocations?after_seq=&limit=`, and
  `GET /v1/security-events?after_seq=&limit=`.
- In the reverse direction (the proxy process calling `{SCRO_PROXY_GATE_URL}`
  under `Authorization: Bearer {seam secret}`, `Cache-Control: no-store`):
  `POST /v1/internal/security-events/wake` (strict `{}` JSON body capped at
  256 bytes; returns `{"ok":true}`) and
  `GET /v1/internal/security-events/destinations` (returns
  `{"has_security_destination":<bool>}` indicating whether at least one
  deliverable security notice destination exists — a retained non-staged
  `notice_version = 0` Web Push subscription, a retained non-staged
  `notice_version = 0` APNs registration when `SCRO_GATE_PUSH_RELAY_URL` is
  configured, or `SCRO_GATE_NTFY_URL` — after running the same expired-row
  pruning as the security-events poll, with no recipient URLs, counts, or
  device identifiers). Both gate routes require only `SCRO_GATE_SEAM_SECRET`
  (`503` when unset, `401` on bearer mismatch).
- `POST /v1/internal/fence-witness/refresh`, also from the proxy process to
  the gate process under the same bearer, body and status rules as
  `security-events/wake`. While the gate process holds a first-setup witness
  and has no commit of its own, it reads the live `fence_witness_hash`
  through `commit-reconcile`, verifies the answer as its fence poll does, and
  stores the witness before it answers. `{"ok":true}` means the refresh ran,
  not that the witness changed: a failed read changes nothing. An answer that
  shows a rollback, an unexplained commit, or a fence mismatch puts the gate
  process in `fenced` mode, and the route answers `503` with the error code.
  While the vault is enforced at generation 1 with `next_commit_seq` `"1"`,
  the running proxy process calls the route after each fence change, without
  waiting. It triggers a refresh once more, and waits for it, when a relayed
  call finds the witness on `/api/health` more than one fence change behind;
  each outbound refresh request times out after 3 s. Then it reads
  `/api/health` again and applies the same check. It never trusts the
  refresh's answer. Both processes coalesce concurrent refreshes into at most
  one in flight and one queued follow-up (so a waiting relayed call behind an
  in-flight refresh waits up to 6 s), ensuring every caller observes a read
  started after it arrived without amplifying bursts.

Outside the fetch listener, the proxy process serves unauthenticated,
`Cache-Control: no-store` capability discovery on the **vault listener** at
`GET /v1/health`, and the gate process serves it at `GET /api/health`. Both
report `ok`, `r21_device_auth_v1`, `boot_id`, `vault_id`, `mode`,
`enforcement_generation`, and optional `fence_witness_hash` (plus `version`,
`choice_cap_v1`, and `capabilities` on `/api/health`), and answer
`X-Scro-Admission-Nonce` with
`X-Scro-Admission-Ack` under the host-only admission key for
`scro-ingress-fence`. Canonical test vectors live in
`proxy/docs/testdata/r21-known-device-v1.json`.


## Canary events feed

`GET /v1/canary-events?after_seq=<D0>&limit=<1..100>` on the fetch listener
(seam bearer auth) returns redacted coalesced outbox events (`event_seq`,
`event_id`, `incident_id`, `window_seq`, `kind`, `surface`, `agent_id`,
optional `token_id` (`omitempty`), `first_occurred_at`, `last_occurred_at`, `hit_count`,
`disposition`, `occurred_at`). When `SCRO_PROXY_BREACH_CANARIES=off` (default),
it returns `200 {"events":[]}` so the gate poller stays idle with zero errors.
When `on`, the proxy pokes
`POST {SCRO_PROXY_GATE_URL}/v1/internal/canary-events/wake` with `{}` at most
once per second. Shared vectors live in `proxy/docs/testdata/canary_events.json`.

## Counter read

Telemetry's counts of the proxy process (`../../docs/design/telemetry.md` §2,
C-telemetry-dark-default). The gate process reads them from the fetch listener
once an hour while telemetry is on, and never while it is off, the default:

```
GET {fetch listener}/v1/counters?since=2026-11-23T00:00:00Z&until=2026-11-30T00:00:00Z
Authorization: Bearer {seam secret}
→ 200 {
  "inventory": {"credentials": 8, "credentials_by_gate": {"github": 2, "llm": 1, "none": 5}, …},
  "machines_with_canaries": 2,
  "settings": {"proxy_mount_wait": true, "proxy_seam_secret_file": false, "proxy_body_preview_overrides": {"default": true}},
  "vault_changes": {"vault.unlock": 4, "token.mint": 2},
  "unlock_windows": {"24h": 4},
  "security_incidents_total": {"canary.placeholder": 1},
  "refusals": {"vault_locked": 40},
  …
  "started_at": "2026-11-20T08:00:00Z"
}
```

`testdata/counter_read.json` holds a whole answer, unlocked and locked, and
every closed list. Tests on both sides check it.

- **Closed keys.** Every member name and every map key comes from a list in
  `internal/counters`, a built-in preset's name or a gate id. The answer holds
  no id, label, host, address, path or record member. The gate process refuses
  an answer with a member or a key its own lists lack, so a change to a list
  changes both sides in one commit.
- **Exact counts.** The gate process turns them into buckets; only buckets
  reach a report.
- `inventory` counts stored records, and is `null` while the vault is locked
  and before the first unlock, as the credential read answers only then (§8).
  Every other member answers while locked.
- `vault_changes`, `unlock_windows` and `security_incidents_total` count
  records written in `[since, until)`. Both are required, in RFC 3339 UTC
  whole seconds, at most 31 days apart; anything else gets `400`.
- The other counts run from `started_at`, when the proxy process started, in
  memory only. The gate process takes the difference from its previous read
  with the same `started_at`.
- Auth and errors follow the passkey read (§4). Only `GET`; any other method
  gets `405`. The read spends no fetch budget and writes no vault audit
  record, and the proxy process logs only a refused or failed one.
- **Fail closed:** on any status but `200`, or a body it cannot decode, the
  gate process keeps the counts it has. No request, hold or ceremony waits on
  the read.

## Named PostgreSQL operations (`action.v1`)

Non-HTTP named PostgreSQL operations use three seam endpoints when
`SCRO_PROXY_PG_BROKER=on` (default `off`):

- `POST /v1/authorize-action` — proxy-to-gate authorization for `action.v1`
  payloads (`<= 64 KiB`, RFC 8785 canonical JSON, length-prefixed HMAC
  `request_commitment` and `permit_hash` over the seam secret). Returns
  `ActionV1Decision` (`allow` or `deny`, optionally `pending_approval` with
  `approval_id` and `approval_url`).
- `POST /v1/action-outcome` — records execution state transitions
  (`succeeded`, `succeeded_reconciled`, `conflict`, `failed_safe`,
  `refused_pre_exec`, `outcome_unknown`) and bounded row/byte/duration metrics.
- `GET /v1/pg-targets` on the fetch listener (seam bearer auth; `503` while
  locked) — returns non-secret `pg.target.v1` summaries and operation digests
  for policy pinning and drift checks.

Shared canonical test vectors live in `proxy/docs/testdata/action_v1.json`.

## SSH logins (`action.v1`, `ssh.scro.agent`)

The SSH broker uses the same two calls for each login, with `gate` `ssh`
(`SCRO_PROXY_SSH_BROKER`, default `on`; `docs/design/ssh-keys.md`). What differs
from a named PostgreSQL operation:

- The call also carries `ssh_nonce` (32 bytes, base64url), which the gate process
  uses as the approval's nonce; `proxy_verified_grant_ids`, the only grants the
  gate process may use for this login; and `peer_hint`, unverified text it never
  signs.
- An `allow` carries `proof` (`{intent_text, grant_text, assertion}`) after a tap,
  or the `grant_id` of a verified grant. The proxy process verifies the assertion
  over `ssh_nonce`, and signs nothing for an `allow` with neither.
- `GET /v1/ssh-targets` on the fetch listener (seam bearer auth; `503` while
  locked) answers the SSH targets. The gate process refuses a login when that
  read fails.
- `display_args` carries the target's `approver_requirement` and, when
  `SCRO_PROXY_SSH_APPROVER_FLOOR` is set, `approver_floor`. The gate process
  shows and applies the strictest of the two and its policy, and the proxy
  process checks the first two again.
- `target_id` is `unknown` for a server no SSH target names; no target may take
  that id. Unenrolled servers, forwarded-agent logins, and plain `publickey`
  logins on `--legacy-target` keys always run with `grant_mode: "single_use_only"`
  and never match host-bound grants.
- A login ends at a lock, when its SSH client leaves, and at a block of its
  machine, its session group or its session, even when the lock or the block
  ends first. A block of a session group (`fw:<token_id>:g_<group>/*` or
  `fw:<token_id>:g_<group>`) or JWT run (`jwt:<trust>:<run>`) ends that
  group's or run's logins and grants; a block of one group member ends its logins.
  Enrolling or editing an SSH target ends waiting logins for that target and for
  `unknown`, and detaching an SSH key from a token ends grants for that key. This
  ends logins that wait for a signature. A connection that is already open stays,
  unless `scro ssh dial` carries it (`scro setup ssh --lifeline`, or a whole-agent sandbox), which
  `/v1/dial-check` tells to end it.
- `docs/testdata/action_v1_ssh.json` is a shared vector of this call.

The agent side, `https://ssh.scro.agent` on the proxy listener under the machine
token:

- `GET /v1/identities` and `GET /v1/targets` list the SSH keys the token may use
  and the SSH targets one of them may log in to.
- `POST /v1/sign` takes `{public_key_blob_b64, data_b64, flags, session_binds,
  dial_host?, dial_port?, peer_hint?}` and answers `{signature_b64}`.
  `dial_host` and `dial_port` are what the client's machine says it dials. They
  can only refuse: when the server proves a host key no SSH target has, and a
  target names that address, the answer is `hostkey_changed`. Without
  `dial_port`, such as for a port set in `~/.ssh/config`, every target at
  `dial_host` counts.
- `POST /v1/dial-check` takes `{host, port, forwarder?, confined?}` and answers
  `{ok, lease_ttl_ms}`. It requires the caller to hold at least one vaulted SSH
  key (`no_ssh_credentials`), refuses self-SSH (`self_ssh_forbidden`),
  unspecified/multicast/link-local/cloud-metadata addresses (`address_forbidden`),
  and loopback when `forwarder` is `true`, and when `confined` is `true` requires
  `(host, port)` to match an enrolled SSH target allowed for one of the caller's
  SSH keys (`target_not_enrolled`).
- A refusal is `{error, message, approval_id?, approval_url?}`.
- `POST /v1/ssh-key-offers` and `/v1/ssh-target-offers` on `scro.agent`, each with
  `/result`, propose a key or a target. They need a primary machine token.
  `/result` answers `state`: `waiting`, `stored`, or `rejected` once
  the person dismissed the offer on the vault page
  (`DELETE /v1/ssh-key-offers/{offer_id}` or `/v1/ssh-target-offers/{offer_id}`
  there), and `404 not_found` once the offer expired.

## Cloudflare store-choice policy read

During `POST /v1/check-key` for a single-account Cloudflare key, the proxy
process calls the gate process (`{SCRO_PROXY_GATE_URL}`) under
`Authorization: Bearer {seam secret}` (`Cache-Control: no-store`,
`Pragma: no-cache`):

```
GET {SCRO_PROXY_GATE_URL}/v1/internal/cloudflare/store-choice?account=<32-hex>
Authorization: Bearer {seam secret}
→ 200 {"account":"<32-hex>","allows":true,"policy_version":4}
→ 200 {"account":"<32-hex>","allows":false,"policy_version":null}
```

- Requires only `SCRO_GATE_SEAM_SECRET` (`503` `seam_unconfigured` when unset,
  `401` `unauthorized` on bearer mismatch; `500` `internal` if the policy store
  read fails).
- `account` must appear exactly once and be a 32-character lowercase hex
  Cloudflare account id; missing, duplicate, or malformed values get `400`
  `bad_request`.
- `allows` is whether the active Cloudflare policy already allows every
  store-choice action on `account` across all machines, zones, resources, and
  conditions (`cloudflareStoreChoiceAllowed`, failing closed to `false` on
  unsampleable globs or diff work-budget exhaustion).
  `policy_version` is the active signed version (`>= 1`), or `null` while the
  default policy is in force. No secret, credential id, or rule text is
  returned.
- **Proxy client guards and graceful omission:** the proxy process validates
  the 32-hex `account` before calling, bounds the call to 2 s, reads at most
  4096 bytes, and requires `200`, `application/json`, an echoed `account`
  matching the requested id, a boolean `allows`, and an omitted, `null`, or
  `>= 1` `policy_version`. When valid, `POST /v1/check-key` attaches
  `cloudflare_policy: {"account_id", "account_name"?, "allows", "policy_version"}`.
  On any other answer or timeout, `cloudflare_policy` is omitted and the vault
  page falls back to offering the store choice.

## Unix domain socket transport

When the proxy process and the gate process run on the same host under the same
effective user, both directions of the seam may use private Unix domain sockets
in place of loopback TCP:

| Direction | Proxy process | Gate process | TCP counterpart (mutually exclusive) |
|---|---|---|---|
| proxy process → gate process | `SCRO_PROXY_GATE_SOCKET` | `SCRO_GATE_SEAM_SOCKET` | `SCRO_PROXY_GATE_URL` |
| gate process → proxy process fetch listener | `SCRO_PROXY_FETCH_SOCKET` | `SCRO_GATE_PROXY_FETCH_SOCKET` | explicit `SCRO_PROXY_FETCH_ADDR` / `SCRO_GATE_PROXY_FETCH_URL` |

- **Mutual exclusion and path validation:** setting both a socket variable and
  its TCP counterpart is rejected at startup. Each socket path must be a
  cleaned absolute path with no `..` segments, no NUL bytes, no trailing `/`,
  not `/`, and at most 103 bytes (Darwin `sun_path` limit minus NUL).
- **No TCP fallback:** when `SCRO_PROXY_GATE_SOCKET` is set, the proxy process
  sets the gate base URL internally to `http://gate.invalid` (empty path) and
  dials only `("unix", path)` with proxy environment variables ignored. When
  `SCRO_PROXY_FETCH_SOCKET` is set, `FetchAddr` is empty and no TCP fetch
  listener is bound.
- **Directory, socket, and peer invariants (fail closed):**
  - Parent directory (`os.Lstat`): must be a real directory (not a symlink),
    mode `0700`, owned by the process effective UID.
  - Socket file (`os.Lstat`): must be a socket (`os.ModeSocket`, never a symlink
    or regular file), mode `0600`, owned by the process effective UID.
  - Socket activation: the proxy process makes the same directory and socket
    checks on a fetch socket it inherits, and refuses to start when one fails.
  - Existing stale path before binding: must pass `os.Lstat` as `os.ModeSocket`
    owned by the current effective UID before removal.
  - Peer identity: the Go proxy process verifies on every dialed and accepted
    Unix socket connection that the peer effective UID matches `os.Geteuid()`
    via `SO_PEERCRED` on Linux or `LOCAL_PEERCRED` on Darwin; unsupported
    platforms fail closed. The Node gate process enforces the `0700` directory,
    `0600` socket, and `euid` checks via `lstatSync` and relies on the Go
    peer's credentials check plus the seam secret.
  - Listener peer check: a Unix-socket fetch listener accepts `RemoteAddr`
    `"@"` (Linux) or `""` (Darwin); a TCP fetch listener continues to accept
    only loopback and private TCP peers and refuses `"@"` and `""`.
  - Clean shutdown unlinks a socket the process bound. An inherited socket stays.
- **Local endpoint blocking:** `SCRO_PROXY_BLOCKED_ENDPOINTS` accepts an
  optional comma-separated list of `IP:port` literals (IPv4-mapped IPv6
  addresses are unmapped; `0.0.0.0` and `::` expand to loopback, unspecified,
  and interface addresses on that port). Upstream dialers in the proxy process
  (including credentialed routes), the fetch listener, and the key-hint client
  refuse connections to `SCRO_PROXY_BLOCKED_ENDPOINTS` as well as the proxy
  process's own bound proxy, vault, and TCP fetch listeners. Blind tunnels and
  JWKS lookups skip TCP DNS resolution for `gate.invalid` when
  `SCRO_PROXY_GATE_SOCKET` is set.
