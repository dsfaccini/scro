/**
 * The proxy process's authorize call. The proxy process's `docs/formats.md`
 * ("Request hash") and its `internal/gate` client are authoritative;
 * `../proxy/docs/seam.md` section 1 mirrors them. Field names are the wire
 * names.
 */
import { Effect, Result, Schema } from "effect"
import { Base64Url, Hex } from "effect/encoding"
import { hmacSha256, sha256, utf8 } from "./digest"
import { gateIdPattern } from "./gate-module"
import { Actor, WorkspaceId } from "./principal"

/** Base64url without padding, in its one canonical spelling. */
const Base64UrlUnpadded = Schema.String.check(
  Schema.makeFilter((value: string) =>
    /^[A-Za-z0-9_-]*$/.test(value) &&
    Result.match(Base64Url.decode(value), {
      onFailure: () => false,
      onSuccess: (bytes) => Base64Url.encode(bytes) === value,
    })
      ? undefined
      : "expected base64url without padding",
  ),
)

/** Lower-case hex SHA-256. */
export const Sha256Hex = Schema.String.check(
  Schema.isPattern(/^[0-9a-f]{64}$/, { message: "expected a lower-case hex SHA-256" }),
)

/** The path to a created id, as the authorize answer carries it (`proxy/docs/seam.md` §1). */
export const CreatedIdPath = Schema.Array(Schema.String.check(Schema.isPattern(/^[A-Za-z][A-Za-z0-9_]{0,63}$/))).check(Schema.isMinLength(1), Schema.isMaxLength(4))

/**
 * An IP address as the proxy process writes the agent's peer: IPv4 dotted, or IPv6
 * without zone or brackets; no port.
 */
export const AgentAddr = Schema.String.check(
  Schema.isPattern(/^(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:.]{2,45})$/, { message: "expected an IP address" }),
)

/** A proxy-verified instance id: printable ASCII, 1 to 256 bytes. */
export const InstanceId = Schema.String.check(
  Schema.isPattern(/^[\x21-\x7e]{1,256}$/, { message: "expected a printable ASCII instance_id of 1 to 256 bytes" }),
)

/** The proxy process sends at most this many leading body bytes by default, on every gate but `github`, `azure` and `ssbroker`. */
export const bodyPreviewLimit = 64 * 1024

/**
 * The gate `github`'s default preview. It holds GitHub's longest text bodies whole,
 * such as a release's 125,000 characters of notes even with every character
 * JSON-escaped to 6 bytes. The GitHub classifier refuses a cut body, but on
 * git and release asset uploads (`canonicalize`).
 */
export const githubBodyPreviewLimit = 1024 * 1024

/** The gate `azure`'s default preview: it holds a deployment's template whole, whose resources the classifier reads. */
export const azureBodyPreviewLimit = 1024 * 1024

/** The gate `ssbroker`'s default preview: it holds a peer directory whole, about 5 KiB of public keys per machine. */
export const ssbrokerBodyPreviewLimit = 1024 * 1024

/** Smallest configurable request-body preview cap in bytes (4 KiB): `MinBodyPreviewLimit` in `proxy/internal/gate`. */
export const minBodyPreviewLimit = 4 * 1024

/** Largest configurable request-body preview cap in bytes (4 MiB): `MaxBodyPreviewLimit` in `proxy/internal/gate`. */
export const maxBodyPreviewLimit = 4 * 1024 * 1024

/** Non-body envelope allowance in bytes on `POST /v1/authorize` (1 MiB). */
export const authorizeEnvelopeOverheadBytes = 1024 * 1024

/** Maximum HTTP body size in bytes on `POST /v1/authorize` for a preview up to `previewBytes`. */
export const maxAuthorizeCallBytes = (previewBytes: number): number =>
  authorizeEnvelopeOverheadBytes + Math.ceil((previewBytes * 4) / 3)

/** Configurable body preview limit overrides, mirroring `PreviewLimits` in `proxy/internal/gate`. */
export interface BodyPreviewLimitsConfig {
  readonly defaultOverride?: number | undefined
  readonly perGate?: Readonly<Record<string, number>> | undefined
}

/** Built-in default preview cap in bytes for `gate`: `PreviewLimit` in `proxy/internal/gate`. */
export const bodyPreviewLimitOf = (gate: string): number =>
  gate === "github" ? githubBodyPreviewLimit : gate === "azure" ? azureBodyPreviewLimit : gate === "ssbroker" ? ssbrokerBodyPreviewLimit : bodyPreviewLimit

/** Effective preview cap in bytes for `gate` given optional proxy-wide and per-gate overrides. */
export const resolveBodyPreviewLimit = (gate: string, config?: BodyPreviewLimitsConfig): number => {
  const override = config?.perGate?.[gate]
  if (override !== undefined && override > 0) return override
  const base =
    config?.defaultOverride !== undefined && config.defaultOverride > 0 ? config.defaultOverride : bodyPreviewLimit
  if (gate === "github") return Math.max(base, githubBodyPreviewLimit)
  if (gate === "azure") return Math.max(base, azureBodyPreviewLimit)
  if (gate === "ssbroker") return Math.max(base, ssbrokerBodyPreviewLimit)
  return base
}

/** Validated `body_preview_limit` wire field: an integer in `[minBodyPreviewLimit, maxBodyPreviewLimit]`. */
export const BodyPreviewLimit = Schema.Int.check(
  Schema.makeFilter((value: number) =>
    value >= minBodyPreviewLimit && value <= maxBodyPreviewLimit
      ? undefined
      : `expected body_preview_limit between ${minBodyPreviewLimit} and ${maxBodyPreviewLimit} bytes`,
  ),
)

/** Effective request-body preview cap in bytes for an authorize call. */
export const effectiveBodyPreviewLimit = (
  call: { readonly gate: string; readonly body_preview_limit?: number | undefined },
): number => call.body_preview_limit ?? bodyPreviewLimitOf(call.gate)

/** Human-readable preview cap label for refusal messages (`"64 KiB"`, `"1 MiB"`, or `"<N> bytes"`). */
export const formatBodyPreviewLimit = (bytes: number): string => {
  if (bytes % (1024 * 1024) === 0) return `${bytes / (1024 * 1024)} MiB`
  if (bytes % 1024 === 0) return `${bytes / 1024} KiB`
  return `${bytes} bytes`
}

/** One string leaf structurally trimmed out of an oversized MCP `body_b64` preview (`proxy/internal/mcp/preview.go`). */
export const McpTrimmedField = Schema.Struct({
  path: Schema.String.check(
    Schema.makeFilter((value: string) =>
      value.startsWith("/") ? undefined : "expected an RFC 6901 JSON Pointer starting with /",
    ),
  ),
  bytes: Schema.Int.check(
    Schema.makeFilter((value: number) => (value >= 0 ? undefined : "expected a non-negative integer byte count")),
  ),
  sha256: Sha256Hex,
})
export type McpTrimmedField = typeof McpTrimmedField.Type

/** Sorted unique RFC 6901 trimmed-field records on `gate: "mcp"` (at most 256). */
export const McpTrimmedFields = Schema.Array(McpTrimmedField).check(
  Schema.isMaxLength(256),
  Schema.makeFilter((fields: ReadonlyArray<McpTrimmedField>) =>
    fields.every((field, i) => i === 0 || (fields[i - 1]?.path ?? "") < field.path)
      ? undefined
      : "expected mcp_trimmed_fields sorted with unique paths",
  ),
)
export type McpTrimmedFields = typeof McpTrimmedFields.Type

/** One address of a mail preview; `name` is the display name, which the sender chooses. */
export const MailAddress = Schema.Struct({
  name: Schema.optionalKey(Schema.String),
  address: Schema.String.check(Schema.isPattern(/^[\x21-\x7e]+@[\x21-\x7e]+$/, { message: "expected an ASCII address" })),
})
export type MailAddress = typeof MailAddress.Type

export const MailAttachment = Schema.Struct({
  /** The file name the part gives; `""` when it gives none. */
  name: Schema.String,
  type: Schema.String,
  bytes: Schema.Int.check(Schema.makeFilter((value: number) => (value >= 0 ? undefined : "expected a non-negative integer byte count"))),
  sha256: Sha256Hex,
})
export type MailAttachment = typeof MailAttachment.Type

/** The message a Gmail request carries, as the proxy process parsed it. */
export const MailMessage = Schema.Struct({
  from: Schema.Array(MailAddress),
  to: Schema.Array(MailAddress),
  cc: Schema.Array(MailAddress),
  bcc: Schema.Array(MailAddress),
  reply_to: Schema.Array(MailAddress),
  subject: Schema.String,
  /** The `text/plain` part. */
  text: Schema.String,
  text_truncated: Schema.Boolean,
  /** What a reader sees of the `text/html` part; absent without one. */
  html_text: Schema.optionalKey(Schema.String),
  html_truncated: Schema.Boolean,
  /** The hosts the HTML part links to or loads content from, sorted and distinct. */
  link_hosts: Schema.Array(Schema.String),
  attachments: Schema.Array(MailAttachment),
})
export type MailMessage = typeof MailMessage.Type

/** The mail preview (`proxy/docs/seam.md` §1): the message a Gmail request carries, in place of its body. */
export const MailPreview = Schema.Struct({
  /** The draft `drafts.update` or `drafts.send` names. */
  draft_id: Schema.optionalKey(Schema.String),
  thread_id: Schema.optionalKey(Schema.String),
  label_ids: Schema.Array(Schema.String),
  /** `null` when `drafts.send` names a draft and not its content. */
  message: Schema.NullOr(MailMessage),
  /** SHA-256 over what a recipient sees of the message, without its MIME boundary, `Date` and `Message-ID`; `""` without a message. */
  fingerprint: Schema.Union([Sha256Hex, Schema.Literal("")]),
}).check(
  Schema.makeFilter((mail) => ((mail.message === null) === (mail.fingerprint === "") ? undefined : "expected a fingerprint exactly when the preview holds a message")),
)
export type MailPreview = typeof MailPreview.Type

/**
 * The candidate credentials: at least one, sorted and distinct. Credential
 * ids are ASCII, so UTF-16 order is the proxy process's byte order.
 */
export const CandidateCredentials = Schema.NonEmptyArray(Schema.NonEmptyString).check(
  Schema.makeFilter((ids: ReadonlyArray<string>) =>
    ids.every((id, i) => i === 0 || (ids[i - 1] ?? "") < id) ? undefined : "expected sorted, distinct credential ids",
  ),
)

/**
 * A credential stamp (`proxy/docs/seam.md` §1, C80): lowercase hex of the
 * first 16 bytes of SHA-256 over a credential's sealed secret. It changes
 * each time the secret is sealed and stored again. Compared for equality only.
 */
export const CredentialStamp = Schema.String.check(
  Schema.isPattern(/^[0-9a-f]{32}$/, { message: "expected a credential stamp, 32 lower-case hex characters" }),
)

/** A gate id, `gateIdPattern`. */
export const GateId = Schema.String.check(Schema.isPattern(gateIdPattern, { message: "expected a gate id" }))

/** A lower-case name as the sigv4 host table writes it: a signing name, a region or a service model. */
const SigningName = Schema.String.check(Schema.isPattern(/^[a-z0-9-]{1,64}$/, { message: "expected a lower-case sigv4 name" }))

/**
 * The sigv4 host table's row for the URL's host (`proxy/docs/design/aws-proxy.md`
 * §3): the signing name, the region and the service model, botocore's
 * service name, which a classifier reads in place of the host.
 */
export const Signing = Schema.Struct({
  service: SigningName,
  region: SigningName,
  service_model: SigningName,
})
export type Signing = typeof Signing.Type

/** The proxy process's authorize call. `allow` names the candidate to attach (proxy D106–D107). */
export const AuthorizeRequest = Schema.Struct({
  /** Generated by the proxy process, unique per request. */
  request_id: Schema.NonEmptyString,
  /** The gate the candidates share; the gate process routes the call on it. */
  gate: GateId,
  /** From the proxy process capability token. */
  agent_id: Schema.NonEmptyString,
  /** Proxy-verified immutable instance identity under `agent_id`, `jwt:<trust_id>:<key>` (`docs/design/jwt-trust.md` §3). Absent for capability tokens from `token.mint`. Not covered by `request_hash`. */
  instance_id: Schema.optionalKey(InstanceId),
  /** Optional logical workspace id (defaults to `"default"` when omitted). Not covered by `request_hash`. */
  workspace_id: Schema.optionalKey(WorkspaceId),
  /** Optional proxy-verified caller actor identity metadata. Never populated from untrusted client headers. Not covered by `request_hash`. */
  actor: Schema.optionalKey(Actor),
  /** Sanitized untrusted display hint (WAG nickname, sandbox_name, or local session label). Display-only; never matched by policy rules or `request_hash`. */
  display_hint: Schema.optionalKey(
    Schema.String.check(
      Schema.makeFilter((value: string) =>
        [...value].length <= 80 && !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/u.test(value)
          ? undefined
          : "expected display_hint of at most 80 characters without control or invisible characters",
      ),
    ),
  ),
  /** The agent connection's peer IP (proxy D114). A hint: behind an L4 proxy it is the proxy's. */
  agent_addr: AgentAddr,
  /** The credentials the proxy process may attach; several when they form one credential group. */
  credential_ids: CandidateCredentials,
  /** Each candidate's credential stamp, and nothing else's. Not covered by `request_hash`. */
  credential_stamps: Schema.Record(Schema.String, CredentialStamp),
  method: Schema.NonEmptyString,
  /** The exact upstream URL, `https://{host}{request-target}`. */
  url: Schema.NonEmptyString,
  /** The forwarded headers, lower-case name to value. Never `Authorization`. */
  headers: Schema.Record(Schema.String, Schema.String),
  /** The body's first `effectiveBodyPreviewLimit(call)` bytes, base64url without padding. */
  body_b64: Base64UrlUnpadded,
  /** Whether the body is longer than `body_b64` carries. */
  body_truncated: Schema.Boolean,
  /** Lower-case hex SHA-256 of the full buffered body; `""` on a streamed call. */
  body_sha256: Schema.Union([Sha256Hex, Schema.Literal("")]),
  /**
   * `true` exactly on a stream route (`proxy/docs/seam.md` §1): the proxy
   * process asks before it reads the body, which the call does not carry.
   * Absent from a proxy process built before the field: `false`.
   */
  body_streamed: Schema.optionalKey(Schema.Boolean),
  /**
   * Effective request-body preview cap in bytes when configured away from the
   * gate's built-in default (`proxy/docs/seam.md` §1). Absent at the default.
   * Bounded to `[minBodyPreviewLimit, maxBodyPreviewLimit]`. Not covered by `request_hash`.
   */
  body_preview_limit: Schema.optionalKey(BodyPreviewLimit),
  /** The sigv4 row of a gate that signs with sigv4; `null` for every other gate. Not covered by `request_hash`. */
  signing: Schema.NullOr(Signing),
  /** The ask rule that matched when `gate` is `"route"`. Absent otherwise. */
  ask_rule: Schema.optionalKey(Schema.String),
  /** Passively observed canonical `inputSchema` SHA-256 for a `tools/call` on `gate: "mcp"`. Not covered by `request_hash`. */
  mcp_schema_sha256: Schema.optionalKey(Sha256Hex),
  /** Structurally trimmed string leaves omitted from `body_b64` on `gate: "mcp"`. Not covered by `request_hash`. */
  mcp_trimmed_fields: Schema.optionalKey(McpTrimmedFields),
  /** The account of the credential, an email address, on `gate: "googleworkspace"`. Not covered by `request_hash`. */
  google_account: Schema.optionalKey(Schema.NonEmptyString),
  /** The message a Gmail request carries, on `gate: "googleworkspace"`. Not covered by `request_hash`. */
  mail: Schema.optionalKey(MailPreview),
  /** Optional per-request proxy inline hold ceiling override in ms, clamped to `[0 .. module.holdMillis]`. Not covered by `request_hash`. */
  hold_millis: Schema.optionalKey(
    Schema.Int.check(Schema.isGreaterThanOrEqualTo(0), Schema.isLessThanOrEqualTo(90_000)),
  ),
  /** Optional per-request `Ask agent` reply timeout override in ms, clamped to `[0 .. orgMaxReplyTimeout]`. Not covered by `request_hash`. */
  reply_timeout_millis: Schema.optionalKey(
    Schema.Int.check(Schema.isGreaterThanOrEqualTo(0), Schema.isLessThanOrEqualTo(900_000)),
  ),
  /** Optional untrusted creation-time agent note or staged `ntk_...` token. Not covered by `request_hash`. */
  agent_note: Schema.optionalKey(Schema.String.check(Schema.isMaxLength(2000))),
}).check(
  Schema.makeFilter((call) =>
    call.mail === undefined || (call.body_b64 === "" && call.body_truncated) ? undefined : "expected a call with a mail preview to carry no body and body_truncated",
  ),
  Schema.makeFilter((call) => {
    const stamped = Object.keys(call.credential_stamps).sort()
    return stamped.length === call.credential_ids.length && stamped.every((id, i) => id === call.credential_ids[i])
      ? undefined
      : "expected credential_stamps to map each candidate and nothing else"
  }),
  Schema.makeFilter((call) =>
    call.body_streamed === true
      ? call.body_sha256 === "" && call.body_b64 === "" && call.body_truncated
        ? undefined
        : "expected a streamed call to carry no body, body_truncated and an empty body_sha256"
      : call.body_sha256 === ""
        ? "expected body_sha256"
        : undefined,
  ),
  Schema.makeFilter((call) => {
    if (call.body_streamed === true || call.mail !== undefined) return undefined
    const decoded = Base64Url.decode(call.body_b64)
    if (Result.isFailure(decoded)) return "expected base64url without padding"
    const limit = effectiveBodyPreviewLimit(call)
    return decoded.success.length <= limit
      ? undefined
      : `expected body_b64 decoded length to be at most ${limit} bytes`
  }),
)
export type AuthorizeRequest = typeof AuthorizeRequest.Type

/** The body bytes the proxy process sent: the whole body, or its first `effectiveBodyPreviewLimit(request)` bytes when truncated. */
export const authorizeRequestBody = (request: Pick<AuthorizeRequest, "body_b64">): Uint8Array =>
  Result.getOrElse(Base64Url.decode(request.body_b64), () => new Uint8Array())

/** The gate's answer. Always sent with HTTP 200, at most `authorizeResponseLimit` bytes. */
export const AuthorizeResponse = Schema.Union([
  Schema.Struct({
    decision: Schema.Literal("allow"),
    /** The candidate to attach. */
    credential_id: Schema.NonEmptyString,
    /** `requestHash` of the request. The proxy process recomputes it over what it sends. */
    request_hash: Sha256Hex,
    /**
     * Where the service's answer holds the id of what this create makes. The
     * proxy process then reports that id, and no more of the answer, before
     * the agent reads it (`POST /v1/create-outcome`, `proxy/docs/seam.md` §1).
     */
    created_id_path: Schema.optionalKey(CreatedIdPath),
  }),
  Schema.Struct({
    decision: Schema.Literal("deny"),
    /**
     * Status the proxy process returns to the agent verbatim: 400 to 599, or 200 for
     * a gate's deny shapes its client reads only on a 200 (proxy D111).
     */
    status: Schema.Int.check(
      Schema.makeFilter((status: number) =>
        status === 200 || (status >= 400 && status <= 599) ? undefined : "expected 200 or 400 to 599",
      ),
    ),
    content_type: Schema.NonEmptyString,
    body: Schema.String,
    /**
     * Whether a pending approval names this call: the deny opened or joined
     * it and it is still pending as the deny answers. Required on every deny.
     */
    pending_approval: Schema.Boolean,
  }),
])
export type AuthorizeResponse = typeof AuthorizeResponse.Type

/** A deny as a gate module shapes it for the agent's client; the flow adds `pending_approval`. */
export type DenyShape = Omit<Extract<AuthorizeResponse, { readonly decision: "deny" }>, "pending_approval">

/** The proxy process fails closed on an authorize answer larger than this. */
export const authorizeResponseLimit = 1024 * 1024

/** What `request_hash` covers, exactly as the authorize call carries it. */
export interface HashedRequest {
  readonly method: string
  readonly url: string
  readonly headers: Readonly<Record<string, string>>
  readonly bodySha256: string
}

/** `name ":" value LF` for each header, sorted by name: UTF-16 order, Go's byte order for the ASCII names the proxy process forwards. */
const headerLines = (headers: Readonly<Record<string, string>>) =>
  Object.keys(headers)
    .sort()
    .map((name) => `${name}:${headers[name] ?? ""}\n`)
    .join("")

const hexSha256 = (text: string) => Effect.map(sha256(utf8(text)), Hex.encode)

/**
 * The `request_hash` an `allow` carries: lower-case hex of
 *
 * ```
 * SHA-256("egress-broker/v2/request" ‖ LF ‖ credential_id ‖ LF ‖ METHOD ‖ LF ‖ url ‖ LF ‖
 *         for each header, sorted by name: name ‖ ":" ‖ value ‖ LF
 *         LF ‖ body_sha256)
 * ```
 *
 * with `credential_id` the candidate the answer names.
 */
export const requestHash = (request: HashedRequest & { readonly credentialId: string }): Effect.Effect<string> =>
  // egress-broker/v2/request is a signed domain label kept across the scro rename.
  labelledRequestHash("egress-broker/v2/request", request)

/** The lines `requestHash` hashes, under `label`. */
export const labelledRequestLines = (label: string, request: HashedRequest & { readonly credentialId: string }): string =>
  `${label}\n${request.credentialId}\n${request.method}\n${request.url}\n${headerLines(request.headers)}\n${request.bodySha256}`

/** `requestHash` under another domain label: the same lines after `label`. */
export const labelledRequestHash = (
  label: string,
  request: HashedRequest & { readonly credentialId: string },
): Effect.Effect<string> => hexSha256(labelledRequestLines(label, request))

/**
 * What the request hash and the body HMAC take for the body: its SHA-256, or
 * `-` on a streamed call, whose body the gate never sees (`proxy/docs/formats.md`
 * "Request hash").
 */
export const callBodyDigest = (call: Pick<AuthorizeRequest, "body_sha256" | "body_streamed">): string => (call.body_streamed === true ? "-" : call.body_sha256)

/** The `request_hash` of an `allow` that attaches `credentialId` to `call`. */
export const allowRequestHash = (call: AuthorizeRequest, credentialId: string): Effect.Effect<string> =>
  requestHash({ method: call.method, url: call.url, headers: call.headers, bodySha256: callBodyDigest(call), credentialId })

/**
 * The body HMAC of a call's `body_sha256` (`proxy/docs/formats.md`, "Body
 * HMAC"): lower-case hex HMAC-SHA-256 under the body key over the 64
 * lower-case hex characters. The gate keeps it wherever it would keep the
 * body's SHA-256: a plain SHA-256 lets a reader test guesses at a secret in
 * the body.
 */
export const bodyHmac = (bodyKey: Uint8Array, bodySha256: string): Effect.Effect<string> =>
  Effect.map(hmacSha256(bodyKey, utf8(bodySha256)), Hex.encode)
