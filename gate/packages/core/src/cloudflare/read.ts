/**
 * How the Cloudflare gate reads an authorize call (`docs/design/cloudflare.md`
 * §7.6, §7.7, §8.3): its URL, query, headers and body, against the one
 * operation `matchCloudflarePath` finds.
 *
 * - **URL:** `https://api.cloudflare.com/client/v4/…` (`parseCallUrl`), the
 *   path as `match.ts` decodes it.
 * - **Query:** each pair as `parseQuery` reads one, with a raw `+` read as a
 *   space, as `URLSearchParams` writes it. A name may repeat, since
 *   Cloudflare's array parameters repeat it (form, explode); a name the
 *   classifier reads (`queryValue`) may not. Each name is a query parameter
 *   of the operation (`undocumentedQuery` adds those a client sends that the
 *   OpenAPI omits); `meta.<field><operator>` takes any name after `meta.`.
 *   An empty query after `?` names nothing, as `URLSearchParams` writes one
 *   with no member: `wrangler pages deployment list` sends it.
 * - **Headers:** no `content-encoding` but on an R2 object put, no
 *   `r2-access-key-id` or `r2-secret-access-key`, and no `cf-*`, `tus-*` or
 *   `upload-*` header but the declared ones (`cloudflareDeclaredHeaders`),
 *   each only on an operation that takes it: one changes what the request
 *   acts on, so on an operation that names no such parameter the gate cannot
 *   tell whether Cloudflare reads it. `cf-r2-data-catalog-check`, which only
 *   adds a check, goes on any R2 bucket route; an R2 object's metadata
 *   headers and its `content-encoding` go on `r2-put-object` alone, whose
 *   body is the object (C342).
 * - **Body:** a non-empty body needs an operation that takes one
 *   (`undocumentedBodies` adds those a client sends that the OpenAPI omits).
 *   On an operation that takes JSON, the body is read as strict JSON
 *   (`parseStrictJson`) whatever its `Content-Type`, but a non-JSON type the
 *   operation lists: Wrangler sends JSON strings with undici's default
 *   `text/plain;charset=UTF-8`, and Cloudflare reads them as JSON
 *   (inference), so the gate reads what Cloudflare would. An object's
 *   members are the operation's top-level members where it lists them;
 *   where it lists none (an array or a free-form object), any strict JSON
 *   passes. A Workers AI `ai/run/{model_name+}` body is a model's input: any
 *   object passes (`modelInputBodies`). A `multipart/form-data` body is
 *   framed (`readForm`) only where the classifier reads its metadata. Any
 *   other body is not read.
 *
 * Every refusal names the rule and the member, never a value.
 */
import { Result } from "effect"
import { type AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import { Refusal, type ReadCode } from "../aws/read/refusal"
import { parseCallUrl, parseQuery } from "../aws/read/url"
import { utf8 } from "../digest"
import { fold } from "../fold"
import type { Unclassified } from "../gate-module"
import { decodeUtf8, isJsonObject, type JsonValue, parseStrictJson } from "../github/classify/json"
import { type CloudflareMatch, matchCloudflarePath, unclassified } from "./match"
import type { CloudflareOperation } from "./model"

/** The one host the gate serves (§6). */
export const cloudflareHost = "api.cloudflare.com"

/**
 * Why the Cloudflare reader or classifier refused a call: the protocol
 * readers' codes (`aws/read/refusal.ts`), and these.
 */
export type CloudflareCode =
  | ReadCode
  /** A host other than `api.cloudflare.com`. */
  | "host"
  /** No operation or hand row is the method at the path (`match.ts`). */
  | "no-operation"
  /** A header the gate refuses: an R2 key, a `cf-*`, `tus-*` or `upload-*` header it does not declare, or a declared one the operation does not take. */
  | "header"
  /** An upload-token route, which the proxy forwards with the client's own `Authorization` and never sends to the gate (§7.3). */
  | "pass-route"
  /** A body that is not strict JSON. */
  | "bad-json"
  /** A multipart form outside the reader's grammar, or a second `metadata` part. */
  | "multipart"
  /** A GraphQL document that does not parse, has no operation, or holds a mutation or subscription. */
  | "graphql"
  /** A streamed body where the gate takes none, or without its SHA-256 (§7.8). */
  | "streamed"
  /** More records by id than the gate looks up for one call (§8.4). */
  | "too-many-lookups"

export class CloudflareRefusal {
  readonly _tag = "CloudflareRefusal"
  constructor(
    /** A `CloudflareCode`, or the code `match.ts` gave. */
    readonly code: string,
    readonly message: string,
  ) {}
}

/** Throws the refusal; `classifyCloudflareCall` returns it as `Unclassified`. */
export const refuse = (code: CloudflareCode, message: string): never => {
  throw new CloudflareRefusal(code, message)
}

/** Runs `f`, turning either reader's refusal into `Unclassified`. */
export const caught = <A>(f: () => A): Result.Result<A, Unclassified> => {
  try {
    return Result.succeed(f())
  } catch (error) {
    if (error instanceof CloudflareRefusal || error instanceof Refusal) return Result.fail(unclassified(error.code, error.message))
    throw error
  }
}

/** What the classifier reads of an authorize call. */
export type CloudflareCall = Pick<
  AuthorizeRequest,
  "method" | "url" | "headers" | "body_b64" | "body_truncated" | "body_streamed" | "body_preview_limit"
>

// ---------------------------------------------------------------- headers

/** The R2 object put, whose body is the object and whose encoding is its metadata. */
const r2ObjectPut = "r2-put-object"

/** An R2 object's metadata headers beside `content-type`, which `wrangler r2 object put` sends (C342). */
const r2ObjectMetadata: ReadonlyArray<string> = ["cache-control", "content-disposition", "content-language", "expires"]

/**
 * The gate's declared headers (§7.6), the names of
 * `proxy/docs/testdata/cloudflare_headers.json`: the proxy forwards them,
 * sends them on the authorize call and covers them in the request hash (C5).
 * `cf-preview-upload-config-token` is a credential: it reaches no log, no
 * intent and no page.
 */
export const cloudflareDeclaredHeaders: ReadonlyArray<string> = [
  "cf-r2-jurisdiction",
  "cf-r2-storage-class",
  "cf-r2-data-catalog-check",
  "cf-worker-body-part",
  "cf-worker-main-module-part",
  "tus-resumable",
  "upload-creator",
  "upload-length",
  "upload-metadata",
  "cf-preview-upload-config-token",
  ...r2ObjectMetadata,
]

/** R2 keys that `logs/list` and `logs/retrieve` take as headers: never declared, so those operations are refused (§7.6). */
const secretHeaders: ReadonlySet<string> = new Set(["r2-access-key-id", "r2-secret-access-key"])

const r2BucketRoute = /^\/accounts\/\{account_id\}\/r2\/buckets\/\{bucket_name\}(\/|$)/

/** Whether `op` takes the declared header `name`. */
const takesHeader = (op: CloudflareOperation, name: string): boolean =>
  name === "cf-r2-data-catalog-check"
    ? r2BucketRoute.test(op.template)
    : r2ObjectMetadata.includes(name)
      ? op.id === r2ObjectPut
      : (op.headers ?? []).includes(name)

/** The call's headers by lower-case name, checked against §7.6 and the operation. */
const readHeaders = (headers: Readonly<Record<string, string>>, op: CloudflareOperation): ReadonlyMap<string, string> => {
  const out = new Map<string, string>()
  for (const [raw, value] of Object.entries(headers)) {
    const name = raw.toLowerCase()
    if (out.has(name)) refuse("repeated-name", `the header ${name} appears twice`)
    out.set(name, value)
    if (name === "content-encoding" && op.id !== r2ObjectPut) refuse("content-encoding", "a Content-Encoding on api.cloudflare.com")
    if (secretHeaders.has(name)) refuse("header", `the header ${name} carries an R2 key, which scro does not forward`)
    if (cloudflareDeclaredHeaders.includes(name)) {
      if (!takesHeader(op, name)) refuse("header", `the operation takes no header ${name}`)
    } else if (/^(cf|tus|upload)-/.test(name)) refuse("header", `the header ${name} is not one scro forwards to Cloudflare`)
  }
  return out
}

// ---------------------------------------------------------------- query

/**
 * Query parameters a client sends that the OpenAPI omits, each verified in the
 * client's source. The classifier reads none of them.
 */
const undocumentedQuery: Readonly<Record<string, ReadonlyArray<string>>> = {
  // `excludeScript=true` on the upload of a Worker wrangler deploy makes, which leaves the
  // script out of the answer (packages/wrangler/src/deploy/deploy.ts at wrangler@4.169.0).
  "worker-script-upload-worker-module": ["excludeScript"],
  // `name=<queue>` on the queue lookup every wrangler deploy with a Queue producer or consumer makes
  // (listQueues in packages/deploy-helpers/src/triggers/queue-consumers.ts at wrangler@4.169.0).
  "queues-list": ["name"],
}

/** Whether the operation takes the query name: one it lists, or one a listed `prefix.<field>…` pattern covers. */
const takesQuery = (op: CloudflareOperation, name: string): boolean =>
  [...(op.query ?? []), ...(undocumentedQuery[op.id] ?? [])].some((q) => {
    const at = q.indexOf("<")
    return at < 0 ? q === name : name.length > at && name.startsWith(q.slice(0, at))
  })

/** The query's decoded values by decoded name, in order. */
export type CloudflareQuery = ReadonlyMap<string, ReadonlyArray<string>>

const readQuery = (raw: string | undefined, op: CloudflareOperation): CloudflareQuery => {
  const out = new Map<string, Array<string>>()
  if (raw === undefined || raw === "") return out
  for (const pair of raw.replaceAll("+", "%20").split("&")) {
    for (const { name, value } of parseQuery(pair)) {
      if (!takesQuery(op, name)) refuse("unknown-member", `the operation takes no query parameter ${name}`)
      out.set(name, [...(out.get(name) ?? []), value])
    }
  }
  return out
}

/** A query value the classifier reads: once, or absent. */
export const queryValue = (query: CloudflareQuery, name: string): string | undefined => {
  const values = query.get(name) ?? []
  if (values.length > 1) refuse("repeated-name", `the query names ${name} twice`)
  return values[0]
}

// ---------------------------------------------------------------- body

/** The body as the classifier reads it. */
export type CloudflareBody =
  | { readonly _tag: "None" }
  /** Strict JSON, read whole. */
  | { readonly _tag: "Json"; readonly value: JsonValue }
  /** A JSON body cut at 64 KiB, which the gate cannot read. */
  | { readonly _tag: "Cut" }
  /** A multipart form, framed only where the classifier reads it (`readForm`). */
  | { readonly _tag: "Form"; readonly boundary: string; readonly bytes: Uint8Array; readonly cut: boolean }
  /** A media type the gate does not read: code, a file, an object's bytes. */
  | { readonly _tag: "Opaque" }

const mediaTypeOf = (value: string): string => (value.split(";")[0] ?? "").trim().toLowerCase()

const isJsonType = (media: string): boolean => media === "application/json" || /^application\/[a-z0-9.-]+\+json$/.test(media)

/** The boundary of a `multipart/form-data` media type, its one parameter. */
export const formBoundary = (contentType: string): string => {
  const m = /^multipart\/form-data\s*;\s*boundary=(?:"([0-9A-Za-z'()+_,./:=? -]{1,70})"|([0-9A-Za-z'()+_,./:=?-]{1,70}))\s*$/i.exec(contentType.trim())
  const boundary = m?.[1] ?? m?.[2]
  return boundary === undefined ? refuse("multipart", "a multipart Content-Type without one boundary parameter") : boundary
}

/**
 * Request bodies, and members of one, a client sends that the OpenAPI omits,
 * each verified in the client's source: the operation reads as taking them.
 */
const undocumentedBodies: Readonly<Record<string, Pick<CloudflareOperation, "requestTypes" | "requestMembers">>> = {
  // Wrangler's tail filters (packages/wrangler/src/tail/createTail.ts and filters.ts at
  // 12e6b5a3), which the Pages twin, pages-deployment-create-tail, documents.
  "worker-tail-logs-start-tail": { requestTypes: ["application/json"], requestMembers: ["filters"] },
  // A container application's affinities and scheduling policy, which Wrangler sends on create and on
  // modify (containerAppToCreateApplication and createApplicationToModifyApplication in wrangler@4.169.0's
  // wrangler-dist/cli.js). The OpenAPI lists scheduling_policy on create only, and affinities on neither.
  // The action and the target come from the path (C444).
  createApplication: {
    requestTypes: ["application/json"],
    requestMembers: ["configuration", "constraints", "durable_objects", "instances", "max_instances", "name", "observability", "rollout_active_grace_period", "scheduling_policy", "affinities"],
  },
  modifyApplication: {
    requestTypes: ["application/json"],
    requestMembers: ["configuration", "constraints", "max_instances", "observability", "rollout_active_grace_period", "affinities", "scheduling_policy"],
  },
}

/**
 * Operations whose JSON body is a model's input, read with no member check.
 * Each Workers AI model and OpenAI/Anthropic-compatible endpoint takes model-
 * or SDK-specific parameters that Cloudflare's OpenAPI omits (such as `tools`,
 * `response_format`, `reasoning_effort`, or model-specific inputs like Clef's
 * `state` and `questions`). For `/ai/run/{model}`, the target comes from the
 * path (C388); for `/ai/v1/*`, `aiBodyModel` still reads and validates
 * `body.model` (including case-variant rejection) and fails closed on cut,
 * missing, or invalid models.
 */
const modelInputBodies: ReadonlySet<string> = new Set([
  "workers-ai-post-run-model",
  "workers-ai-post-openai-chat",
  "workers-ai-post-openai-embeddings",
  "workers-ai-post-anthropic-messages",
  "workers-ai-post-openai-response",
])

const readBody = (call: CloudflareCall, op: CloudflareOperation, headers: ReadonlyMap<string, string>): CloudflareBody => {
  const bytes = authorizeRequestBody(call)
  if (bytes.length === 0 && !call.body_truncated) return { _tag: "None" }
  const shape = undocumentedBodies[op.id] ?? op
  const types = (shape.requestTypes ?? []).map(mediaTypeOf)
  if (types.length === 0) return refuse("unexpected-body", "a body on an operation that takes none")
  // An R2 object's Content-Type is its own metadata, not the body's format.
  if ((op.headers ?? []).includes("content-type")) return { _tag: "Opaque" }
  const contentType = headers.get("content-type")
  const media = contentType === undefined ? undefined : mediaTypeOf(contentType)
  if (contentType !== undefined && media === "multipart/form-data" && types.includes(media)) {
    return { _tag: "Form", boundary: formBoundary(contentType), bytes, cut: call.body_truncated }
  }
  const takesJson = types.some(isJsonType)
  if (!takesJson || (media !== undefined && !isJsonType(media) && types.includes(media))) return { _tag: "Opaque" }
  if (call.body_truncated) return { _tag: "Cut" }
  const parsed = parseStrictJson(bytes)
  if (Result.isFailure(parsed)) return refuse("bad-json", `the body is not strict JSON: ${parsed.failure.reason}`)
  const value = parsed.success
  const members = shape.requestMembers
  if (members !== undefined) {
    if (!isJsonObject(value)) return refuse("bad-value", "the operation takes a JSON object")
    if (!modelInputBodies.has(op.id)) for (const name of Object.keys(value)) if (!members.includes(name)) refuse("unknown-member", `the operation takes no member ${name}`)
  }
  return { _tag: "Json", value }
}

/** A JSON body's value, or `undefined` for any other body. */
export const jsonOf = (body: CloudflareBody): JsonValue | undefined => (body._tag === "Json" ? body.value : undefined)

// ---------------------------------------------------------------- members

/**
 * The member `name` of an object. A member that differs from `name` only in
 * case is refused: a service that matches member names case-insensitively,
 * as Go's `encoding/json` does, would read it as `name`.
 */
export const member = (value: JsonValue | undefined, name: string): JsonValue | undefined => {
  if (!isJsonObject(value)) return undefined
  if (Object.hasOwn(value, name)) return value[name]
  const folded = fold(name)
  if (Object.keys(value).some((k) => fold(k) === folded)) refuse("case-variant", `a member that differs from ${name} only in case`)
  return undefined
}

/** A string member, absent, or refused when it is not a string. */
export const stringMember = (value: JsonValue | undefined, name: string): string | undefined => {
  const v = member(value, name)
  if (v === undefined) return undefined
  return typeof v === "string" ? v : refuse("bad-value", `${name} is not a string`)
}

/** A boolean member, absent, or refused when it is not a boolean. */
export const booleanMember = (value: JsonValue | undefined, name: string): boolean | undefined => {
  const v = member(value, name)
  if (v === undefined) return undefined
  return typeof v === "boolean" ? v : refuse("bad-value", `${name} is not a boolean`)
}

/** An array member's items, `[]` when absent, refused when it is not an array. */
export const arrayMember = (value: JsonValue | undefined, name: string): ReadonlyArray<JsonValue> => {
  const v = member(value, name)
  if (v === undefined || v === null) return []
  return Array.isArray(v) ? v : refuse("bad-value", `${name} is not an array`)
}

// ---------------------------------------------------------------- multipart

/** One part of a multipart form. */
export interface FormPart {
  readonly name: string
  readonly filename?: string
  /** The part's `Content-Type`, as sent. */
  readonly contentType?: string
  /** The part's bytes; cut at the end of the body when `cut`. */
  readonly bytes: Uint8Array
  /** The part runs past the 64 KiB the call carries. */
  readonly cut: boolean
}

/** A framed form: its parts, and whether the body runs past the parts the call carries. */
export interface Form {
  readonly parts: ReadonlyArray<FormPart>
  readonly cut: boolean
}

const indexOf = (haystack: Uint8Array, needle: Uint8Array, from: number): number => {
  outer: for (let i = from; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) continue outer
    return i
  }
  return -1
}

const startsAt = (haystack: Uint8Array, needle: Uint8Array, at: number): boolean =>
  at + needle.length <= haystack.length && needle.every((b, j) => haystack[at + j] === b)

/** A part's `Content-Disposition`: `form-data`, a quoted `name`, an optional quoted `filename`, no other parameter. */
const disposition = (value: string): { readonly name: string; readonly filename?: string } => {
  const m = /^form-data((?:\s*;\s*[A-Za-z*]+="[^"\\\r\n]*")*)\s*$/i.exec(value.trim())
  if (m === null) return refuse("multipart", "a part's Content-Disposition is not form-data with quoted parameters")
  const params = new Map<string, string>()
  for (const p of (m[1] ?? "").matchAll(/;\s*([A-Za-z*]+)="([^"]*)"/g)) {
    const key = (p[1] ?? "").toLowerCase()
    if (key !== "name" && key !== "filename") refuse("multipart", `a part's Content-Disposition carries ${key}`)
    if (params.has(key)) refuse("multipart", `a part's Content-Disposition names ${key} twice`)
    params.set(key, p[2] ?? "")
  }
  const name = params.get("name")
  if (name === undefined) return refuse("multipart", "a part without a name")
  const filename = params.get("filename")
  return filename === undefined ? { name } : { name, filename }
}

/**
 * The parts of a `multipart/form-data` body (§8.3): no preamble, each part
 * with one `Content-Disposition` and at most one `Content-Type`, no other
 * part header (`Content-Transfer-Encoding` among them), no `filename*`, and
 * the close delimiter last. A cut body ends in the part it was cut in, or
 * between parts.
 */
export const readForm = (body: Extract<CloudflareBody, { readonly _tag: "Form" }>): Form => {
  const { bytes, cut } = body
  const open = utf8(`--${body.boundary}`)
  const delimiter = utf8(`\r\n--${body.boundary}`)
  const crlf = utf8("\r\n")
  const close = utf8("--")
  if (!startsAt(bytes, open, 0)) return cut && bytes.length < open.length ? { parts: [], cut } : refuse("multipart", "a form that does not start at its boundary")
  const parts: Array<FormPart> = []
  let at = open.length
  for (;;) {
    if (startsAt(bytes, close, at)) {
      const rest = bytes.length - (at + close.length)
      if (rest !== 0 && !(rest === 2 && startsAt(bytes, crlf, at + close.length))) refuse("multipart", "data after the form's close delimiter")
      if (cut) refuse("multipart", "a form cut after its close delimiter")
      return { parts, cut: false }
    }
    if (!startsAt(bytes, crlf, at)) return cut && bytes.length - at < 2 ? { parts, cut } : refuse("multipart", "a boundary not followed by a line break")
    const headersEnd = indexOf(bytes, utf8("\r\n\r\n"), at + 2)
    if (headersEnd < 0) return cut ? { parts, cut } : refuse("multipart", "a part without the blank line after its headers")
    const lines = (decodeUtf8(bytes.slice(at + 2, headersEnd)) ?? refuse("multipart", "part headers that are not UTF-8")).split("\r\n")
    let named: { readonly name: string; readonly filename?: string } | undefined
    let typed: string | undefined
    for (const line of lines) {
      const colon = line.indexOf(":")
      const key = colon < 0 ? "" : line.slice(0, colon).trim().toLowerCase()
      if ((key === "content-disposition" && named !== undefined) || (key === "content-type" && typed !== undefined)) refuse("multipart", `a part with two ${key} headers`)
      if (key === "content-disposition") named = disposition(line.slice(colon + 1))
      else if (key === "content-type") typed = line.slice(colon + 1).trim()
      else refuse("multipart", key === "" ? "a part header line without a name" : `a part header ${key} the reader does not take`)
    }
    if (named === undefined) return refuse("multipart", "a part without a Content-Disposition")
    const start = headersEnd + 4
    const end = indexOf(bytes, delimiter, start)
    const part = { ...named, ...(typed === undefined ? {} : { contentType: typed }) }
    if (end < 0) {
      if (!cut) refuse("multipart", "a part without a closing boundary")
      parts.push({ ...part, bytes: bytes.slice(start), cut: true })
      return { parts, cut }
    }
    parts.push({ ...part, bytes: bytes.slice(start, end), cut: false })
    at = end + delimiter.length
  }
}

// ---------------------------------------------------------------- the request

/** An authorize call as the classifier reads it. */
export interface CloudflareRequest {
  readonly match: CloudflareMatch
  readonly query: CloudflareQuery
  readonly headers: ReadonlyMap<string, string>
  readonly body: CloudflareBody
}

/** Reads the call against its operation; throws a refusal. */
export const readRequest = (call: CloudflareCall): CloudflareRequest => {
  const { host, path, query } = parseCallUrl(call.url)
  if (host !== cloudflareHost) refuse("host", `${host} is not api.cloudflare.com`)
  if (call.body_streamed === true) refuse("streamed", "a streamed body on api.cloudflare.com")
  const matched = matchCloudflarePath(call.method, path)
  if (Result.isFailure(matched)) throw new CloudflareRefusal(matched.failure.code, matched.failure.message)
  const match = matched.success
  const op = match.operation
  const headers = readHeaders(call.headers, op)
  return { match, query: readQuery(query, op), headers, body: readBody(call, op, headers) }
}
