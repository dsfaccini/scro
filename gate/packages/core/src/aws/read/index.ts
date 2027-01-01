/**
 * The AWS gate's protocol readers (`gate/docs/design/aws-gate.md` §3, step
 * 3 and "Parser spec"; 5b step 3). Pure: from an authorize call and the
 * vendored service models to the operation and its input members, or
 * `Unclassified`. How AWS's servers read a repeated or case-variant name is
 * unknown, so each reader takes one reading and refuses the rest:
 *
 * - every name once, in the model's exact case, a member of the operation's
 *   input shape at its `location`;
 * - the protocol's content type, so no body is read by two parsers;
 * - `x-amz-target` only on json rows;
 * - no declared header that names no member of the operation, checksums
 *   beside `ChecksumAlgorithm` aside;
 * - no `content-encoding` but S3 object metadata, never decoded;
 * - a body cut at 64 KiB only where §3 step 4 lets the call through.
 */
import { Result } from "effect"
import {
  type AuthorizeRequest,
  authorizeRequestBody,
  bodyPreviewLimitOf,
  formatBodyPreviewLimit,
} from "../../authorize-request"
import type { Unclassified } from "../../gate-module"
import { fold } from "../../fold"
import { decodeUtf8, isJsonObject, type JsonValue, parseStrictJson } from "../../github/classify/json"
import { acceptedAwsProtocol, type AwsOperation, type AwsServiceModel, type ServiceModelName } from "../model"
import { awsModels } from "../models.gen"
import { operationActions } from "../operation-actions"
import { declaredHeaders } from "../shared-files"
import { formTree, parseForm, structFromForm } from "./form"
import { Refusal, refuse } from "./refusal"
import { hasLiterals, headerMemberNames, inputShape, locatedMembers, matchTemplate, parseTemplate } from "./rest"
import { matchS3, s3Target } from "./s3"
import { type CallUrl, hasQueryAuthentication, parseCallUrl, parseQuery, pathSegments } from "./url"
import { type AwsStruct, type AwsValue, checkRequired, fromJson, record, shapeOf, structFromJson } from "./values"
import { readXmlBody, structFromXml, parseXml } from "./xml"

export { type ReadCode } from "./refusal"
export { AwsDocument, type AwsList, type AwsStruct, type AwsValue } from "./values"

/** What a reader reads off an authorize call. */
export type ReadableCall = Pick<
  AuthorizeRequest,
  "method" | "url" | "headers" | "body_b64" | "body_truncated" | "signing" | "body_preview_limit"
>

export interface AwsReadCall {
  readonly serviceModel: ServiceModelName
  readonly operation: AwsOperation
  /** The input members by member name, typed by their shapes. A streaming payload, an object body, is never read. */
  readonly members: AwsStruct
  /** S3 object bytes the protocol reader deliberately leaves unread. */
  readonly opaqueBody?: boolean
  /**
   * The body is cut at 64 KiB and was not read past the cut: only a runtime
   * call of `bedrock.invoke` reads on, with its labels, query, headers and
   * a blob payload's first 64 KiB (§3 step 4).
   */
  readonly bodyTruncated: boolean
}

const json = (body: Uint8Array, where: string): { readonly [key: string]: JsonValue } => {
  const parsed = parseStrictJson(body)
  if (Result.isFailure(parsed)) {
    return parsed.failure.reason === "duplicate key"
      ? refuse("repeated-name", `${where}: a JSON key appears twice, in some case`)
      : refuse("bad-encoding", `${where}: the body is not strict JSON`)
  }
  return isJsonObject(parsed.success) ? parsed.success : refuse("bad-value", `${where}: the body is not a JSON object`)
}

const rpcUrl = (url: CallUrl, method: string, protocol: string): void => {
  if (url.query !== undefined) refuse("query-string", `a ${protocol} protocol host takes no query string`)
  if (url.path !== "/" || method !== "POST") refuse("bad-url", `a ${protocol} protocol call is a POST to /`)
}

const operationNamed = (model: AwsServiceModel, name: string): AwsOperation => {
  const op = model.operations.find((o) => o.name === name)
  return op ?? refuse("unknown-operation", `botocore at the gate's pin names no ${model.serviceModel} operation by that name`)
}

const truncated = (where: string, call: ReadableCall): never => {
  const cap = formatBodyPreviewLimit(call.body_preview_limit ?? bodyPreviewLimitOf("aws"))
  return refuse("body-truncated", `${where}: the body is longer than the ${cap} the gate reads, and what it needs sits in the body`)
}

const formContentTypes = ["application/x-www-form-urlencoded", "application/x-www-form-urlencoded; charset=utf-8"]

/** `query` (IAM, STS) and `ec2` (EC2): `Action=` names the operation, `Version=` the model's `apiVersion`. */
const readQuery = (model: AwsServiceModel, call: ReadableCall, url: CallUrl, body: Uint8Array, declared: Declared, ec2 = false): AwsReadCall => {
  const protocol = ec2 ? "ec2" : "query"
  rpcUrl(url, call.method, protocol)
  for (const name of Object.keys(call.headers)) {
    if (declared(name)) {
      refuse("unknown-member", `${model.serviceModel}: the declared header ${name} is not a member of a ${protocol} protocol operation`)
    }
  }
  if (!formContentTypes.includes(call.headers["content-type"] ?? "")) {
    refuse("content-type", `a ${protocol} protocol body is application/x-www-form-urlencoded`)
  }
  if (call.body_truncated) truncated(model.serviceModel, call)
  const tree = formTree(parseForm(body))
  for (const name of tree.children.keys()) {
    if (name !== "Action" && name !== "Version" && (fold(name) === "action" || fold(name) === "version")) {
      refuse("case-variant", "Action or Version in another case")
    }
  }
  const action = tree.children.get("Action")
  const version = tree.children.get("Version")
  if (action?.value === undefined || version?.value === undefined) return refuse("missing-member", "Action= and Version= are required")
  const op = operationNamed(model, action.value)
  if (version.value !== model.apiVersion) refuse("version-mismatch", `${op.name}: Version= is not ${model.apiVersion}`)
  tree.children.delete("Action")
  tree.children.delete("Version")
  const members =
    op.input === undefined ? noInput(op, tree.children.size) : structFromForm(model, op.input.shape, tree, op.name, ec2)
  return done(model, op, members)
}

const noInput = (op: AwsOperation, count: number): AwsStruct =>
  count === 0 ? record([]) : refuse("unknown-member", `${op.name}: the operation takes no input`)

const done = (model: AwsServiceModel, op: AwsOperation, members: AwsStruct, skip?: string): AwsReadCall => {
  if (op.input !== undefined) {
    checkRequired(model, op.input.shape, members, op.name, skip)
  }
  return { serviceModel: model.serviceModel, operation: op, members, bodyTruncated: false }
}

/** `json` 1.0 and 1.1 (Secrets Manager, SSM): `x-amz-target` is `{targetPrefix}.{Operation}`. */
const readJson = (model: AwsServiceModel, call: ReadableCall, url: CallUrl, body: Uint8Array, declared: Declared): AwsReadCall => {
  rpcUrl(url, call.method, "json")
  for (const name of Object.keys(call.headers)) {
    if (name !== "x-amz-target" && declared(name)) {
      refuse("unknown-member", `${model.serviceModel}: the declared header ${name} is not a member of a json protocol operation`)
    }
  }
  if (call.headers["content-type"] !== `application/x-amz-json-${model.jsonVersion ?? ""}`) {
    refuse("content-type", `a json protocol body is application/x-amz-json-${model.jsonVersion ?? ""}`)
  }
  const target = call.headers["x-amz-target"]
  const prefix = `${model.targetPrefix ?? ""}.`
  if (target === undefined || !target.startsWith(prefix)) {
    return refuse("x-amz-target", `a json protocol call names its operation in x-amz-target ${prefix}{Operation}`)
  }
  const op = operationNamed(model, target.slice(prefix.length))
  if (call.body_truncated) truncated(op.name, call)
  const value = json(body, op.name)
  const members = op.input === undefined ? noInput(op, Object.keys(value).length) : structFromJson(model, op.input.shape, value, op.name)
  return done(model, op, members)
}

/** Whether a body cut at 64 KiB still classifies: the runtime calls of `bedrock.invoke` (§3 step 4). */
const readsOnTruncated = (model: AwsServiceModel, op: AwsOperation): boolean =>
  operationActions[model.serviceModel][op.name]?.[0] === "bedrock.invoke"

const memoTemplates = new WeakMap<AwsOperation, ReturnType<typeof parseTemplate>>()
const templateOf = (op: AwsOperation) => {
  const known = memoTemplates.get(op)
  if (known !== undefined) return known
  const t = parseTemplate(op.http.requestUri)
  memoTemplates.set(op, t)
  return t
}

/** `rest-json` (Bedrock): method and path against each `requestUri`, labels decoded once, `%2F` kept inside its label. */
const readRestJson = (model: AwsServiceModel, call: ReadableCall, url: CallUrl, body: Uint8Array, declared: Declared): AwsReadCall => {
  const segments = pathSegments(url.path, true)
  const pairs = parseQuery(url.query)
  const routes = model.operations.flatMap((op) => {
    const template = templateOf(op)
    const labels = op.http.method === call.method && hasLiterals(template, pairs) ? matchTemplate(template, segments) : undefined
    return labels === undefined ? [] : [{ op, template, labels }]
  })
  const [route, ...more] = routes
  if (route === undefined || more.length > 0) return refuse("no-route", `no single ${model.serviceModel} route matches the method and path`)
  const { op, template, labels } = route
  const located = locatedMembers(model, op, template, labels, pairs, call.headers, false, declared)
  const shape = inputShape(model, op)
  const contentTypeIsMember = headerMemberNames(model, op).has("content-type")
  if (!contentTypeIsMember && !restJsonContentTypes.includes(call.headers["content-type"])) {
    refuse("content-type", `${op.name}: a rest-json body is application/json`)
  }
  const out: Array<readonly [string, AwsValue]> = [...located]
  let bodyTruncated = false
  if (call.body_truncated) {
    if (!readsOnTruncated(model, op)) truncated(op.name, call)
    bodyTruncated = true
  }
  const payload = shape?.payload
  const payloadRef = payload === undefined ? undefined : shape?.members?.[payload]
  if (payload !== undefined && payloadRef !== undefined) {
    const payloadShape = shapeOf(model, payloadRef.shape)
    if (payloadShape.eventstream === true) return refuse("event-stream", `${op.name}: an event stream input`)
    if (payloadShape.type === "blob") {
      if (body.length > 0) out.push([payload, body])
    } else if (payloadShape.type === "string") {
      return refuse("bad-value", `${op.name}: a string payload on rest-json`)
    } else if (body.length > 0 && !bodyTruncated) {
      out.push([payload, fromJson(model, payloadRef, json(body, op.name), `${op.name}.${payload}`)])
    }
  } else if (body.length > 0) {
    const hasBodyMembers = Object.values(shape?.members ?? {}).some((r) => r.location === undefined)
    if (!hasBodyMembers || shape === undefined || op.input === undefined) {
      return refuse("unexpected-body", `${op.name}: the operation takes no body`)
    }
    const inputName = op.input.shape
    if (!bodyTruncated) {
      const fields = structFromJson(model, inputName, json(body, op.name), op.name, (r) => r.location === undefined)
      out.push(...Object.entries(fields))
    }
  }
  const members = record(out)
  return bodyTruncated ? { serviceModel: model.serviceModel, operation: op, members, bodyTruncated } : done(model, op, members)
}

const restJsonContentTypes = [undefined, "application/json", "application/json; charset=utf-8"]
const xmlContentTypes = [undefined, "application/xml", "text/xml"]
const s3StringContentTypes = [
  undefined,
  "application/json",
  "application/json; charset=utf-8",
  "text/plain",
  "text/plain; charset=utf-8",
  "application/xml",
  "text/xml",
]

/** `rest-xml` (S3): the S3 operation matcher, then labels, query, headers and the XML body of a configuration write. */
const readS3 = (model: AwsServiceModel, call: ReadableCall, url: CallUrl, body: Uint8Array, declared: Declared): AwsReadCall => {
  const target = s3Target(url)
  const pairs = parseQuery(url.query)
  const { operation: op, template } = matchS3(model, call.method, target, pairs, call.headers)
  const labels = matchTemplate(template, target.segments) ?? new Map<string, string>()
  const out: Array<readonly [string, AwsValue]> = [...locatedMembers(model, op, template, labels, pairs, call.headers, true, declared)]
  const shape = inputShape(model, op)
  const payload = shape?.payload
  const payloadRef = payload === undefined ? undefined : shape?.members?.[payload]
  const payloadShape = payloadRef === undefined ? undefined : shapeOf(model, payloadRef.shape)
  const streaming = payloadShape?.type === "blob"
  const bodyMembers = payload === undefined && Object.values(shape?.members ?? {}).some((r) => r.location === undefined)
  const readsBody = !streaming && (payload !== undefined || bodyMembers)
  const encoding = call.headers["content-encoding"]
  if (encoding !== undefined && encoding.toLowerCase().includes("aws-chunked")) {
    refuse("content-encoding", `${op.name}: aws-chunked content-encoding is refused`)
  }
  if (encoding !== undefined && (readsBody || !headerMemberNames(model, op).has("content-encoding"))) {
    refuse("content-encoding", `${op.name}: a content-encoding on a body the gate reads, or on an operation without object metadata`)
  }
  if (readsBody && call.body_truncated) truncated(op.name, call)
  const contentTypeIsMember = headerMemberNames(model, op).has("content-type")
  if (!streaming && !contentTypeIsMember) {
    const allowed = payloadShape?.type === "string" ? s3StringContentTypes : xmlContentTypes
    if (!allowed.includes(call.headers["content-type"])) {
      refuse(
        "content-type",
        payloadShape?.type === "string"
          ? `${op.name}: an S3 string payload takes JSON, plain text, XML or no content-type`
          : `${op.name}: an S3 non-streaming request takes XML or no content-type`,
      )
    }
  }
  if (payload !== undefined && payloadRef !== undefined && payloadShape !== undefined) {
    if (payloadShape.type === "structure" && body.length > 0) {
      const root = payloadRef.locationName ?? payload
      const namespace = payloadRef.xmlNamespace ?? payloadShape.xmlNamespace
      out.push([payload, readXmlBody(model, payloadRef, root, namespace, body, `${op.name}.${payload}`)])
    } else if (payloadShape.type === "string" && body.length > 0) {
      const text = decodeUtf8(body)
      out.push([payload, text ?? refuse("bad-encoding", `${op.name}.${payload}: not UTF-8`)])
    }
  } else if (bodyMembers && op.input !== undefined && body.length > 0) {
    const root = parseXml(body)
    if (root.name !== op.input.locationName) refuse("unknown-member", `${op.name}: the root element is not <${op.input.locationName ?? ""}>`)
    out.push(...Object.entries(structFromXml(model, op.input.shape, root, op.input.xmlNamespace, op.name)))
  } else if (!streaming && body.length > 0) {
    refuse("unexpected-body", `${op.name}: the operation takes no body`)
  }
  const read = done(model, op, record(out), streaming ? payload : undefined)
  return streaming && (body.length > 0 || call.body_truncated) ? { ...read, opaqueBody: true } : read
}

/** Reads one authorize call of the AWS gate; see the module doc. */
export const readAwsCall = (
  call: ReadableCall,
  models: ReadonlyArray<AwsServiceModel> = awsModels,
): Result.Result<AwsReadCall, Unclassified> => {
  try {
    return Result.succeed(read(call, models))
  } catch (error) {
    if (error instanceof Refusal) return Result.fail({ code: error.code, message: error.message })
    throw error
  }
}

type Declared = (name: string) => boolean

const declaredMemo = new WeakMap<ReadonlyArray<AwsServiceModel>, Declared>()
/** Whether the proxy process forwards a header as declared for `models` (`shared-files.ts`). */
const declaredOf = (models: ReadonlyArray<AwsServiceModel>): Declared => {
  const known = declaredMemo.get(models)
  if (known !== undefined) return known
  const file = declaredHeaders("", models)
  const names = new Set(file.names)
  const declared: Declared = (name) => names.has(name) || file.prefixes.some((p) => name.length > p.length && name.startsWith(p))
  declaredMemo.set(models, declared)
  return declared
}

const headerTokenPattern = /^[a-z0-9!#$%&'*+.^_`|~-]+$/

const isOws = (c: number): boolean => c === 0x20 || c === 0x09

/** RFC 9110 §5.6.2 `tchar`. */
const isTokenChar = (c: number): boolean =>
  (c >= 0x30 && c <= 0x39) ||
  (c >= 0x41 && c <= 0x5a) ||
  (c >= 0x61 && c <= 0x7a) ||
  c === 0x21 || // !
  c === 0x23 || // #
  c === 0x24 || // $
  c === 0x25 || // %
  c === 0x26 || // &
  c === 0x27 || // '
  c === 0x2a || // *
  c === 0x2b || // +
  c === 0x2d || // -
  c === 0x2e || // .
  c === 0x5e || // ^
  c === 0x5f || // _
  c === 0x60 || // `
  c === 0x7c || // |
  c === 0x7e    // ~

type MediaTypeKind = "ok" | "cbor" | "invalid"

/**
 * Parses a media-range header value per RFC 9110 §8.3.1, §12.5.1, §5.6.6,
 * §5.6.4, and §5.6.2 in one pass. Every media range must match strict
 * `1*tchar "/" 1*tchar` before parameters or separators. When `allowList` is
 * `false` (`Content-Type`), empty values and comma-separated lists return
 * `"invalid"`. Returns `"cbor"` if any media type equals `application/cbor` or
 * ends with `+cbor` (case-insensitive), `"invalid"` if syntax is malformed, or
 * `"ok"` otherwise.
 */
const classifyMediaType = (value: string, allowList: boolean): MediaTypeKind => {
  const n = value.length
  let i = 0
  if (!allowList) {
    while (i < n && isOws(value.charCodeAt(i))) i++
    if (i === n) return "invalid"
  }
  while (i < n) {
    while (i < n && isOws(value.charCodeAt(i))) i++
    if (i === n) return "ok"
    if (value.charCodeAt(i) === 0x2c /* , */) {
      if (!allowList) return "invalid"
      i++
      continue
    }
    const typeStart = i
    while (i < n && isTokenChar(value.charCodeAt(i))) i++
    if (i === typeStart || i === n || value.charCodeAt(i) !== 0x2f /* / */) return "invalid"
    i++
    const subStart = i
    while (i < n && isTokenChar(value.charCodeAt(i))) i++
    if (i === subStart) return "invalid"
    const media = value.slice(typeStart, i).toLowerCase()
    if (media === "application/cbor" || media.endsWith("+cbor")) return "cbor"
    while (i < n && isOws(value.charCodeAt(i))) i++
    if (i < n && value.charCodeAt(i) !== 0x3b /* ; */ && value.charCodeAt(i) !== 0x2c /* , */) return "invalid"
    while (i < n && value.charCodeAt(i) === 0x3b /* ; */) {
      i++
      while (i < n && isOws(value.charCodeAt(i))) i++
      if (i === n || value.charCodeAt(i) === 0x2c /* , */ || value.charCodeAt(i) === 0x3b /* ; */) continue
      const nameStart = i
      while (i < n && isTokenChar(value.charCodeAt(i))) i++
      if (i === nameStart || i === n || value.charCodeAt(i) !== 0x3d /* = */) return "invalid"
      i++
      if (i === n) return "invalid"
      if (value.charCodeAt(i) === 0x22 /* " */) {
        i++
        let closed = false
        while (i < n) {
          const c = value.charCodeAt(i)
          if (c === 0x5c /* \ */) {
            i++
            if (i === n) return "invalid"
            i++
            continue
          }
          if (c === 0x22 /* " */) {
            i++
            closed = true
            break
          }
          i++
        }
        if (!closed) return "invalid"
      } else {
        const valStart = i
        while (i < n && isTokenChar(value.charCodeAt(i))) i++
        if (i === valStart) return "invalid"
      }
      while (i < n && isOws(value.charCodeAt(i))) i++
      if (i < n && value.charCodeAt(i) !== 0x3b /* ; */ && value.charCodeAt(i) !== 0x2c /* , */) return "invalid"
    }
    if (i === n) return "ok"
    if (value.charCodeAt(i) === 0x2c /* , */) {
      if (!allowList) return "invalid"
      i++
      continue
    }
    return "invalid"
  }
  return "ok"
}

const isPrintableAscii = (value: string): boolean => {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i)
    if (c < 0x20 || c > 0x7e) return false
  }
  return true
}

const validateHeaders = (headers: Readonly<Record<string, string>>, model: AwsServiceModel, declared: Declared): void => {
  for (const [name, value] of Object.entries(headers)) {
    if (!headerTokenPattern.test(name)) refuse("bad-header", "a header name is not a lowercase HTTP token")
    if (name !== "user-agent" && (!isPrintableAscii(value) || value !== value.trim())) {
      refuse("bad-header", `header ${name} has a value outside printable ASCII or with outer whitespace`)
    }
    if (
      name.startsWith("smithy-protocol") ||
      name === "x-amzn-target" ||
      name === "x-amzn-query-mode" ||
      (name.startsWith("x-amzn-") && !declared(name))
    ) {
      refuse("unsupported-protocol", `header ${name} is not supported`)
    }
    if (name.startsWith("x-amz-") && !declared(name)) {
      refuse("unknown-member", `header ${name} is not a declared AWS header`)
    }
  }
  const accept = headers["accept"]
  if (accept !== undefined) {
    const kind = classifyMediaType(accept, true)
    if (kind === "cbor") {
      refuse("unsupported-protocol", "accept header requests CBOR, which the AWS gate does not support")
    }
    if (kind === "invalid") {
      refuse("unsupported-protocol", "accept header is not valid RFC 9110 media-range syntax (each entry must match type/subtype with optional valid parameters)")
    }
  }
  const contentType = headers["content-type"]
  if (contentType !== undefined && model.serviceModel !== "s3") {
    const kind = classifyMediaType(contentType, false)
    if (kind === "cbor") {
      refuse("unsupported-protocol", "content-type CBOR is not supported off S3")
    }
    if (kind === "invalid") {
      refuse("unsupported-protocol", "content-type header must be a single valid RFC 9110 media type (type/subtype with optional valid parameters, not empty or a comma-separated list)")
    }
  }
}

const read = (call: ReadableCall, models: ReadonlyArray<AwsServiceModel>): AwsReadCall => {
  const name = call.signing?.service_model
  const model = models.find((m) => m.serviceModel === name)
  const protocol = model === undefined ? undefined : acceptedAwsProtocol(model.protocols)
  if (model === undefined || protocol === undefined || call.signing?.service !== model.signingName) {
    return refuse("no-service-model", "the call names no single-protocol service model the gate vendors")
  }
  const declared = declaredOf(models)
  validateHeaders(call.headers, model, declared)
  const url = parseCallUrl(call.url)
  if (hasQueryAuthentication(url.query)) refuse("query-authentication", "the URL carries query authentication")
  if (call.headers["x-amz-target"] !== undefined && protocol !== "json") {
    refuse("x-amz-target", `x-amz-target on a ${protocol} protocol call`)
  }
  if (call.headers["content-encoding"] !== undefined && model.serviceModel !== "s3") {
    refuse("content-encoding", "a content-encoding off S3: the gate never decodes one")
  }
  const body = authorizeRequestBody(call)
  switch (protocol) {
    case "query":
      return readQuery(model, call, url, body, declared)
    case "ec2":
      return readQuery(model, call, url, body, declared, true)
    case "json":
      return readJson(model, call, url, body, declared)
    case "rest-json":
      return readRestJson(model, call, url, body, declared)
    case "rest-xml":
      return model.serviceModel === "s3" ? readS3(model, call, url, body, declared) : refuse("no-service-model", "rest-xml is read for S3 only")
    default:
      return refuse("no-service-model", "the service model's protocol has no reader")
  }
}
