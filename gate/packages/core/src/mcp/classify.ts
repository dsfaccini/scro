/**
 * Strict lossless JSON-RPC 2.0 single-object classifier and retry
 * canonicalizer for the MCP gate (`mcp`).
 *
 * Uses the lossless single-pass parser in `./json.ts` so exact raw JSON number
 * tokens are preserved, duplicate keys are rejected at any depth, nesting
 * depth > 64 and lone UTF-16 surrogates fail closed as 400 (never 503), and
 * unknown top-level / `params` keys are refused.
 */
import { Effect, Result, Schema } from "effect"
import { type AuthorizeRequest, authorizeRequestBody, type McpTrimmedField } from "../authorize-request"
import { utf8 } from "../digest"
import type { RetryRequest } from "../gate-module"
import type { McpActionName } from "./actions"
import {
  losslessCanonicalJson,
  type LosslessJson,
  type LosslessJsonObject,
  losslessIsScalar,
  losslessObjectField,
  losslessResolvePointer,
  losslessScalarText,
  parseLosslessJsonObject,
} from "./json"

export const mcpGateId = "mcp"
export const mcpHosts: ReadonlyArray<string> = []
export const mcpTargetKinds = ["credential", "tool", "uri", "prompt"] as const
export type McpTargetKind = (typeof mcpTargetKinds)[number]

export type McpRpcId = string | number | null

export interface McpUnclassified {
  readonly code: "bad_url" | "bad_content_type" | "bad_json" | "batch_refused" | "duplicate_key" | "unknown_method" | "bad_params"
  readonly message: string
}

export interface McpArgPreview {
  readonly name: string
  readonly value: string
  readonly truncated: boolean
}

export interface McpCallAction {
  readonly action: McpActionName
  readonly targets: Readonly<Partial<Record<McpTargetKind, string>>>
  readonly unresolved: ReadonlyArray<McpTargetKind>
  readonly credential: string
  readonly serverOrigin: string
  readonly method: string
  readonly tool?: string
  readonly uri?: string
  readonly prompt?: string
  readonly rpcId?: McpRpcId
  readonly schemaSha256?: string
  readonly bodyTruncated: boolean
  readonly trimmedFields?: ReadonlyArray<McpTrimmedField>
  readonly scalarArgs: ReadonlyArray<McpArgPreview>
  readonly omittedArgs: ReadonlyArray<string>
  readonly unexpectedMetaKeys?: ReadonlyArray<string>
  readonly rawArgsPreview?: string
  readonly rawArgsCanonical?: string
  readonly rawArgsTruncated?: boolean
  /** Untrusted call-supplied metadata for display only; never used in policy evaluation. */
  readonly untrustedAnnotations?: ReadonlyArray<{ readonly key: string; readonly value: string }>
}

declare const TextDecoder: new (label?: string, options?: { readonly fatal?: boolean }) => { decode(input: Uint8Array): string }
const decoder = new TextDecoder("utf-8", { fatal: true })

const protectedTrimPaths = new Set(["/jsonrpc", "/id", "/method", "/params/name", "/params/uri"])
const allowedTopLevelKeys = new Set(["jsonrpc", "id", "method", "params"])
const allowedToolCallParamsKeys = new Set(["name", "arguments", "_meta", "annotations"])
const allowedResourceReadParamsKeys = new Set(["uri", "_meta"])
const allowedPromptGetParamsKeys = new Set(["name", "arguments", "_meta"])

const parseHttpsOrigin = (raw: string): string | undefined => {
  const m = /^https:\/\/([^/?#]+)(?:[/?#].*)?$/.exec(raw)
  if (m === null || m[1] === undefined) return undefined
  return m[1].toLowerCase()
}

const isJsonContentType = (raw: string | undefined): boolean => {
  if (raw === undefined) return false
  const media = raw.split(";")[0]?.trim().toLowerCase()
  return media === "application/json"
}

const parseRpcIdNode = (raw: LosslessJson | undefined): Result.Result<McpRpcId, McpUnclassified> => {
  if (raw === undefined || raw.kind === "null") return Result.succeed(null)
  if (raw.kind === "string") return Result.succeed(raw.value)
  if (raw.kind === "number") {
    const n = Number(raw.raw)
    if (Number.isFinite(n)) return Result.succeed(n)
    return Result.succeed(raw.raw)
  }
  return Result.fail({ code: "bad_json", message: "JSON-RPC id must be a string, number, or null" })
}

const maxScalarArgs = 6
const maxScalarValueChars = 256
const maxFoldedArgsBytes = 32 * 1024

const escapeJsonPointer = (seg: string): string => seg.replaceAll("~", "~0").replaceAll("/", "~1")

const validateTrimmedFields = (
  obj: LosslessJsonObject,
  fields: ReadonlyArray<McpTrimmedField>,
): Result.Result<void, McpUnclassified> => {
  for (const field of fields) {
    if (protectedTrimPaths.has(field.path)) {
      return Result.fail({
        code: "bad_params",
        message: `mcp_trimmed_fields path ${field.path} is a protected metadata path`,
      })
    }
    const resolved = losslessResolvePointer(obj, field.path)
    if (resolved === undefined || resolved.kind !== "string" || resolved.value !== "") {
      return Result.fail({
        code: "bad_params",
        message: `mcp_trimmed_fields path ${field.path} does not resolve to an empty trimmed string leaf`,
      })
    }
  }
  return Result.succeed(undefined)
}

const validateAllowedKeys = (
  obj: LosslessJsonObject,
  allowed: ReadonlySet<string>,
  label: string,
): Result.Result<void, McpUnclassified> => {
  for (const [k] of obj.entries) {
    if (!allowed.has(k)) {
      return Result.fail({
        code: "bad_params",
        message: `${label} contains unexpected key ${k}`,
      })
    }
  }
  return Result.succeed(undefined)
}

export const formatTrimmedBytes = (bytes: number): string => {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${bytes} B`
}

export const formatTrimmedPath = (pointer: string): string => {
  const prefix = "/params/arguments/"
  const raw = pointer.startsWith(prefix) ? pointer.slice(prefix.length) : pointer
  return raw
    .split("/")
    .map((seg) => seg.replaceAll("~1", "/").replaceAll("~0", "~"))
    .join("/")
}

/** Slices `text` to at most `maxChars` Unicode code points (never splitting a surrogate pair). */
const sliceCodePoints = (text: string, maxChars: number): { readonly text: string; readonly truncated: boolean } => {
  const chars = [...text]
  if (chars.length <= maxChars) return { text, truncated: false }
  return { text: chars.slice(0, maxChars).join(""), truncated: true }
}

const summarizeArgs = (
  args: LosslessJson | undefined,
  trimmedPaths: ReadonlySet<string> = new Set(),
): {
  readonly scalarArgs: ReadonlyArray<McpArgPreview>
  readonly omittedArgs: ReadonlyArray<string>
  readonly rawArgsPreview?: string
  readonly rawArgsCanonical?: string
  readonly rawArgsTruncated?: boolean
} => {
  if (args === undefined || args.kind !== "object") return { scalarArgs: [], omittedArgs: [] }
  const scalarArgs: Array<McpArgPreview> = []
  const omittedArgs: Array<string> = []
  for (const [key, value] of args.entries) {
    const ptr = `/params/arguments/${escapeJsonPointer(key)}`
    if (trimmedPaths.has(ptr)) {
      omittedArgs.push(key)
      continue
    }
    if (losslessIsScalar(value) && scalarArgs.length < maxScalarArgs) {
      const rendered = losslessScalarText(value)
      const sliced = sliceCodePoints(rendered, maxScalarValueChars)
      scalarArgs.push({ name: key, value: sliced.text, truncated: sliced.truncated })
      if (sliced.truncated) omittedArgs.push(key)
    } else {
      omittedArgs.push(key)
    }
  }
  const canonical = losslessCanonicalJson(args)
  const chars = [...canonical]
  const rawArgsTruncated = canonical.length > maxFoldedArgsBytes
  const rawArgsPreview = rawArgsTruncated ? chars.slice(0, Math.min(chars.length, maxFoldedArgsBytes)).join("") : canonical
  return {
    scalarArgs,
    omittedArgs,
    rawArgsPreview,
    rawArgsCanonical: canonical,
    ...(rawArgsTruncated ? { rawArgsTruncated: true } : {}),
  }
}

const collectUnexpectedMetaKeys = (paramsObj: LosslessJsonObject | undefined): ReadonlyArray<string> => {
  if (paramsObj === undefined) return []
  const meta = losslessObjectField(paramsObj, "_meta")
  if (meta === undefined || meta.kind !== "object") return []
  const out: Array<string> = []
  for (const [k] of meta.entries) {
    if (k !== "progressToken") out.push(k)
  }
  return out
}

const extractUntrustedAnnotations = (
  paramsObj: LosslessJsonObject | undefined,
): ReadonlyArray<{ readonly key: string; readonly value: string }> => {
  if (paramsObj === undefined) return []
  const ann = losslessObjectField(paramsObj, "annotations")
  if (ann === undefined || ann.kind !== "object") return []
  const out: Array<{ readonly key: string; readonly value: string }> = []
  for (const [k, v] of ann.entries) {
    if (out.length >= 4) break
    if (v.kind === "boolean" || v.kind === "string" || v.kind === "number") {
      out.push({ key: k, value: losslessScalarText(v) })
    }
  }
  return out
}

const handshakeMethods = new Set(["initialize", "ping", "server/discover"])
const listMethods = new Set(["tools/list", "resources/list", "resources/templates/list", "prompts/list"])

const isScalarProgressToken = (node: LosslessJson): boolean =>
  node.kind === "string" || (node.kind === "number" && /^-?(?:0|[1-9][0-9]*)$/.test(node.raw))

/** Strips ONLY `params._meta.progressToken` (when string or integer scalar); keeps all other `_meta` keys pinned. */
const stripProgressTokenOnly = (params: LosslessJson): LosslessJson => {
  if (params.kind !== "object") return params
  const nextEntries: Array<readonly [string, LosslessJson]> = []
  for (const [k, v] of params.entries) {
    if (k !== "_meta") {
      nextEntries.push([k, v])
      continue
    }
    if (v.kind !== "object") {
      nextEntries.push([k, v])
      continue
    }
    const keptMeta = v.entries.filter(([mk, mv]) => !(mk === "progressToken" && isScalarProgressToken(mv)))
    if (keptMeta.length > 0) {
      nextEntries.push(["_meta", { kind: "object", entries: keptMeta }])
    }
  }
  return { kind: "object", entries: nextEntries }
}

/**
 * Extracts the JSON-RPC `id` from `body` bytes when valid, or `null` on error.
 */
export const extractMcpRpcId = (body: Uint8Array): McpRpcId => {
  try {
    const text = decoder.decode(body)
    const obj = parseLosslessJsonObject(text)
    if (Result.isSuccess(obj)) {
      const parsed = parseRpcIdNode(losslessObjectField(obj.success, "id"))
      return Result.isSuccess(parsed) ? parsed.success : null
    }
    return null
  } catch {
    return null
  }
}

/**
 * Canonicalizes a retryable MCP `POST` request by stripping top-level JSON-RPC
 * `id`, the `mcp-session-id` header, and ONLY scalar `params._meta.progressToken`
 * while preserving exact raw JSON number tokens, `method`, `params.name` /
 * `params.uri`, canonical `params.arguments`, any other `_meta` keys, and
 * sorted `mcp_trimmed_fields`. Validates `mcp_trimmed_fields` against the
 * decoded object before stripping `progressToken`.
 */
export const mcpRetryRequest = (call: AuthorizeRequest): RetryRequest | undefined => {
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(call.headers)) {
    if (k.toLowerCase() === "mcp-session-id") continue
    headers[k] = v
  }
  if (call.method.toUpperCase() !== "POST") return { headers, body: undefined }
  if (call.headers["content-encoding"] !== undefined && call.headers["content-encoding"] !== "") {
    return { headers, body: undefined }
  }
  const trimmedFields = call.mcp_trimmed_fields ?? []
  if (call.body_truncated && trimmedFields.length === 0) return { headers, body: undefined }
  if (!call.body_truncated && trimmedFields.length > 0) return { headers, body: undefined }
  let text: string
  try {
    text = decoder.decode(authorizeRequestBody(call))
  } catch {
    return { headers, body: undefined }
  }
  const obj = parseLosslessJsonObject(text)
  if (Result.isFailure(obj)) return { headers, body: undefined }
  const data = obj.success
  if (Result.isFailure(validateAllowedKeys(data, allowedTopLevelKeys, "JSON-RPC request"))) {
    return { headers, body: undefined }
  }
  const rpcNode = losslessObjectField(data, "jsonrpc")
  const methodNode = losslessObjectField(data, "method")
  if (rpcNode?.kind !== "string" || rpcNode.value !== "2.0" || methodNode?.kind !== "string" || methodNode.value === "") {
    return { headers, body: undefined }
  }
  if (trimmedFields.length > 0 && Result.isFailure(validateTrimmedFields(data, trimmedFields))) {
    return { headers, body: undefined }
  }
  const paramsNode = losslessObjectField(data, "params")
  const cleanedParams = paramsNode === undefined ? undefined : stripProgressTokenOnly(paramsNode)
  const retryEntries: Array<readonly [string, LosslessJson]> = [
    ["jsonrpc", { kind: "string", value: "2.0" }],
    ["method", methodNode],
    ...(cleanedParams === undefined ? [] : ([["params", cleanedParams]] as const)),
    ...(trimmedFields.length === 0
      ? []
      : ([
          [
            "mcp_trimmed_fields",
            {
              kind: "array",
              items: trimmedFields.map(
                (f): LosslessJson => ({
                  kind: "object",
                  entries: [
                    ["path", { kind: "string", value: f.path }],
                    ["bytes", { kind: "number", raw: String(f.bytes) }],
                    ["sha256", { kind: "string", value: f.sha256 }],
                  ],
                }),
              ),
            },
          ],
        ] as const)),
  ]
  return { headers, body: utf8(losslessCanonicalJson({ kind: "object", entries: retryEntries })) }
}

/**
 * Classifies one authorize call on the `mcp` gate.
 */
export const classifyMcp = (
  call: AuthorizeRequest,
): Effect.Effect<{ readonly url: string; readonly actions: ReadonlyArray<McpCallAction> }, McpUnclassified> =>
  Effect.sync((): Result.Result<{ readonly url: string; readonly actions: ReadonlyArray<McpCallAction> }, McpUnclassified> => {
    const serverOrigin = parseHttpsOrigin(call.url)
    if (serverOrigin === undefined) {
      return Result.fail<McpUnclassified>({ code: "bad_url", message: "MCP request URL is not a valid https URL" })
    }
    const credential = call.credential_ids[0] ?? ""
    const httpMethod = call.method.toUpperCase()

    if (httpMethod === "GET" || httpMethod === "DELETE" || httpMethod === "OPTIONS") {
      return Result.succeed({
        url: call.url,
        actions: [
          {
            action: "mcp.transport",
            targets: { credential },
            unresolved: [],
            credential,
            serverOrigin,
            method: httpMethod,
            bodyTruncated: false,
            scalarArgs: [],
            omittedArgs: [],
          },
        ],
      })
    }

    if (httpMethod !== "POST") {
      return Result.fail<McpUnclassified>({ code: "unknown_method", message: `HTTP method ${httpMethod} is not supported on MCP` })
    }

    if (call.headers["content-encoding"] !== undefined && call.headers["content-encoding"] !== "") {
      return Result.fail<McpUnclassified>({
        code: "bad_content_type",
        message: "MCP POST requests must not use Content-Encoding",
      })
    }

    if (!isJsonContentType(call.headers["content-type"])) {
      return Result.fail<McpUnclassified>({ code: "bad_content_type", message: "MCP POST requests must use Content-Type: application/json" })
    }

    let text: string
    try {
      text = decoder.decode(authorizeRequestBody(call))
    } catch {
      return Result.fail<McpUnclassified>({ code: "bad_json", message: "MCP POST body is not valid UTF-8" })
    }

    const trimmedFields = call.mcp_trimmed_fields ?? []
    if (call.body_truncated && trimmedFields.length === 0) {
      return Result.fail<McpUnclassified>({
        code: "bad_json",
        message: "Truncated MCP POST body is missing mcp_trimmed_fields",
      })
    }
    if (!call.body_truncated && trimmedFields.length > 0) {
      return Result.fail<McpUnclassified>({
        code: "bad_json",
        message: "Unexpected mcp_trimmed_fields on non-truncated MCP POST body",
      })
    }

    const decoded = parseLosslessJsonObject(text)
    if (Result.isFailure(decoded)) return Result.fail(decoded.failure)
    const obj = decoded.success
    const topCheck = validateAllowedKeys(obj, allowedTopLevelKeys, "JSON-RPC request")
    if (Result.isFailure(topCheck)) return Result.fail(topCheck.failure)
    if (trimmedFields.length > 0) {
      const checked = validateTrimmedFields(obj, trimmedFields)
      if (Result.isFailure(checked)) return Result.fail(checked.failure)
    }
    const isTrimmed = call.body_truncated || trimmedFields.length > 0
    const trimmedPathSet = new Set(trimmedFields.map((f) => f.path))
    const trimmedPart = trimmedFields.length === 0 ? {} : { trimmedFields }

    const rpcNode = losslessObjectField(obj, "jsonrpc")
    if (rpcNode?.kind !== "string" || rpcNode.value !== "2.0") {
      return Result.fail<McpUnclassified>({ code: "bad_json", message: "JSON-RPC version must be \"2.0\"" })
    }
    const rpcIdResult = parseRpcIdNode(losslessObjectField(obj, "id"))
    if (Result.isFailure(rpcIdResult)) return Result.fail(rpcIdResult.failure)
    const rpcId = rpcIdResult.success
    const methodNode = losslessObjectField(obj, "method")
    if (methodNode?.kind !== "string" || methodNode.value === "") {
      return Result.fail<McpUnclassified>({ code: "unknown_method", message: "JSON-RPC method must be a non-empty string" })
    }
    const method = methodNode.value
    const paramsNode = losslessObjectField(obj, "params")
    const paramsObj = paramsNode?.kind === "object" ? paramsNode : undefined
    const unexpectedMetaKeys = collectUnexpectedMetaKeys(paramsObj)
    const metaPart = unexpectedMetaKeys.length === 0 ? {} : { unexpectedMetaKeys }

    if (handshakeMethods.has(method) || method.startsWith("notifications/")) {
      return Result.succeed({
        url: call.url,
        actions: [
          {
            action: "mcp.handshake",
            targets: { credential },
            unresolved: [],
            credential,
            serverOrigin,
            method,
            rpcId,
            bodyTruncated: isTrimmed,
            ...trimmedPart,
            ...metaPart,
            scalarArgs: [],
            omittedArgs: [],
          },
        ],
      })
    }

    if (listMethods.has(method)) {
      return Result.succeed({
        url: call.url,
        actions: [
          {
            action: "mcp.list",
            targets: { credential },
            unresolved: [],
            credential,
            serverOrigin,
            method,
            rpcId,
            bodyTruncated: isTrimmed,
            ...trimmedPart,
            ...metaPart,
            scalarArgs: [],
            omittedArgs: [],
          },
        ],
      })
    }

    if (method === "tools/call") {
      if (paramsNode !== undefined && paramsNode.kind !== "object") {
        return Result.fail<McpUnclassified>({ code: "bad_params", message: "tools/call params must be a JSON object" })
      }
      if (paramsObj !== undefined) {
        const check = validateAllowedKeys(paramsObj, allowedToolCallParamsKeys, "tools/call params")
        if (Result.isFailure(check)) return Result.fail(check.failure)
      }
      const toolNode = paramsObj === undefined ? undefined : losslessObjectField(paramsObj, "name")
      if (toolNode?.kind !== "string" || toolNode.value === "") {
        return Result.fail<McpUnclassified>({ code: "bad_params", message: "tools/call requires a non-empty string params.name" })
      }
      const argsNode = paramsObj === undefined ? undefined : losslessObjectField(paramsObj, "arguments")
      if (argsNode !== undefined && argsNode.kind !== "object") {
        return Result.fail<McpUnclassified>({ code: "bad_params", message: "tools/call params.arguments must be a JSON object" })
      }
      const argsSummary = summarizeArgs(argsNode, trimmedPathSet)
      const annotations = extractUntrustedAnnotations(paramsObj)
      return Result.succeed({
        url: call.url,
        actions: [
          {
            action: "mcp.tool_call",
            targets: { credential, tool: toolNode.value },
            unresolved: [],
            credential,
            serverOrigin,
            method,
            tool: toolNode.value,
            rpcId,
            ...(call.mcp_schema_sha256 === undefined ? {} : { schemaSha256: call.mcp_schema_sha256 }),
            bodyTruncated: isTrimmed,
            ...trimmedPart,
            ...metaPart,
            ...argsSummary,
            ...(annotations.length === 0 ? {} : { untrustedAnnotations: annotations }),
          },
        ],
      })
    }

    if (method === "resources/read") {
      if (paramsNode !== undefined && paramsNode.kind !== "object") {
        return Result.fail<McpUnclassified>({ code: "bad_params", message: "resources/read params must be a JSON object" })
      }
      if (paramsObj !== undefined) {
        const check = validateAllowedKeys(paramsObj, allowedResourceReadParamsKeys, "resources/read params")
        if (Result.isFailure(check)) return Result.fail(check.failure)
      }
      const uriNode = paramsObj === undefined ? undefined : losslessObjectField(paramsObj, "uri")
      if (uriNode?.kind !== "string" || uriNode.value === "") {
        return Result.fail<McpUnclassified>({ code: "bad_params", message: "resources/read requires a non-empty string params.uri" })
      }
      const uri = uriNode.value
      const sliced = sliceCodePoints(uri, maxScalarValueChars)
      return Result.succeed({
        url: call.url,
        actions: [
          {
            action: "mcp.resource_read",
            targets: { credential, uri },
            unresolved: [],
            credential,
            serverOrigin,
            method,
            uri,
            rpcId,
            bodyTruncated: isTrimmed,
            ...trimmedPart,
            ...metaPart,
            scalarArgs: [{ name: "uri", value: sliced.text, truncated: sliced.truncated }],
            omittedArgs: sliced.truncated ? ["uri"] : [],
          },
        ],
      })
    }

    if (method === "prompts/get") {
      if (paramsNode !== undefined && paramsNode.kind !== "object") {
        return Result.fail<McpUnclassified>({ code: "bad_params", message: "prompts/get params must be a JSON object" })
      }
      if (paramsObj !== undefined) {
        const check = validateAllowedKeys(paramsObj, allowedPromptGetParamsKeys, "prompts/get params")
        if (Result.isFailure(check)) return Result.fail(check.failure)
      }
      const promptNode = paramsObj === undefined ? undefined : losslessObjectField(paramsObj, "name")
      if (promptNode?.kind !== "string" || promptNode.value === "") {
        return Result.fail<McpUnclassified>({ code: "bad_params", message: "prompts/get requires a non-empty string params.name" })
      }
      const argsNode = paramsObj === undefined ? undefined : losslessObjectField(paramsObj, "arguments")
      return Result.succeed({
        url: call.url,
        actions: [
          {
            action: "mcp.prompt_get",
            targets: { credential, prompt: promptNode.value },
            unresolved: [],
            credential,
            serverOrigin,
            method,
            prompt: promptNode.value,
            rpcId,
            bodyTruncated: isTrimmed,
            ...trimmedPart,
            ...metaPart,
            ...summarizeArgs(argsNode, trimmedPathSet),
          },
        ],
      })
    }

    return Result.fail<McpUnclassified>({ code: "unknown_method", message: `Unknown MCP method: ${method}` })
  }).pipe(Effect.flatMap(Effect.fromResult))

export const isMcpSchemaHash = Schema.is(Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/)))
