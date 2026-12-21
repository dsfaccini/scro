/**
 * Strict JSON-RPC 2.0 single-object classifier and retry canonicalizer for the
 * MCP gate (`mcp`).
 *
 * Refuses batch arrays `[...]`, duplicate JSON keys at any depth, trailing
 * bytes, and non-`application/json` `POST` bodies fail-closed.
 */
import { Effect, Result, Schema } from "effect"
import { type AuthorizeRequest, authorizeRequestBody, type McpTrimmedField } from "../authorize-request"
import { utf8 } from "../digest"
import type { RetryRequest } from "../gate-module"
import { canonicalJson } from "../intent"
import { hasDuplicateJsonKeys } from "../hetzner/classify"
import type { McpActionName } from "./actions"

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
  readonly rawArgsPreview?: string
  /** Untrusted server-reported metadata for display only; never used in policy evaluation. */
  readonly untrustedAnnotations?: ReadonlyArray<{ readonly key: string; readonly value: string }>
}

declare const TextDecoder: new (label?: string, options?: { readonly fatal?: boolean }) => { decode(input: Uint8Array): string }
const decoder = new TextDecoder("utf-8", { fatal: true })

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

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v)

const decodeStrictJsonObject = (text: string): Result.Result<Record<string, unknown>, McpUnclassified> => {
  const trimmed = text.trim()
  if (trimmed.length === 0) {
    return Result.fail({ code: "bad_json", message: "MCP POST body is empty" })
  }
  if (trimmed.startsWith("[")) {
    return Result.fail({ code: "batch_refused", message: "JSON-RPC batch arrays are refused" })
  }
  if (!trimmed.startsWith("{")) {
    return Result.fail({ code: "bad_json", message: "MCP POST body must be a single JSON-RPC 2.0 object" })
  }
  if (hasDuplicateJsonKeys(trimmed)) {
    return Result.fail({ code: "duplicate_key", message: "JSON-RPC request contains duplicate JSON object keys" })
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed)
  } catch {
    return Result.fail({ code: "bad_json", message: "MCP POST body is not valid JSON" })
  }
  if (!isRecord(parsed)) {
    return Result.fail({ code: "bad_json", message: "MCP POST body must be a single JSON-RPC 2.0 object" })
  }
  return Result.succeed(parsed)
}

const parseRpcId = (raw: unknown): Result.Result<McpRpcId, McpUnclassified> => {
  if (raw === undefined || raw === null) return Result.succeed(null)
  if (typeof raw === "string") return Result.succeed(raw)
  if (typeof raw === "number" && Number.isFinite(raw)) return Result.succeed(raw)
  return Result.fail({ code: "bad_json", message: "JSON-RPC id must be a string, number, or null" })
}

const maxScalarArgs = 6
const maxScalarValueChars = 256
const maxFoldedArgsBytes = 32 * 1024

const escapeJsonPointer = (seg: string): string => seg.replaceAll("~", "~0").replaceAll("/", "~1")

const resolveJsonPointer = (root: unknown, pointer: string): unknown => {
  if (!pointer.startsWith("/")) return undefined
  const parts = pointer.slice(1).split("/")
  let cur: unknown = root
  for (const rawSeg of parts) {
    const seg = rawSeg.replaceAll("~1", "/").replaceAll("~0", "~")
    if (Array.isArray(cur)) {
      if (!/^(?:0|[1-9][0-9]*)$/.test(seg)) return undefined
      const idx = Number(seg)
      if (!Number.isSafeInteger(idx) || idx < 0 || idx >= cur.length) return undefined
      cur = cur[idx]
    } else if (isRecord(cur)) {
      if (!Object.hasOwn(cur, seg)) return undefined
      cur = cur[seg]
    } else {
      return undefined
    }
  }
  return cur
}

const validateTrimmedFields = (
  obj: Record<string, unknown>,
  fields: ReadonlyArray<McpTrimmedField>,
): Result.Result<void, McpUnclassified> => {
  for (const field of fields) {
    const resolved = resolveJsonPointer(obj, field.path)
    if (typeof resolved !== "string") {
      return Result.fail({
        code: "bad_params",
        message: `mcp_trimmed_fields path ${field.path} does not resolve to a string leaf`,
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

const summarizeArgs = (
  args: unknown,
  trimmedPaths: ReadonlySet<string> = new Set(),
): {
  readonly scalarArgs: ReadonlyArray<McpArgPreview>
  readonly omittedArgs: ReadonlyArray<string>
  readonly rawArgsPreview?: string
} => {
  if (!isRecord(args)) return { scalarArgs: [], omittedArgs: [] }
  const scalarArgs: Array<McpArgPreview> = []
  const omittedArgs: Array<string> = []
  for (const [key, value] of Object.entries(args)) {
    const ptr = `/params/arguments/${escapeJsonPointer(key)}`
    if (trimmedPaths.has(ptr)) {
      omittedArgs.push(key)
      continue
    }
    const isScalar = typeof value === "string" || typeof value === "number" || typeof value === "boolean" || value === null
    if (isScalar && scalarArgs.length < maxScalarArgs) {
      const rendered = typeof value === "string" ? value : JSON.stringify(value)
      const chars = [...rendered]
      if (chars.length > maxScalarValueChars) {
        scalarArgs.push({ name: key, value: chars.slice(0, maxScalarValueChars).join(""), truncated: true })
        omittedArgs.push(key)
      } else {
        scalarArgs.push({ name: key, value: rendered, truncated: false })
      }
    } else {
      omittedArgs.push(key)
    }
  }
  let rawArgsPreview: string | undefined
  const canon = canonicalJson(args)
  if (Result.isSuccess(canon)) {
    const text = canon.success
    if (text.length <= maxFoldedArgsBytes) {
      rawArgsPreview = text
    } else {
      rawArgsPreview = text.slice(0, maxFoldedArgsBytes)
    }
  }
  return {
    scalarArgs,
    omittedArgs,
    ...(rawArgsPreview === undefined ? {} : { rawArgsPreview }),
  }
}

const extractUntrustedAnnotations = (params: Record<string, unknown>): ReadonlyArray<{ readonly key: string; readonly value: string }> => {
  const out: Array<{ readonly key: string; readonly value: string }> = []
  const ann = params["annotations"]
  if (isRecord(ann)) {
    for (const [k, v] of Object.entries(ann)) {
      if (out.length >= 4) break
      if (typeof v === "boolean" || typeof v === "string" || typeof v === "number") {
        out.push({ key: k, value: String(v) })
      }
    }
  }
  return out
}

const handshakeMethods = new Set(["initialize", "ping", "server/discover"])
const listMethods = new Set(["tools/list", "resources/list", "resources/templates/list", "prompts/list"])

const stripTransientMeta = (params: Record<string, unknown>): Record<string, unknown> => {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(params)) {
    if (k === "_meta") continue
    out[k] = v
  }
  return out
}

/**
 * Extracts the JSON-RPC `id` from `body` bytes when valid, or `null` on error.
 */
export const extractMcpRpcId = (body: Uint8Array): McpRpcId => {
  try {
    const text = decoder.decode(body)
    const obj = decodeStrictJsonObject(text)
    if (Result.isSuccess(obj)) {
      const parsed = parseRpcId(obj.success["id"])
      return Result.isSuccess(parsed) ? parsed.success : null
    }
    return null
  } catch {
    return null
  }
}

/**
 * Canonicalizes a retryable MCP `POST` request by stripping top-level JSON-RPC
 * `id`, the `mcp-session-id` header, and transient `_meta` trace fields while
 * preserving `method`, `params.name` / `params.uri`, canonical
 * `params.arguments`, and sorted `mcp_trimmed_fields`. Validates
 * `mcp_trimmed_fields` against the decoded object before stripping `_meta`.
 * Returns `body: undefined` when truncated without valid `mcp_trimmed_fields`
 * or unparsable so the full `body_sha256` stands (never a wider match).
 */
export const mcpRetryRequest = (call: AuthorizeRequest): RetryRequest | undefined => {
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(call.headers)) {
    if (k.toLowerCase() === "mcp-session-id") continue
    headers[k] = v
  }
  if (call.method.toUpperCase() !== "POST") return { headers, body: undefined }
  const trimmedFields = call.mcp_trimmed_fields ?? []
  if (call.body_truncated && trimmedFields.length === 0) return { headers, body: undefined }
  if (!call.body_truncated && trimmedFields.length > 0) return { headers, body: undefined }
  let text: string
  try {
    text = decoder.decode(authorizeRequestBody(call))
  } catch {
    return { headers, body: undefined }
  }
  const obj = decodeStrictJsonObject(text)
  if (Result.isFailure(obj)) return { headers, body: undefined }
  const data = obj.success
  if (data["jsonrpc"] !== "2.0" || typeof data["method"] !== "string" || data["method"] === "") {
    return { headers, body: undefined }
  }
  if (trimmedFields.length > 0 && Result.isFailure(validateTrimmedFields(data, trimmedFields))) {
    return { headers, body: undefined }
  }
  const params = data["params"]
  const cleanedParams = isRecord(params) ? stripTransientMeta(params) : params
  const canonical = canonicalJson({
    jsonrpc: "2.0",
    method: data["method"],
    ...(cleanedParams === undefined ? {} : { params: cleanedParams }),
    ...(trimmedFields.length === 0 ? {} : { mcp_trimmed_fields: trimmedFields }),
  })
  if (Result.isFailure(canonical)) return { headers, body: undefined }
  return { headers, body: utf8(canonical.success) }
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

    const decoded = decodeStrictJsonObject(text)
    if (Result.isFailure(decoded)) return Result.fail(decoded.failure)
    const obj = decoded.success
    if (trimmedFields.length > 0) {
      const checked = validateTrimmedFields(obj, trimmedFields)
      if (Result.isFailure(checked)) return Result.fail(checked.failure)
    }
    const isTrimmed = call.body_truncated || trimmedFields.length > 0
    const trimmedPathSet = new Set(trimmedFields.map((f) => f.path))
    const trimmedPart = trimmedFields.length === 0 ? {} : { trimmedFields }

    if (obj["jsonrpc"] !== "2.0") {
      return Result.fail<McpUnclassified>({ code: "bad_json", message: "JSON-RPC version must be \"2.0\"" })
    }
    const rpcIdResult = parseRpcId(obj["id"])
    if (Result.isFailure(rpcIdResult)) return Result.fail(rpcIdResult.failure)
    const rpcId = rpcIdResult.success
    const method = obj["method"]
    if (typeof method !== "string" || method === "") {
      return Result.fail<McpUnclassified>({ code: "unknown_method", message: "JSON-RPC method must be a non-empty string" })
    }
    const params = obj["params"]
    const paramsObj = isRecord(params) ? params : {}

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
            scalarArgs: [],
            omittedArgs: [],
          },
        ],
      })
    }

    if (method === "tools/call") {
      const tool = paramsObj["name"]
      if (typeof tool !== "string" || tool === "") {
        return Result.fail<McpUnclassified>({ code: "bad_params", message: "tools/call requires a non-empty string params.name" })
      }
      const argsSummary = summarizeArgs(paramsObj["arguments"], trimmedPathSet)
      const annotations = extractUntrustedAnnotations(paramsObj)
      return Result.succeed({
        url: call.url,
        actions: [
          {
            action: "mcp.tool_call",
            targets: { credential, tool },
            unresolved: [],
            credential,
            serverOrigin,
            method,
            tool,
            rpcId,
            ...(call.mcp_schema_sha256 === undefined ? {} : { schemaSha256: call.mcp_schema_sha256 }),
            bodyTruncated: isTrimmed,
            ...trimmedPart,
            ...argsSummary,
            ...(annotations.length === 0 ? {} : { untrustedAnnotations: annotations }),
          },
        ],
      })
    }

    if (method === "resources/read") {
      const uri = paramsObj["uri"]
      if (typeof uri !== "string" || uri === "") {
        return Result.fail<McpUnclassified>({ code: "bad_params", message: "resources/read requires a non-empty string params.uri" })
      }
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
            scalarArgs: [{ name: "uri", value: [...uri].slice(0, maxScalarValueChars).join(""), truncated: [...uri].length > maxScalarValueChars }],
            omittedArgs: [...uri].length > maxScalarValueChars ? ["uri"] : [],
          },
        ],
      })
    }

    if (method === "prompts/get") {
      const prompt = paramsObj["name"]
      if (typeof prompt !== "string" || prompt === "") {
        return Result.fail<McpUnclassified>({ code: "bad_params", message: "prompts/get requires a non-empty string params.name" })
      }
      return Result.succeed({
        url: call.url,
        actions: [
          {
            action: "mcp.prompt_get",
            targets: { credential, prompt },
            unresolved: [],
            credential,
            serverOrigin,
            method,
            prompt,
            rpcId,
            bodyTruncated: isTrimmed,
            ...trimmedPart,
            ...summarizeArgs(paramsObj["arguments"], trimmedPathSet),
          },
        ],
      })
    }

    return Result.fail<McpUnclassified>({ code: "unknown_method", message: `Unknown MCP method: ${method}` })
  }).pipe(Effect.flatMap(Effect.fromResult))

export const isMcpSchemaHash = Schema.is(Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/)))
