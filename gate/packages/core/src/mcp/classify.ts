/**
 * Strict JSON-RPC 2.0 single-object classifier and retry canonicalizer for the
 * MCP gate (`mcp`).
 *
 * Refuses batch arrays `[...]`, duplicate JSON keys at any depth, trailing
 * bytes, and non-`application/json` `POST` bodies fail-closed.
 */
import { Effect, Result, Schema } from "effect"
import { type AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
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

const summarizeArgs = (
  args: unknown,
): {
  readonly scalarArgs: ReadonlyArray<McpArgPreview>
  readonly omittedArgs: ReadonlyArray<string>
  readonly rawArgsPreview?: string
} => {
  if (!isRecord(args)) return { scalarArgs: [], omittedArgs: [] }
  const scalarArgs: Array<McpArgPreview> = []
  const omittedArgs: Array<string> = []
  for (const [key, value] of Object.entries(args)) {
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

/** Best-effort prefix extraction when a POST body exceeded 256 KiB (`body_truncated: true`). */
const extractTruncatedTarget = (
  text: string,
): { readonly method: "tools/call" | "resources/read"; readonly name?: string; readonly uri?: string; readonly rpcId: McpRpcId } | undefined => {
  const trimmed = text.trimStart()
  if (!trimmed.startsWith("{")) return undefined
  if (!/"jsonrpc"\s*:\s*"2\.0"/.test(trimmed)) return undefined
  const methodMatches = [...trimmed.matchAll(/"method"\s*:\s*"([^"]+)"/g)]
  if (methodMatches.length !== 1) return undefined
  const method = methodMatches[0]?.[1]
  if (method !== "tools/call" && method !== "resources/read") return undefined
  const idMatch = /"id"\s*:\s*(null|"[^"]*"|-?\d+(?:\.\d+)?)/.exec(trimmed)
  let rpcId: McpRpcId = null
  if (idMatch?.[1] !== undefined) {
    try {
      const parsed: unknown = JSON.parse(idMatch[1])
      if (parsed === null || typeof parsed === "string" || (typeof parsed === "number" && Number.isFinite(parsed))) {
        rpcId = parsed
      }
    } catch {
      rpcId = null
    }
  }
  if (method === "tools/call") {
    const nameMatch = /"name"\s*:\s*"((?:[^"\\]|\\.)*)"/.exec(trimmed)
    if (nameMatch?.[1] === undefined) return undefined
    try {
      const name: unknown = JSON.parse(`"${nameMatch[1]}"`)
      if (typeof name === "string" && name !== "") return { method, name, rpcId }
    } catch {
      return undefined
    }
  } else {
    const uriMatch = /"uri"\s*:\s*"((?:[^"\\]|\\.)*)"/.exec(trimmed)
    if (uriMatch?.[1] === undefined) return undefined
    try {
      const uri: unknown = JSON.parse(`"${uriMatch[1]}"`)
      if (typeof uri === "string" && uri !== "") return { method, uri, rpcId }
    } catch {
      return undefined
    }
  }
  return undefined
}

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
    const trunc = extractTruncatedTarget(text)
    return trunc?.rpcId ?? null
  } catch {
    return null
  }
}

/**
 * Canonicalizes a retryable MCP `POST` request by stripping top-level JSON-RPC
 * `id`, the `mcp-session-id` header, and transient `_meta` trace fields while
 * preserving `method`, `params.name` / `params.uri`, and canonical
 * `params.arguments`. Returns `body: undefined` when truncated or unparsable so
 * the full `body_sha256` stands (never a wider match).
 */
export const mcpRetryRequest = (call: AuthorizeRequest): RetryRequest | undefined => {
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(call.headers)) {
    if (k.toLowerCase() === "mcp-session-id") continue
    headers[k] = v
  }
  if (call.method.toUpperCase() !== "POST") return { headers, body: undefined }
  if (call.body_truncated) return { headers, body: undefined }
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
  const params = data["params"]
  const cleanedParams = isRecord(params) ? stripTransientMeta(params) : params
  const canonical = canonicalJson({
    jsonrpc: "2.0",
    method: data["method"],
    ...(cleanedParams === undefined ? {} : { params: cleanedParams }),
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

    if (call.body_truncated) {
      const trunc = extractTruncatedTarget(text)
      if (trunc === undefined) {
        return Result.fail<McpUnclassified>({
          code: "bad_json",
          message: "MCP POST body exceeds 256 KiB and could not be classified safely",
        })
      }
      if (trunc.method === "tools/call" && trunc.name !== undefined) {
        return Result.succeed({
          url: call.url,
          actions: [
            {
              action: "mcp.tool_call",
              targets: { credential, tool: trunc.name },
              unresolved: [],
              credential,
              serverOrigin,
              method: trunc.method,
              tool: trunc.name,
              rpcId: trunc.rpcId,
              ...(call.mcp_schema_sha256 === undefined ? {} : { schemaSha256: call.mcp_schema_sha256 }),
              bodyTruncated: true,
              scalarArgs: [],
              omittedArgs: ["arguments"],
            },
          ],
        })
      }
      if (trunc.method === "resources/read" && trunc.uri !== undefined) {
        return Result.succeed({
          url: call.url,
          actions: [
            {
              action: "mcp.resource_read",
              targets: { credential, uri: trunc.uri },
              unresolved: [],
              credential,
              serverOrigin,
              method: trunc.method,
              uri: trunc.uri,
              rpcId: trunc.rpcId,
              bodyTruncated: true,
              scalarArgs: [],
              omittedArgs: ["uri"],
            },
          ],
        })
      }
      return Result.fail<McpUnclassified>({ code: "bad_json", message: "Truncated MCP POST body could not be classified" })
    }

    const decoded = decodeStrictJsonObject(text)
    if (Result.isFailure(decoded)) return Result.fail(decoded.failure)
    const obj = decoded.success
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
            bodyTruncated: false,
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
            bodyTruncated: false,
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
      const argsSummary = summarizeArgs(paramsObj["arguments"])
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
            bodyTruncated: false,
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
            bodyTruncated: false,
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
            bodyTruncated: false,
            ...summarizeArgs(paramsObj["arguments"]),
          },
        ],
      })
    }

    return Result.fail<McpUnclassified>({ code: "unknown_method", message: `Unknown MCP method: ${method}` })
  }).pipe(Effect.flatMap(Effect.fromResult))

export const isMcpSchemaHash = Schema.is(Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/)))
