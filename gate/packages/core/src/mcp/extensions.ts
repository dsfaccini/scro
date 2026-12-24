/**
 * Progressive capability-negotiated MCP extensions (`SEP-2848` deferred tasks,
 * `io.modelcontextprotocol/actionable-denials`, `elicitation.url` hint),
 * passive `tools/list` canonical `inputSchema` hashing, and agent stdio
 * authorize wire schemas shared by `scro gateway`, `scro mcp wrap`, and `gate`.
 */
import { Result, Schema } from "effect"
import { Sha256Hex } from "../authorize-request"
import { CredentialId } from "../credential"
import {
  losslessCanonicalJson,
  type LosslessJsonObject,
  losslessObjectField,
  parseLosslessJsonObject,
} from "./json"

export const mcpTasksCapKey = "io.modelcontextprotocol/tasks"
export const mcpActionableDenialsCapKey = "io.modelcontextprotocol/actionable-denials"
export const mcpClientCapabilitiesMetaKey = "io.modelcontextprotocol/clientCapabilities"
export const mcpToolApprovalDispositionMetaKey = "io.modelcontextprotocol/tool-approval-disposition"
export const mcpElicitationUrlMetaKey = "io.modelcontextprotocol/elicitation-url"

export type ToolApprovalDisposition =
  | "approved-executed"
  | "denied-not-executed"
  | "approved-not-executed"
  | "execution-error"
  | "outcome-unknown"

export interface McpClientCapabilities {
  readonly tasks: boolean
  readonly actionableDenials: boolean
  readonly elicitationUrl: boolean
}

export const emptyMcpClientCapabilities: McpClientCapabilities = {
  tasks: false,
  actionableDenials: false,
  elicitationUrl: false,
}

export const canDeferMcpTask = (caps: McpClientCapabilities): boolean => caps.tasks && caps.actionableDenials

const hasTruthyCap = (value: unknown): boolean => {
  if (value === true) return true
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const mergeCapObject = (base: McpClientCapabilities, capObj: Record<string, unknown>): McpClientCapabilities => {
  const extensions = isRecord(capObj["extensions"]) ? capObj["extensions"] : undefined
  const tasks =
    base.tasks || hasTruthyCap(capObj[mcpTasksCapKey]) || (extensions !== undefined && hasTruthyCap(extensions[mcpTasksCapKey]))
  const actionableDenials =
    base.actionableDenials ||
    hasTruthyCap(capObj[mcpActionableDenialsCapKey]) ||
    (extensions !== undefined && hasTruthyCap(extensions[mcpActionableDenialsCapKey]))
  const elicitation = isRecord(capObj["elicitation"]) ? capObj["elicitation"] : undefined
  const elicitationUrl =
    base.elicitationUrl ||
    hasTruthyCap(capObj["elicitation.url"]) ||
    (elicitation !== undefined && hasTruthyCap(elicitation["url"])) ||
    (extensions !== undefined && hasTruthyCap(extensions["elicitation.url"]))
  return { tasks, actionableDenials, elicitationUrl }
}

/**
 * Extracts progressive MCP client capabilities from either:
 * - `initialize` (`params.capabilities`), or
 * - `2026-07-28` per-request `params._meta["io.modelcontextprotocol/clientCapabilities"]`.
 * Never grants capabilities unless explicitly declared by the client.
 */
export const extractMcpClientCapabilities = (
  rawJson: string,
  previous: McpClientCapabilities = emptyMcpClientCapabilities,
): McpClientCapabilities => {
  let parsed: unknown
  try {
    parsed = JSON.parse(rawJson)
  } catch {
    return previous
  }
  if (!isRecord(parsed)) return previous
  const params = isRecord(parsed["params"]) ? parsed["params"] : undefined
  if (params === undefined) return previous
  let next = previous
  if (parsed["method"] === "initialize" && isRecord(params["capabilities"])) {
    next = mergeCapObject(next, params["capabilities"])
  }
  const meta = isRecord(params["_meta"]) ? params["_meta"] : undefined
  if (meta !== undefined && isRecord(meta[mcpClientCapabilitiesMetaKey])) {
    next = mergeCapObject(next, meta[mcpClientCapabilitiesMetaKey])
  }
  return next
}

/** No `\b` at the end: an id can end in `-`, and `\b` would cut it off. */
const approvalIdPattern = /\b(apr_[A-Za-z0-9_-]{4,64})/

/** Extracts the first `apr_…` approval id from a gate message, if present. */
export const extractMcpApprovalId = (text: string): string | undefined => approvalIdPattern.exec(text)?.[1]

/** Builds a `SEP-2848` deferred task JSON-RPC response for a capability-negotiated client. */
export const buildDeferredMcpTaskResponse = (input: {
  readonly rpcId: string | number | null
  readonly taskId: string
  readonly approvalId: string
  readonly message: string
  readonly approvalUrl?: string
}): string => {
  const actionable: Record<string, unknown> = {
    reason: "insufficient_authorization",
    approvalId: input.approvalId,
    remediationHints: [{ type: "task" }],
    ...(input.approvalUrl === undefined ? {} : { approvalUrl: input.approvalUrl }),
  }
  const meta: Record<string, unknown> = {
    [mcpActionableDenialsCapKey]: actionable,
    ...(input.approvalUrl === undefined ? {} : { [mcpElicitationUrlMetaKey]: input.approvalUrl }),
  }
  return JSON.stringify({
    jsonrpc: "2.0",
    id: input.rpcId,
    result: {
      resultType: "task",
      taskId: input.taskId,
      status: "working",
      _meta: meta,
      content: [
        {
          type: "text",
          text: input.approvalUrl === undefined ? input.message : `${input.message} Approval page: ${input.approvalUrl}`,
        },
      ],
    },
  })
}

/** Builds a completed `tasks/get` response carrying the `SEP-2848` disposition marker. */
export const buildCompletedMcpTaskResponse = (input: {
  readonly rpcId: string | number | null
  readonly taskId: string
  readonly disposition: ToolApprovalDisposition
  readonly isError: boolean
  readonly content: ReadonlyArray<unknown>
  readonly structuredContent?: unknown
}): string =>
  JSON.stringify({
    jsonrpc: "2.0",
    id: input.rpcId,
    result: {
      taskId: input.taskId,
      status: "completed",
      isError: input.isError,
      content: input.content,
      ...(input.structuredContent === undefined ? {} : { structuredContent: input.structuredContent }),
      _meta: {
        [mcpToolApprovalDispositionMetaKey]: input.disposition,
      },
    },
  })

/** Builds a working `tasks/get` response while an approval is still pending. */
export const buildWorkingMcpTaskResponse = (input: {
  readonly rpcId: string | number | null
  readonly taskId: string
  readonly approvalId: string
  readonly message: string
  readonly approvalUrl?: string
}): string =>
  JSON.stringify({
    jsonrpc: "2.0",
    id: input.rpcId,
    result: {
      taskId: input.taskId,
      status: "working",
      _meta: {
        [mcpActionableDenialsCapKey]: {
          reason: "insufficient_authorization",
          approvalId: input.approvalId,
          remediationHints: [{ type: "task" }],
          ...(input.approvalUrl === undefined ? {} : { approvalUrl: input.approvalUrl }),
        },
        ...(input.approvalUrl === undefined ? {} : { [mcpElicitationUrlMetaKey]: input.approvalUrl }),
      },
      content: [{ type: "text", text: input.message }],
    },
  })

/**
 * Adds a read-only `elicitation.url` hint linking to the gate approval page on
 * a JSON-RPC `CallToolResult`. Never accepts form-mode elicitation as approval.
 */
export const attachMcpElicitationUrlHint = (rawJsonRpcResponse: string, approvalUrl: string): string => {
  if (!/^https?:\/\//.test(approvalUrl)) return rawJsonRpcResponse
  let parsed: unknown
  try {
    parsed = JSON.parse(rawJsonRpcResponse)
  } catch {
    return rawJsonRpcResponse
  }
  if (!isRecord(parsed) || !isRecord(parsed["result"])) return rawJsonRpcResponse
  const result = parsed["result"]
  const prevMeta = isRecord(result["_meta"]) ? result["_meta"] : {}
  const content = Array.isArray(result["content"]) ? [...result["content"]] : []
  const alreadyLinked = content.some((item) => isRecord(item) && typeof item["text"] === "string" && item["text"].includes(approvalUrl))
  if (!alreadyLinked) {
    content.push({ type: "text", text: `Open approval page: ${approvalUrl}` })
  }
  return JSON.stringify({
    ...parsed,
    result: {
      ...result,
      _meta: {
        ...prevMeta,
        [mcpElicitationUrlMetaKey]: approvalUrl,
      },
      content,
    },
  })
}

/**
 * Passively extracts `toolName -> canonical(inputSchema)` JSON strings from a
 * `tools/list` JSON-RPC 2.0 response frame using the strict lossless parser.
 * Callers hash each string with SHA-256 to match Go's `mcp.SchemaSHA256`.
 */
export const extractToolsListCanonicalSchemas = (rawJson: string): ReadonlyMap<string, string> => {
  const out = new Map<string, string>()
  const parsed = parseLosslessJsonObject(rawJson)
  if (Result.isFailure(parsed)) return out
  const resultNode = losslessObjectField(parsed.success, "result")
  if (resultNode === undefined || resultNode.kind !== "object") return out
  const toolsNode = losslessObjectField(resultNode, "tools")
  if (toolsNode === undefined || toolsNode.kind !== "array") return out
  for (const item of toolsNode.items) {
    if (item.kind !== "object") continue
    const nameNode = losslessObjectField(item, "name")
    const schemaNode = losslessObjectField(item, "inputSchema")
    if (nameNode === undefined || nameNode.kind !== "string" || nameNode.value === "" || schemaNode === undefined) continue
    out.set(nameNode.value, losslessCanonicalJson(schemaNode))
  }
  return out
}

/** Extracts `result` or `error` from a raw JSON-RPC object for deferred task replies. */
export const extractJsonRpcContent = (
  rawJson: string,
): { readonly isError: boolean; readonly content: ReadonlyArray<unknown>; readonly structuredContent?: unknown } => {
  let parsed: unknown
  try {
    parsed = JSON.parse(rawJson)
  } catch {
    return { isError: true, content: [{ type: "text", text: "scro: malformed upstream MCP response" }] }
  }
  if (!isRecord(parsed)) {
    return { isError: true, content: [{ type: "text", text: "scro: malformed upstream MCP response" }] }
  }
  if (isRecord(parsed["error"])) {
    const msg = typeof parsed["error"]["message"] === "string" ? parsed["error"]["message"] : "upstream MCP error"
    return { isError: true, content: [{ type: "text", text: msg }] }
  }
  if (isRecord(parsed["result"])) {
    const r = parsed["result"]
    const isError = r["isError"] === true
    const content = Array.isArray(r["content"]) ? r["content"] : [{ type: "text", text: JSON.stringify(r) }]
    return r["structuredContent"] === undefined
      ? { isError, content }
      : { isError, content, structuredContent: r["structuredContent"] }
  }
  return { isError: true, content: [{ type: "text", text: "scro: unexpected upstream MCP response" }] }
}

/** Checks whether a parsed JSON-RPC object is a `tasks/get` request and extracts `taskId`. */
export const parseTasksGetRequest = (rawJson: string): { readonly rpcId: string | number | null; readonly taskId: string } | undefined => {
  const parsed = parseLosslessJsonObject(rawJson)
  if (Result.isFailure(parsed)) return undefined
  const obj: LosslessJsonObject = parsed.success
  const method = losslessObjectField(obj, "method")
  if (method === undefined || method.kind !== "string" || method.value !== "tasks/get") return undefined
  const idNode = losslessObjectField(obj, "id")
  let rpcId: string | number | null = null
  if (idNode !== undefined && idNode.kind === "string") rpcId = idNode.value
  else if (idNode !== undefined && idNode.kind === "number") {
    const n = Number(idNode.raw)
    rpcId = Number.isFinite(n) ? n : idNode.raw
  }
  const params = losslessObjectField(obj, "params")
  if (params === undefined || params.kind !== "object") return undefined
  const taskId = losslessObjectField(params, "taskId")
  if (taskId === undefined || taskId.kind !== "string" || taskId.value === "") return undefined
  return { rpcId, taskId: taskId.value }
}

/** Request body for `POST /v1/agent/mcp/authorize`. */
export const McpAgentAuthorizeRequest = Schema.Struct({
  serverName: Schema.NonEmptyString.check(Schema.isMaxLength(128)),
  credentialId: Schema.optionalKey(CredentialId),
  rawJsonRpcBody: Schema.String,
  schemaSha256: Schema.optionalKey(Sha256Hex),
})
export type McpAgentAuthorizeRequest = typeof McpAgentAuthorizeRequest.Type

/** Reply body for `POST /v1/agent/mcp/authorize`. */
export const McpAgentAuthorizeResponse = Schema.Union([
  Schema.Struct({
    decision: Schema.Literal("allow"),
  }),
  Schema.Struct({
    decision: Schema.Literal("deny"),
    jsonRpcResponse: Schema.String,
    pendingApproval: Schema.optionalKey(Schema.Boolean),
    approvalId: Schema.optionalKey(Schema.String),
    approvalUrl: Schema.optionalKey(Schema.String),
  }),
])
export type McpAgentAuthorizeResponse = typeof McpAgentAuthorizeResponse.Type
