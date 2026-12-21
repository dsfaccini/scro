/**
 * The MCP gate's deny answers, formatted strictly in the JSON-RPC 2.0 shapes
 * validated by `proxy/internal/gate/mcpdeny.go` (`proxy/docs/testdata/mcp_denies.json`).
 */
import type { AuthorizeRequest, DeniedRequest, DenyShape, Unclassified } from "@scro/core"
import { extractMcpRpcId, type McpCallAction, type McpDecision } from "@scro/core/mcp"

export const mcpActionText = (action: McpCallAction): string => {
  if (action.action === "mcp.tool_call") {
    return action.tool !== undefined ? `mcp.tool_call ${action.credential}/${action.tool}` : `mcp.tool_call ${action.credential}`
  }
  if (action.action === "mcp.resource_read") {
    return action.uri !== undefined ? `mcp.resource_read ${action.credential} ${action.uri}` : `mcp.resource_read ${action.credential}`
  }
  if (action.action === "mcp.prompt_get") {
    return action.prompt !== undefined ? `mcp.prompt_get ${action.credential}/${action.prompt}` : `mcp.prompt_get ${action.credential}`
  }
  return `${action.action} ${action.credential}`
}

export const mcpUnclassifiedStatus = (failure: Unclassified): number => {
  if (failure.message.includes("Content-Type")) return 415
  if (failure.message.includes("Unknown MCP method") || failure.message.includes("HTTP method")) return 403
  return 400
}

export const mcpUnclassifiedMessage = (_call: AuthorizeRequest, failure: Unclassified): string => `scro: ${failure.message}`

export const mcpPolicyDenyMessage = (decision: McpDecision): string => {
  const denied = decision.actions.filter((d) => d.mode === "deny").map((d) => mcpActionText(d.action))
  const what = denied.length === 0 ? "MCP request" : denied.join(" and ")
  return `scro: denied ${what}: the policy denies it`
}

const maxMessageLength = 4096
const fallbackMessage = "scro: denied the request"

const mcpMessage = (message: string): string => {
  const kept = message
    .toWellFormed()
    .replace(/\p{Cc}/gu, (ch) => (ch === "\n" ? "\n" : ""))
    .trim()
  const prefixed = kept.startsWith("scro: ") ? kept : kept === "" ? fallbackMessage : `scro: ${kept}`
  return [...prefixed].slice(0, maxMessageLength).join("")
}

const errorCodeFor = (status: number, message: string): number => {
  if (status === 415 || message.includes("not valid JSON") || message.includes("empty")) return -32700
  if (status === 400) return -32600
  return -32001
}

export const mcpDenyAnswer = (
  request: DeniedRequest,
  deny: { readonly status: number; readonly message: string; readonly pendingApproval: boolean },
): DenyShape => {
  const text = mcpMessage(deny.message)
  // Malformed or transport refusals (400 / 415 / non-POST without pending approval)
  // use HTTP 400..499 (never 429) with a JSON-RPC error object.
  if (!deny.pendingApproval && (deny.status === 400 || deny.status === 415 || request.method.toUpperCase() !== "POST")) {
    const status = deny.status >= 400 && deny.status <= 499 && deny.status !== 429 ? deny.status : 403
    return {
      decision: "deny",
      status,
      content_type: "application/json",
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: errorCodeFor(status, text),
          message: text,
        },
      }),
    }
  }
  const rpcId = extractMcpRpcId(request.body)
  return {
    decision: "deny",
    status: 200,
    content_type: "application/json",
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: rpcId,
      result: {
        isError: true,
        content: [{ type: "text", text }],
      },
    }),
  }
}
