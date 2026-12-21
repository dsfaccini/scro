/**
 * Actions and defaults for the MCP gate (`mcp`).
 *
 * Transport, handshake and listing calls are allowed by default so Streamable
 * HTTP sessions and discovery work immediately. Tool calls and resource reads
 * ask by default; prompt fetches are allowed by default. Server-reported tool
 * annotations (`readOnlyHint`, `destructiveHint`) are never policy inputs.
 */
import type { GrantCap, GrantLimit } from "../grant"
import type { Mode } from "../mode"
import type { ActionMeta } from "../policy"

export type McpActionName =
  | "mcp.transport"
  | "mcp.handshake"
  | "mcp.list"
  | "mcp.tool_call"
  | "mcp.resource_read"
  | "mcp.prompt_get"

/** Extra condition keys an MCP rule may name under `when`. */
export const mcpConditionKeys = ["schemaSha256"] as const
export type McpConditionKey = (typeof mcpConditionKeys)[number]

export type McpActionMeta = ActionMeta<McpConditionKey>

const limit = (minutes: number, uses: number): GrantLimit => ({ minutes, uses })

const meta = (
  description: string,
  defaultMode: Mode,
  grantCap: GrantCap = "none",
  conditions: ReadonlyArray<McpConditionKey> = [],
): McpActionMeta => ({
  description,
  defaultMode,
  grantCap,
  locked: false,
  conditions,
})

const loophole = (m: McpActionMeta, risk: string, narrower?: string): McpActionMeta => ({
  ...m,
  loophole: narrower === undefined ? { risk } : { risk, narrower },
})

const capReason = (m: McpActionMeta, reason: string): McpActionMeta => ({ ...m, capReason: reason })

export const mcpActions: Readonly<Record<McpActionName, McpActionMeta>> = {
  "mcp.transport": meta("MCP Streamable HTTP transport (GET, DELETE, OPTIONS)", "allow", "none"),
  "mcp.handshake": meta("MCP handshake and notifications (initialize, notifications/*, ping, server/discover)", "allow", "none"),
  "mcp.list": meta("MCP capability listings (tools/list, resources/list, resources/templates/list, prompts/list)", "allow", "none"),
  "mcp.tool_call": capReason(
    loophole(
      meta("Call an MCP tool (tools/call)", "ask", limit(8 * 60, 50_000), ["schemaSha256"]),
      "Allowing an MCP tool lets agents run it with any arguments on the remote server; a wildcard rule skips schema pinning.",
      "Allow one tool with Stop asking (pins its inputSchema hash) or grant it for a limited time.",
    ),
    "Tool call grants are capped at 8 hours and 50,000 uses so approval stays periodically reviewed.",
  ),
  "mcp.resource_read": capReason(
    loophole(
      meta("Read an MCP resource (resources/read)", "ask", limit(60, 500)),
      "Reading an MCP resource exposes data stored on the remote server to the agent.",
      "Scope the rule to one URI or a narrow scheme prefix such as docs://*.",
    ),
    "Resource read grants are capped at 1 hour and 500 uses to bound data exposure.",
  ),
  "mcp.prompt_get": capReason(
    meta("Fetch an MCP prompt template (prompts/get)", "allow", limit(8 * 60, 50_000)),
    "Prompt template grants are capped at 8 hours and 50,000 uses so access stays periodically reviewed.",
  ),
}

/** Every action the MCP classifier can emit, in table order. */
export const mcpActionNames: ReadonlyArray<McpActionName> = [
  "mcp.transport",
  "mcp.handshake",
  "mcp.list",
  "mcp.tool_call",
  "mcp.resource_read",
  "mcp.prompt_get",
]

export const mcpHighImpactActions: ReadonlyArray<McpActionName> = ["mcp.tool_call", "mcp.resource_read"]

export const isMcpHighImpact = (action: McpActionName): boolean => mcpHighImpactActions.includes(action)

/** Exact signed unshown warning when `body_truncated` is true or fields were trimmed on `mcp.tool_call` / `mcp.resource_read`. */
export const mcpTruncatedWarning = "Approving sends unseen trimmed argument bytes"

/** Exact finding text when `inputSchema` SHA-256 changed since `Stop asking` was signed. */
export const mcpSchemaDriftFinding = "Tool inputSchema changed since you signed Stop asking"
