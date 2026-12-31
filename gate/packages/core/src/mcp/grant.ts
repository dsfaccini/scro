/**
 * MCP grants over the generic bounds and spending of `../grant.ts`.
 */
import { Result, Schema } from "effect"
import { Sha256Hex } from "../authorize-request"
import {
  coveringGrantsWith,
  fitsCap,
  GrantError,
  grantGroupContains,
  grantGroupMatches,
  GrantLimit,
  grantSchema,
  grantStatus,
  type GrantUse,
  groupOf,
} from "../grant"
import { canonicalJson } from "../intent"
import type { McpCallAction } from "./classify"
import { McpActionNameSchema, type McpDecision, mcpGrantCapFor, type McpPolicy } from "./policy"
import { uriMatches } from "./uri"

export const mcpGrantWidths = ["tool", "uri", "uriPrefix", "prompt"] as const
export const McpGrantWidth = Schema.Literals(mcpGrantWidths)
export type McpGrantWidth = typeof McpGrantWidth.Type

export const uriSchemePrefixOf = (uri: string): string | undefined => {
  const m = /^([a-z][a-z0-9+.-]*):\/\//i.exec(uri)
  if (m === null || m[1] === undefined) return undefined
  return `${m[1].toLowerCase()}://*`
}

export const McpGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: McpActionNameSchema,
  width: McpGrantWidth,
  credential: Schema.NonEmptyString,
  target: Schema.NonEmptyString,
  schemaSha256: Schema.optionalKey(Sha256Hex),
  limit: GrantLimit,
})
export type McpGrantScope = typeof McpGrantScope.Type

export const McpGrant = grantSchema(McpGrantScope)
export type McpGrant = typeof McpGrant.Type

export const mcpGrantContains = (a: McpGrantScope, b: McpGrantScope): boolean => {
  if (a.agentId.toLowerCase() !== b.agentId.toLowerCase()) return false
  if (!grantGroupContains(a.groupId, b.groupId)) return false
  if (a.action !== b.action || a.credential !== b.credential) return false
  if (a.schemaSha256 !== undefined && a.schemaSha256 !== b.schemaSha256) return false
  if (a.width === "uriPrefix" && (b.width === "uriPrefix" || b.width === "uri")) return uriMatches(a.target, b.target)
  if (a.width === b.width) return a.target === b.target
  return false
}

export const mcpGrantIssue = (action: McpCallAction): string | undefined => {
  if (action.bodyTruncated || (action.trimmedFields?.length ?? 0) > 0) {
    return "Approving sends unseen trimmed argument bytes, so no grant is offered"
  }
  if (action.action === "mcp.tool_call" && (action.tool === undefined || action.tool === "")) {
    return "This tool call names no tool, so it gets no grant"
  }
  if (action.action === "mcp.resource_read" && (action.uri === undefined || action.uri === "")) {
    return "This resource read names no URI, so it gets no grant"
  }
  if (action.action === "mcp.prompt_get" && (action.prompt === undefined || action.prompt === "")) {
    return "This prompt get names no prompt, so it gets no grant"
  }
  return undefined
}

export const mcpGrantWidthsFor = (action: McpCallAction): ReadonlyArray<McpGrantWidth> => {
  if (mcpGrantIssue(action) !== undefined) return []
  if (action.action === "mcp.tool_call") return ["tool"]
  if (action.action === "mcp.resource_read") {
    return action.uri !== undefined && uriSchemePrefixOf(action.uri) !== undefined ? ["uri", "uriPrefix"] : ["uri"]
  }
  if (action.action === "mcp.prompt_get") return ["prompt"]
  return []
}

export const mcpGrantScopeOf = (options: {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: McpCallAction
  readonly width: McpGrantWidth
  readonly limit: GrantLimit
}): McpGrantScope | undefined => {
  const { agentId, groupId, action, width, limit } = options
  if (mcpGrantIssue(action) !== undefined) return undefined
  const groupPart = groupId === undefined ? {} : { groupId }
  if (width === "tool" && action.action === "mcp.tool_call" && action.tool !== undefined) {
    return {
      agentId,
      ...groupPart,
      action: action.action,
      width,
      credential: action.credential,
      target: action.tool,
      ...(action.schemaSha256 === undefined ? {} : { schemaSha256: action.schemaSha256 }),
      limit,
    }
  }
  if (width === "uri" && action.action === "mcp.resource_read" && action.uri !== undefined) {
    return { agentId, ...groupPart, action: action.action, width, credential: action.credential, target: action.uri, limit }
  }
  if (width === "uriPrefix" && action.action === "mcp.resource_read" && action.uri !== undefined) {
    const prefix = uriSchemePrefixOf(action.uri)
    if (prefix === undefined) return undefined
    return { agentId, ...groupPart, action: action.action, width, credential: action.credential, target: prefix, limit }
  }
  if (width === "prompt" && action.action === "mcp.prompt_get" && action.prompt !== undefined) {
    return { agentId, ...groupPart, action: action.action, width, credential: action.credential, target: action.prompt, limit }
  }
  return undefined
}

export const mcpGrantScopeFor = (
  policy: Pick<McpPolicy, "grantCaps">,
  options: {
    readonly agentId: string
    readonly groupId?: string | undefined
    readonly action: McpCallAction
    readonly width: McpGrantWidth
    readonly limit: GrantLimit
  },
): Result.Result<McpGrantScope, GrantError> => {
  const { action, limit } = options
  const cap = mcpGrantCapFor(policy, action.action)
  if (cap === "none") return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` }))
  const issue = mcpGrantIssue(action)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(
      new GrantError({ reason: "cap-exceeded", message: `${action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses` }),
    )
  }
  const scope = mcpGrantScopeOf(options)
  return scope === undefined
    ? Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted at ${options.width}` }))
    : Result.succeed(scope)
}

export const checkedMcpGrant = (
  policy: Pick<McpPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: McpCallAction },
  scope: McpGrantScope,
  signedText: string,
): Result.Result<McpGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  return Result.flatMap(
    mcpGrantScopeFor(policy, { ...options, groupId: scope.groupId, width: scope.width, limit: scope.limit }),
    (expected) =>
      Result.getOrUndefined(canonicalJson(expected)) === signedText
        ? Result.succeed(expected)
        : Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant is not one the policy in force offers for this approval" })),
  )
}

export const mcpGrantCovers = (
  policy: Pick<McpPolicy, "grantCaps">,
  grant: McpGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: McpCallAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  if (grantStatus(grant, request.now) !== "active") return false
  if (!fitsCap(scope.limit, mcpGrantCapFor(policy, scope.action))) return false
  if (scope.agentId.toLowerCase() !== request.agentId.toLowerCase()) return false
  if (!grantGroupMatches(scope.groupId, request.instanceId)) return false
  if (scope.action !== action.action || scope.credential !== action.credential) return false
  if (action.bodyTruncated || (action.trimmedFields?.length ?? 0) > 0) return false
  if (scope.schemaSha256 !== undefined && scope.schemaSha256 !== action.schemaSha256) return false
  if (scope.width === "tool") return action.tool === scope.target
  if (scope.width === "uri") return action.uri === scope.target
  if (scope.width === "uriPrefix") return action.uri !== undefined && uriMatches(scope.target, action.uri)
  if (scope.width === "prompt") return action.prompt === scope.target
  return false
}

export const coveringMcpGrants = (
  policy: Pick<McpPolicy, "grantCaps">,
  decision: McpDecision,
  grants: ReadonlyArray<McpGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: McpGrant, action: McpCallAction) => mcpGrantCovers(policy, grant, { ...request, action }), decision, grants)
