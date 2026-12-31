/**
 * Presentation, grant offers, and 3A schema-pinned Stop-asking drafts for the
 * MCP gate (`mcp`).
 */
import { Result, Schema } from "effect"
import type { GatePresenter } from "../gate-module"
import { agentIdLabel, grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import {
  boundText,
  type ContextLine,
  contextLine,
  type GrantOffer,
  renderBounds,
  type ViewItem,
  type ViewSection,
} from "../render-model"
import { letsThroughWith, policyEndsWith, type RuleDraft, type RuleDraftCandidate, ruleDraftsWith } from "../stop-asking"
import {
  coveringMcpGrants,
  type McpGrant,
  mcpGrantIssue,
  type McpGrantScope,
  mcpGrantScopeOf,
  mcpGrantWidthsFor,
  uriSchemePrefixOf,
} from "./grant"
import type { McpGateTypes } from "./index"
import { mcpAskedAction, type McpIntent, mcpIntentActions } from "./intent"
import {
  evaluateMcp,
  mcpGrantCapFor,
  McpPolicy,
  mcpPolicyChangePresentation,
  mcpPolicyRules,
  type McpRule,
} from "./policy"

const factValue = (intent: McpIntent, key: string): string | undefined => intent.facts.find((f) => f.key === key)?.value

const grantLabel = (scope: McpGrantScope): string => {
  const target = revealInvisible(scope.target)
  const cred = revealInvisible(scope.credential)
  if (scope.width === "tool") return boundText(`Tool ${target} on ${cred}`, renderBounds.label)
  if (scope.width === "uriPrefix") return boundText(`Resources matching ${target} on ${cred}`, renderBounds.label)
  if (scope.width === "uri") return boundText(`Resource ${target} on ${cred}`, renderBounds.label)
  return boundText(`Prompt ${target} on ${cred}`, renderBounds.label)
}

const grantView = (intent: object, scope: McpGrantScope) => ({
  label: grantLabel(scope),
  tone: "warning" as const,
  items: [
    { label: "Action", ref: "/action", style: "code" as const },
    { label: "Server credential", ref: "/credential", style: "code" as const },
    { label: scope.width === "tool" ? "Tool" : scope.width === "prompt" ? "Prompt" : "URI", ref: "/target", style: "code" as const },
    ...(scope.schemaSha256 === undefined ? [] : [{ label: "Schema SHA-256", ref: "/schemaSha256", style: "code" as const }]),
    { label: agentIdLabel(intent), ref: "/agentId", style: "code" as const },
    { label: "Width", ref: "/width", style: "code" as const },
    { label: "Minutes", ref: "/limit/minutes", style: "plain" as const },
    { label: "Uses", ref: "/limit/uses", style: "plain" as const },
  ],
})

export const mcpPresenter: GatePresenter<McpGateTypes> = {
  approval: (intent): ReadonlyArray<ViewSection> => {
    const title = factValue(intent, "mcp:title") ?? `${intent.request.method} ${intent.request.url}`
    const heroItems: Array<ViewItem> = []
    const detailItems: Array<ViewItem> = []
    intent.facts.forEach((f, i) => {
      if (f.key === "mcp:title" || f.key === "mcp:summary") return
      const item: ViewItem = {
        label: f.label,
        ref: `/facts/${i}/value`,
        style: f.key.startsWith("mcp:arg:") ? "agent" : f.code ? "code" : "plain",
      }
      if (f.key === "mcp:args_json" || f.key === "mcp:args_sha256" || f.key.startsWith("mcp:annotation:") || f.key === "mcp:schema") {
        detailItems.push(item)
      } else {
        heroItems.push(item)
      }
    })
    return [
      { title, items: heroItems },
      {
        title: "Details",
        items: [
          { label: agentIdLabel(intent), ref: "/agentId", style: "code" },
          { label: "Credential", ref: "/credential/id", style: "code" },
          ...detailItems,
        ],
      },
    ]
  },
  grant: (intent, _width, scope) => grantView(intent, scope),
  policyChange: mcpPolicyChangePresentation,
  changes: {},
}

export const mcpGrantOffer = (policy: McpPolicy, intent: McpIntent): GrantOffer | null => {
  const action = mcpAskedAction(intent)
  if (action === undefined) return null
  const cap = mcpGrantCapFor(policy, action.action)
  if (cap === "none") return null
  const choices = mcpGrantWidthsFor(action).flatMap((width) => {
    const scope = mcpGrantScopeOf({ agentId: intent.agentId, action, width, limit: cap })
    if (scope === undefined) return []
    const { limit: _limit, ...withoutLimit } = scope
    const text = canonicalJson(withoutLimit)
    if (Result.isFailure(text)) return []
    const shown = grantView(intent, scope)
    return [{ width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }]
  })
  const group = grantOfferGroup("instanceId" in intent ? intent.instanceId : undefined)
  return choices.length === 0 ? null : { action: action.action, cap, choices, chosen: null, ...(group === undefined ? {} : { group }) }
}

export const mcpNoGrantReason = (policy: McpPolicy, intent: McpIntent): string | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = mcpAskedAction(intent)
  if (action === undefined) return undefined
  if (mcpGrantCapFor(policy, action.action) === "none") {
    return `${action.action} gets no grant: each request needs its own approval`
  }
  return mcpGrantIssue(action)
}

export const mcpApprovalContext = (
  policy: McpPolicy,
  intent: McpIntent,
  offer: GrantOffer | null,
): ReadonlyArray<ContextLine> => {
  const lines: Array<ContextLine> = []
  const drift = factValue(intent, "finding:schema_drift")
  if (drift !== undefined) lines.push(contextLine("Finding", drift, "warning"))
  const trunc = factValue(intent, "unshown:truncated")
  if (trunc !== undefined) lines.push(contextLine("Unshown", trunc, "warning"))
  for (const f of intent.facts) {
    if (f.key.startsWith("unshown:trimmed:")) lines.push(contextLine("Unshown", f.value, "warning"))
  }
  const meta = factValue(intent, "unshown:meta")
  if (meta !== undefined) lines.push(contextLine("Unshown", meta, "warning"))
  const argsTrunc = factValue(intent, "unshown:args_truncated")
  if (argsTrunc !== undefined) lines.push(contextLine("Unshown", argsTrunc, "warning"))
  const omitted = factValue(intent, "unshown:fields")
  if (omitted !== undefined) lines.push(contextLine("Unshown", omitted, "info"))
  const reason = offer === null ? mcpNoGrantReason(policy, intent) : undefined
  if (reason !== undefined && trunc === undefined) lines.push(contextLine("No grant", reason, "info"))
  return lines.slice(0, renderBounds.context)
}

// --- Stop asking (3A schema pinning) -----------------------------------------

export type McpStopAskingReach = "resource" | "service"
export type McpStopAskingDraft = RuleDraft<McpPolicy, McpRule, McpStopAskingReach>

const isPolicy = Schema.is(McpPolicy)

/**
 * Drafts `Stop asking` rules. For `mcp.tool_call`, embeds `when.schemaSha256`
 * from `action.schemaSha256` (when observed) into the `allow` rule (`3A`).
 * Truncated/trimmed calls never offer `Stop asking`.
 */
export const mcpStopAskingDrafts = (
  policy: McpPolicy,
  intent: McpIntent,
  machine?: "thisMachine" | "everyMachine",
): ReadonlyArray<McpStopAskingDraft> => {
  const action = mcpAskedAction(intent)
  if (action === undefined || action.bodyTruncated || (action.trimmedFields?.length ?? 0) > 0) return []
  const candidates: Array<RuleDraftCandidate<McpRule, McpStopAskingReach>> = []
  if (action.action === "mcp.tool_call" && action.tool !== undefined && !action.tool.includes("*")) {
    candidates.push({
      reach: "resource",
      rule: {
        action: "mcp.tool_call",
        credential: action.credential,
        tool: action.tool,
        ...(action.schemaSha256 === undefined ? {} : { when: { schemaSha256: action.schemaSha256 } }),
        mode: "allow",
      },
      anyOf: [],
    })
  } else if (action.action === "mcp.resource_read" && action.uri !== undefined) {
    candidates.push({
      reach: "resource",
      rule: { action: "mcp.resource_read", credential: action.credential, uri: action.uri, mode: "allow" },
      anyOf: [],
    })
    const prefix = uriSchemePrefixOf(action.uri)
    if (prefix !== undefined) {
      candidates.push({
        reach: "service",
        rule: { action: "mcp.resource_read", credential: action.credential, uri: prefix, mode: "allow" },
        anyOf: [],
      })
    }
  } else if (action.action === "mcp.prompt_get" && action.prompt !== undefined && !action.prompt.includes("*")) {
    candidates.push({
      reach: "resource",
      rule: { action: "mcp.prompt_get", credential: action.credential, prompt: action.prompt, mode: "allow" },
      anyOf: [],
    })
  }
  if (candidates.length === 0) return []
  return ruleDraftsWith(mcpPolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
}

const storedDecision = (policy: McpPolicy, intent: McpIntent) =>
  evaluateMcp(policy, { agentId: intent.agentId, actions: mcpIntentActions(intent) })

export const mcpLetsThrough = (
  policy: McpPolicy,
  intent: McpIntent,
  grants: ReadonlyArray<McpGrant>,
  now: number,
): boolean => {
  const decision = storedDecision(policy, intent)
  const instanceId = "instanceId" in intent ? intent.instanceId : undefined
  return letsThroughWith(
    decision.mode,
    () => coveringMcpGrants(policy, decision, grants, { agentId: intent.agentId, instanceId, now }) !== undefined,
  )
}

export const mcpPolicyEnds = (
  policy: McpPolicy,
  intent: McpIntent,
  grant: McpGrant | null,
  now: number,
): "policy" | "forbidden" | null => {
  const decision = storedDecision(policy, intent)
  const instanceId = "instanceId" in intent ? intent.instanceId : undefined
  return policyEndsWith(
    decision.mode,
    grant === null
      ? null
      : () => coveringMcpGrants(policy, decision, [grant], { agentId: intent.agentId, instanceId, now }) !== undefined,
  )
}
