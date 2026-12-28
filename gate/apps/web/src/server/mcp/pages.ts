/**
 * The MCP gate's stores and page hooks for approvals, grants, policy and proposals.
 */
import { approvalSchemas, choice, entityChipsFromAxes, fact, type GrantError, lowerRuleAndGrantCapPolicy, resolveScopeAxis, type ScopeAxis, type Sentence, sentence, titleWords } from "@scro/core"
import {
  applyMcpEdits,
  checkedMcpGrant,
  mcpActions,
  mcpAgentProposalIssue,
  mcpApprovalContext,
  mcpAskedAction,
  type McpCallAction,
  mcpChangeLines,
  mcpDefaultPolicy,
  mcpDiffLoosens,
  mcpEditGuide,
  mcpEditsWithoutEffect,
  mcpEditText,
  mcpShadowedAddedRules,
  mcpShadowWarnings,
  mcpGateId,
  type McpGateTypes,
  mcpGrantCapFor,
  mcpGrantContains,
  mcpGrantOffer,
  McpGrantScope,
  mcpGrantScopeOf,
  McpGrantWidth,
  type McpIntent,
  mcpIntentSummary,
  mcpLetsThrough,
  mcpNoGrantReason,
  McpPolicy,
  mcpPolicyDiff,
  mcpPolicyEnds,
  McpProposalChange,
  type McpRule,
  mcpRuleReach,
  mcpRuleWarnings,
  mcpScopeAxes,
  mcpServerAxis,
  mcpStopAskingDrafts,
  mcpToolAxis,
  isMcpHighImpact,
  mcpPolicyRules,
  parseMcpIntent,
  uriSchemePrefixOf,
} from "@scro/core/mcp"
import { Effect, Result, Schema } from "effect"
import { ruleLoopholesWith } from "../../lib/policy-view"
import { durationsUnder, gateApprovalOptions } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

const stateJson = Schema.fromJsonString(approvalSchemas(McpGrantScope).ApprovalState)
const grantJson = Schema.fromJsonString(McpGrantScope)
const policyJson = Schema.fromJsonString(McpPolicy)
const editsJson = Schema.fromJsonString(McpProposalChange)

export const mcpStores = {
  approvals: makeApprovalStore(mcpGateId, { intent: parseMcpIntent, state: stateJson }),
  grants: makeGrantStore(mcpGateId, grantJson),
  policies: makePolicyStore(mcpGateId, policyJson, mcpDefaultPolicy),
  proposals: makeProposalStore(mcpGateId, { policy: policyJson, edits: editsJson }),
}

export const mcpGrantText = (scope: McpGrantScope): string => {
  if (scope.width === "tool") return `calls to tool ${scope.target} on ${scope.credential}`
  if (scope.width === "uriPrefix") return `reads matching ${scope.target} on ${scope.credential}`
  if (scope.width === "uri") return `reads of ${scope.target} on ${scope.credential}`
  return `prompt ${scope.target} on ${scope.credential}`
}

const grantReach = (scope: McpGrantScope): string => {
  if (scope.width === "tool") return `call tool ${scope.target} on ${scope.credential}`
  if (scope.width === "uriPrefix") return `read resources matching ${scope.target} on ${scope.credential}`
  if (scope.width === "uri") return `read resource ${scope.target} on ${scope.credential}`
  return `get prompt ${scope.target} on ${scope.credential}`
}

const mcpSentence = (
  verb: string,
  target: string,
  credential: string,
  suffix?: string,
): Sentence =>
  sentence`${{ kind: "word", text: `${verb} ` }}${choice(mcpToolAxis.id, target)} on ${fact(credential)}${suffix === undefined ? [] : [fact(suffix)]}`

/** The approval sentence of the request: structured on `mcpToolAxis` and the server credential. */
const requestSentence = (intent: McpIntent): Sentence => {
  const action = mcpAskedAction(intent)
  if (action?.action === "mcp.tool_call" && action.tool !== undefined) {
    return mcpSentence("call tool", action.tool, action.credential)
  }
  if (action?.action === "mcp.resource_read" && action.uri !== undefined) {
    return mcpSentence("read resource", action.uri, action.credential)
  }
  if (action?.action === "mcp.prompt_get" && action.prompt !== undefined) {
    return mcpSentence("get prompt", action.prompt, action.credential)
  }
  return [choice(mcpToolAxis.id, titleWords(mcpIntentSummary(intent)))]
}

const grantParts = (scope: McpGrantScope): Sentence => {
  if (scope.width === "tool") return mcpSentence("call tool", scope.target, scope.credential)
  if (scope.width === "uriPrefix") return mcpSentence("read resources matching", scope.target, scope.credential)
  if (scope.width === "uri") return mcpSentence("read resource", scope.target, scope.credential)
  return mcpSentence("get prompt", scope.target, scope.credential)
}

const stopAskingParts = (
  rule: McpRule,
  fallbackCredential: string,
): Sentence => {
  const credential = rule.credential ?? fallbackCredential
  if (rule.action === "mcp.tool_call" && rule.tool !== undefined) {
    return mcpSentence(
      "call tool",
      rule.tool,
      credential,
      rule.when?.schemaSha256 !== undefined ? " (schema-pinned)" : undefined,
    )
  }
  if (rule.action === "mcp.resource_read" && rule.uri !== undefined) {
    return mcpSentence(rule.uri.includes("*") ? "read resources matching" : "read resource", rule.uri, credential)
  }
  if (rule.action === "mcp.prompt_get" && rule.prompt !== undefined) {
    return mcpSentence("get prompt", rule.prompt, credential)
  }
  return [choice(mcpToolAxis.id, mcpRuleReach(rule))]
}

const isWidth = Schema.is(McpGrantWidth)

const widthWords = (policy: McpPolicy, agentId: string, action: McpCallAction, width: string) => {
  if (!isWidth(width)) return undefined
  const widthCap = mcpGrantCapFor(policy, action.action)
  if (widthCap === "none") return undefined
  const scope = mcpGrantScopeOf({ agentId, action, width, limit: widthCap })
  if (scope === undefined) return undefined
  return {
    chip: scope.target,
    reach: grantReach(scope),
    parts: grantParts(scope),
    cap: widthCap,
    durations: durationsUnder(widthCap.minutes, policy.grantDurations),
    uses: widthCap.uses,
  }
}

const mcpRuntimeAxes = (action: McpCallAction): ReadonlyArray<ScopeAxis> => {
  if (action.action === "mcp.tool_call" && action.tool !== undefined) {
    return [
      resolveScopeAxis(mcpToolAxis, {
        options: [{ id: "tool", label: action.tool, active: true, widthKey: "tool" }],
      }),
      mcpServerAxis,
    ]
  }
  if (action.action === "mcp.resource_read" && action.uri !== undefined) {
    const prefix = uriSchemePrefixOf(action.uri)
    return [
      resolveScopeAxis(
        { ...mcpToolAxis, label: "Resource" },
        {
          options: [
            { id: "uri", label: action.uri, active: true, widthKey: "uri" },
            ...(prefix === undefined ? [] : [{ id: "uriPrefix", label: prefix, active: false, widthKey: "uriPrefix" }]),
          ],
        },
      ),
      mcpServerAxis,
    ]
  }
  if (action.action === "mcp.prompt_get" && action.prompt !== undefined) {
    return [
      resolveScopeAxis(
        { ...mcpToolAxis, label: "Prompt" },
        {
          options: [{ id: "prompt", label: action.prompt, active: true, widthKey: "prompt" }],
        },
      ),
      mcpServerAxis,
    ]
  }
  return mcpScopeAxes
}

const mcpOptions = (policy: McpPolicy, intent: McpIntent) => {
  const action = mcpAskedAction(intent)
  if (action === undefined) return null
  const offer = mcpGrantOffer(policy, intent)
  const base = gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    offer,
    grantDurations: policy.grantDurations,
    capReason: mcpActions[action.action].capReason,
    width: (width) => widthWords(policy, intent.agentId, action, width),
    preselected: undefined,
    scopeAxes: mcpRuntimeAxes(action),
    drafts: mcpStopAskingDrafts(policy, intent).map((draft) => ({
      reach: draft.reach,
      chip: draft.rule.tool ?? draft.rule.uri ?? draft.rule.prompt ?? draft.rule.credential ?? "this target",
      may: mcpRuleReach(draft.rule),
      parts: stopAskingParts(draft.rule, action.credential),
      anyOf: draft.anyOf,
      highImpact: mcpAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
    })),
  })
  if (base === null || base.forAWhile === null) return base
  return {
    ...base,
    forAWhile: {
      ...base.forAWhile,
      widths: base.forAWhile.widths.map((w) => {
        const extra = widthWords(policy, intent.agentId, action, w.key)
        return extra === undefined ? w : { ...w, cap: extra.cap, durations: extra.durations, uses: extra.uses }
      }),
    },
  }
}

/** Scro-verified structured target chips for MCP approvals derived from `mcpScopeAxes` (D29). */
export const mcpTargetChips = (intent: McpIntent) => {
  const action = mcpAskedAction(intent)
  if (action === undefined) return []
  return entityChipsFromAxes(mcpScopeAxes, {
    tool: action.tool ?? action.uri ?? action.prompt,
    credential: action.credential,
  })
}

export const mcpApprovalPages: ApprovalPages<McpGateTypes, GateServices> = {
  targetChips: mcpTargetChips,
  parseIntent: parseMcpIntent,
  stateJson,
  grantScopeJson: grantJson,
  intentTitle: () => null,
  intentChanges: () => [],
  grantOffer: (policy, intent) => mcpGrantOffer(policy, intent),
  checkedGrant: (policy, intent, text) => {
    const action = mcpAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: McpGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedMcpGrant(
            policy,
            {
              agentId: intent.agentId,
              instanceId: "instanceId" in intent ? intent.instanceId : undefined,
              action,
            },
            scope,
            text,
          ),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: mcpApprovalContext,
  noGrantReason: (policy, intent) => mcpNoGrantReason(policy, intent) ?? null,
  credentialMoved: () => Effect.succeed(false),
  firstTargets: () => Effect.succeed([]),
  grantText: mcpGrantText,
  grantContains: mcpGrantContains,
  grantReach,
  requestSentence,
  requestReach: (intent) => mcpIntentSummary(intent),
  letsThrough: mcpLetsThrough,
  policyEnds: mcpPolicyEnds,
  notCoveredBy: () => null,
  options: mcpOptions,
  stopAsking: (policy, intent, reach, machine) => mcpStopAskingDrafts(policy, intent, machine).find((d) => d.reach === reach)?.policy,
}

export const mcpPolicyPages: PolicyPages<McpGateTypes> = {
  policySchema: McpPolicy,
  agentGuide: { highImpact: isMcpHighImpact, edits: mcpEditGuide },
  policyJson,
  editsSchema: McpProposalChange,
  editsJson,
  applyEdits: applyMcpEdits,
  lowerDesiredPolicy: (base, desired) => lowerRuleAndGrantCapPolicy(base, desired),
  editText: mcpEditText,
  ruleLoopholes: (rule) => ruleLoopholesWith(mcpPolicyRules, rule),
  shadowWarnings: mcpShadowWarnings,
  shadowedAddedRules: mcpShadowedAddedRules,
  changeNamesGate: true,
  firstBaseline: () => mcpDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = mcpPolicyDiff(baseline, next)
      const loosens = mcpDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: diff.tooLargeToCompare, lines: mcpChangeLines(diff), ruleWarnings: mcpRuleWarnings(baseline, next, diff) } }
    },
    agentIssue: (baseline, next) => mcpAgentProposalIssue(baseline, next),
    noEffect: (baseline, _next, edits) => mcpEditsWithoutEffect(baseline, edits),
  }),
}
