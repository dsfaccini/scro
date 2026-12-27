/**
 * The MCP gate's stores and page hooks for approvals, grants, policy and proposals.
 */
import { approvalSchemas, choice, entityChipsFromAxes, type GrantError, lowerRuleAndGrantCapPolicy, scopeAxisId, type Sentence, titleWords } from "@scro/core"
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
  mcpRuleReach,
  mcpRuleWarnings,
  mcpScopeAxes,
  mcpStopAskingDrafts,
  isMcpHighImpact,
  mcpPolicyRules,
  parseMcpIntent,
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
  if (scope.width === "tool") return `call MCP tool ${scope.target} on ${scope.credential}`
  if (scope.width === "uriPrefix") return `read MCP resources matching ${scope.target} on ${scope.credential}`
  if (scope.width === "uri") return `read MCP resource ${scope.target} on ${scope.credential}`
  return `fetch MCP prompt ${scope.target} on ${scope.credential}`
}

/** The approval sentence of the request: the tool, resource or prompt it reaches, as its narrowest grant names it. */
const requestSentence = (intent: McpIntent): Sentence => [choice(scopeAxisId, titleWords(mcpIntentSummary(intent)))]

const isWidth = Schema.is(McpGrantWidth)

const widthWords = (policy: McpPolicy, agentId: string, action: McpCallAction, width: string) => {
  if (!isWidth(width)) return undefined
  const widthCap = mcpGrantCapFor(policy, action.action)
  if (widthCap === "none") return undefined
  const scope = mcpGrantScopeOf({ agentId, action, width, limit: widthCap })
  if (scope === undefined) return undefined
  const chip =
    width === "uriPrefix"
      ? `Prefix (${scope.target})`
      : width === "tool"
        ? `Tool (${scope.target})`
        : width === "uri"
          ? `URI (${scope.target})`
          : `Prompt (${scope.target})`
  return {
    chip,
    reach: grantReach(scope),
    cap: widthCap,
    durations: durationsUnder(widthCap.minutes),
    uses: widthCap.uses,
  }
}

const mcpOptions = (policy: McpPolicy, intent: McpIntent) => {
  const action = mcpAskedAction(intent)
  if (action === undefined) return null
  const offer = mcpGrantOffer(policy, intent)
  const base = gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    offer,
    capReason: mcpActions[action.action].capReason,
    width: (width) => widthWords(policy, intent.agentId, action, width),
    preselected: undefined,
    scopeAxes: mcpScopeAxes,
    drafts: mcpStopAskingDrafts(policy, intent).map((draft) => ({
      reach: draft.reach,
      chip: draft.rule.tool ?? draft.rule.uri ?? draft.rule.credential ?? "this target",
      may: mcpRuleReach(draft.rule),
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
      return { loosens, json: { loosens, tooLarge: false, lines: mcpChangeLines(diff), ruleWarnings: mcpRuleWarnings(baseline, next, diff) } }
    },
    agentIssue: (baseline, next) => mcpAgentProposalIssue(baseline, next),
    noEffect: (baseline, _next, edits) => mcpEditsWithoutEffect(baseline, edits),
  }),
}
