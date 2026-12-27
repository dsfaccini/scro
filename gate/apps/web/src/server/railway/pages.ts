/**
 * The Railway gate's stores and page hooks (C74): what its `ServedGate`
 * carries besides the module, so the queue, the approval page, the vault
 * page, the policy page, the proposals pages and the agent API serve its
 * records beside the other gates'.
 */
import { approvalSchemas, ruleSentence, entityChipsFromAxes, type GrantError, lowerRuleAndGrantCapPolicy, operationSentence, type OperationWords, type ScopeAxis } from "@scro/core"
import {
  railwayActions,
  applyRailwayEdits,
  checkedRailwayGrant,
  isRailwayHighImpact,
  parseRailwayIntent,
  railwayAgentProposalIssue,
  railwayApprovalContext,
  railwayAskedAction,
  type RailwayCallAction,
  railwayChangeLines,
  railwayDefaultPolicy,
  railwayDiffLoosens,
  railwayEditGuide,
  railwayEditsWithoutEffect,
  railwayEditText,
  railwayShadowedAddedRules,
  railwayShadowWarnings,
  type RailwayGateTypes,
  railwayGrantContains,
  railwayGrantOffer,
  RailwayGrantScope,
  railwayGrantScopeOf,
  RailwayGrantWidth,
  type RailwayIntent,
  railwayIntentSummary,
  railwayLetsThrough,
  railwayNoGrantReason,
  RailwayPolicy,
  railwayPolicyDiff,
  railwayPolicyEnds,
  railwayPreselectedWidth,
  RailwayProposalChange,
  railwayRuleReach,
  railwayScopeAxes,
  railwayStopAskingDrafts,
  type RailwayStopAskingReach,
  railwayPresenter,
  railwayReachWords,
  railwayPolicyRules,
  railwayTargetNames,
} from "@scro/core/railway"
import { Effect, Result, Schema } from "effect"
import { ruleLoopholesWith } from "../../lib/policy-view"
import { gateApprovalOptions, operationOf } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

/** The Railway gate's id (C4), as both Railway presets name it. */
export const railwayGateId = "railway"

const stateJson = Schema.fromJsonString(approvalSchemas(RailwayGrantScope).ApprovalState)
const policyJson = Schema.fromJsonString(RailwayPolicy)
const editsJson = Schema.fromJsonString(RailwayProposalChange)

/** The Railway gate's records, each store keyed by the gate. */
export const railwayStores = {
  approvals: makeApprovalStore(railwayGateId, { intent: parseRailwayIntent, state: stateJson }),
  grants: makeGrantStore(railwayGateId, Schema.fromJsonString(RailwayGrantScope)),
  policies: makePolicyStore(railwayGateId, policyJson, railwayDefaultPolicy),
  proposals: makeProposalStore(railwayGateId, { policy: policyJson, edits: editsJson }),
}

/** What a Railway grant covers in one line: `service.deploy (up) on service 0b1c… in environment 0b1c…`. */
export const railwayGrantText = (scope: RailwayGrantScope): string => {
  const { service, environment, project, resource, workspace } = scope.targets
  const shown = (v: string | undefined): v is string => v !== undefined && v !== "(none)" && v !== "(unknown)"
  const where = [
    ...(shown(service) ? [`service ${service}`] : []),
    ...(shown(resource) ? [resource] : []),
    ...(shown(environment) ? [`in environment ${environment}`] : []),
    ...(shown(project) ? [`of project ${project}`] : shown(workspace) ? [`in workspace ${workspace}`] : []),
  ]
  const how = scope.width === "anyOperation" ? "any request" : (scope.field ?? "this field")
  return `${scope.action} (${how})${where.length === 0 ? "" : ` on ${where.join(" ")}`}`
}

const isWidth = Schema.is(RailwayGrantWidth)

/** The width an upload's page opens on, and why: its rerun may send other files (§8.7). */
const opensOn = (action: RailwayCallAction) => {
  const width = railwayPreselectedWidth(action)
  return width === undefined ? undefined : { width, why: "This covers any more uploads to this service, whatever their files." }
}

/** A width's chip and what its grant lets the agent do, after "may". */
const widthWords = (agentId: string, action: RailwayCallAction, operation: OperationWords | undefined, width: string) => {
  if (!isWidth(width)) return undefined
  const scope = railwayGrantScopeOf({ agentId, action, width, limit: { minutes: 1, uses: 1 } })
  return scope === undefined ? undefined : {
    chip: width === "anyOperation" ? "Any request" : "This field",
    reach: `do ${railwayGrantText(scope)}`,
    ...(operation === undefined ? {} : { parts: operationSentence(operation, { any: width === "anyOperation" }) }),
  }
}

const reachChips: Readonly<Record<RailwayStopAskingReach, string>> = { service: "this service", environment: "this environment", project: "whole project" }

/** The approval page's options: this request, until a time on the vault page's offer, or from now on (`gate-parity.md` G1, G2). */
/** The asked action in words, for the approval sentence. */
const operationIn = (intent: RailwayIntent) => {
  const action = railwayAskedAction(intent)
  return action === undefined ? undefined : operationOf(action, railwayPresenter.approval(intent), railwayIntentSummary(intent), railwayReachWords, railwayTargetNames)
}

/** The approval sentence of the request: its operation on its target. */
const requestSentence = (intent: RailwayIntent) => {
  const operation = operationIn(intent)
  return operation === undefined ? undefined : operationSentence(operation)
}

const railwayOptions = (policy: RailwayPolicy, intent: RailwayIntent) => {
  const action = railwayAskedAction(intent)
  if (action === undefined) return null
  return gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    phrase: railwayReachWords[action.action],
    offer: railwayGrantOffer(policy, intent),
    capReason: railwayActions[action.action].capReason,
    width: (width) => widthWords(intent.agentId, action, operationIn(intent), width),
    preselected: opensOn(action),
    scopeAxes: railwayRuntimeAxes(intent),
    drafts: railwayStopAskingDrafts(policy, intent).map((draft) => ({
      reach: draft.reach,
      chip: reachChips[draft.reach],
      may: railwayRuleReach(draft.rule),
      // A rule on an environment's own actions acts on the environment, not on something in it.
      parts: ruleSentence(action.action, railwayRuleReach(draft.rule).replace(/^(do environment\.\w+) in environment /, "$1 on environment "), railwayReachWords[action.action], railwayTargetNames),
      anyOf: draft.anyOf,
      highImpact: railwayAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
    })),
  })
}

/** Scro-verified structured target chips for Railway approvals derived from `railwayScopeAxes` (D29). */
export const railwayTargetChips = (intent: RailwayIntent) => {
  const action = railwayAskedAction(intent)
  if (action === undefined) return []
  return entityChipsFromAxes(railwayScopeAxes, {
    service: action.service,
    environment: action.environment,
    operation: action.field,
  })
}

const railwayRuntimeAxes = (intent: RailwayIntent): ReadonlyArray<ScopeAxis> => {
  const action = railwayAskedAction(intent)
  if (action === undefined) return []
  const shown = (v: string | undefined): boolean => v !== undefined && v !== "(none)" && v !== "(unknown)"
  return railwayScopeAxes.filter((axis) => {
    if (axis.targetSlot === "service") return shown(action.service)
    if (axis.targetSlot === "environment") return shown(action.environment)
    return action.field !== ""
  })
}

export const railwayApprovalPages: ApprovalPages<RailwayGateTypes, GateServices> = {
  targetChips: railwayTargetChips,
  parseIntent: parseRailwayIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(RailwayGrantScope),
  intentTitle: () => null,
  // No line of a Railway intent is compared with the last approval's yet; the vault page shows the whole intent.
  intentChanges: () => [],
  grantOffer: railwayGrantOffer,
  checkedGrant: (policy, intent, text) => {
    const action = railwayAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: RailwayGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedRailwayGrant(policy, { agentId: intent.agentId, instanceId: intent.instanceId, action }, scope, text),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: railwayApprovalContext,
  noGrantReason: (policy, intent) => railwayNoGrantReason(policy, intent) ?? null,
  // The intent records nothing the gate read of its credential: it cannot move.
  credentialMoved: () => Effect.succeed(false),
  // The "First time" lines name GitHub repos; Railway targets get none yet.
  firstTargets: () => Effect.succeed([]),
  grantText: railwayGrantText,
  grantContains: railwayGrantContains,
  grantReach: (scope) => `do ${railwayGrantText(scope)}`,
  requestSentence,
  requestReach: (intent) => `do ${railwayIntentSummary(intent)}`,
  letsThrough: railwayLetsThrough,
  policyEnds: railwayPolicyEnds,
  // A Railway grant keeps nothing out but what its width leaves: no exclusion names why it does not cover.
  notCoveredBy: () => null,
  options: railwayOptions,
  stopAsking: (policy, intent, reach, machine) => railwayStopAskingDrafts(policy, intent, machine).find((d) => d.reach === reach)?.policy,
}

export const railwayPolicyPages: PolicyPages<RailwayGateTypes> = {
  policySchema: RailwayPolicy,
  agentGuide: { highImpact: isRailwayHighImpact, edits: railwayEditGuide },
  policyJson,
  editsSchema: RailwayProposalChange,
  editsJson,
  applyEdits: applyRailwayEdits,
  lowerDesiredPolicy: (base, desired) => lowerRuleAndGrantCapPolicy(base, desired),
  editText: railwayEditText,
  ruleLoopholes: (rule) => ruleLoopholesWith(railwayPolicyRules, rule),
  shadowWarnings: railwayShadowWarnings,
  shadowedAddedRules: railwayShadowedAddedRules,
  changeNamesGate: true,
  // A Railway policy names no owners whose defaults a first version adopts: it is reviewed against the defaults.
  firstBaseline: () => railwayDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = railwayPolicyDiff(baseline, next)
      const loosens = railwayDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: diff.tooLargeToCompare, lines: railwayChangeLines(diff), ruleWarnings: [] } }
    },
    agentIssue: (inForce, next) => railwayAgentProposalIssue(inForce, next),
    noEffect: (inForce, next, edits) => railwayEditsWithoutEffect(inForce, next, edits),
  }),
}
