/**
 * The Google Cloud gate's stores and page hooks (C74): what its
 * `ServedGate` carries besides the module, so the queue, the approval page,
 * the vault page, the policy page, the proposals pages and the agent API
 * serve its records beside GitHub's and AWS's.
 */
import { anyOperation, approvalSchemas, entityChipsFromAxes, type GrantError, lowerRuleAndGrantCapPolicy, modelSentence, operationSentence, resolveScopeAxis, type ScopeAxis, type Sentence, titleWords } from "@scro/core"
import {
  gcpActions,
  applyGcpEdits,
  checkedGcpGrant,
  gcpAgentProposalIssue,
  gcpApprovalContext,
  gcpAskedAction,
  gcpChangeLines,
  gcpDefaultPolicy,
  gcpDiffLoosens,
  gcpEditGuide,
  gcpEditsWithoutEffect,
  gcpEditText,
  gcpShadowedAddedRules,
  gcpShadowWarnings,
  type GcpGateTypes,
  gcpGrantContains,
  gcpGrantCapFor,
  gcpGrantOffer,
  GcpGrantScope,
  gcpGrantScopeOf,
  GcpGrantWidth,
  gcpHighImpactActions,
  type GcpIntent,
  gcpIntentSummary,
  gcpLetsThrough,
  gcpNoGrantReason,
  GcpPolicy,
  gcpPolicyDiff,
  gcpPolicyEnds,
  GcpProposalChange,
  gcpResourceText,
  gcpRuleChip,
  gcpRuleReach,
  gcpScopeAxesForAction,
  gcpStopAskingDrafts,
  isVertexComposableAction,
  parseGcpIntent,
  vertexInvokeGrantSentence,
  vertexMethodShort,
  gcpPolicyRules,
  gcpPresenter,
  gcpReachWords,
} from "@scro/core/gcp"
import { Effect, Result, Schema } from "effect"
import { gateApprovalOptions, operationOf } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import { ruleLoopholesWith } from "../../lib/policy-view"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

/** The Google Cloud gate's id (C4), as presets name it. */
export const gcpGateId = "gcp"

const stateJson = Schema.fromJsonString(approvalSchemas(GcpGrantScope).ApprovalState)
const policyJson = Schema.fromJsonString(GcpPolicy)
const editsJson = Schema.fromJsonString(GcpProposalChange)

/** The Google Cloud gate's records, each store keyed by the gate. */
export const gcpStores = {
  approvals: makeApprovalStore(gcpGateId, { intent: parseGcpIntent, state: stateJson }),
  grants: makeGrantStore(gcpGateId, Schema.fromJsonString(GcpGrantScope)),
  policies: makePolicyStore(gcpGateId, policyJson, gcpDefaultPolicy),
  proposals: makeProposalStore(gcpGateId, { policy: policyJson, edits: editsJson }),
}

/** What a Google Cloud grant covers in one line. */
export const gcpGrantText = (scope: GcpGrantScope): string => {
  if (isVertexComposableAction(scope.action) && (scope.width !== "exact" || scope.targets.model !== undefined || scope.targets.endpoint !== undefined)) {
    const methodText = scope.operationMatch === "anyAction" ? `any ${scope.action} method` : `${vertexMethodShort(scope.method)} (${scope.action})`
    const targetText =
      scope.modelMatch === "any"
        ? "any model"
        : scope.targets.model !== undefined
          ? scope.targets.model
          : scope.targets.endpoint !== undefined
            ? `endpoint ${scope.targets.endpoint}`
            : gcpResourceText(scope.resource, false)
    const locationText = scope.locationMatch === "any" ? "in any location" : scope.targets.location !== undefined ? `in ${scope.targets.location}` : ""
    const projectText = scope.targets.project !== undefined ? ` of project ${scope.targets.project}` : ""
    return `${methodText} on ${targetText}${locationText === "" ? "" : ` ${locationText}`}${projectText}`
  }
  return `${scope.action} (${scope.method}) on ${gcpResourceText(scope.resource, false)}`
}

const isGcpWidth = Schema.is(GcpGrantWidth)

const gcpWidthChip = (width: GcpGrantWidth): string => {
  switch (width) {
    case "exact":
      return "This target"
    case "exactAnyOp":
      return "Any method"
    case "exactAnyLocation":
      return "Any location"
    case "anyModel":
      return "Any model"
    case "anyModelAnyLocation":
      return "Any model, any location"
  }
}

const gcpRuntimeAxes = (policy: GcpPolicy, intent: GcpIntent, action: NonNullable<ReturnType<typeof gcpAskedAction>>): ReadonlyArray<ScopeAxis> => {
  const specs = gcpScopeAxesForAction(action.action, { hasModel: action.targets.model !== undefined })
  if (specs.length === 0) return []
  if (!isVertexComposableAction(action.action)) return specs
  const offer = gcpGrantOffer(policy, intent)
  const offered = new Set(offer?.choices.map((c) => c.width) ?? [])
  return specs.flatMap((spec): ReadonlyArray<ScopeAxis> => {
    if (spec.id === "model") {
      if (action.targets.model === undefined) return []
      return [
        resolveScopeAxis(spec, {
          options: [
            { id: "exact", label: action.targets.model, active: true },
            { id: "any", label: "Any model", active: false },
          ],
        }),
      ]
    }
    if (spec.id === "endpoint") {
      return action.targets.endpoint === undefined
        ? []
        : [resolveScopeAxis(spec, { options: [{ id: "exact", label: action.targets.endpoint, active: true }] })]
    }
    if (spec.id === "location") {
      if (action.targets.location === undefined) return []
      return [
        resolveScopeAxis(spec, {
          options: [
            { id: "exact", label: action.targets.location, active: true },
            { id: "any", label: "Any location", active: false },
          ],
        }),
      ]
    }
    if (spec.id === "operation") {
      if (!offered.has("exactAnyOp")) return []
      return [
        resolveScopeAxis(spec, {
          options: [
            { id: "exact", label: vertexMethodShort(action.method), active: true, widthKey: "exact" },
            { id: "any", label: `Any ${action.action} method`, active: false, widthKey: "exactAnyOp" },
          ],
        }),
      ]
    }
    return [spec]
  })
}

/** Scro-verified structured target chips for GCP approvals derived from `gcpScopeAxesForAction` (D29). */
export const gcpTargetChips = (intent: GcpIntent) => {
  const action = gcpAskedAction(intent)
  if (action === undefined) return []
  const axes = gcpScopeAxesForAction(action.action, { hasModel: action.targets.model !== undefined })
  if (axes.length === 0) return []
  return entityChipsFromAxes(axes, {
    model: action.targets.model,
    endpoint: action.targets.endpoint,
    location: action.targets.location,
    bucket: action.targets.bucket,
    operation: vertexMethodShort(action.method),
  })
}

/** The approval page's options: this request, until a time on the vault page's offer, or from now on (`gate-parity.md` G1, G2). */
/** The approval sentence of a Vertex AI request or grant: the method, the model and the location, each on its own. */
const vertexSentence = (intent: GcpIntent, scope: GcpGrantScope): Sentence => {
  const asked = gcpAskedAction(intent)
  const { model, endpoint, location, project } = scope.targets
  const named = asked?.targets.model ?? model
  const where = asked?.targets.location ?? location
  const title = gcpPresenter.approval(intent)[0]?.title
  return modelSentence({
    ...(scope.operationMatch === "anyAction" || title === undefined ? anyOperation(scope.action, gcpReachWords[scope.action]) : { operation: titleWords(title) }),
    model: scope.modelMatch === "any" ? "any model" : (named ?? (endpoint === undefined ? gcpResourceText(scope.resource, false) : `endpoint ${endpoint}`)),
    place: scope.locationMatch === "any" ? "in any location" : where === undefined ? "in this location" : `in ${where}`,
    ...(project === undefined ? {} : { rest: ` of project ${project}` }),
  })
}

/** The asked action in words, for the approval sentence. */
const operationIn = (intent: GcpIntent) => {
  const action = gcpAskedAction(intent)
  return action === undefined ? undefined : operationOf(action, gcpPresenter.approval(intent), gcpIntentSummary(intent), gcpReachWords)
}

/** The approval sentence of the request: its operation on its target. */
const requestSentence = (intent: GcpIntent) => {
  const operation = operationIn(intent)
  const action = gcpAskedAction(intent)
  if (operation === undefined || action === undefined) return undefined
  if (!isVertexComposableAction(action.action)) return operationSentence(operation)
  const scope = gcpGrantScopeOf({ agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 }, width: "exact" })
  return scope === undefined ? undefined : vertexSentence(intent, scope)
}

const gcpOptions = (policy: GcpPolicy, intent: GcpIntent) => {
  const action = gcpAskedAction(intent)
  if (action === undefined) return null
  const operation = operationIn(intent)
  return gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    phrase: gcpReachWords[action.action],
    offer: gcpGrantOffer(policy, intent),
    capReason: gcpActions[action.action].capReason,
    width: (width) => {
      if (!isGcpWidth(width)) return undefined
      const scope = gcpGrantScopeOf({ agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 }, width })
      if (scope === undefined) return undefined
      const cap = gcpGrantCapFor(policy, action.action, width)
      const reach = isVertexComposableAction(action.action) ? `run ${vertexInvokeGrantSentence(intent, scope)}` : `do ${gcpGrantText(scope)}`
      const parts = isVertexComposableAction(action.action) ? vertexSentence(intent, scope) : operation === undefined ? undefined : operationSentence(operation)
      return {
        chip: gcpWidthChip(width),
        reach,
        ...(parts === undefined ? {} : { parts }),
        ...(cap === "none" ? {} : { cap }),
        ...(width === "exact" ? {} : { tone: "warning" as const }),
      }
    },
    preselected: undefined,
    scopeAxes: gcpRuntimeAxes(policy, intent, action),
    drafts: gcpStopAskingDrafts(policy, intent).map((draft) => ({
      reach: draft.reach,
      chip: draft.reach === "project" ? "whole project" : gcpRuleChip(draft.rule),
      may: gcpRuleReach(draft.rule),
      ...(isVertexComposableAction(draft.rule.action) && draft.rule.resource === undefined && draft.rule.when?.endpoint === undefined
        ? {
            parts: modelSentence({
              ...anyOperation(action.action, gcpReachWords[action.action]),
              model: draft.rule.when?.model ?? "any model",
              place: draft.rule.location === undefined ? "in any location" : `in ${draft.rule.location}`,
              ...(draft.rule.project === undefined ? {} : { rest: ` of project ${draft.rule.project}` }),
            }),
          }
        : {}),
      anyOf: draft.anyOf,
      highImpact: gcpAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
    })),
  })
}

export const gcpApprovalPages: ApprovalPages<GcpGateTypes, GateServices> = {
  targetChips: gcpTargetChips,
  parseIntent: parseGcpIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(GcpGrantScope),
  intentTitle: () => null,
  // No line of a Google Cloud intent is compared with the last approval's yet; the vault page shows the whole intent.
  intentChanges: () => [],
  grantOffer: gcpGrantOffer,
  checkedGrant: (policy, intent, text) => {
    const action = gcpAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: GcpGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedGcpGrant(policy, { agentId: intent.agentId, instanceId: intent.instanceId, action }, scope, text),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: gcpApprovalContext,
  noGrantReason: (policy, intent) => gcpNoGrantReason(policy, intent) ?? null,
  // The proxy process chooses the credential by its placeholder, and the intent records no account: it cannot move.
  credentialMoved: () => Effect.succeed(false),
  // The "First time" lines name GitHub repos; Google Cloud targets get none yet.
  firstTargets: () => Effect.succeed([]),
  grantText: gcpGrantText,
  grantContains: gcpGrantContains,
  grantReach: (scope) => `do ${gcpGrantText(scope)}`,
  requestSentence,
  requestReach: (intent) => `do ${gcpIntentSummary(intent)}`,
  letsThrough: gcpLetsThrough,
  policyEnds: gcpPolicyEnds,
  // A Google Cloud grant keeps nothing out but what its width leaves: no exclusion names why it does not cover.
  notCoveredBy: () => null,
  options: gcpOptions,
  stopAsking: (policy, intent, reach, machine) => gcpStopAskingDrafts(policy, intent, machine).find((d) => d.reach === reach)?.policy,
}

export const gcpPolicyPages: PolicyPages<GcpGateTypes> = {
  policySchema: GcpPolicy,
  agentGuide: { highImpact: (action) => gcpHighImpactActions.includes(action), edits: gcpEditGuide },
  policyJson,
  editsSchema: GcpProposalChange,
  editsJson,
  applyEdits: applyGcpEdits,
  lowerDesiredPolicy: (base, desired) =>
    lowerRuleAndGrantCapPolicy(base, desired, [
      {
        name: "payloadVisibility",
        base: base.payloadVisibility ?? null,
        desired: desired.payloadVisibility ?? null,
        message: "payloadVisibility changes cannot be represented by policy proposal edits.",
      },
    ]),
  editText: gcpEditText,
  ruleLoopholes: (rule) => ruleLoopholesWith(gcpPolicyRules, rule),
  shadowWarnings: gcpShadowWarnings,
  shadowedAddedRules: gcpShadowedAddedRules,
  changeNamesGate: true,
  // A Google Cloud policy names no owners whose defaults a first version adopts: it is reviewed against the defaults.
  firstBaseline: () => gcpDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = gcpPolicyDiff(baseline, next)
      const loosens = gcpDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: diff.tooLargeToCompare, lines: gcpChangeLines(diff), ruleWarnings: [] } }
    },
    agentIssue: (inForce, next) => gcpAgentProposalIssue(inForce, next),
    noEffect: (inForce, next, edits) => gcpEditsWithoutEffect(inForce, next, edits),
  }),
}
