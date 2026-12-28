/**
 * The Google Cloud gate's stores and page hooks (C74): what its
 * `ServedGate` carries besides the module, so the queue, the approval page,
 * the vault page, the policy page, the proposals pages and the agent API
 * serve its records beside GitHub's and AWS's.
 */
import { approvalSchemas, choice, type EntityChip, entityChipsFromAxes, type GrantError, lowerRuleAndGrantCapPolicy, modelSentence, operationSentence, reachChipOf, resolveScopeAxis, type ScopeAxis, type Sentence, sentence, titleWords } from "@scro/core"
import {
  type GcpActionName,
  gcpActions,
  applyGcpEdits,
  checkedGcpGrant,
  effectiveGcpMatchers,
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
  type GcpLocationMatch,
  type GcpModelMatch,
  gcpNoGrantReason,
  type GcpOperationMatch,
  GcpPolicy,
  gcpPolicyDiff,
  gcpPolicyEnds,
  GcpProposalChange,
  gcpResourceText,
  gcpRuleChip,
  gcpRuleReach,
  gcpScopeAxesForAction,
  gcpStopAskingDrafts,
  gcpTargetLabels,
  type GcpTargets,
  isVertexComposableAction,
  parseGcpIntent,
  vertexInvokeGrantSentence,
  vertexMethodShort,
  gcpPolicyRules,
  gcpPresenter,
  gcpReachChips,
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
    if (spec.id === "region") {
      if (action.targets.location === undefined) return []
      return [
        resolveScopeAxis(spec, {
          options: [
            { id: "exact", label: action.targets.location, active: true },
            ...(offered.has("exactAnyLocation") || offered.has("anyModelAnyLocation")
              ? [{ id: "any", label: "Any location", active: false }]
              : []),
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

const targetChip = (tone: EntityChip["tone"], label: string, text: string | undefined): ReadonlyArray<EntityChip> =>
  text === undefined || text === "" || text === "(none)" || text === "(unknown)" ? [] : [{ tone, label, text }]

/** Scro-verified structured target chips for GCP approvals (D29). */
export const gcpTargetChips = (intent: GcpIntent): ReadonlyArray<EntityChip> => {
  const action = gcpAskedAction(intent)
  if (action === undefined) return []
  const axes = gcpScopeAxesForAction(action.action, { hasModel: action.targets.model !== undefined })
  if (axes.length > 0) {
    const base = entityChipsFromAxes(axes, {
      model: action.targets.model,
      endpoint: action.targets.endpoint,
      location: action.targets.location,
      bucket: action.targets.bucket,
      operation: vertexMethodShort(action.method),
    })
    const covered = new Set(axes.map((a) => a.targetSlot))
    const opIdx = base.findIndex((c) => c.tone === "c")
    const beforeOp = opIdx < 0 ? base : base.slice(0, opIdx)
    const fromOp = opIdx < 0 ? [] : base.slice(opIdx)
    const extras: ReadonlyArray<EntityChip> = [
      ...(covered.has("object") ? [] : targetChip("b", gcpTargetLabels.object, action.targets.object)),
      ...(covered.has("serviceAccount") ? [] : targetChip("plain", gcpTargetLabels.serviceAccount, action.targets.serviceAccount)),
      ...(covered.has("project") ? [] : targetChip("plain", gcpTargetLabels.project, action.targets.project)),
    ]
    return [...beforeOp, ...extras, ...fromOp]
  }
  const primaryA: ReadonlyArray<EntityChip> = [
    ...targetChip("a", gcpTargetLabels.serviceAccount, action.targets.serviceAccount),
    ...targetChip("a", gcpTargetLabels.bucket, action.targets.bucket),
    ...targetChip("a", gcpTargetLabels.model, action.targets.model),
    ...targetChip("a", gcpTargetLabels.endpoint, action.targets.endpoint),
  ]
  const primaryB: ReadonlyArray<EntityChip> = [
    ...targetChip("b", gcpTargetLabels.object, action.targets.object),
    ...targetChip("b", gcpTargetLabels.location, action.targets.location),
  ]
  const projectTone: EntityChip["tone"] = primaryA.length === 0 ? "a" : primaryB.length === 0 ? "b" : "plain"
  const projectChip = targetChip(projectTone, gcpTargetLabels.project, action.targets.project)
  return [
    ...primaryA,
    ...(primaryA.length === 0 ? projectChip : []),
    ...primaryB,
    ...(primaryA.length === 0 ? [] : projectChip),
    ...targetChip("c", "Operation", vertexMethodShort(action.method)),
  ]
}

const vertexOperationWords = (title: string): string =>
  titleWords(title.replace(/(?: of)? (?:deployed model|model|endpoint)$/i, ""))

/** The approval sentence of a Vertex AI request or grant: the method, the model and the location, each on its own. */
const buildVertexSentence = (
  intent: GcpIntent,
  options: {
    readonly action: GcpActionName
    readonly targets: GcpTargets
    readonly resource: string | undefined
    readonly modelMatch: GcpModelMatch
    readonly locationMatch: GcpLocationMatch
    readonly operationMatch: GcpOperationMatch
  },
): { readonly parts: Sentence; readonly scopeDetail?: string | undefined } => {
  const asked = gcpAskedAction(intent)
  const model = asked?.targets.model ?? options.targets.model
  const endpoint = asked?.targets.endpoint ?? options.targets.endpoint
  const location = asked?.targets.location ?? options.targets.location
  const project = options.targets.project ?? asked?.targets.project
  const title = gcpPresenter.approval(intent)[0]?.title
  const chip =
    options.operationMatch === "anyAction" || title === undefined
      ? reachChipOf(options.action, gcpReachWords[options.action], gcpReachChips[options.action])
      : undefined
  return {
    parts: modelSentence({
      ...(chip === undefined ? { operation: vertexOperationWords(title ?? "") } : { operation: chip.chip, joins: chip.joins }),
      model:
        options.modelMatch === "any"
          ? "any model"
          : (model ?? (endpoint === undefined ? gcpResourceText(options.resource, false) : `endpoint ${endpoint}`)),
      place:
        options.locationMatch === "any"
          ? "in any location"
          : location === undefined
            ? "in this location"
            : `in ${location}`,
      ...(project === undefined ? {} : { rest: ` of project ${project}` }),
    }),
    ...(chip?.scopeDetail === undefined ? {} : { scopeDetail: chip.scopeDetail }),
  }
}

const vertexSentence = (intent: GcpIntent, scope: GcpGrantScope): { readonly parts: Sentence; readonly scopeDetail?: string | undefined } => {
  const m = effectiveGcpMatchers(scope)
  return buildVertexSentence(intent, {
    action: scope.action,
    targets: scope.targets,
    resource: scope.resource,
    modelMatch: m.modelMatch,
    locationMatch: m.locationMatch,
    operationMatch: m.operationMatch,
  })
}

/** The asked action in words, for the approval sentence. */
const operationIn = (intent: GcpIntent) => {
  const action = gcpAskedAction(intent)
  return action === undefined ? undefined : operationOf(action, gcpPresenter.approval(intent), gcpIntentSummary(intent), gcpReachWords)
}

/** The approval sentence of the request: its operation on its target. */
const requestSentence = (intent: GcpIntent) => {
  const action = gcpAskedAction(intent)
  if (action === undefined) return undefined
  if (isVertexComposableAction(action.action)) {
    return buildVertexSentence(intent, {
      action: action.action,
      targets: action.targets,
      resource: action.resource,
      modelMatch: "exact",
      locationMatch: "exact",
      operationMatch: "exact",
    }).parts
  }
  const title = gcpPresenter.approval(intent)[0]?.title
  if (
    title !== undefined &&
    action.resource === undefined &&
    action.targets.bucket !== undefined &&
    action.targets.object === undefined &&
    action.unknown.includes("object")
  ) {
    const verb = titleWords(title)
    return / object$/i.test(verb)
      ? sentence`${choice("operation", verb.replace(/ object$/i, ""))} ${choice("target", `unnamed object in bucket ${action.targets.bucket}`)}`
      : sentence`${choice("operation", verb)} on ${choice("target", `unnamed object in bucket ${action.targets.bucket}`)}`
  }
  const operation = operationIn(intent)
  return operation === undefined ? undefined : operationSentence(operation)
}

const gcpOptions = (policy: GcpPolicy, intent: GcpIntent) => {
  const action = gcpAskedAction(intent)
  if (action === undefined) return null
  const operation = operationIn(intent)
  return gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    phrase: gcpReachWords[action.action],
    chip: gcpReachChips[action.action],
    offer: gcpGrantOffer(policy, intent),
    grantDurations: policy.grantDurations,
    capReason: gcpActions[action.action].capReason,
    width: (width) => {
      if (!isGcpWidth(width)) return undefined
      const scope = gcpGrantScopeOf({ agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 }, width })
      if (scope === undefined) return undefined
      const cap = gcpGrantCapFor(policy, action.action, width)
      const reach = isVertexComposableAction(action.action) ? `run ${vertexInvokeGrantSentence(intent, scope)}` : `do ${gcpGrantText(scope)}`
      const built = isVertexComposableAction(action.action)
        ? vertexSentence(intent, scope)
        : operation === undefined
          ? undefined
          : { parts: operationSentence(operation) }
      return {
        chip: gcpWidthChip(width),
        reach,
        ...(built === undefined ? {} : { parts: built.parts }),
        ...(built?.scopeDetail === undefined ? {} : { scopeDetail: built.scopeDetail }),
        ...(cap === "none" ? {} : { cap }),
        ...(width === "exact" ? {} : { tone: "warning" as const }),
      }
    },
    preselected: undefined,
    scopeAxes: gcpRuntimeAxes(policy, intent, action),
    drafts: gcpStopAskingDrafts(policy, intent).map((draft) => {
      const vertexChip = reachChipOf(action.action, gcpReachWords[action.action], gcpReachChips[action.action])
      return {
        reach: draft.reach,
        chip: draft.reach === "project" && !isVertexComposableAction(draft.rule.action) ? "whole project" : gcpRuleChip(draft.rule),
        may: gcpRuleReach(draft.rule),
        ...(isVertexComposableAction(draft.rule.action) && draft.rule.resource === undefined && draft.rule.when?.endpoint === undefined
          ? {
              parts: modelSentence({
                operation: vertexChip.chip,
                joins: vertexChip.joins,
                model:
                  draft.rule.when?.model === undefined
                    ? "any model or endpoint"
                    : draft.rule.when.model === "*"
                      ? "any model"
                      : draft.rule.when.model,
                place: draft.rule.location === undefined ? "in any location" : `in ${draft.rule.location}`,
                ...(draft.rule.project === undefined ? {} : { rest: ` of project ${draft.rule.project}` }),
              }),
              ...(vertexChip.scopeDetail === undefined ? {} : { scopeDetail: vertexChip.scopeDetail }),
            }
          : isVertexComposableAction(draft.rule.action) && draft.rule.when?.endpoint !== undefined
            ? {
                parts: modelSentence({
                  operation: vertexChip.chip,
                  joins: vertexChip.joins,
                  model: `endpoint ${draft.rule.when.endpoint}`,
                  place: draft.rule.location === undefined ? "in any location" : `in ${draft.rule.location}`,
                  ...(draft.rule.project === undefined ? {} : { rest: ` of project ${draft.rule.project}` }),
                }),
                ...(vertexChip.scopeDetail === undefined ? {} : { scopeDetail: vertexChip.scopeDetail }),
              }
            : {}),
        anyOf: draft.anyOf,
        highImpact: gcpAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
      }
    }),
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
