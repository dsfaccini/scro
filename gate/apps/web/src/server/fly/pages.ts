/**
 * The Fly gate's stores and page hooks (C74): what its `ServedGate`
 * carries besides the module, so the queue, the approval page, the vault
 * page, the policy page, the proposals pages and the agent API serve its
 * records beside the other gates'.
 */
import { anySentence, approvalSchemas, entityChipsFromAxes, type GrantError, lowerRuleAndGrantCapPolicy, operationSentence, type OperationWords, type ScopeAxis, type Sentence, teardownWidth } from "@scro/core"
import {
  flyActions,
  applyFlyEdits,
  checkedFlyGrant,
  flyAgentProposalIssue,
  flyApprovalContext,
  flyAskedAction,
  type FlyCallAction,
  flyChangeLines,
  flyDefaultPolicy,
  flyDiffLoosens,
  flyEditGuide,
  flyEditsWithoutEffect,
  flyEditText,
  flyShadowedAddedRules,
  flyShadowWarnings,
  type FlyGateTypes,
  flyGrantContains,
  flyGrantOffer,
  FlyGrantScope,
  flyGrantScopeOf,
  FlyGrantWidth,
  type FlyIntent,
  flyIntentSummary,
  flyLetsThrough,
  flyNoGrantReason,
  FlyPolicy,
  flyPolicyDiff,
  flyPolicyEnds,
  flyPreselectedWidth,
  FlyProposalChange,
  flyRuleReach,
  flyScopeAxes,
  flyStopAskingDrafts,
  type FlyStopAskingReach,
  isFlyHighImpact,
  parseFlyIntent,
  flyTeardownCreate,
  flyTeardownMode,
  flyWidthCapFor,
  flyPresenter,
  flyReachChips,
  flyReachWords,
  flyPolicyRules,
  flyTargetNames,
} from "@scro/core/fly"
import { Effect, Result, Schema } from "effect"
import { gateApprovalOptions, operationOf, shortOperationSentence, shortRuleSentence, teardownWords } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import { ruleLoopholesWith } from "../../lib/policy-view"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

/** The Fly gate's id (C4), as presets name it. */
export const flyGateId = "fly"

const stateJson = Schema.fromJsonString(approvalSchemas(FlyGrantScope).ApprovalState)
const policyJson = Schema.fromJsonString(FlyPolicy)
const editsJson = Schema.fromJsonString(FlyProposalChange)

/** The Fly gate's records, each store keyed by the gate. */
export const flyStores = {
  approvals: makeApprovalStore(flyGateId, { intent: parseFlyIntent, state: stateJson }),
  grants: makeGrantStore(flyGateId, Schema.fromJsonString(FlyGrantScope)),
  policies: makePolicyStore(flyGateId, policyJson, flyDefaultPolicy),
  proposals: makeProposalStore(flyGateId, { policy: policyJson, edits: editsJson }),
}

const isShown = (value: string | undefined): value is string => value !== undefined && value !== "(none)" && value !== "(unknown)"

/** What a Fly grant covers in one line: `machine.write (any operation) on app you-proxy`. */
export const flyGrantText = (scope: FlyGrantScope): string => {
  const { resource, app, org } = scope.targets
  if (scope.width === teardownWidth) return `${scope.deletes ?? scope.action} of only the Machine its create makes in app ${app ?? "(unknown)"}`
  const shownApp = isShown(app) ? app : undefined
  const shownOrg = isShown(org) ? org : undefined
  const where =
    scope.width !== "wholeApp" && isShown(resource)
      ? shownApp === undefined
        ? resource
        : `${resource} (${shownApp})`
      : shownApp !== undefined
        ? `app ${shownApp}`
        : shownOrg !== undefined
          ? `org ${shownOrg}`
          : ""
  const how = scope.width === "exact" ? (scope.operationId ?? "this operation") : "any operation"
  return `${scope.action} (${how})${where === "" ? "" : ` on ${where}`}`
}

const isWidth = Schema.is(FlyGrantWidth)

/** The width a deploy's or a command's page opens on, and why. */
const opensOn = (action: FlyCallAction) => {
  const width = flyPreselectedWidth(action)
  if (width === undefined) return undefined
  return { width, why: action.action === "machine.exec" ? "This covers the next commands on this Machine too." : "A deploy sends several requests like this, so this covers those." }
}

/** Keeps `"in "` in the connecting word so `target` holds `"app X"`, matching `exact` and avoiding redundant `["app X", "in app X"]` choices. */
const splitInAppTarget = (parts: Sentence): Sentence => {
  const out = [...parts]
  for (let i = 1; i < out.length; i++) {
    const prev = out[i - 1]
    const curr = out[i]
    if (prev?.kind === "word" && curr?.axis === "target" && curr.text.startsWith("in app ")) {
      out[i - 1] = { ...prev, text: `${prev.text}in ` }
      out[i] = { ...curr, text: curr.text.slice("in ".length) }
    }
  }
  return out
}

/** A width's chip and what its grant lets the agent do, after "may". */
const widthWords = (policy: FlyPolicy, intent: FlyIntent, action: FlyCallAction, operation: OperationWords | undefined, width: string) => {
  if (!isWidth(width)) return undefined
  const scope = flyGrantScopeOf({ agentId: intent.agentId, action, width, limit: { minutes: 1, uses: 1 } })
  const chip = width === "wholeApp" ? "Whole app" : width === "anyOperation" ? "Any operation" : "This operation"
  if (scope === undefined) return undefined
  const create = width === teardownWidth ? flyTeardownCreate(action) : undefined
  const teardownWidthCap = flyWidthCapFor(policy, action, width)
  if (create !== undefined && teardownWidthCap !== "none") {
    return teardownWords(create, operation, flyPresenter.approval(intent), flyIntentSummary(intent), `do ${flyGrantText(scope)}`, teardownWidthCap)
  }
  const { app } = scope.targets
  const shownApp = isShown(app) ? app : undefined
  const wholeAppTarget = shownApp === undefined ? undefined : action.resource === "" ? `app ${shownApp}` : `anything in app ${shownApp}`
  const built =
    operation === undefined
      ? undefined
      : operation.action === "app.delete"
        ? { parts: appDeleteSentence(operation.target) }
        : shortOperationSentence(operation, flyReachChips[action.action], {
            any: width !== "exact",
            ...(width === "wholeApp" && wholeAppTarget !== undefined ? { target: wholeAppTarget } : {}),
          })
  const parts = built === undefined ? undefined : operation?.action === "app.delete" ? built.parts : splitInAppTarget(built.parts)
  return {
    chip,
    reach: `do ${flyGrantText(scope)}`,
    ...(parts === undefined ? {} : { parts }),
    ...(built?.scopeDetail === undefined ? {} : { scopeDetail: built.scopeDetail }),
  }
}

const flyStopAskingChip = (reach: FlyStopAskingReach, rule: { readonly resource?: string; readonly app?: string }): string => {
  if (reach === "org") return "whole org"
  if (reach === "app") return rule.app === undefined ? "whole app" : `app ${rule.app}`
  return rule.resource ?? (rule.app === undefined ? "this resource" : `app ${rule.app}`)
}

/** The approval page's options: this request, until a time on the vault page's offer, or from now on (`gate-parity.md` G1, G2). */
/** The asked action in words, for the approval sentence. */
const operationIn = (intent: FlyIntent) => {
  const action = flyAskedAction(intent)
  return action === undefined ? undefined : operationOf(action, flyPresenter.approval(intent), flyIntentSummary(intent), flyReachWords, flyTargetNames)
}

/** `delete app shop`: the one operation of `app.delete` acts on its target whole, so its words take no `on`. */
const appDeleteSentence = (target: string): Sentence => anySentence("app.delete", "delete", target)

/** The approval sentence of the request: its operation on its target. */
const requestSentence = (intent: FlyIntent) => {
  const operation = operationIn(intent)
  if (operation === undefined) return undefined
  return operation.action === "app.delete" ? appDeleteSentence(operation.target) : operationSentence(operation)
}

const flyOptions = (policy: FlyPolicy, intent: FlyIntent) => {
  const action = flyAskedAction(intent)
  if (action === undefined) return null
  return gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    phrase: flyReachWords[action.action],
    offer: flyGrantOffer(policy, intent),
    grantDurations: policy.grantDurations,
    capReason: flyActions[action.action].capReason,
    width: (width) => widthWords(policy, intent, action, operationIn(intent), width),
    preselected: opensOn(action),
    scopeAxes: flyRuntimeAxes(intent),
    drafts: flyStopAskingDrafts(policy, intent).map((draft) => {
      const builtDraft =
        action.action === "app.delete" && draft.rule.app !== undefined
          ? { parts: appDeleteSentence(`app ${draft.rule.app} in org ${draft.rule.org ?? "*"}`) }
          : shortRuleSentence(action.action, flyRuleReach(draft.rule), flyReachWords[action.action], flyReachChips[action.action], flyTargetNames)
      return {
        reach: draft.reach,
        chip: flyStopAskingChip(draft.reach, draft.rule),
        may: flyRuleReach(draft.rule),
        parts: builtDraft.parts,
        ...(builtDraft.scopeDetail === undefined ? {} : { scopeDetail: builtDraft.scopeDetail }),
        anyOf: draft.anyOf,
        highImpact: flyAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
      }
    }),
  })
}

/** Scro-verified structured target chips for Fly.io approvals derived from `flyScopeAxes` (D29). */
export const flyTargetChips = (intent: FlyIntent) => {
  const action = flyAskedAction(intent)
  if (action === undefined) return []
  return entityChipsFromAxes(flyScopeAxes, {
    resource: action.resource,
    app: action.app,
    operation: action.operationId,
  })
}

const flyRuntimeAxes = (intent: FlyIntent): ReadonlyArray<ScopeAxis> => {
  const action = flyAskedAction(intent)
  if (action === undefined) return []
  return flyScopeAxes.filter((axis) => {
    if (axis.targetSlot === "resource") return isShown(action.resource)
    if (axis.targetSlot === "app") return isShown(action.app)
    return action.operationId !== ""
  })
}

export const flyApprovalPages: ApprovalPages<FlyGateTypes, GateServices> = {
  targetChips: flyTargetChips,
  parseIntent: parseFlyIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(FlyGrantScope),
  intentTitle: () => null,
  // No line of a Fly intent is compared with the last approval's yet; the vault page shows the whole intent.
  intentChanges: () => [],
  grantOffer: flyGrantOffer,
  checkedGrant: (policy, intent, text) => {
    const action = flyAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: FlyGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        scope.width === teardownWidth && (intent.actions.length !== 1 || flyTeardownMode(policy, intent.agentId, action) !== "ask")
          ? Result.fail("The policy in force does not allow this grant.")
          : Result.mapError(
              checkedFlyGrant(policy, { agentId: intent.agentId, instanceId: intent.instanceId, action }, scope, text),
              (error: GrantError) => error.message,
            ),
    })
  },
  approvalContext: flyApprovalContext,
  noGrantReason: (policy, intent) => flyNoGrantReason(policy, intent) ?? null,
  // The proxy process chooses the credential by its placeholder, and the intent records no org it read: it cannot move.
  credentialMoved: () => Effect.succeed(false),
  // The "First time" lines name GitHub repos; Fly targets get none yet.
  firstTargets: () => Effect.succeed([]),
  grantText: flyGrantText,
  grantContains: flyGrantContains,
  grantReach: (scope) => `do ${flyGrantText(scope)}`,
  requestSentence,
  requestReach: (intent) => `do ${flyIntentSummary(intent)}`,
  letsThrough: flyLetsThrough,
  policyEnds: flyPolicyEnds,
  // A Fly grant keeps nothing out but what its width leaves: no exclusion names why it does not cover.
  notCoveredBy: () => null,
  options: flyOptions,
  stopAsking: (policy, intent, reach, machine) => flyStopAskingDrafts(policy, intent, machine).find((d) => d.reach === reach)?.policy,
}

export const flyPolicyPages: PolicyPages<FlyGateTypes> = {
  policySchema: FlyPolicy,
  agentGuide: { highImpact: isFlyHighImpact, edits: flyEditGuide },
  policyJson,
  editsSchema: FlyProposalChange,
  editsJson,
  applyEdits: applyFlyEdits,
  lowerDesiredPolicy: (base, desired) => lowerRuleAndGrantCapPolicy(base, desired),
  editText: flyEditText,
  ruleLoopholes: (rule) => ruleLoopholesWith(flyPolicyRules, rule),
  shadowWarnings: flyShadowWarnings,
  shadowedAddedRules: flyShadowedAddedRules,
  changeNamesGate: true,
  // A Fly policy names no owners whose defaults a first version adopts: it is reviewed against the defaults.
  firstBaseline: () => flyDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = flyPolicyDiff(baseline, next)
      const loosens = flyDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: diff.tooLargeToCompare, lines: flyChangeLines(diff), ruleWarnings: [] } }
    },
    agentIssue: (inForce, next) => flyAgentProposalIssue(inForce, next),
    noEffect: (inForce, next, edits) => flyEditsWithoutEffect(inForce, next, edits),
  }),
}
