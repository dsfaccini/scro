/**
 * The Cloudflare gate's stores and page hooks (C74): what its `ServedGate`
 * carries besides the module, so the queue, the approval page, the vault
 * page, the policy page, the proposals pages and the agent API serve its
 * records beside the other gates'.
 */
import { approvalSchemas, entityChipsFromAxes, type GrantError, type ScopeAxis } from "@scro/core"
import {
  cloudflareActions,
  applyCloudflareEdits,
  checkedCloudflareGrant,
  cloudflareAgentProposalIssue,
  cloudflareApprovalContext,
  cloudflareAskedAction,
  type CloudflareCallAction,
  cloudflareChangeLines,
  cloudflareDefaultPolicy,
  cloudflareDiffLoosens,
  cloudflareEditGuide,
  cloudflareEditsWithoutEffect,
  cloudflareEditText,
  type CloudflareGateTypes,
  cloudflareGrantContains,
  cloudflareGrantOffer,
  CloudflareGrantScope,
  cloudflareGrantScopeOf,
  CloudflareGrantWidth,
  type CloudflareIntent,
  cloudflareIntentSummary,
  cloudflareLetsThrough,
  cloudflareNoGrantReason,
  CloudflarePolicy,
  cloudflarePolicyDiff,
  cloudflarePolicyEnds,
  cloudflarePreselectedWidth,
  CloudflareProposalChange,
  cloudflareRuleReach,
  cloudflareScopeAxes,
  cloudflareStopAskingDrafts,
  isCloudflareHighImpact,
  parseCloudflareIntent,
} from "@scro/core/cloudflare"
import { Effect, Result, Schema } from "effect"
import { gateApprovalOptions } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import { cloudflareRuleLoopholes } from "../../lib/policy-view"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

/** The Cloudflare gate's id (C4), as presets name it. */
export const cloudflareGateId = "cloudflare"

const stateJson = Schema.fromJsonString(approvalSchemas(CloudflareGrantScope).ApprovalState)
const policyJson = Schema.fromJsonString(CloudflarePolicy)
const editsJson = Schema.fromJsonString(CloudflareProposalChange)

/** The Cloudflare gate's records, each store keyed by the gate. */
export const cloudflareStores = {
  approvals: makeApprovalStore(cloudflareGateId, { intent: parseCloudflareIntent, state: stateJson }),
  grants: makeGrantStore(cloudflareGateId, Schema.fromJsonString(CloudflareGrantScope)),
  policies: makePolicyStore(cloudflareGateId, policyJson, cloudflareDefaultPolicy),
  proposals: makeProposalStore(cloudflareGateId, { policy: policyJson, edits: editsJson }),
}

const isShown = (value: string | undefined): value is string => value !== undefined && value !== "(none)" && value !== "(unknown)"

/** What a Cloudflare grant covers in one line: `worker.deploy (any operation) on worker/api`. */
export const cloudflareGrantText = (scope: CloudflareGrantScope): string => {
  const { resource, zone, account } = scope.targets
  const shownZone = isShown(zone) ? zone : undefined
  const shownAccount = isShown(account) ? account : undefined
  const where = isShown(resource)
    ? shownZone === undefined
      ? resource
      : `${resource} (${shownZone})`
    : shownZone !== undefined
      ? `zone ${shownZone}`
      : shownAccount !== undefined
        ? `account ${shownAccount}`
        : ""
  const how = scope.width === "anyOperation" ? "any operation" : (scope.operationId ?? "this operation")
  return `${scope.action} (${how})${where === "" ? "" : ` on ${where}`}`
}

const isWidth = Schema.is(CloudflareGrantWidth)

/** A width's chip and what its grant lets the agent do, after "may". */
const widthWords = (agentId: string, action: CloudflareCallAction, width: string) => {
  if (!isWidth(width)) return undefined
  const scope = cloudflareGrantScopeOf({ agentId, action, width, limit: { minutes: 1, uses: 1 } })
  return scope === undefined ? undefined : { chip: width === "anyOperation" ? "Any operation" : "This operation", reach: `do ${cloudflareGrantText(scope)}` }
}

/** The approval page's options: this request, until a time on the vault page's offer, or from now on (`gate-parity.md` G1, G2). */
const cloudflareOptions = (policy: CloudflarePolicy, intent: CloudflareIntent) => {
  const action = cloudflareAskedAction(intent)
  if (action === undefined) return null
  return gateApprovalOptions({
    agentId: intent.agentId,
    offer: cloudflareGrantOffer(policy, intent),
    capReason: cloudflareActions[action.action].capReason,
    width: (width) => widthWords(intent.agentId, action, width),
    preselected: cloudflarePreselectedWidth(action),
    scopeAxes: cloudflareRuntimeAxes(intent),
    drafts: cloudflareStopAskingDrafts(policy, intent).map((draft) => ({
      reach: draft.reach,
      chip: draft.reach === "account" ? "whole account" : (draft.rule.resource ?? (draft.rule.zone === undefined ? "" : `zone ${draft.rule.zone}`)),
      may: cloudflareRuleReach(draft.rule),
      anyOf: draft.anyOf,
      highImpact: cloudflareAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
    })),
  })
}

/** Scro-verified structured target chips for Cloudflare approvals derived from `cloudflareScopeAxes` (D29). */
export const cloudflareTargetChips = (intent: CloudflareIntent) => {
  const action = cloudflareAskedAction(intent)
  if (action === undefined) return []
  return entityChipsFromAxes(cloudflareScopeAxes, {
    resource: action.resource,
    zone: action.zone,
    operation: action.operationId,
  })
}

const cloudflareRuntimeAxes = (intent: CloudflareIntent): ReadonlyArray<ScopeAxis> => {
  const action = cloudflareAskedAction(intent)
  if (action === undefined) return []
  return cloudflareScopeAxes.filter((axis) => {
    if (axis.targetSlot === "resource") return isShown(action.resource)
    if (axis.targetSlot === "zone") return isShown(action.zone)
    return action.operationId !== ""
  })
}

export const cloudflareApprovalPages: ApprovalPages<CloudflareGateTypes, GateServices> = {
  targetChips: cloudflareTargetChips,
  parseIntent: parseCloudflareIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(CloudflareGrantScope),
  intentTitle: () => null,
  // No line of a Cloudflare intent is compared with the last approval's yet; the vault page shows the whole intent.
  intentChanges: () => [],
  grantOffer: cloudflareGrantOffer,
  checkedGrant: (policy, intent, text) => {
    const action = cloudflareAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: CloudflareGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedCloudflareGrant(policy, { agentId: intent.agentId, instanceId: intent.instanceId, action }, scope, text),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: cloudflareApprovalContext,
  noGrantReason: (policy, intent) => cloudflareNoGrantReason(policy, intent) ?? null,
  // The proxy process chooses the credential by its placeholder, and the intent records no account it read: it cannot move.
  credentialMoved: () => Effect.succeed(false),
  // The "First time" lines name GitHub repos; Cloudflare targets get none yet.
  firstTargets: () => Effect.succeed([]),
  grantText: cloudflareGrantText,
  grantContains: cloudflareGrantContains,
  grantReach: (scope) => `do ${cloudflareGrantText(scope)}`,
  requestReach: (intent) => `do ${cloudflareIntentSummary(intent)}`,
  letsThrough: cloudflareLetsThrough,
  policyEnds: cloudflarePolicyEnds,
  // A Cloudflare grant keeps nothing out but what its width leaves: no exclusion names why it does not cover.
  notCoveredBy: () => null,
  options: cloudflareOptions,
  stopAsking: (policy, intent, reach, machine) => cloudflareStopAskingDrafts(policy, intent, machine).find((d) => d.reach === reach)?.policy,
}

export const cloudflarePolicyPages: PolicyPages<CloudflareGateTypes> = {
  policySchema: CloudflarePolicy,
  agentGuide: { highImpact: isCloudflareHighImpact, edits: cloudflareEditGuide },
  policyJson,
  editsSchema: CloudflareProposalChange,
  editsJson,
  applyEdits: applyCloudflareEdits,
  editText: cloudflareEditText,
  ruleLoopholes: cloudflareRuleLoopholes,
  changeNamesGate: true,
  // A Cloudflare policy names no owners whose defaults a first version adopts: it is reviewed against the defaults.
  firstBaseline: () => cloudflareDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = cloudflarePolicyDiff(baseline, next)
      const loosens = cloudflareDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: diff.tooLargeToCompare, lines: cloudflareChangeLines(diff), ruleWarnings: [] } }
    },
    agentIssue: (inForce, next) => cloudflareAgentProposalIssue(inForce, next),
    noEffect: (inForce, next, edits) => cloudflareEditsWithoutEffect(inForce, next, edits),
  }),
}
