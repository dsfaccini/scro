/**
 * The Hetzner Cloud gate's stores and page hooks for approvals, grants,
 * policy and proposals.
 */
import { approvalSchemas, choice, entityChipsFromAxes, fact, type GrantError, intentRequestBodyHmac, lowerRuleAndGrantCapPolicy, type Sentence, sentence, shownName, titleWords } from "@scro/core"
import {
  hetznerActions,
  applyHetznerEdits,
  checkedHetznerGrant,
  hetznerAgentProposalIssue,
  hetznerApprovalContext,
  hetznerAskedAction,
  type HetznerCallAction,
  hetznerChangeLines,
  hetznerDefaultPolicy,
  hetznerDiffLoosens,
  hetznerEditGuide,
  hetznerEditsWithoutEffect,
  hetznerEditText,
  hetznerGateId,
  type HetznerGateTypes,
  hetznerGrantContains,
  hetznerGrantOffer,
  HetznerGrantScope,
  hetznerGrantScopeOf,
  HetznerGrantWidth,
  type HetznerIntent,
  hetznerIntentBodyNoNameHmac,
  hetznerIntentSummary,
  hetznerLetsThrough,
  hetznerNameMatchesPrefix,
  hetznerNoGrantReason,
  HetznerPolicy,
  hetznerPolicyDiff,
  hetznerPolicyEnds,
  HetznerProposalChange,
  hetznerRuleReach,
  hetznerRuleWarnings,
  hetznerScopeAxes,
  hetznerStopAskingDrafts,
  hetznerWidthCapFor,
  isHetznerHighImpact,
  isValidHetznerPrefix,
  parseHetznerIntent,
  proposeHetznerPrefix,
} from "@scro/core/hetzner"
import { Effect, Result, Schema } from "effect"
import { hetznerRuleLoopholes } from "../../lib/policy-view"
import { durationsUnder, gateApprovalOptions } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

const stateJson = Schema.fromJsonString(approvalSchemas(HetznerGrantScope).ApprovalState)
// Stored approvals keep their original scope for signature verification.
const grantJson = Schema.fromJsonString(
  HetznerGrantScope.check(
    Schema.makeFilter((scope) => {
      if (scope.width === "namePrefix") {
        if (scope.action !== "server.create") return "namePrefix grant must be for server.create"
        if (scope.pairedDelete !== true) return "namePrefix grant needs pairedDelete"
        if (scope.prefix === undefined || !isValidHetznerPrefix(scope.prefix)) return "namePrefix grant needs a valid prefix"
        if (scope.bodyNoNameHmac === undefined) return "namePrefix grant needs bodyNoNameHmac"
        return undefined
      }
      return scope.action === "server.create" && scope.bodyHmac === undefined ? "create grant needs a body HMAC" : undefined
    }),
  ),
)
const policyJson = Schema.fromJsonString(HetznerPolicy)
const editsJson = Schema.fromJsonString(HetznerProposalChange)

export const hetznerStores = {
  approvals: makeApprovalStore(hetznerGateId, { intent: parseHetznerIntent, state: stateJson }),
  grants: makeGrantStore(hetznerGateId, grantJson),
  policies: makePolicyStore(hetznerGateId, policyJson, hetznerDefaultPolicy),
  proposals: makeProposalStore(hetznerGateId, { policy: policyJson, edits: editsJson }),
}

const pinWords = (scope: HetznerGrantScope): string => {
  const parts = [
    ...(scope.serverType === undefined ? [] : [scope.serverType]),
    scope.location === undefined ? "any location" : scope.location,
  ]
  return parts.join(", ")
}

export const hetznerGrantText = (scope: HetznerGrantScope): string => {
  if (scope.width === "namePrefix" && scope.prefix !== undefined) {
    return `creates of ${scope.prefix}* and deletes of only servers this grant created (${pinWords(scope)})`
  }
  if (scope.action !== "server.create") return `deletes of ${scope.server}`
  return scope.bodyHmac === undefined ? `creates of ${scope.server}` : `this exact create of ${scope.server}`
}

const grantReach = (scope: HetznerGrantScope): string => {
  if (scope.width === "namePrefix" && scope.prefix !== undefined) {
    return `create Hetzner servers matching ${scope.prefix}* (${pinWords(scope)}) and delete only servers this grant created`
  }
  if (scope.action !== "server.create") return `delete Hetzner server ${scope.server}`
  return `send this exact create of Hetzner server ${scope.server} again`
}

const oneServer = (server: string): Sentence => sentence`create ${choice("server", `Hetzner server ${shownName(server)}`)}`

/** The approval sentence of a grant; `stillAsks` and the pinned details say what it keeps. */
const grantSentence = (scope: HetznerGrantScope): Sentence =>
  scope.width === "namePrefix" && scope.prefix !== undefined
    ? sentence`create ${choice("server", `Hetzner servers named ${scope.prefix}*`)}`
    : scope.action === "server.create"
      ? oneServer(scope.server)
      : [fact(grantReach(scope))]

const requestSentence = (intent: HetznerIntent): Sentence => {
  const action = hetznerAskedAction(intent)
  return action?.action === "server.create" && action.server !== undefined ? oneServer(action.server) : [fact(titleWords(hetznerIntentSummary(intent)))]
}

const isWidth = Schema.is(HetznerGrantWidth)

const widthWords = (
  policy: HetznerPolicy,
  agentId: string,
  action: HetznerCallAction,
  width: string,
  bodyHmac: string | undefined,
  bodyNoNameHmac: string | undefined,
) => {
  if (!isWidth(width)) return undefined
  const widthCap = hetznerWidthCapFor(policy, action.action, width)
  if (widthCap === "none") return undefined
  const scope = hetznerGrantScopeOf({ agentId, action, width, limit: widthCap, bodyHmac, bodyNoNameHmac })
  if (scope === undefined) return undefined
  if (scope.width === "namePrefix" && scope.prefix !== undefined) {
    return {
      chip: `Prefix (${scope.prefix}*)`,
      reach: grantReach(scope),
      parts: grantSentence(scope),
      cap: widthCap,
      durations: durationsUnder(widthCap.minutes),
      uses: widthCap.uses,
      tone: "warning" as const,
      prefixDefault: scope.prefix,
      serverName: scope.server,
      pinnedDetails: pinWords(scope),
    }
  }
  const chip = scope.action === "server.create" ? `Exact (${scope.server})` : `Deletes of ${scope.server}`
  return {
    chip,
    reach: grantReach(scope),
    parts: grantSentence(scope),
    cap: widthCap,
    durations: durationsUnder(widthCap.minutes),
    uses: widthCap.uses,
  }
}

const hetznerOptions = (policy: HetznerPolicy, intent: HetznerIntent) => {
  const action = hetznerAskedAction(intent)
  if (action === undefined) return null
  const bodyHmac = intentRequestBodyHmac(intent)
  const bodyNoNameHmac = hetznerIntentBodyNoNameHmac(intent)
  const offer = hetznerGrantOffer(policy, intent)
  const base = gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    offer,
    capReason: hetznerActions[action.action].capReason,
    ...(action.action === "server.create" ? { grantLabel: "Create servers" } : {}),
    width: (width) => widthWords(policy, intent.agentId, action, width, bodyHmac, bodyNoNameHmac),
    preselected: undefined,
    scopeAxes: hetznerScopeAxes,
    drafts: hetznerStopAskingDrafts(policy, intent).map((draft) => ({
      reach: draft.reach,
      chip: draft.rule.server ?? "this server",
      may: hetznerRuleReach(draft.rule),
      anyOf: draft.anyOf,
      highImpact: hetznerAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
    })),
  })
  if (base === null || base.forAWhile === null) return base
  const enrichedWidths = base.forAWhile.widths.map((w) => {
    const extra = widthWords(policy, intent.agentId, action, w.key, bodyHmac, bodyNoNameHmac)
    if (extra === undefined) return w
    return {
      ...w,
      cap: extra.cap,
      durations: extra.durations,
      uses: extra.uses,
      stillAsks: action.action === "server.create" && w.key !== "namePrefix" ? ["a create with any other settings"] : w.stillAsks,
      ...(extra.tone === undefined ? {} : { tone: extra.tone }),
      ...(extra.prefixDefault === undefined ? {} : { prefixDefault: extra.prefixDefault }),
      ...(extra.serverName === undefined ? {} : { serverName: extra.serverName }),
      ...(extra.pinnedDetails === undefined ? {} : { pinnedDetails: extra.pinnedDetails }),
    }
  })
  return {
    ...base,
    forAWhile: {
      ...base.forAWhile,
      widths: enrichedWidths,
    },
  }
}

/** Scro-verified structured target chips for Hetzner Cloud approvals derived from `hetznerScopeAxes` (D29). */
export const hetznerTargetChips = (intent: HetznerIntent) => {
  const action = hetznerAskedAction(intent)
  if (action === undefined) return []
  return entityChipsFromAxes(hetznerScopeAxes, {
    server: action.server,
    location: action.serverInfo?.location ?? action.createInfo?.location,
  })
}

export const hetznerApprovalPages: ApprovalPages<HetznerGateTypes, GateServices> = {
  targetChips: hetznerTargetChips,
  parseIntent: parseHetznerIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(HetznerGrantScope),
  intentTitle: () => null,
  intentChanges: () => [],
  grantOffer: (policy, intent, chosen) => hetznerGrantOffer(policy, intent, chosen),
  validChosenPrefix: (intent, width, prefix) => {
    if (width !== "namePrefix") return undefined
    const action = hetznerAskedAction(intent)
    if (action?.server === undefined) return "This approval has no server name for a prefix."
    const chosen = prefix ?? proposeHetznerPrefix(action.server)
    if (chosen === undefined || !isValidHetznerPrefix(chosen)) {
      return "Prefix must be 3 to 59 lowercase letters, digits or hyphens, ending in -."
    }
    if (!hetznerNameMatchesPrefix(action.server, chosen)) {
      return `Prefix must match the approved server name ${action.server}.`
    }
    return undefined
  },
  checkedGrant: (policy, intent, text) => {
    const action = hetznerAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: HetznerGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedHetznerGrant(
            policy,
            {
              agentId: intent.agentId,
              instanceId: "instanceId" in intent ? intent.instanceId : undefined,
              action,
              bodyHmac: intentRequestBodyHmac(intent),
              bodyNoNameHmac: hetznerIntentBodyNoNameHmac(intent),
            },
            scope,
            text,
          ),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: hetznerApprovalContext,
  noGrantReason: (policy, intent) => hetznerNoGrantReason(policy, intent) ?? null,
  credentialMoved: () => Effect.succeed(false),
  firstTargets: () => Effect.succeed([]),
  grantText: hetznerGrantText,
  grantContains: hetznerGrantContains,
  grantReach,
  requestSentence,
  requestReach: (intent) => hetznerIntentSummary(intent),
  letsThrough: hetznerLetsThrough,
  policyEnds: hetznerPolicyEnds,
  notCoveredBy: () => null,
  options: hetznerOptions,
  stopAsking: (policy, intent, reach, machine) => hetznerStopAskingDrafts(policy, intent, machine).find((d) => d.reach === reach)?.policy,
}

export const hetznerPolicyPages: PolicyPages<HetznerGateTypes> = {
  policySchema: HetznerPolicy,
  agentGuide: { highImpact: isHetznerHighImpact, edits: hetznerEditGuide },
  policyJson,
  editsSchema: HetznerProposalChange,
  editsJson,
  applyEdits: applyHetznerEdits,
  lowerDesiredPolicy: (base, desired) => lowerRuleAndGrantCapPolicy(base, desired),
  editText: hetznerEditText,
  ruleLoopholes: hetznerRuleLoopholes,
  changeNamesGate: true,
  firstBaseline: () => hetznerDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = hetznerPolicyDiff(baseline, next)
      const loosens = hetznerDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: false, lines: hetznerChangeLines(diff), ruleWarnings: hetznerRuleWarnings(baseline, next, diff) } }
    },
    agentIssue: (baseline, next) => hetznerAgentProposalIssue(baseline, next),
    noEffect: (baseline, _next, edits) => hetznerEditsWithoutEffect(baseline, edits),
  }),
}

