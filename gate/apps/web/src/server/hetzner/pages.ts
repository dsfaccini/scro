/**
 * The Hetzner Cloud gate's stores and page hooks for approvals, grants,
 * policy and proposals.
 */
import {
  approvalSchemas,
  choice,
  type EntityChip,
  entityChipsFromAxes,
  fact,
  type GrantError,
  type GrantLimit,
  intentRequestBodyHmac,
  lowerRuleAndGrantCapPolicy,
  resolveScopeAxis,
  revealInvisible,
  type ScopeAxis,
  type Sentence,
  sentence,
  shownName,
  titleWords,
  teardownSentence,
  teardownWidth,
} from "@scro/core"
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
  hetznerShadowedAddedRules,
  hetznerShadowWarnings,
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
  hetznerPolicyRules,
  HetznerProposalChange,
  hetznerRuleReach,
  type HetznerRule,
  hetznerRuleWarnings,
  hetznerScopeAxes,
  hetznerServerAxis,
  hetznerLocationAxis,
  hetznerStopAskingDrafts,
  hetznerTeardownMode,
  hetznerWidthCapFor,
  isHetznerHighImpact,
  isValidHetznerPrefix,
  parseHetznerIntent,
  proposeHetznerPrefix,
} from "@scro/core/hetzner"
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
  if (scope.width === teardownWidth) return `delete of only the server ${scope.server} its create makes`
  if (scope.action !== "server.create") return `deletes of ${scope.server}`
  return scope.bodyHmac === undefined ? `creates of ${scope.server}` : `this exact create of ${scope.server}`
}

const grantReach = (scope: HetznerGrantScope): string => {
  if (scope.width === "namePrefix" && scope.prefix !== undefined) {
    return `create Hetzner servers matching ${scope.prefix}* (${pinWords(scope)}) and delete only servers this grant created`
  }
  if (scope.width === teardownWidth) return `delete only the Hetzner server ${scope.server} its create makes`
  if (scope.action !== "server.create") return `delete Hetzner server ${scope.server}`
  return `send this exact create of Hetzner server ${scope.server} again`
}

const word = (text: string): Sentence[number] => ({ kind: "word", text })

const oneServer = (verb: "create" | "delete", server: string): Sentence =>
  sentence`${word(verb)} ${choice("server", `Hetzner server ${shownName(server)}`)}`

const prefixServers = (verb: "create" | "delete", prefix: string): Sentence =>
  sentence`${word(verb)} ${choice("server", `Hetzner servers named ${prefix}*`)}`

/** The approval sentence of a grant; `stillAsks` and the pinned details say what it keeps. */
const grantSentence = (scope: HetznerGrantScope): Sentence =>
  scope.width === "namePrefix" && scope.prefix !== undefined
    ? prefixServers("create", scope.prefix)
    : scope.action === "server.create"
      ? oneServer("create", scope.server)
      : scope.action === "server.delete"
        ? oneServer("delete", scope.server)
        : [fact(grantReach(scope))]

const ruleSentenceOf = (rule: HetznerRule): Sentence | undefined => {
  const { server } = rule
  if (server === undefined) return undefined
  const named = server.endsWith("*") ? `Hetzner servers named ${server}` : `Hetzner server ${shownName(server)}`
  if (rule.action === "server.create") return sentence`create ${choice("server", named)} with any request body`
  if (rule.action === "server.delete") return sentence`delete ${choice("server", named)}`
  return undefined
}

const requestSentence = (intent: HetznerIntent): Sentence => {
  const action = hetznerAskedAction(intent)
  if (action?.action === "server.create" && action.server !== undefined) return oneServer("create", action.server)
  if (action?.action === "server.delete" && action.server !== undefined) return oneServer("delete", action.server)
  return [fact(titleWords(hetznerIntentSummary(intent)))]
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
      durations: durationsUnder(widthCap.minutes, policy.grantDurations),
      uses: widthCap.uses,
      tone: "warning" as const,
      prefixDefault: scope.prefix,
      serverName: scope.server,
      pinnedDetails: pinWords(scope),
    }
  }
  if (scope.width === teardownWidth) {
    return {
      chip: "Delete it later",
      reach: grantReach(scope),
      parts: teardownSentence(oneServer("create", scope.server), "server"),
      cap: widthCap,
      durations: durationsUnder(widthCap.minutes, policy.grantDurations),
      uses: widthCap.uses,
    }
  }
  const chip = scope.action === "server.create" ? `Exact (${scope.server})` : `Deletes of ${scope.server}`
  return {
    chip,
    reach: grantReach(scope),
    parts: grantSentence(scope),
    cap: widthCap,
    durations: durationsUnder(widthCap.minutes, policy.grantDurations),
    uses: widthCap.uses,
  }
}

const formatLimit = (cap: GrantLimit): string => {
  const duration = cap.minutes >= 60 && cap.minutes % 60 === 0 ? `${cap.minutes / 60} h` : `${cap.minutes} min`
  const uses = cap.uses === 1 ? "1 use" : `${cap.uses} uses`
  return `${duration} and ${uses}`
}

const widthCapReason = (
  action: HetznerCallAction,
  width: string,
  cap: GrantLimit,
  prefixCap: GrantLimit | undefined,
): string | undefined => {
  if (action.action !== "server.create") return undefined
  const limitText = formatLimit(cap)
  if (width === teardownWidth) return undefined
  if (width === "namePrefix") {
    return `Name-prefix create grants cap at ${limitText} because creating servers incurs ongoing spend and each grant pins the rest of the create body.`
  }
  if (prefixCap !== undefined && (prefixCap.minutes > cap.minutes || prefixCap.uses > cap.uses)) {
    return `Exact server creates cap at ${limitText}; switch to the name prefix for up to ${formatLimit(prefixCap)}.`
  }
  return `Creating servers incurs ongoing spend and may return a root password, so timed grants stay capped at ${limitText}.`
}

const runtimeAxes = (action: HetznerCallAction): ReadonlyArray<ScopeAxis> => {
  if (action.action !== "server.create" || action.server === undefined || proposeHetznerPrefix(action.server) !== undefined) {
    return hetznerScopeAxes
  }
  const server = revealInvisible(action.server)
  return [
    resolveScopeAxis(hetznerServerAxis, {
      options: [
        { id: "server", label: `Hetzner server ${shownName(action.server)}`, active: true, widthKey: "server" },
        {
          id: "namePrefix",
          label: "Hetzner servers by prefix",
          active: false,
          lockedReason: `Server name ${server} cannot form a prefix: use lowercase letters, digits, and a hyphen with at least 2 characters before the last - (such as bltest-1 for prefix bltest-).`,
        },
      ],
    }),
    hetznerLocationAxis,
  ]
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
    grantDurations: policy.grantDurations,
    capReason: hetznerActions[action.action].capReason,
    ...(action.action === "server.create" ? { grantLabel: "Create servers" } : {}),
    width: (width) => widthWords(policy, intent.agentId, action, width, bodyHmac, bodyNoNameHmac),
    preselected: undefined,
    scopeAxes: runtimeAxes(action),
    drafts: hetznerStopAskingDrafts(policy, intent).map((draft) => {
      const parts = ruleSentenceOf(draft.rule)
      return {
        reach: draft.reach,
        chip: draft.rule.server ?? "this server",
        may: hetznerRuleReach(draft.rule),
        ...(parts === undefined ? {} : { parts }),
        anyOf: draft.anyOf,
        highImpact: hetznerAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
      }
    }),
  })
  if (base === null || base.forAWhile === null) return base
  const prefixWidthCap = base.forAWhile.widths.some((w) => w.key === "namePrefix")
    ? hetznerWidthCapFor(policy, action.action, "namePrefix")
    : "none"
  const effectivePrefixCap = prefixWidthCap === "none" ? undefined : prefixWidthCap
  const enrichedWidths = base.forAWhile.widths.map((w) => {
    const extra = widthWords(policy, intent.agentId, action, w.key, bodyHmac, bodyNoNameHmac)
    if (extra === undefined) return w
    const capReason = widthCapReason(action, w.key, extra.cap, effectivePrefixCap)
    const stillAsks =
      action.action === "server.create"
        ? w.teardown === true
          ? w.stillAsks
          : w.key === "namePrefix"
          ? ["a create that changes any setting other than the server name (image, SSH keys, user_data, firewalls, networks, labels, type, or location)"]
          : ["a create with any other settings"]
        : w.stillAsks
    return {
      ...w,
      cap: extra.cap,
      durations: extra.durations,
      uses: extra.uses,
      stillAsks,
      ...(capReason === undefined ? {} : { capReason }),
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
export const hetznerTargetChips = (intent: HetznerIntent): ReadonlyArray<EntityChip> => {
  const action = hetznerAskedAction(intent)
  if (action === undefined) return []
  const location = action.serverInfo?.location ?? action.createInfo?.location
  const serverType = action.serverInfo?.serverType ?? action.createInfo?.serverType
  const locationLabel = action.action === "server.create" && action.createInfo?.locationKind === "datacenter" ? "Datacenter" : "Location"
  const base = entityChipsFromAxes(hetznerScopeAxes, {
    server: action.server,
    location,
  }).map((chip) => (chip.label === "Location" ? { ...chip, label: locationLabel } : chip))
  const typeChip: ReadonlyArray<EntityChip> = serverType === undefined ? [] : [{ tone: "c", label: "Type", text: serverType }]
  const noSshKeyWarning: ReadonlyArray<EntityChip> =
    action.action === "server.create" && intent.facts.find((f) => f.key === "hetzner:server:ssh_keys")?.value === "none"
      ? [{ tone: "warning", label: "SSH keys", text: "No SSH key — Hetzner returns a root password" }]
      : []
  return [...base, ...typeChip, ...noSshKeyWarning]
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
        scope.width === teardownWidth &&
        (intent.actions.length !== 1 || action.server === undefined || hetznerTeardownMode(policy, intent.agentId, action.server) !== "ask")
          ? Result.fail("The policy in force does not allow this grant.")
          : Result.mapError(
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
  ruleLoopholes: (rule) => ruleLoopholesWith(hetznerPolicyRules, rule),
  shadowWarnings: hetznerShadowWarnings,
  shadowedAddedRules: hetznerShadowedAddedRules,
  changeNamesGate: true,
  firstBaseline: () => hetznerDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = hetznerPolicyDiff(baseline, next)
      const loosens = hetznerDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: diff.tooLargeToCompare, lines: hetznerChangeLines(diff), ruleWarnings: hetznerRuleWarnings(baseline, next, diff) } }
    },
    agentIssue: (baseline, next) => hetznerAgentProposalIssue(baseline, next),
    noEffect: (baseline, _next, edits) => hetznerEditsWithoutEffect(baseline, edits),
  }),
}

