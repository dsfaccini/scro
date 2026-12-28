/**
 * The Hetzner Cloud gate's presentation, grant offer and stop-asking drafts.
 */
import { Result, Schema } from "effect"
import type { GatePresenter } from "../gate-module"
import { agentIdLabel, grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import { intentRequestBodyHmac, revealInvisible } from "../intent-schema"
import {
  boundText,
  type ContextLine,
  contextLine,
  type GrantOffer,
  offerWithChoiceCaps,
  renderBounds,
  type ViewItem,
  type ViewSection,
} from "../render-model"
import { letsThroughWith, policyEndsWith, type RuleDraft, type RuleDraftCandidate, ruleDraftsWith } from "../stop-asking"
import { teardownEnds, teardownWidth } from "../teardown"
import { unshownContext } from "../unshown"
import {
  coveringHetznerGrants,
  type HetznerGrant,
  hetznerGrantIssue,
  type HetznerGrantScope,
  hetznerGrantScopeOf,
  hetznerGrantWidthsFor,
  hetznerWidthCapFor,
  proposeHetznerPrefix,
} from "./grant"
import type { HetznerGateTypes } from "./index"
import { hetznerAskedAction, type HetznerIntent, hetznerIntentActions, hetznerIntentBodyNoNameHmac } from "./intent"
import {
  evaluateHetzner,
  hetznerGrantCapFor,
  HetznerPolicy,
  hetznerPolicyChangePresentation,
  hetznerPolicyRules,
  type HetznerRule,
} from "./policy"

const factValue = (intent: HetznerIntent, key: string): string | undefined => intent.facts.find((f) => f.key === key)?.value
const createFields = new Set(["name", "type", "image", "location", "ssh_keys"])
const lookupFields = new Set(["name", "status", "type", "location", "created", "addresses"])

/** What the policy decides on the delete of the server a create makes: Hetzner's rules know it by its name. */
export const hetznerTeardownMode = (policy: HetznerPolicy, agentId: string, server: string) =>
  evaluateHetzner(policy, { agentId, actions: [{ action: "server.delete", targets: { server }, unresolved: [], server }] }).mode

const pinSummary = (scope: HetznerGrantScope): string => {
  const parts = [
    ...(scope.serverType === undefined ? [] : [revealInvisible(scope.serverType)]),
    scope.location === undefined ? "any location" : revealInvisible(scope.location),
  ]
  return parts.join(", ")
}

const grantLabel = (scope: HetznerGrantScope): string => {
  if (scope.width === "namePrefix" && scope.prefix !== undefined) {
    const prefix = revealInvisible(scope.prefix)
    return boundText(
      `Create ${prefix}* and delete only servers this grant created (${pinSummary(scope)})`,
      renderBounds.label,
    )
  }
  const server = revealInvisible(scope.server)
  if (scope.width === teardownWidth) return boundText(`Create server ${server}, then delete only that server`, renderBounds.label)
  if (scope.action === "server.create") return `This exact create of ${server} again`
  return scope.action === "server.delete" ? `Deletes of ${server}` : `${scope.action} on ${server}`
}

const bodyHmacItem: ViewItem = { label: "Body HMAC", ref: "/bodyHmac", style: "code" }
const bodyNoNameHmacItem: ViewItem = { label: "Body HMAC (without name)", ref: "/bodyNoNameHmac", style: "code" }

const grantView = (intent: object, scope: HetznerGrantScope): { readonly label: string; readonly tone: "info" | "warning" | "danger"; readonly items: ReadonlyArray<ViewItem> } => {
  if (scope.width === "namePrefix") {
    return {
      label: grantLabel(scope),
      tone: "warning",
      items: [
        { label: "Action", ref: "/action", style: "code" },
        { label: "Prefix", ref: "/prefix", style: "code" },
        { label: "Paired delete (only servers this grant created)", ref: "/pairedDelete", style: "plain" },
        ...(scope.serverType === undefined ? [] : [{ label: "Pinned server type", ref: "/serverType", style: "code" as const }]),
        ...(scope.location === undefined ? [] : [{ label: scope.locationKind === "datacenter" ? "Pinned datacenter" : "Pinned location", ref: "/location", style: "code" as const }]),
        ...(scope.bodyNoNameHmac === undefined ? [] : [bodyNoNameHmacItem]),
        { label: "Approved server", ref: "/server", style: "code" },
        { label: agentIdLabel(intent), ref: "/agentId", style: "code" },
        { label: "Width", ref: "/width", style: "code" },
        { label: "Minutes", ref: "/limit/minutes", style: "plain" },
        { label: "Uses (creates)", ref: "/limit/uses", style: "plain" },
      ],
    }
  }
  return {
    label: grantLabel(scope),
    tone: "warning",
    items: [
      { label: "Action", ref: "/action", style: "code" },
      { label: "Server", ref: "/server", style: "code" },
      ...(scope.bodyHmac === undefined ? [] : [bodyHmacItem]),
      ...(scope.deletes === undefined ? [] : [{ label: "Deletes what the create made, by", ref: "/deletes", style: "code" as const }]),
      { label: agentIdLabel(intent), ref: "/agentId", style: "code" },
      { label: "Width", ref: "/width", style: "code" },
      { label: "Minutes", ref: "/limit/minutes", style: "plain" },
      { label: "Uses", ref: "/limit/uses", style: "plain" },
    ],
  }
}

export const hetznerPresenter: GatePresenter<HetznerGateTypes> = {
  approval: (intent): ReadonlyArray<ViewSection> => {
    const title = factValue(intent, "hetzner:title") ?? `${intent.request.method} ${intent.request.url}`
    const createsServer = intent.actions.some((action) => action.action === "server.create")
    const hasServerLookup = factValue(intent, "hetzner:server:self") !== undefined
    const heroItems: Array<ViewItem> = []
    intent.facts.forEach((f, i) => {
      if (f.key === "hetzner:title" || f.key === "hetzner:summary") return
      const member = f.key.startsWith("hetzner:server:") ? f.key.slice("hetzner:server:".length) : ""
      const supplied = member === "new_name" || (createsServer && createFields.has(member) && (member !== "ssh_keys" || f.code))
      const fromHetzner = hasServerLookup && lookupFields.has(member)
      heroItems.push({
        label: fromHetzner ? `${f.label} from Hetzner Cloud` : f.label,
        ref: `/facts/${i}/value`,
        style: supplied ? "agent" : f.code ? "code" : "plain",
      })
    })
    // An address whose query the title leaves out sits in the first section, which the vault page shows before the tap.
    const sent = "sentUrl" in intent.request ? intent.request.sentUrl : undefined
    const url: ViewItem = sent === undefined ? { label: "URL", ref: "/request/url", style: "code" } : { label: "URL as sent", ref: "/request/sentUrl", style: "code" }
    const query = sent?.includes("?") === true
    const hasBodyNoName = hetznerIntentBodyNoNameHmac(intent) !== undefined
    const hasServerType = intent.actions[0]?.targets.serverType !== undefined
    const hasLocation = intent.actions[0]?.targets.location !== undefined
    const pinnedLocationLabel = intent.actions[0]?.targets.locationKind === "datacenter" ? "Pinned datacenter" : "Pinned location"
    const pinItems: ReadonlyArray<ViewItem> = [
      ...(hasServerType ? [{ label: "Pinned server type", ref: "/actions/0/targets/serverType", style: "code" } satisfies ViewItem] : []),
      ...(hasLocation ? [{ label: pinnedLocationLabel, ref: "/actions/0/targets/location", style: "code" } satisfies ViewItem] : []),
      ...(hasBodyNoName ? [{ label: "Body HMAC (without name)", ref: "/actions/0/targets/bodyNoNameHmac", style: "code" } satisfies ViewItem] : []),
    ]
    return [
      { title, items: query ? [...heroItems, url] : heroItems },
      {
        title: "Request",
        items: [
          { label: agentIdLabel(intent), ref: "/agentId", style: "code" },
          { label: "Credential", ref: "/credential/id", style: "code" },
          { label: "Method", ref: "/request/method", style: "code" },
          ...(query ? [] : [url]),
          ...pinItems,
        ],
      },
    ]
  },
  grant: (intent, _width, scope) => grantView(intent, scope),
  policyChange: hetznerPolicyChangePresentation,
  changes: {},
}

export const hetznerGrantOffer = (
  policy: HetznerPolicy,
  intent: HetznerIntent,
  chosen?: { readonly width: string; readonly minutes: number; readonly prefix?: string | undefined } | null,
): GrantOffer | null => {
  const action = hetznerAskedAction(intent)
  if (action === undefined) return null
  const bodyNoNameHmac = hetznerIntentBodyNoNameHmac(intent)
  const choices = hetznerGrantWidthsFor(action).flatMap((width) => {
    const widthCap = hetznerWidthCapFor(policy, action.action, width)
    if (widthCap === "none" || (width === teardownWidth && (intent.actions.length !== 1 || action.server === undefined || hetznerTeardownMode(policy, intent.agentId, action.server) !== "ask"))) return []
    const scope = hetznerGrantScopeOf({
      agentId: intent.agentId,
      action,
      width,
      limit: widthCap,
      bodyHmac: intentRequestBodyHmac(intent),
      bodyNoNameHmac,
      ...(width === "namePrefix" && chosen?.prefix !== undefined ? { prefix: chosen.prefix } : {}),
    })
    if (scope === undefined) return []
    const { limit: _limit, ...withoutLimit } = scope
    const text = canonicalJson(withoutLimit)
    if (Result.isFailure(text)) return []
    const shown = grantView(intent, scope)
    return [{ choice: { width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }, cap: widthCap }]
  })
  return offerWithChoiceCaps({
    action: action.action,
    choices,
    group: grantOfferGroup("instanceId" in intent ? intent.instanceId : undefined),
  })
}

export const hetznerNoGrantReason = (policy: HetznerPolicy, intent: HetznerIntent): string | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = hetznerAskedAction(intent)
  if (action === undefined) return undefined
  if (hetznerGrantCapFor(policy, action.action) === "none") {
    return `${action.action} gets no grant: each request needs its own approval`
  }
  if (action.action === "server.create" && intentRequestBodyHmac(intent) === undefined) {
    return "Ask again to approve this exact create with a grant."
  }
  return hetznerGrantIssue(action)
}

export const hetznerApprovalContext = (
  policy: HetznerPolicy,
  intent: HetznerIntent,
  offer: GrantOffer | null,
): ReadonlyArray<ContextLine> => {
  const selfDanger = intent.facts.flatMap((f) =>
    f.key === "hetzner:server:self" && f.value === "yes"
      ? [contextLine(f.label, "This server matches one of the scro VM's own addresses.", "danger")]
      : [],
  )
  const noSshKeyWarning =
    intent.actions.some((a) => a.action === "server.create") && factValue(intent, "hetzner:server:ssh_keys") === "none"
      ? [contextLine("No SSH key", "Hetzner returns a root password when no SSH key is named.", "warning")]
      : []
  const reason = offer === null ? hetznerNoGrantReason(policy, intent) : undefined
  return [
    ...selfDanger,
    ...noSshKeyWarning,
    ...unshownContext(intent.facts),
    ...(reason === undefined ? [] : [contextLine("No grant", reason, "info")]),
  ].slice(0, renderBounds.context)
}

// --- Stop asking -------------------------------------------------------------

export type HetznerStopAskingReach = "resource" | "namePrefix"
export type HetznerStopAskingDraft = RuleDraft<HetznerPolicy, HetznerRule, HetznerStopAskingReach>

const isPolicy = Schema.is(HetznerPolicy)

/**
 * Offers "stop asking for <name>" and, when the server name yields a valid
 * prefix, "stop asking for <prefix>*" (`{ action: "server.create"|"server.delete", server, mode: "allow" }`).
 * Never offered for renames or failed lookups.
 */
export const hetznerStopAskingDrafts = (
  policy: HetznerPolicy,
  intent: HetznerIntent,
  machine?: "thisMachine" | "everyMachine",
): ReadonlyArray<HetznerStopAskingDraft> => {
  const action = hetznerAskedAction(intent)
  if (action === undefined || (action.action !== "server.create" && action.action !== "server.delete")) return []
  const server = action.server
  if (server === undefined || server === "" || server.includes("*") || action.unresolved.length > 0) return []
  const prefix = proposeHetznerPrefix(server)
  const candidates: Array<RuleDraftCandidate<HetznerRule, HetznerStopAskingReach>> = [
    { reach: "resource", rule: { action: action.action, server, mode: "allow" }, anyOf: [] },
  ]
  if (prefix !== undefined) {
    candidates.push({ reach: "namePrefix", rule: { action: action.action, server: `${prefix}*`, mode: "allow" }, anyOf: [] })
  }
  return ruleDraftsWith(hetznerPolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
}

const storedDecision = (policy: HetznerPolicy, intent: HetznerIntent) =>
  evaluateHetzner(policy, { agentId: intent.agentId, actions: hetznerIntentActions(intent) })

export const hetznerLetsThrough = (
  policy: HetznerPolicy,
  intent: HetznerIntent,
  grants: ReadonlyArray<HetznerGrant>,
  now: number,
): boolean => {
  const decision = storedDecision(policy, intent)
  const instanceId = "instanceId" in intent ? intent.instanceId : undefined
  return letsThroughWith(
    decision.mode,
    () =>
      coveringHetznerGrants(policy, decision, grants, {
        agentId: intent.agentId,
        instanceId,
        now,
        bodyHmac: intentRequestBodyHmac(intent),
        bodyNoNameHmac: hetznerIntentBodyNoNameHmac(intent),
      }) !== undefined,
  )
}

export const hetznerPolicyEnds = (
  policy: HetznerPolicy,
  intent: HetznerIntent,
  grant: HetznerGrant | null,
  now: number,
): "policy" | "forbidden" | null => {
  const decision = storedDecision(policy, intent)
  const instanceId = "instanceId" in intent ? intent.instanceId : undefined
  if (grant !== null && grant.scope.width === teardownWidth) {
    return teardownEnds(decision.mode, hetznerTeardownMode(policy, intent.agentId, grant.scope.server), grant.scope.limit, hetznerGrantCapFor(policy, "server.delete"))
  }
  // A `namePrefix` grant ends whenever a policy change denies or allows `server.delete` on the prefix
  // or denies/caps `server.create`, so create and paired delete always end together.
  if (grant !== null && grant.scope.width === "namePrefix" && grant.scope.prefix !== undefined) {
    const deleteDecision = evaluateHetzner(policy, {
      agentId: intent.agentId,
      actions: [{ action: "server.delete", targets: { server: `${grant.scope.prefix}x` }, unresolved: [], server: `${grant.scope.prefix}x` }],
    })
    if (deleteDecision.mode === "deny") return "forbidden"
    if (decision.mode === "deny") return "forbidden"
    if (decision.mode === "allow") return "policy"
  }
  return policyEndsWith(
    decision.mode,
    grant === null
      ? null
      : () =>
          coveringHetznerGrants(policy, decision, [grant], {
            agentId: intent.agentId,
            instanceId,
            now,
            bodyHmac: intentRequestBodyHmac(intent),
            bodyNoNameHmac: hetznerIntentBodyNoNameHmac(intent),
          }) !== undefined,
  )
}
