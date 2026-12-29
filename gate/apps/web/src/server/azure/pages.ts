/**
 * The Azure gate's stores and page hooks (C74): what its
 * `ServedGate` carries besides the module, so the queue, the approval page,
 * the vault page, the policy page, the proposals pages and the agent API
 * serve its records beside GitHub's and AWS's.
 */
import { approvalSchemas, type EntityChip, entityChipsFromAxes, type GrantError, lowerRuleAndGrantCapPolicy, operationSentence, revealInvisible, shownName } from "@scro/core"
import {
  azureActions,
  applyAzureEdits,
  checkedAzureGrant,
  azureAgentProposalIssue,
  azureApprovalContext,
  azureAskedAction,
  azureChangeLines,
  azureDefaultPolicy,
  azureDiffLoosens,
  azureEditGuide,
  azureEditsWithoutEffect,
  azureEditText,
  azureShadowedAddedRules,
  azureShadowWarnings,
  type AzureGateTypes,
  azureGrantContains,
  azureGrantOffer,
  AzureGrantScope,
  azureGrantScopeOf,
  AzureGrantWidth,
  azureHighImpactActions,
  type AzureIntent,
  azureIntentSummary,
  azureLetsThrough,
  azureNoGrantReason,
  AzurePolicy,
  azurePolicyDiff,
  azurePolicyEnds,
  AzureProposalChange,
  azureResourceText,
  azureResourceTypeName,
  type AzureRule,
  azureRuleChip,
  azureRuleReach,
  azureScopeAxesFor,
  azurePolicyRules,
  azureStopAskingDrafts,
  azureTargetLabels,
  parseAzureIntent,
  azurePresenter,
  azureReachChips,
  azureReachWords,
} from "@scro/core/azure"
import { Effect, Result, Schema } from "effect"
import { gateApprovalOptions, operationOf, shortAnySentence, shortOperationSentence } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import { ruleLoopholesWith } from "../../lib/policy-view"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"

/** The Azure gate's id (C4), as presets name it. */
export const azureGateId = "azure"

const stateJson = Schema.fromJsonString(approvalSchemas(AzureGrantScope).ApprovalState)
const policyJson = Schema.fromJsonString(AzurePolicy)
const editsJson = Schema.fromJsonString(AzureProposalChange)

/** The Azure gate's records, each store keyed by the gate. */
export const azureStores = {
  approvals: makeApprovalStore(azureGateId, { intent: parseAzureIntent, state: stateJson }),
  grants: makeGrantStore(azureGateId, Schema.fromJsonString(AzureGrantScope)),
  policies: makePolicyStore(azureGateId, policyJson, azureDefaultPolicy),
  proposals: makeProposalStore(azureGateId, { policy: policyJson, edits: editsJson }),
}

const lookedUpSubscriptionName = (intent: AzureIntent, id: string | undefined): string | undefined => {
  if (id === undefined) return undefined
  const value = intent.facts.find((f) => f.key === `azure:subscription:${id}`)?.value
  return value !== undefined && value !== "" && !value.startsWith("not looked up:") ? value : undefined
}

const lookedUpRoleName = (intent: AzureIntent, id: string | undefined): string | undefined => {
  if (id === undefined) return undefined
  const value = intent.facts.find((f) => f.key === `azure:role:${id}`)?.value
  return value !== undefined && value !== "" ? value : undefined
}

const grantPlace = (
  place: AzureGrantScope["place"],
  options: { readonly includeSubscription: boolean; readonly subscriptionLabel?: string },
): string => {
  if (place.vault !== undefined) return `vault ${place.vault}`
  const sub = options.includeSubscription && place.subscription !== undefined ? (options.subscriptionLabel ?? place.subscription) : undefined
  if (place.resourceGroup !== undefined) {
    return sub === undefined ? `resource group ${place.resourceGroup}` : `resource group ${place.resourceGroup} of subscription ${sub}`
  }
  if (sub !== undefined) return `subscription ${sub}`
  return place.subscription === undefined ? "" : "this subscription"
}

/** What an Azure grant acts on, with the place it is in. */
const grantTarget = (
  scope: AzureGrantScope,
  options: { readonly rbacOperation?: string; readonly includeSubscription?: boolean; readonly subscriptionLabel?: string } = {},
): string => {
  const place = grantPlace(scope.place, {
    includeSubscription: options.includeSubscription ?? true,
    ...(options.subscriptionLabel === undefined ? {} : { subscriptionLabel: options.subscriptionLabel }),
  })
  const resource =
    scope.width === "anyInGroup"
      ? "anything"
      : scope.resource === undefined
        ? `any ${azureResourceTypeName(options.rbacOperation ?? scope.rbacOperation)}`
        : scope.resource === ""
          ? ""
          : azureResourceText(scope.resource, false)
  if (resource === "") return place
  return place === "" ? resource : `${resource} in ${place}`
}

/** What an Azure grant covers in one line. */
export const azureGrantText = (scope: AzureGrantScope): string => {
  const target = grantTarget(scope, { includeSubscription: true })
  return revealInvisible(`${scope.action} (${scope.rbacOperation ?? "any operation"})${target === "" ? "" : ` on ${target}`}`)
}

const isAzureWidth = Schema.is(AzureGrantWidth)

const azureWidthChip = (width: AzureGrantWidth): string => {
  switch (width) {
    case "exact":
      return "This resource"
    case "anyOfType":
      return "Any of its type"
    case "anyInGroup":
      return "Any of this action"
  }
}

/** The operation's last words, without its namespace: `storageAccounts/listKeys`. */
const shortOperation = (rbacOperation: string): string => rbacOperation.replace(/\/action$/, "").split("/").slice(-2).join("/")

const targetChip = (tone: EntityChip["tone"], label: string, text: string | undefined): ReadonlyArray<EntityChip> =>
  text === undefined || text === "" || text === "(none)" || text === "(unknown)" ? [] : [{ tone, label, text }]

/** Scro-verified target chips for Azure approvals (D29). */
export const azureTargetChips = (intent: AzureIntent): ReadonlyArray<EntityChip> => {
  const action = azureAskedAction(intent)
  if (action === undefined) return []
  const { subscription, resourceGroup, vault, role, principal } = action.targets
  const subscriptionText = lookedUpSubscriptionName(intent, subscription) ?? subscription
  const roleText = lookedUpRoleName(intent, role) ?? role
  const base = entityChipsFromAxes(azureScopeAxesFor(action.targets), {
    subscription: subscriptionText,
    resourceGroup,
    vault,
    operation: shortOperation(action.rbacOperation),
  })
  const opIdx = base.findIndex((c) => c.tone === "c")
  const beforeOp = opIdx < 0 ? base : base.slice(0, opIdx)
  const fromOp = opIdx < 0 ? [] : base.slice(opIdx)
  const extras: ReadonlyArray<EntityChip> =
    vault !== undefined
      ? targetChip("b", "Resource", action.resource)
      : [
          ...targetChip("a", "Resource", action.resource),
          ...targetChip("a", azureTargetLabels.role, roleText),
          ...targetChip("b", azureTargetLabels.principal, principal),
        ]
  return [...beforeOp, ...extras, ...fromOp]
}

/** The approval page's options: this request, until a time on the vault page's offer, or from now on (`gate-parity.md` G1, G2). */
/** The asked action in words, for the approval sentence. */
const operationIn = (intent: AzureIntent) => {
  const action = azureAskedAction(intent)
  if (action === undefined) return undefined
  const words = operationOf(action, azurePresenter.approval(intent), azureIntentSummary(intent), azureReachWords)
  if (words === undefined) return undefined
  if (action.targets.vault === undefined && action.targets.resourceGroup === undefined && action.targets.subscription !== undefined) {
    const sub = action.targets.subscription
    const subName = lookedUpSubscriptionName(intent, sub)
    const label = subName === undefined ? "this subscription" : `subscription ${shownName(subName)}`
    return { ...words, target: words.target.replace(`subscription ${sub}`, label) }
  }
  return words
}

/** The approval sentence of the request: its operation on its target. */
const requestSentence = (intent: AzureIntent) => {
  const operation = operationIn(intent)
  return operation === undefined ? undefined : operationSentence(operation)
}

const draftTarget = (rule: AzureRule, subscriptionName: string | undefined): string => {
  const place =
    rule.vault !== undefined
      ? `vault ${rule.vault}`
      : rule.resourceGroup !== undefined
        ? `resource group ${rule.resourceGroup}`
        : rule.subscription !== undefined
          ? subscriptionName === undefined
            ? "this subscription"
            : `subscription ${shownName(subscriptionName)}`
          : ""
  const resource = rule.resource ?? "anything"
  return place === "" ? resource : `${resource} in ${place}`
}

const azureOptions = (policy: AzurePolicy, intent: AzureIntent) => {
  const action = azureAskedAction(intent)
  if (action === undefined) return null
  const operation = operationIn(intent)
  const subName = lookedUpSubscriptionName(intent, action.targets.subscription)
  const subscriptionLabel = subName === undefined ? undefined : shownName(subName)
  return gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    phrase: azureReachWords[action.action],
    offer: azureGrantOffer(policy, intent),
    grantDurations: policy.grantDurations,
    capReason: azureActions[action.action].capReason,
    width: (width) => {
      if (!isAzureWidth(width)) return undefined
      const scope = azureGrantScopeOf({ agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 }, width })
      if (scope === undefined) return undefined
      const built =
        operation === undefined
          ? undefined
          : shortOperationSentence(operation, azureReachChips[action.action], {
              any: scope.rbacOperation === undefined,
              ...(width === "exact"
                ? {}
                : {
                    target: grantTarget(scope, {
                      rbacOperation: action.rbacOperation,
                      includeSubscription: false,
                      ...(subscriptionLabel === undefined ? {} : { subscriptionLabel }),
                    }),
                  }),
            })
      return {
        chip: azureWidthChip(width),
        reach: `do ${azureGrantText(scope)}`,
        ...(built === undefined ? {} : { parts: built.parts }),
        ...(built?.scopeDetail === undefined ? {} : { scopeDetail: built.scopeDetail }),
        ...(width === "exact" ? {} : { tone: "warning" as const }),
      }
    },
    preselected: undefined,
    scopeAxes: azureScopeAxesFor(action.targets),
    drafts: azureStopAskingDrafts(policy, intent).map((draft) => {
      const builtDraft = shortAnySentence(action.action, azureReachWords[action.action], azureReachChips[action.action], draftTarget(draft.rule, subName))
      return {
        reach: draft.reach,
        chip: draft.reach === "resource" ? azureRuleChip(draft.rule) : `whole ${azureRuleChip(draft.rule)}`,
        may: azureRuleReach(draft.rule),
        parts: builtDraft.parts,
        ...(builtDraft.scopeDetail === undefined ? {} : { scopeDetail: builtDraft.scopeDetail }),
        anyOf: draft.anyOf,
        highImpact: azureAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
      }
    }),
  })
}

export const azureApprovalPages: ApprovalPages<AzureGateTypes, GateServices> = {
  targetChips: azureTargetChips,
  parseIntent: parseAzureIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(AzureGrantScope),
  intentTitle: () => null,
  // No line of an Azure intent is compared with the last approval's yet; the vault page shows the whole intent.
  intentChanges: () => [],
  grantOffer: azureGrantOffer,
  checkedGrant: (policy, intent, text) => {
    const action = azureAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: AzureGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedAzureGrant(policy, { agentId: intent.agentId, instanceId: intent.instanceId, action }, scope, text),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: azureApprovalContext,
  noGrantReason: (policy, intent) => azureNoGrantReason(policy, intent) ?? null,
  // The proxy process chooses the credential by its placeholder, and the intent records no account: it cannot move.
  credentialMoved: () => Effect.succeed(false),
  // The "First time" lines name GitHub repos; Azure targets get none yet.
  firstTargets: () => Effect.succeed([]),
  grantText: azureGrantText,
  grantContains: azureGrantContains,
  grantReach: (scope) => `do ${azureGrantText(scope)}`,
  requestSentence,
  requestReach: (intent) => `do ${azureIntentSummary(intent)}`,
  letsThrough: azureLetsThrough,
  policyEnds: azurePolicyEnds,
  // An Azure grant keeps nothing out but what its width leaves: no exclusion names why it does not cover.
  notCoveredBy: () => null,
  options: azureOptions,
  stopAsking: (policy, intent, reach, machine) => azureStopAskingDrafts(policy, intent, machine).find((d) => d.reach === reach)?.policy,
}

export const azurePolicyPages: PolicyPages<AzureGateTypes> = {
  policySchema: AzurePolicy,
  agentGuide: { highImpact: (action) => azureHighImpactActions.includes(action), edits: azureEditGuide },
  policyJson,
  editsSchema: AzureProposalChange,
  editsJson,
  applyEdits: applyAzureEdits,
  lowerDesiredPolicy: (base, desired) => lowerRuleAndGrantCapPolicy(base, desired),
  editText: azureEditText,
  ruleLoopholes: (rule) => ruleLoopholesWith(azurePolicyRules, rule),
  shadowWarnings: azureShadowWarnings,
  shadowedAddedRules: azureShadowedAddedRules,
  changeNamesGate: true,
  // An Azure policy names no owners whose defaults a first version adopts: it is reviewed against the defaults.
  firstBaseline: () => azureDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = azurePolicyDiff(baseline, next)
      const loosens = azureDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: diff.tooLargeToCompare, lines: azureChangeLines(diff), ruleWarnings: [] } }
    },
    agentIssue: (inForce, next) => azureAgentProposalIssue(inForce, next),
    noEffect: (inForce, next, edits) => azureEditsWithoutEffect(inForce, next, edits),
  }),
}
