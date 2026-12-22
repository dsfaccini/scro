/**
 * The approval options of the gate `azure` beyond a grant (approval-options
 * §7): "from now on", and what settles a waiting approval or ends a yes.
 *
 * A Resource Manager action gets a rule for its resource, or for its
 * resource group; a Key Vault action one for its item, or for its vault. The
 * subscription is always pinned, so no rule reaches a whole subscription.
 */
import { Schema } from "effect"
import { revealInvisible } from "../intent-schema"
import { letsThroughWith, policyEndsWith, type RuleDraft, type RuleDraftCandidate, ruleDraftsWith, type StopAskingMachineReach } from "../stop-asking"
import { type AzureGrant, coveringAzureGrants } from "./grant"
import { type AzureIntent, azureIntentAction } from "./intent"
import { azureOtherAction, AzurePolicy, azurePolicyRules, type AzureRule, evaluateAzure } from "./policy"
import { azureAskedAction } from "./present"

/** Where an Azure "from now on" rule reaches. */
export type AzureStopAskingReach = "resource" | "resourceGroup" | "vault"

export type AzureStopAskingDraft = RuleDraft<AzurePolicy, AzureRule, AzureStopAskingReach>

const isPolicy = Schema.is(AzurePolicy)

/** The "from now on" drafts for the intent's one asked action, narrowest first. */
export const azureStopAskingDrafts = (policy: AzurePolicy, intent: AzureIntent, machine?: StopAskingMachineReach): ReadonlyArray<AzureStopAskingDraft> => {
  const action = azureAskedAction(intent)
  if (action === undefined || action.unknown.length > 0) return []
  const { subscription, resourceGroup, vault } = action.targets
  if (vault === undefined && subscription === undefined) return []
  const place = vault === undefined ? { ...(subscription === undefined ? {} : { subscription }), ...(resourceGroup === undefined ? {} : { resourceGroup }) } : { vault }
  const pattern = action.action === azureOtherAction ? `${azureOtherAction}:${action.operation ?? ""}` : action.action
  const literal = action.resource !== "" && action.resourceSet !== true && !action.resource.includes("*")
  const candidates: ReadonlyArray<RuleDraftCandidate<AzureRule, AzureStopAskingReach>> = [
    ...(literal ? [{ reach: "resource" as const, rule: { action: pattern, ...place, resource: action.resource, mode: "allow" as const }, anyOf: [] }] : []),
    ...(vault !== undefined
      ? [{ reach: "vault" as const, rule: { action: pattern, ...place, mode: "allow" as const }, anyOf: [] }]
      : resourceGroup !== undefined
        ? [{ reach: "resourceGroup" as const, rule: { action: pattern, ...place, mode: "allow" as const }, anyOf: [] }]
        : []),
  ]
  return ruleDraftsWith(azurePolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
}

/** What a draft's rule lets agents do, after "may". */
export const azureRuleReach = (rule: AzureRule): string => {
  const place = [
    ...(rule.vault === undefined ? [] : [` in vault ${rule.vault}`]),
    ...(rule.resourceGroup === undefined ? [] : [` in resource group ${rule.resourceGroup}`]),
    ...(rule.subscription === undefined ? [] : [` of subscription ${rule.subscription}`]),
  ].join("")
  return revealInvisible(`do ${rule.action} on ${rule.resource ?? "anything"}${place}`)
}

/** A rule's scope in a short chip. */
export const azureRuleChip = (rule: AzureRule): string =>
  revealInvisible(
    rule.resource !== undefined
      ? rule.resource.split("/").slice(-2).join("/")
      : rule.vault !== undefined
        ? `vault ${rule.vault}`
        : rule.resourceGroup !== undefined
          ? `resource group ${rule.resourceGroup}`
          : "",
  )

const decide = (policy: AzurePolicy, intent: AzureIntent) => evaluateAzure(policy, { agentId: intent.agentId, actions: intent.actions.map(azureIntentAction) })

/** Whether `policy` with `grants` lets the stored request through without asking: what settles its approval (C191). */
export const azureLetsThrough = (policy: AzurePolicy, intent: AzureIntent, grants: ReadonlyArray<AzureGrant>, now: number): boolean => {
  const decision = decide(policy, intent)
  return letsThroughWith(decision.mode, () => coveringAzureGrants(policy, decision, grants, { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined)
}

/** What `policy` does to a yes made for the stored request (C246): `grant` is `null` for an approved request. */
export const azurePolicyEnds = (policy: AzurePolicy, intent: AzureIntent, grant: AzureGrant | null, now: number): "policy" | "forbidden" | null => {
  const decision = decide(policy, intent)
  return policyEndsWith(
    decision.mode,
    grant === null ? null : () => coveringAzureGrants(policy, decision, [grant], { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined,
  )
}
