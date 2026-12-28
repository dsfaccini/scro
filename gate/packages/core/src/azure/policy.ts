/**
 * The Azure gate's policy, run by the generic evaluator (`../policy.ts`).
 *
 * A rule is `(action pattern, subscription, resource group, vault, resource)
 * → mode`. Azure ignores case in every name, so patterns match in lower case.
 *
 * Doubt fails closed: a subscription, resource group or resource the request
 * does not tell matches only `*` in an `allow` rule, and matches in an `ask`
 * or `deny` rule. A Key Vault call tells no subscription, so a `deny` on one
 * denies it. A resource that names a set, such as a group's contents, matches
 * an `allow` rule only when the pattern covers the whole set, and an `ask` or
 * `deny` rule when the two overlap. A rule with a vault never matches a
 * Resource Manager call, which names none.
 */
import { Schema } from "effect"
import { CredentialId } from "../credential"
import { GrantCap } from "../grant"
import { GrantDurations } from "../grant-durations"
import { Mode } from "../mode"
import { Glob, globMatches, globRank } from "../pattern"
import {
  type ActionDecisionOf,
  actionPatternSchema,
  type DecisionOf,
  evaluateWith,
  grantCapForWith,
  grantCapsIssue,
  lockedRuleIssue,
  match,
  noMatch,
  type PolicyRules,
  type RuleMatchOf,
  specificityWith,
} from "../policy"
import { type AzureActionName, azureActionNames, azureActions } from "./actions"
import type { AzureAction, AzureTargetKind } from "./classify"

/** The Azure gate's catch-all action: a write no table names, keyed by its RBAC operation in lower case. */
export const azureOtherAction = "write.other"

export const AzureActionNameSchema = Schema.Literals(azureActionNames)

/** `*`, a dotted action name with `*` for any segment, or `write.other:{RBAC operation}`. */
export const AzureActionPattern = actionPatternSchema(azureActionNames, azureOtherAction)

const meta = (action: AzureActionName) => azureActions[action]

const otherIssue = (action: string): string | undefined =>
  action.startsWith(`${azureOtherAction}:`) && (action !== action.toLowerCase() || action.endsWith("/action"))
    ? "write the operation in lower case, without /action at its end"
    : undefined

export const AzureRule = Schema.Struct({
  action: AzureActionPattern,
  /** The subscription's id; absent: any. */
  subscription: Schema.optionalKey(Glob),
  /** The resource group's name; absent: any. */
  resourceGroup: Schema.optionalKey(Glob),
  /** The Key Vault's name, for calls to a vault; absent: any. */
  vault: Schema.optionalKey(Glob),
  /** The resource below its group or subscription, such as `Microsoft.Storage/storageAccounts/logs`, or below its vault, such as `secrets/db`; absent: any. */
  resource: Schema.optionalKey(Glob),
  when: Schema.optionalKey(Schema.Struct({ agent: Schema.optionalKey(Glob) })),
  mode: Mode,
}).check(Schema.makeFilter((rule) => lockedRuleIssue(azureActionNames, meta, rule) ?? otherIssue(rule.action)))
export type AzureRule = typeof AzureRule.Type

export const AzureGrantCapOverride = Schema.Struct({ action: AzureActionNameSchema, cap: GrantCap })

export const AzurePolicy = Schema.Struct({
  rules: Schema.Array(AzureRule),
  /** Per-action grant caps, within each action's ceiling. */
  grantCaps: Schema.Array(AzureGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
}).check(Schema.makeFilter((policy) => grantCapsIssue(meta, policy.grantCaps)))
export type AzurePolicy = typeof AzurePolicy.Type

export const AzureCredential = Schema.Struct({ id: CredentialId })
export type AzureCredential = typeof AzureCredential.Type

export type AzureCredentialChoice =
  | { readonly _tag: "Chosen"; readonly credential: AzureCredential }
  | { readonly _tag: "Refused"; readonly message: string }

/** The candidate an `allow` names: the only one. */
export const azureCredentialChoice = (candidates: ReadonlyArray<string>): AzureCredentialChoice => {
  const [only] = candidates
  return candidates.length === 1 && only !== undefined
    ? { _tag: "Chosen", credential: { id: only } }
    : {
        _tag: "Refused",
        message: `scro: denied a call with several Azure credentials (${candidates.join(", ")}): the proxy process chooses one by its placeholder\nSend the placeholder of one credential.`,
      }
}

/** What a rule reads of one action; `undefined` is what the request does not tell. */
export interface AzureRuleFacts {
  readonly subscription: string | undefined
  readonly resourceGroup: string | undefined
  readonly vault: string | undefined
  /** The request names a vault scro cannot tell. */
  readonly vaultUnknown: boolean
  readonly resource: string
  readonly resourceSet: boolean
}

export const azureRuleFacts = (action: AzureAction): AzureRuleFacts => ({
  subscription: action.targets.subscription,
  resourceGroup: action.targets.resourceGroup,
  vault: action.targets.vault,
  vaultUnknown: action.unknown.includes("vault"),
  resource: action.resource,
  resourceSet: action.resourceSet === true,
})

const matches = (pattern: string, value: string): boolean => globMatches(pattern.toLowerCase(), value)

const scopeMatches = (pattern: string | undefined, value: string | undefined, mode: Mode): boolean =>
  pattern === undefined || pattern === "*" || (value === undefined ? mode !== "allow" : matches(pattern, value))

const vaultMatches = (pattern: string | undefined, facts: AzureRuleFacts, mode: Mode): boolean => {
  if (pattern === undefined) return true
  return facts.vault === undefined ? facts.vaultUnknown && (pattern === "*" || mode !== "allow") : matches(pattern, facts.vault)
}

const resourceMatches = (written: string | undefined, facts: AzureRuleFacts, mode: Mode): boolean => {
  if (written === undefined || written === "*") return true
  if (!facts.resourceSet) return matches(written, facts.resource)
  const pattern = written.toLowerCase()
  const prefix = pattern.endsWith("*") ? pattern.slice(0, -1) : pattern
  if (mode === "allow") return pattern.endsWith("*") && facts.resource.startsWith(prefix)
  return prefix.startsWith(facts.resource) || (pattern.endsWith("*") && facts.resource.startsWith(prefix))
}

export const matchAzureFacts = (rule: AzureRule, facts: AzureRuleFacts): RuleMatchOf<never> =>
  scopeMatches(rule.subscription, facts.subscription, rule.mode) &&
  scopeMatches(rule.resourceGroup, facts.resourceGroup, rule.mode) &&
  vaultMatches(rule.vault, facts, rule.mode) &&
  resourceMatches(rule.resource, facts, rule.mode)
    ? match
    : noMatch

const rank = (pattern: string | undefined) => (pattern === undefined ? -1 : globRank(pattern))

/** The Azure vocabulary for the evaluator: the subscription as the rule scope, then resource group, vault and resource. */
export const azurePolicyRules: PolicyRules<AzureAction, AzureRule, AzurePolicy, AzureTargetKind> = {
  actionNames: azureActionNames,
  meta,
  otherAction: azureOtherAction,
  scopeRank: (rule) => rank(rule.subscription),
  conditionRanks: (rule) => [rank(rule.resourceGroup), rank(rule.vault), rank(rule.resource)],
  matchRule: (_policy, rule, action) => matchAzureFacts(rule, azureRuleFacts(action)),
}

/** An action as the effective diff samples it: its facts, with no request behind them. */
export interface AzureFactsAction {
  readonly action: AzureActionName
  readonly operation?: string
  readonly unresolved: ReadonlyArray<AzureTargetKind>
  readonly facts: AzureRuleFacts
}

/** The Azure vocabulary over sampled facts, for the effective diff: the same match as `azurePolicyRules`. */
export const azureFactsRules: PolicyRules<AzureFactsAction, AzureRule, AzurePolicy, AzureTargetKind> = {
  ...azurePolicyRules,
  matchRule: (_policy, rule, action) => matchAzureFacts(rule, action.facts),
}

export const azureSpecificity = (rule: AzureRule): ReadonlyArray<number> => specificityWith(azurePolicyRules, rule)

export type AzureActionDecision = ActionDecisionOf<AzureAction, AzureTargetKind>
export type AzureDecision = DecisionOf<AzureAction, AzureTargetKind>

export const evaluateAzure = (policy: AzurePolicy, request: { readonly agentId: string; readonly actions: ReadonlyArray<AzureAction> }): AzureDecision =>
  evaluateWith(azurePolicyRules, policy, request)

/** The grant cap in force for an action. */
export const azureGrantCapFor = (policy: Pick<AzurePolicy, "grantCaps">, action: AzureActionName): GrantCap => grantCapForWith(meta, policy, action)

/** The policy before the first signed version: each unlocked action's default mode, on any scope. */
export const azureDefaultPolicy: AzurePolicy = {
  rules: azureActionNames.filter((name) => !azureActions[name].locked).map((name): AzureRule => ({ action: name, mode: azureActions[name].defaultMode })),
  grantCaps: [],
}
