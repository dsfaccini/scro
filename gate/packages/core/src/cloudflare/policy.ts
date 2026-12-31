/**
 * The Cloudflare gate's policy (`docs/design/cloudflare.md` §8.4), run by
 * the generic evaluator (`../policy.ts`).
 *
 * A rule is `{action, account, zone, resource, when, mode}`: `account` an
 * account id glob, `zone` a zone name glob such as `*.example.com`,
 * `resource` a `{kind}/{name}` glob (`record/api.example.com`, `worker/api`,
 * `bucket/default/assets`), and `when` the conditions `agent`,
 * `recordType` (a glob) and `secretBindings` (a boolean). It reads one
 * action as `CloudflareRuleFacts`.
 *
 * - **Doubt fails closed** (§8.4): an account, zone, resource, record type
 *   or binding the request and the lookups cannot tell matches only `*` in
 *   an `allow` rule, and matches in an `ask` or `deny` rule.
 * - **None**: a target the operation does not name, such as the account of
 *   a user route or the zone of an account route, matches only `*`; so does
 *   a condition on a kind the action never names: `recordType` names the
 *   DNS record actions, `secretBindings` the Worker uploads.
 * - **Both sides of a write by id**: a DNS record write by id names the
 *   record before (the lookup) and after (the body). An `allow` rule must
 *   match both names and both types, so a `PATCH` cannot move a record out
 *   of a rule's name or retype it past `recordType`; an `ask` or `deny` rule
 *   matches either.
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
  composableGrantCapForWith,
  type DecisionOf,
  evaluateWith,
  grantCapsIssue,
  lockedRuleIssue,
  match,
  noMatch,
  type PolicyRules,
  type RuleMatchOf,
  specificityWith,
} from "../policy"
import { type CloudflareActionName, cloudflareActionNames, cloudflareActions, type CloudflareConditionKey } from "./actions"
import type { CloudflareTargetKind } from "./classify"
import type { CloudflareCallAction } from "./lookup"

/** The Cloudflare gate's catch-all action: an operation no row names, keyed by its operation id. */
export const cloudflareOtherAction = "write.other"

export const CloudflareActionNameSchema = Schema.Literals(cloudflareActionNames)

/** `*`, a dotted action name with `*` for any segment, or `write.other:{operation id}`. */
export const CloudflareActionPattern = actionPatternSchema(cloudflareActionNames, cloudflareOtherAction)

export const CloudflareConditions = Schema.Struct({
  agent: Schema.optionalKey(Glob),
  /** The DNS record type, upper case: `A`, `CNAME`, `MX`, …. */
  recordType: Schema.optionalKey(Glob),
  /** `false` matches a Worker upload whose code can read no secret, as far as the body and the lookup show; `true` one that can. */
  secretBindings: Schema.optionalKey(Schema.Boolean),
})
export type CloudflareConditions = typeof CloudflareConditions.Type

const meta = (action: CloudflareActionName) => cloudflareActions[action]

export const CloudflareRule = Schema.Struct({
  action: CloudflareActionPattern,
  /** The action's account id; absent: any. */
  account: Schema.optionalKey(Glob),
  /** The action's zone name; absent: any. */
  zone: Schema.optionalKey(Glob),
  /** The action's resource, `{kind}/{name}`; absent: any. */
  resource: Schema.optionalKey(Glob),
  when: Schema.optionalKey(CloudflareConditions),
  mode: Mode,
}).check(Schema.makeFilter((rule) => lockedRuleIssue(cloudflareActionNames, meta, rule)))
export type CloudflareRule = typeof CloudflareRule.Type

export const CloudflareGrantCapOverride = Schema.Struct({ action: CloudflareActionNameSchema, cap: GrantCap })

export const CloudflarePolicy = Schema.Struct({
  rules: Schema.Array(CloudflareRule),
  /** Per-action grant caps. An override can only tighten the cap in `cloudflareActions`. */
  grantCaps: Schema.Array(CloudflareGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
}).check(Schema.makeFilter((policy) => grantCapsIssue(meta, policy.grantCaps)))
export type CloudflarePolicy = typeof CloudflarePolicy.Type

/** The credential an intent names. */
export const CloudflareCredential = Schema.Struct({ id: CredentialId })
export type CloudflareCredential = typeof CloudflareCredential.Type

export type CloudflareCredentialChoice =
  | { readonly _tag: "Chosen"; readonly credential: CloudflareCredential }
  | { readonly _tag: "Refused"; readonly message: string }

/**
 * The candidate an `allow` names: the only one. The authorize call never
 * carries `Authorization`, so the gate cannot read which placeholder the
 * request carries: the proxy process picks by placeholder and offers one.
 */
export const cloudflareCredentialChoice = (candidates: ReadonlyArray<string>): CloudflareCredentialChoice => {
  const [only] = candidates
  return candidates.length === 1 && only !== undefined
    ? { _tag: "Chosen", credential: { id: only } }
    : {
        _tag: "Refused",
        message: `scro: denied a call with several Cloudflare credentials (${candidates.join(", ")}): the proxy process chooses one by its placeholder\nSend the placeholder of one credential as the bearer token.`,
      }
}

export type CloudflareTargetKey = CloudflareTargetKind

/** What a rule's doubt covers: the scope and the conditions. */
export type CloudflareFactKey = "account" | "zone" | "resource" | "recordType" | "secretBindings"

/** What a rule reads of one action. A value list empty and its key not in `unknown` is a target the operation does not name. */
export interface CloudflareRuleFacts {
  readonly account: ReadonlyArray<string>
  readonly zone: ReadonlyArray<string>
  /** Every resource the action acts on: one, or a DNS record's name after and before a write by id. */
  readonly resources: ReadonlyArray<string>
  /** A DNS record action's types, after and before. */
  readonly recordTypes: ReadonlyArray<string>
  readonly secretBindings: boolean | undefined
  /** What neither the request nor the lookups can tell. */
  readonly unknown: ReadonlyArray<CloudflareFactKey>
  /** The conditions the action names. */
  readonly names: ReadonlyArray<CloudflareConditionKey>
}

const isDnsRecord = (action: CloudflareActionName) => action === "dns.record_write" || action === "dns.record_delete"

const known = (value: string | undefined): ReadonlyArray<string> => (value === undefined || value === "" ? [] : [value])

export const ruleFacts = (action: CloudflareCallAction): CloudflareRuleFacts => {
  const unknown = new Set<CloudflareFactKey>()
  for (const k of action.unknown) {
    if (k === "account" || k === "zone" || k === "secretBindings") unknown.add(k)
    if (k === "resource" || k === "record") unknown.add("resource")
  }
  if (action.resource === undefined) unknown.add("resource")
  const dns = isDnsRecord(action.action)
  const before = action.before
  const after = action.record
  const types = dns ? [...new Set([after?.type ?? before?.type, before?.type].flatMap(known))] : []
  if (dns && (types.length === 0 || action.unknown.includes("record"))) unknown.add("recordType")
  const beforeResource = before?.name === undefined ? undefined : `record/${before.name}`
  const worker = action.worker
  if (worker !== undefined && worker.secretBindings === undefined) unknown.add("secretBindings")
  const names: Array<CloudflareConditionKey> = []
  if (dns) names.push("recordType")
  if (worker !== undefined) names.push("secretBindings")
  return {
    account: known(action.account),
    zone: known(action.zone),
    resources: [...new Set([...known(action.resource), ...known(beforeResource)])],
    recordTypes: types,
    secretBindings: worker?.secretBindings,
    unknown: [...unknown],
    names,
  }
}

/**
 * A glob against what the facts give: doubt matches only `*` in `allow`
 * and always otherwise; none matches only `*`; an `allow` must match every
 * value, an `ask` or `deny` any.
 */
const globsMatch = (pattern: string | undefined, values: ReadonlyArray<string>, doubt: boolean, mode: Mode): boolean => {
  if (pattern === undefined || pattern === "*") return true
  if (doubt) return mode !== "allow"
  if (values.length === 0) return false
  return mode === "allow" ? values.every((v) => globMatches(pattern, v)) : values.some((v) => globMatches(pattern, v))
}

export const matchFacts = (rule: CloudflareRule, facts: CloudflareRuleFacts): RuleMatchOf<never> => {
  const doubt = (key: CloudflareFactKey) => facts.unknown.includes(key)
  if (!globsMatch(rule.account, facts.account, doubt("account"), rule.mode)) return noMatch
  if (!globsMatch(rule.zone, facts.zone, doubt("zone"), rule.mode)) return noMatch
  if (!globsMatch(rule.resource, facts.resources, doubt("resource"), rule.mode)) return noMatch
  const when: CloudflareConditions = rule.when ?? {}
  if (when.recordType !== undefined && when.recordType !== "*") {
    if (!facts.names.includes("recordType") || !globsMatch(when.recordType, facts.recordTypes, doubt("recordType"), rule.mode)) return noMatch
  }
  if (when.secretBindings !== undefined) {
    if (!facts.names.includes("secretBindings")) return noMatch
    if (doubt("secretBindings") ? rule.mode === "allow" : facts.secretBindings !== when.secretBindings) return noMatch
  }
  return match
}

const rank = (p: string | undefined) => (p === undefined ? -1 : globRank(p))

/** The ranks of the rule's zone, resource and conditions, after the account's. */
const conditionRanks = (rule: CloudflareRule): ReadonlyArray<number> => [
  rank(rule.zone),
  rank(rule.resource),
  rank(rule.when?.recordType),
  rule.when?.secretBindings === undefined ? -1 : Number.POSITIVE_INFINITY,
]

/** The Cloudflare vocabulary for the evaluator: the account as the rule scope, then zone, resource and conditions. */
export const cloudflarePolicyRules: PolicyRules<CloudflareCallAction, CloudflareRule, CloudflarePolicy, CloudflareTargetKey> = {
  actionNames: cloudflareActionNames,
  meta,
  otherAction: cloudflareOtherAction,
  scopeRank: (rule) => rank(rule.account),
  conditionRanks,
  matchRule: (_policy, rule, action) => matchFacts(rule, ruleFacts(action)),
}

/** An action as the effective diff samples it: its facts, with no request behind them. */
export interface CloudflareFactsAction {
  readonly action: CloudflareActionName
  readonly operation?: string
  readonly unresolved: ReadonlyArray<CloudflareTargetKey>
  readonly facts: CloudflareRuleFacts
}

/** The Cloudflare vocabulary over sampled facts, for the effective diff: the same match as `cloudflarePolicyRules`. */
export const cloudflareFactsRules: PolicyRules<CloudflareFactsAction, CloudflareRule, CloudflarePolicy, CloudflareTargetKey> = {
  ...cloudflarePolicyRules,
  matchRule: (_policy, rule, action) => matchFacts(rule, action.facts),
}

export const cloudflareSpecificity = (rule: CloudflareRule): ReadonlyArray<number> => specificityWith(cloudflarePolicyRules, rule)

export type CloudflareActionDecision = ActionDecisionOf<CloudflareCallAction, CloudflareTargetKey>
export type CloudflareDecision = DecisionOf<CloudflareCallAction, CloudflareTargetKey>

export const evaluateCloudflare = (
  policy: CloudflarePolicy,
  request: { readonly agentId: string; readonly actions: ReadonlyArray<CloudflareCallAction> },
): CloudflareDecision => evaluateWith(cloudflarePolicyRules, policy, request)

/**
 * The grant cap in force for an action (and optional width): explicit
 * `widthCaps` stay strictly honored (including `none-wins`), and policy
 * overrides can tighten any width further.
 */
export const cloudflareGrantCapFor = (
  policy: Pick<CloudflarePolicy, "grantCaps">,
  action: CloudflareActionName,
  width?: string,
) => composableGrantCapForWith(meta, policy, action, width)

/** The policy before the first signed version: each unlocked action's default mode, on any scope. */
export const cloudflareDefaultPolicy: CloudflarePolicy = {
  rules: cloudflareActionNames
    .filter((name) => !cloudflareActions[name].locked)
    .map((name): CloudflareRule => ({ action: name, mode: cloudflareActions[name].defaultMode })),
  grantCaps: [],
}
