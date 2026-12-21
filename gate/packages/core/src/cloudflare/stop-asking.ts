/**
 * The approval options of the gate `cloudflare` beyond a grant
 * (approval-options §7, `docs/design/gate-parity.md` G2, G3): "from now
 * on", a rule on this resource or on the whole account, and what settles a
 * waiting approval or ends a yes.
 *
 * The rule names the request's account, its zone and resource for the
 * resource reach, and its record type and whether its code can read a
 * secret. A target scro could not read stays out of the rule, so the rule
 * reaches any: a Worker's custom domain whose zone the gate does not look
 * up reaches every zone. An account scro could not read gets no draft: the
 * rule would reach every account.
 */
import { Schema } from "effect"
import { revealInvisible } from "../intent-schema"
import {
  letsThroughWith,
  policyEndsWith,
  type RuleDraft,
  type RuleDraftCandidate,
  ruleDraftsWith,
  type StopAskingMachineReach,
} from "../stop-asking"
import { type CloudflareGrant, coveringCloudflareGrants } from "./grant"
import { type CloudflareIntent, cloudflareIntentActions } from "./intent"
import {
  type CloudflareConditions,
  type CloudflareFactKey,
  cloudflareOtherAction,
  CloudflarePolicy,
  cloudflarePolicyRules,
  type CloudflareRule,
  evaluateCloudflare,
  ruleFacts,
} from "./policy"
import { cloudflareAskedAction } from "./present"

/** Where a Cloudflare "from now on" rule reaches: the request's resource, or every resource of its account. */
export type CloudflareStopAskingReach = "resource" | "account"

export type CloudflareStopAskingDraft = RuleDraft<CloudflarePolicy, CloudflareRule, CloudflareStopAskingReach>

const isPolicy = Schema.is(CloudflarePolicy)

/** The one value a rule can name exactly: none for several, or for a value a glob would read as a pattern. */
const one = (values: ReadonlyArray<string>): string | undefined => {
  const [only] = values
  return values.length === 1 && only !== undefined && !only.includes("*") ? only : undefined
}

/** The "from now on" drafts for the intent's one asked action, the resource first, then the account. */
export const cloudflareStopAskingDrafts = (
  policy: CloudflarePolicy,
  intent: CloudflareIntent,
  machine?: StopAskingMachineReach,
): ReadonlyArray<CloudflareStopAskingDraft> => {
  const action = cloudflareAskedAction(intent)
  if (action === undefined) return []
  const facts = ruleFacts(action)
  const doubt = (key: CloudflareFactKey) => facts.unknown.includes(key)
  const account = doubt("account") ? undefined : one(facts.account)
  if (account === undefined) return []
  const zone = doubt("zone") ? undefined : one(facts.zone)
  const resource = doubt("resource") ? undefined : one(facts.resources)
  const recordType = facts.names.includes("recordType") && !doubt("recordType") ? one(facts.recordTypes) : undefined
  const secretBindings = facts.names.includes("secretBindings") && !doubt("secretBindings") ? facts.secretBindings : undefined
  const when: CloudflareConditions = {
    ...(recordType === undefined ? {} : { recordType }),
    ...(secretBindings === undefined ? {} : { secretBindings }),
  }
  const conditions = Object.keys(when).length === 0 ? {} : { when }
  const anyOf = [
    ...(facts.names.includes("recordType") && recordType === undefined ? ["record type"] : []),
    ...(facts.names.includes("secretBindings") && secretBindings === undefined ? ["secret bindings"] : []),
  ]
  const pattern = action.action === cloudflareOtherAction ? `${cloudflareOtherAction}:${action.operation ?? ""}` : action.action
  const isDnsRecord = action.action === "dns.record_write" || action.action === "dns.record_delete"
  // For DNS record writes/deletes with a known zone, scope to zone + recordType (a new record's name is one-off);
  // for zone-level routes without a resource, scope to the zone rather than offering only whole-account.
  const narrowResource = isDnsRecord && zone !== undefined ? undefined : resource
  const hasNarrow = narrowResource !== undefined || zone !== undefined
  const candidates: ReadonlyArray<RuleDraftCandidate<CloudflareRule, CloudflareStopAskingReach>> = [
    ...(hasNarrow
      ? [
          {
            reach: "resource" as const,
            rule: {
              action: pattern,
              account,
              ...(zone === undefined ? {} : { zone }),
              ...(narrowResource === undefined ? {} : { resource: narrowResource }),
              ...conditions,
              mode: "allow" as const,
            },
            anyOf: doubt("zone") ? ["zone", ...anyOf] : anyOf,
          },
        ]
      : []),
    { reach: "account", rule: { action: pattern, account, ...conditions, mode: "allow" }, anyOf },
  ]
  return ruleDraftsWith(cloudflarePolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
}

/** What a draft's rule lets every agent do, after "may": `do d1.query on d1/x in account 1a2b`. */
export const cloudflareRuleReach = (rule: CloudflareRule): string => {
  const account = rule.account ?? "*"
  const where =
    rule.resource !== undefined
      ? `${rule.resource}${rule.zone === undefined ? "" : ` (${rule.zone})`} in account ${account}`
      : rule.zone !== undefined
        ? `zone ${rule.zone} in account ${account}`
        : `anything in account ${account}`
  const when = [
    ...(rule.when?.recordType === undefined ? [] : [`of type ${rule.when.recordType}`]),
    ...(rule.when?.secretBindings === undefined ? [] : [rule.when.secretBindings ? "whose code can read a secret" : "whose code can read no secret"]),
  ]
  return revealInvisible(`do ${rule.action} on ${where}${when.length === 0 ? "" : ` ${when.join(", ")}`}`)
}

const storedDecision = (policy: CloudflarePolicy, intent: CloudflareIntent) =>
  evaluateCloudflare(policy, { agentId: intent.agentId, actions: cloudflareIntentActions(intent) })

/** Whether `policy` with `grants` lets the stored request through without asking: what settles its approval (C191). */
export const cloudflareLetsThrough = (policy: CloudflarePolicy, intent: CloudflareIntent, grants: ReadonlyArray<CloudflareGrant>, now: number): boolean => {
  const decision = storedDecision(policy, intent)
  return letsThroughWith(decision.mode, () => coveringCloudflareGrants(policy, decision, grants, { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined)
}

/** What `policy` does to a yes made for the stored request (C246): `grant` is `null` for an approved request. */
export const cloudflarePolicyEnds = (
  policy: CloudflarePolicy,
  intent: CloudflareIntent,
  grant: CloudflareGrant | null,
  now: number,
): "policy" | "forbidden" | null => {
  const decision = storedDecision(policy, intent)
  return policyEndsWith(
    decision.mode,
    grant === null ? null : () => coveringCloudflareGrants(policy, decision, [grant], { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined,
  )
}
