/**
 * The approval options of the gate `cloudflare` beyond a grant
 * (approval-options §7, `docs/design/gate-parity.md` G2, G3): "from now
 * on", a rule on this resource or on the whole account, and what settles a
 * waiting approval or ends a yes.
 *
 * For Workers AI model calls (`ai.invoke` with `resource` starting with
 * `"model/"`), drafts `(this model | model/@<ns>/<vendor>/* | any model)`
 * within the pinned account (`resource: "model/*"` never matches
 * `/browser-rendering/*`, `/ai/websearch`, or unknown-model calls).
 *
 * The rule names the request's account, its zone and resource for the
 * resource reach, and its record type and whether its code can read a
 * secret. A target scro could not read stays out of the rule, so the rule
 * reaches any (disclosed via `anyOf` on both resource and account drafts):
 * an account-level Worker route whose zone the gate does not look up reaches
 * every zone, while a non-Worker call whose zone is unverified gets no draft
 * (matching `cloudflareGrantIssue`). An account scro could not read gets no
 * draft: the rule would reach every account.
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
import { teardownEnds } from "../teardown"
import { cloudflareModelFamily } from "./ai-model"
import { type CloudflareGrant, coveringCloudflareGrants, isAccountWorkerRoute, isCloudflareModelAction, cloudflareTeardownMode } from "./grant"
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
  cloudflareGrantCapFor,
} from "./policy"
import { cloudflareAskedAction } from "./present"

/** Where a Cloudflare "from now on" rule reaches. */
export type CloudflareStopAskingReach = "resource" | "account" | "exact" | "modelFamily" | "anyModel"

export type CloudflareStopAskingDraft = RuleDraft<CloudflarePolicy, CloudflareRule, CloudflareStopAskingReach>

const isPolicy = Schema.is(CloudflarePolicy)

/** The one value a rule can name exactly: none for several, or for a value a glob would read as a pattern. */
const one = (values: ReadonlyArray<string>): string | undefined => {
  const [only] = values
  return values.length === 1 && only !== undefined && !only.includes("*") ? only : undefined
}

/** The "from now on" drafts for the intent's one asked action, narrowest first. */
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
  if (isCloudflareModelAction(action) && resource !== undefined && !resource.includes("*")) {
    const family = cloudflareModelFamily(resource)
    const exactCandidate: RuleDraftCandidate<CloudflareRule, CloudflareStopAskingReach> = {
      reach: "exact",
      rule: { action: pattern, account, resource, ...conditions, mode: "allow" },
      anyOf,
    }
    const familyCandidates: ReadonlyArray<RuleDraftCandidate<CloudflareRule, CloudflareStopAskingReach>> =
      family === undefined
        ? []
        : [{ reach: "modelFamily", rule: { action: pattern, account, resource: family, ...conditions, mode: "allow" }, anyOf }]
    const anyModelCandidate: RuleDraftCandidate<CloudflareRule, CloudflareStopAskingReach> = {
      reach: "anyModel",
      rule: { action: pattern, account, resource: "model/*", ...conditions, mode: "allow" },
      anyOf,
    }
    const modelCandidates: ReadonlyArray<RuleDraftCandidate<CloudflareRule, CloudflareStopAskingReach>> = [
      exactCandidate,
      ...familyCandidates,
      anyModelCandidate,
    ]
    return ruleDraftsWith(cloudflarePolicyRules, { policy, agentId: intent.agentId, action, candidates: modelCandidates, isPolicy, machine })
  }
  // When zone is unverified and timed grants are blocked (e.g., an account-level domain update naming only
  // zone_name with no zone_id or Worker resource), do not escalate to a permanent whole-account allow draft.
  if (doubt("zone") && !isAccountWorkerRoute(action)) return []
  const isDnsRecord = action.action === "dns.record_write" || action.action === "dns.record_delete"
  // For DNS record writes/deletes with a known zone, scope to zone + recordType (a new record's name is one-off);
  // for zone-level routes without a resource, scope to the zone rather than offering only whole-account.
  const narrowResource = isDnsRecord && zone !== undefined ? undefined : resource
  const hasNarrow = narrowResource !== undefined || zone !== undefined
  const zoneAnyOf = doubt("zone") ? ["zone", ...anyOf] : anyOf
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
            anyOf: zoneAnyOf,
          },
        ]
      : []),
    { reach: "account", rule: { action: pattern, account, ...conditions, mode: "allow" }, anyOf: zoneAnyOf },
  ]
  return ruleDraftsWith(cloudflarePolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
}

/** What a draft's rule lets every agent do, after "may": `do d1.query on d1/x in account 1a2b`. */
export const cloudflareRuleReach = (rule: CloudflareRule): string => {
  const account = rule.account ?? "*"
  const where =
    rule.action === "ai.invoke" && rule.resource === "model/*"
      ? `any model in account ${account}`
      : rule.resource !== undefined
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
  if (grant !== null && grant.scope.deletes !== undefined) {
    const [create] = cloudflareIntentActions(intent)
    const deleteMode = create === undefined ? "deny" : cloudflareTeardownMode(policy, intent.agentId, create)
    return teardownEnds(decision.mode, deleteMode, grant.scope.limit, cloudflareGrantCapFor(policy, grant.scope.deletes))
  }
  return policyEndsWith(
    decision.mode,
    grant === null ? null : () => coveringCloudflareGrants(policy, decision, [grant], { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined,
  )
}
