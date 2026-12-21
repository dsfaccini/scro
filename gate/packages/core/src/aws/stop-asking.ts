/**
 * The approval options of the AWS gate beyond a grant (approval-options §7,
 * `docs/design/gate-parity.md` G2, G3): "from now on", a rule on this
 * resource or on the whole account, and what settles a waiting approval or
 * ends a yes.
 *
 * The resource reach names the request's account, region, resource ARN and
 * target names; for an S3 object, its bucket, since a rule for one key would
 * stop asking for that object alone. A name scro could not read stays out
 * of the rule, so the rule reaches any. A call whose account the credential
 * map does not give gets no draft: its asks never reach an approval.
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
import { awsConditionKeys } from "./actions"
import { type AwsGrant, coveringAwsGrants } from "./grant"
import { type AwsIntent, awsIntentCallAction } from "./intent"
import { type AwsCallAction, type AwsConditions, awsOtherAction, AwsPolicy, awsPolicyRules, type AwsRule, evaluateAws, ruleFacts } from "./policy"
import { awsAskedAction } from "./present"

/** Where an AWS "from now on" rule reaches: the request's resource, or every resource of its account. */
export type AwsStopAskingReach = "resource" | "account"

export type AwsStopAskingDraft = RuleDraft<AwsPolicy, AwsRule, AwsStopAskingReach>

const isPolicy = Schema.is(AwsPolicy)

const s3Arn = "arn:aws:s3:::"

/** The "from now on" drafts for the intent's one asked action, the resource first, then the account. */
export const awsStopAskingDrafts = (
  policy: AwsPolicy,
  intent: AwsIntent,
  machine?: StopAskingMachineReach,
): ReadonlyArray<AwsStopAskingDraft> => {
  const action = awsAskedAction(intent)
  if (action === undefined) return []
  const facts = ruleFacts(action)
  const { account } = facts
  if (account === undefined || action.call.credentialAccount === undefined) return []
  const pattern = action.action === awsOtherAction ? `${awsOtherAction}:${action.operation ?? ""}` : action.action
  const { bucket, key } = facts.names
  const object = bucket !== undefined && key !== undefined && facts.resource?.startsWith(s3Arn) === true
  const named = awsConditionKeys.flatMap((k) => {
    const name = facts.names[k]
    return name === undefined || name.includes("*") || facts.unknownNames.includes(k) || (bucket !== undefined && k === "key") ? [] : [[k, name] as const]
  })
  const when: AwsConditions = Object.fromEntries(named)
  const resource = object ? `${s3Arn}${bucket}/*` : facts.resource
  const candidates: ReadonlyArray<RuleDraftCandidate<AwsRule, AwsStopAskingReach>> = [
    ...(resource === undefined && named.length === 0
      ? []
      : [
          {
            reach: "resource" as const,
            rule: {
              action: pattern,
              account,
              ...(facts.region === undefined ? {} : { region: facts.region }),
              ...(resource === undefined ? {} : { resource }),
              ...(named.length === 0 ? {} : { when }),
              mode: "allow" as const,
            },
            anyOf: facts.unknownNames,
          },
        ]),
    { reach: "account", rule: { action: pattern, account, mode: "allow" }, anyOf: [] },
  ]
  return ruleDraftsWith(awsPolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
}

const whenParts = (rule: AwsRule): ReadonlyArray<string> =>
  awsConditionKeys.flatMap((k) => {
    const value = rule.when?.[k]
    return value === undefined ? [] : [`${k} ${value}`]
  })

/** What a draft's rule lets every agent do, after "may": `do object.read on any object in bucket logs of account 111122223333`. */
export const awsRuleReach = (rule: AwsRule): string => {
  const account = rule.account ?? "*"
  const bucket = rule.when?.bucket
  const named = whenParts(rule)
  const where =
    rule.resource !== undefined
      ? bucket !== undefined && rule.resource === `${s3Arn}${bucket}/*`
        ? `any object in bucket ${bucket} of account ${account}`
        : `${rule.resource}`
      : named.length > 0
        ? `${named.join(", ")} in account ${account}`
        : `anything in account ${account}`
  return revealInvisible(`do ${rule.action} on ${where}`)
}

/** A rule's resource in two or three words, for its chip: `bucket logs`, `secret prod/db`. */
export const awsRuleChip = (rule: AwsRule): string => {
  const bucket = rule.when?.bucket
  if (bucket !== undefined && rule.resource === `${s3Arn}${bucket}/*`) return revealInvisible(`bucket ${bucket}`)
  if (rule.resource !== undefined) return revealInvisible(rule.resource.split(":").slice(5).join(":"))
  const named = whenParts(rule)
  return revealInvisible(named.join(", "))
}

/** The stored request's actions as the policy reads them; `undefined` when one names a service model the gate does not vendor. */
const storedActions = (intent: AwsIntent): ReadonlyArray<AwsCallAction> | undefined => {
  const actions = intent.actions.map((_, i) => awsIntentCallAction(intent, i))
  return actions.every((a) => a !== undefined) ? actions.filter((a) => a !== undefined) : undefined
}

/** Whether `policy` with `grants` lets the stored request through without asking: what settles its approval (C191). */
export const awsLetsThrough = (policy: AwsPolicy, intent: AwsIntent, grants: ReadonlyArray<AwsGrant>, now: number): boolean => {
  const actions = storedActions(intent)
  if (actions === undefined) return false
  const decision = evaluateAws(policy, { agentId: intent.agentId, actions })
  return letsThroughWith(decision.mode, () => coveringAwsGrants(policy, decision, grants, { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined)
}

/** What `policy` does to a yes made for the stored request (C246): `grant` is `null` for an approved request; an unreadable one stays. */
export const awsPolicyEnds = (policy: AwsPolicy, intent: AwsIntent, grant: AwsGrant | null, now: number): "policy" | "forbidden" | null => {
  const actions = storedActions(intent)
  if (actions === undefined) return null
  const decision = evaluateAws(policy, { agentId: intent.agentId, actions })
  return policyEndsWith(decision.mode, grant === null ? null : () => coveringAwsGrants(policy, decision, [grant], { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined)
}
