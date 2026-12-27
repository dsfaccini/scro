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
import { bedrockTargetBaseModel, isBedrockComposableAction } from "./bedrock"
import { type AwsGrant, coveringAwsGrants } from "./grant"
import { type AwsIntent, awsIntentCallAction } from "./intent"
import { type AwsCallAction, type AwsConditions, awsOtherAction, AwsPolicy, awsPolicyRules, type AwsRule, evaluateAws, ruleFacts } from "./policy"
import { awsAskedAction } from "./present"

/**
 * Where an AWS "from now on" rule reaches:
 * - Bedrock (`bedrock.invoke` with model, `bedrock.async_invoke`): composable
 *   `(model × region)` reaches (`exact`, `exactAnyRegion`, `baseModel`,
 *   `baseModelAnyRegion`, `anyModel`, `anyModelAnyRegion`), combined with
 *   `machine` for all 12 honest Stop-asking drafts.
 * - Other AWS actions (and guardrail-only `bedrock.invoke`): `resource`, then
 *   `account` (labeled honestly by target/action — never `"whole account"`).
 */
export type AwsStopAskingReach =
  | "resource"
  | "account"
  | "exact"
  | "exactAnyRegion"
  | "baseModel"
  | "baseModelAnyRegion"
  | "anyModel"
  | "anyModelAnyRegion"

export type AwsStopAskingDraft = RuleDraft<AwsPolicy, AwsRule, AwsStopAskingReach>

const isPolicy = Schema.is(AwsPolicy)

const s3Arn = "arn:aws:s3:::"

const bedrockDraftCandidates = (
  action: AwsCallAction,
  account: string,
  region: string | undefined,
): ReadonlyArray<RuleDraftCandidate<AwsRule, AwsStopAskingReach>> => {
  const modelName = action.targets.model?.name
  const baseModel = bedrockTargetBaseModel(action.targets.model)
  const bucket = action.action === "bedrock.async_invoke" ? action.targets.bucket?.name : undefined
  const asyncWhen = bucket === undefined ? {} : { bucket }
  const ruleFor = (
    modelClause: { readonly model?: string; readonly baseModel?: string },
    includeRegion: boolean,
  ): AwsRule => {
    const when: AwsConditions = { ...asyncWhen, ...modelClause }
    const hasWhen = Object.keys(when).length > 0
    return {
      action: action.action,
      account,
      ...(includeRegion && region !== undefined ? { region } : {}),
      ...(hasWhen ? { when } : {}),
      mode: "allow",
    }
  }
  const hasRegion = region !== undefined
  const exactWhen = modelName !== undefined && !modelName.includes("*") ? { model: modelName } : {}
  return [
    ...(Object.keys(exactWhen).length === 0
      ? []
      : [
          { reach: "exact" as const, rule: ruleFor(exactWhen, true), anyOf: [] },
          ...(hasRegion ? [{ reach: "exactAnyRegion" as const, rule: ruleFor(exactWhen, false), anyOf: [] }] : []),
        ]),
    ...(baseModel === undefined
      ? []
      : [
          { reach: "baseModel" as const, rule: ruleFor({ baseModel }, true), anyOf: [] },
          ...(hasRegion ? [{ reach: "baseModelAnyRegion" as const, rule: ruleFor({ baseModel }, false), anyOf: [] }] : []),
        ]),
    { reach: "anyModel" as const, rule: ruleFor({}, true), anyOf: [] },
    ...(hasRegion ? [{ reach: "anyModelAnyRegion" as const, rule: ruleFor({}, false), anyOf: [] }] : []),
  ]
}

/** The "from now on" drafts for the intent's one asked action, narrowest first. */
export const awsStopAskingDrafts = (
  policy: AwsPolicy,
  intent: AwsIntent,
  machine?: StopAskingMachineReach,
): ReadonlyArray<AwsStopAskingDraft> => {
  const action = awsAskedAction(intent)
  if (action === undefined) return []
  // An unscoped `object.read` (such as a >64 KiB or `"s3://"` Bedrock body escalation) names no bucket; never offer an account-wide `object.read` rule for it.
  if (action.action === "object.read" && action.targets.bucket === undefined) return []
  const facts = ruleFacts(action)
  const { account } = facts
  if (account === undefined || action.call.credentialAccount === undefined) return []
  if (isBedrockComposableAction(action.action) && action.targets.model !== undefined) {
    const candidates = bedrockDraftCandidates(action, account, facts.region)
    return ruleDraftsWith(awsPolicyRules, { policy, agentId: intent.agentId, action, candidates, isPolicy, machine })
  }
  const pattern = action.action === awsOtherAction ? `${awsOtherAction}:${action.operation ?? ""}` : action.action
  const { bucket, key } = facts.names
  const object = bucket !== undefined && key !== undefined && facts.resource?.startsWith(s3Arn) === true
  const isSsmPathPrefix = (k: (typeof awsConditionKeys)[number], name: string): boolean => {
    if (
      k !== "parameter" ||
      action.call.serviceModel !== "ssm" ||
      action.call.operation !== "GetParametersByPath" ||
      !name.startsWith("/") ||
      !name.endsWith("/*") ||
      name.slice(0, -1).includes("*")
    ) {
      return false
    }
    const segments = name.slice(1, -2).split("/")
    return segments.length > 0 && segments.every((s) => s !== "" && s !== "." && s !== "..")
  }
  const named = awsConditionKeys.flatMap((k): ReadonlyArray<readonly [string, string]> => {
    const name = facts.names[k]
    if (name === undefined || facts.unknownNames.includes(k) || (bucket !== undefined && k === "key")) return []
    return name.includes("*") && !isSsmPathPrefix(k, name) ? [] : [[k, name]]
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

const whenParts = (rule: AwsRule): ReadonlyArray<string> => [
  ...awsConditionKeys.flatMap((k) => {
    const value = rule.when?.[k]
    return value === undefined ? [] : [`${k} ${value}`]
  }),
  ...(rule.when?.baseModel === undefined ? [] : [`baseModel ${rule.when.baseModel}`]),
]

const isBedrockRule = (rule: AwsRule): boolean => rule.action === "bedrock.invoke" || rule.action === "bedrock.async_invoke"

/** What a draft's rule lets agents do, after "may": names concrete entities, never `"whole account"`. */
export const awsRuleReach = (rule: AwsRule): string => {
  const account = rule.account ?? "*"
  if (isBedrockRule(rule)) {
    const modelText =
      rule.when?.model !== undefined
        ? rule.when.model
        : rule.when?.baseModel !== undefined
          ? `${rule.when.baseModel} (any region prefix)`
          : rule.when?.guardrail !== undefined
            ? `guardrail ${rule.when.guardrail}`
            : rule.action === "bedrock.invoke"
              ? "any model or guardrail"
              : "any model"
    const bucketText = rule.when?.bucket !== undefined ? ` writing to bucket ${rule.when.bucket}` : ""
    const regionText = rule.region !== undefined ? `in ${rule.region}` : "in any region"
    return revealInvisible(`do ${rule.action} on ${modelText}${bucketText} ${regionText} of account ${account}`)
  }
  const bucket = rule.when?.bucket
  const named = whenParts(rule)
  const where =
    rule.resource !== undefined
      ? bucket !== undefined && rule.resource === `${s3Arn}${bucket}/*`
        ? `any object in bucket ${bucket} of account ${account}`
        : `${rule.resource}`
      : named.length > 0
        ? `${named.join(", ")} in account ${account}`
        : `any target in account ${account}`
  return revealInvisible(`do ${rule.action} on ${where}`)
}

/** A rule's scope in a short chip, naming widened axes honestly (zero `"whole account"` mislabel). */
export const awsRuleChip = (rule: AwsRule): string => {
  if (isBedrockRule(rule)) {
    const regionSuffix = rule.region !== undefined ? ` in ${rule.region}` : ", any region"
    const bucketSuffix = rule.when?.bucket !== undefined ? ` · bucket ${rule.when.bucket}` : ""
    if (rule.when?.model !== undefined) return revealInvisible(`model ${rule.when.model}${regionSuffix}${bucketSuffix}`)
    if (rule.when?.baseModel !== undefined) return revealInvisible(`${rule.when.baseModel} (base)${regionSuffix}${bucketSuffix}`)
    if (rule.when?.guardrail !== undefined) return revealInvisible(`guardrail ${rule.when.guardrail}${regionSuffix}`)
    return revealInvisible(`${rule.action === "bedrock.invoke" ? "any model or guardrail" : "any model"}${regionSuffix}${bucketSuffix}`)
  }
  const bucket = rule.when?.bucket
  if (bucket !== undefined && rule.resource === `${s3Arn}${bucket}/*`) return revealInvisible(`bucket ${bucket}`)
  if (rule.resource !== undefined) return revealInvisible(rule.resource.split(":").slice(5).join(":"))
  const named = whenParts(rule)
  if (named.length > 0) return revealInvisible(named.join(", "))
  return rule.region !== undefined ? revealInvisible(`any target in ${rule.region}`) : "any target"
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
