/**
 * The AWS re-check and standing deny key (`../recheck.ts`; spar-05 §5,
 * spar-08 §3), over an action as the person signs it: each target as one
 * text that holds its name or ARN, its account and its region, so a target
 * that moves to another account or region is another target. An action
 * whose section 8 lookups ran also signs what they read (`current`), so a
 * bucket policy, ACL or role that changes on AWS after the approval is a
 * difference too (5b step 9).
 */
import { Result } from "effect"
import { canonicalJson } from "../intent"
import type { IntentDocument } from "../intent-schema"
import { type RecheckRules, recheckDifferenceWith, standingDenyKeyWith } from "../recheck"
import type { AwsActionName } from "./actions"
import type { AwsTarget, AwsTargetKind } from "./classify"
import { type AwsCallAction, awsTargetKinds, bucketOwnerKey, targetAccount } from "./policy"

/** An AWS action as the person signed it. */
export interface AwsSignedAction {
  readonly action: AwsActionName
  readonly operation?: string
  readonly targets: Readonly<Partial<Record<AwsTargetKind, string>>>
  /** What its lookups read, as `lookedUpText` writes it; absent when none ran. */
  readonly current?: string
}

/**
 * What an action's lookups read, in one text: each document under its key
 * within the action, in order; `undefined` when none did. The bucket owner
 * check is not among them: it decides grants alone, so its failure or success
 * at the retry must not void an approval or a standing deny.
 */
export const lookedUpText = (documents: ReadonlyArray<Pick<IntentDocument, "key" | "document">>): string | undefined => {
  const read = documents.filter((d) => d.key !== bucketOwnerKey)
  if (read.length === 0) return undefined
  return Result.getOrElse(canonicalJson(read.map((d) => ({ key: d.key, document: d.document }))), () => "")
}

/** A target in one text: its ARN or name, its account and its region. */
export const awsTargetText = (target: AwsTarget, action: AwsCallAction): string =>
  `${target.arn ?? target.name} (account ${targetAccount(target, action.call) ?? "unknown"}, region ${target.region === "" ? "none" : target.region})`

/** The action as the re-check and the standing deny compare it. */
export const awsSignedAction = (action: AwsCallAction): AwsSignedAction => {
  const targets: Partial<Record<AwsTargetKind, string>> = {}
  for (const kind of awsTargetKinds) {
    const target = action.targets[kind]
    if (target !== undefined) targets[kind] = awsTargetText(target, action)
  }
  const current = action.lookup?._tag === "Found" ? lookedUpText(action.lookup.documents) : undefined
  return {
    action: action.action,
    ...(action.operation === undefined ? {} : { operation: action.operation }),
    targets,
    ...(current === undefined ? {} : { current }),
  }
}

const describe = (action: AwsSignedAction): string => {
  const label = action.operation === undefined ? action.action : `${action.action}:${action.operation}`
  const targets = awsTargetKinds.flatMap((kind) => {
    const text = action.targets[kind]
    return text === undefined ? [] : [`${kind} ${text}`]
  })
  return [label, ...targets].join(" ")
}

/** AWS's targets for the re-check and the standing deny: every one, since none is context. */
export const awsRecheckRules: RecheckRules<AwsTargetKind, AwsSignedAction> = {
  recheckedTargets: awsTargetKinds,
  targetNouns: { logGroup: "log group" },
  describe,
  cannotRecheck: (described, keys) => `scro cannot re-check ${described}: it could not look up its ${keys.join(", ")} on AWS`,
  standingDenyForm: (action) => action,
}

/**
 * Why the call classified again now differs from what was signed, or
 * `undefined` when it does not: the actions and targets, then what each
 * action's lookups read. A fresh lookup that failed never matches.
 */
export const awsRecheckDifference = (signed: ReadonlyArray<AwsSignedAction>, fresh: ReadonlyArray<AwsCallAction>): string | undefined => {
  const failed = fresh.find((action) => action.lookup?._tag === "Failed")
  if (failed !== undefined) return `scro cannot re-check ${describe(awsSignedAction(failed))}: it could not look up on AWS what the action changes`
  const now = fresh.map(awsSignedAction)
  const differs = recheckDifferenceWith(
    awsRecheckRules,
    signed,
    fresh.map((action) => ({ ...awsSignedAction(action), unresolved: action.unresolved })),
  )
  if (differs !== undefined) return differs
  const read = (action: AwsSignedAction) => `${describe(action)}\n${action.current ?? ""}`
  const before = signed.map(read)
  const changed = now.find((action) => {
    const at = before.indexOf(read(action))
    if (at < 0) return true
    before.splice(at, 1)
    return false
  })
  return changed === undefined
    ? undefined
    : `scro: ${describe(changed)} changed on AWS since the person approved it: what scro looks up for it differs now`
}

/** What a standing deny of these actions matches: the agent, and each action on the same targets. */
export const awsStandingDenyKey = (agentId: string, actions: ReadonlyArray<AwsSignedAction>): string =>
  standingDenyKeyWith(awsRecheckRules, agentId, actions)
