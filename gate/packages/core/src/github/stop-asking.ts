/**
 * "Stop asking" (approval-options §6.4, §6.6): the policy change an approval
 * offers as its third option, built from the classified action, never from
 * the agent's text.
 *
 * - On a repo of a listed owner, a rule that allows the action there or on
 *   every repo of the owner: the action, every condition it has with this
 *   request's value (the default branch as `~DEFAULT_BRANCH`), and its
 *   exclusions, which keep out a force push, a sensitive path or a fork's PR.
 * - A push outside the listed owners: pushes to any repo outside them, never
 *   forced. A repo's default branch and `release/*` still ask, as before.
 * - Any other action outside the listed owners: list the owner, mapped to
 *   the credential the request went out with when the map has none for it.
 *
 * A rule joins the policy's precedence, where a tie goes to the stricter
 * mode, so a rule added beside an equal `ask` rule would change nothing. The
 * draft therefore edits the rules that decided the request: a rule with the
 * same scope gets `allow` in place, and a tying rule's narrower conditions
 * go into the new rule, so the new one is the narrower. A draft is offered
 * only when it allows the request, and when each case its sentence says
 * still asks, such as the same push forced, does not become `allow`.
 */
import {
  canScopeRuleToAgent,
  type StopAskingMachineReach,
} from "../stop-asking"
import { Schema } from "effect"
import { fold } from "../fold"
import { globMatches } from "../pattern"
import { type ActionName, actions, type ExclusionKey, highImpactPushBranches, isLocked } from "./actions"
import { type ClassifiedAction, ownerOf } from "./classified-action"
import { highImpactPush } from "./grant"
import {
  botAuthorToken,
  type Conditions,
  defaultBranchToken,
  evaluateAction,
  gateLabelToken,
  grantCapFor,
  isGateLabel,
  moreSpecific,
  Policy,
  type Rule,
  selfAuthorToken,
  specificity,
  targetConditionKeys,
} from "./policy"

/** Where a "Stop asking" rule reaches: the request's repo, every repo of its owner, every repo outside the listed owners, or the owner listed. */
export type StopAskingReach = "repo" | "owner" | "outsideOwners" | "listOwner"

/** A case a "Stop asking" draft guarantees still asks, checked by `variant`. */
export type StillAsksKey =
  | ExclusionKey
  | "defaultBranch"
  | "releaseBase"
  | "releaseTags"
  | "gateLabels"
  | "humanReviewer"
  | "permanentDelete"
  | "otherAuthors"

export interface StopAskingDraft {
  readonly reach: StopAskingReach
  /** The policy in force with the change: the rule added or edited, or the owner listed. */
  readonly policy: Policy
  /** The rule the draft adds or edits; none when it lists the owner. */
  readonly rule: Rule | null
  /** The cases the rule keeps asking, each a variant of the request the draft does not allow. */
  readonly stillAsks: ReadonlyArray<StillAsksKey>
}

const isPolicy = Schema.is(Policy)
const releaseTagPattern = "v*"

const isReleaseTag = (tag: string | undefined): boolean => tag !== undefined && globMatches(releaseTagPattern, tag)

const isBotAuthor = (author: string | undefined): boolean => author !== undefined && author.toLowerCase().endsWith("[bot]")

const isStackedBase = (action: ClassifiedAction): boolean =>
  (action.action === "pr.merge" || action.action === "pr.auto_merge") &&
  action.targets.base !== undefined &&
  action.targets.defaultBranch !== undefined &&
  action.targets.base !== action.targets.defaultBranch &&
  !highImpactPushBranches.some((pattern) => globMatches(pattern, action.targets.base ?? ""))

/**
 * Actions whose timed grant cap is `"none"` because every request pins its
 * commit (`pinnedGrantTargets`), yet that still offer a "Stop asking" rule.
 */
const stopAskingWithoutGrant: ReadonlySet<ActionName> = new Set(["tag.push", "workflow.dispatch", "status.set"])

/**
 * Actions whose "Stop asking" the page leaves out (§6.4): those whose grant
 * cap is `none`, since no timed grant can be created (except the commit-pinned
 * actions in `stopAskingWithoutGrant`), and those that act through text, a
 * bot's command, whose one rule the approval page already links.
 */
const offersNoRule = (policy: Policy, action: ClassifiedAction): boolean => {
  if (isLocked(action.action) || action.action === "read") return true
  if (action.action === "bot.invoke" || action.targets.command !== undefined || action.targets.renamedFrom !== undefined) return true
  if (action.action === "repo.create" || action.action === "repo.settings" || action.action === "repo.protection") return true
  if (stopAskingWithoutGrant.has(action.action)) {
    return policy.grantCaps.some((g) => g.action === action.action && g.cap === "none")
  }
  return grantCapFor(policy, action.action) === "none"
}

/** The exclusions a "Stop asking" rule for this action names; all fixed. */
const ruleExclusions = (action: ClassifiedAction): ReadonlyArray<ExclusionKey> => {
  if (action.action === "git.push") return highImpactPush(action.targets) ? ["forced", "sensitive"] : ["forced"]
  if (action.action === "tag.push") return action.targets.forced === true ? [] : ["forced"]
  if (action.action === "pr.merge" || action.action === "pr.auto_merge") return ["fork", "sensitive"]
  if (action.action === "workflow.rerun") return ["tagRun"]
  return []
}

/**
 * The conditions on this request's targets: drops one-off values (generated tag
 * names, managed label names, stacked feature bases) so the rule matches the
 * next request of the same kind, maps `release/*` bases and bot authors to
 * their reusable patterns, and keeps `~DEFAULT_BRANCH` for the default branch.
 */
const requestConditions = (action: ClassifiedAction): Conditions => {
  const out: { -readonly [K in keyof Conditions]: Conditions[K] } = {}
  const { targets } = action
  const stacked = isStackedBase(action)
  for (const key of targetConditionKeys) {
    if (!actions[action.action].conditions.includes(key)) continue
    if (key === "kind") {
      if (targets.kind !== undefined) out.kind = targets.kind
      continue
    }
    const value = targets[key]
    if (value === undefined) continue
    if (key === "tag" && (action.action === "tag.push" || action.action === "tag.delete")) {
      // Moving an existing tag keeps the exact tag name (e.g. a floating v1 tag); creating or deleting covers any non-release tag or any v* release tag.
      if (action.action === "tag.push" && targets.forced === true) {
        out.tag = value
      } else if (isReleaseTag(value)) {
        out.tag = releaseTagPattern
      }
      continue
    }
    if (key === "label" && action.action === "label.manage") continue
    if (key === "base" && stacked) continue
    if (key === "author") {
      if (targets.viewer !== undefined && fold(value) === fold(targets.viewer)) {
        out.author = selfAuthorToken
      } else if (isBotAuthor(value)) {
        out.author = botAuthorToken
      } else {
        out.author = value
      }
      continue
    }
    const isRef = key === "base" || key === "branch" || key === "ref"
    // A push, merge, approve or retarget on `release/1.2` names the pattern that makes it high-impact, so every release branch stops asking.
    const release = key === "branch" || key === "base" ? highImpactPushBranches.find((pattern) => globMatches(pattern, value)) : undefined
    out[key] = isRef && targets.defaultBranch !== undefined && value === targets.defaultBranch ? defaultBranchToken : (release ?? value)
  }
  return out
}

const sameScope = (a: Rule, b: Rule): boolean =>
  a.action === b.action &&
  a.repo === b.repo &&
  JSON.stringify(Object.entries(a.when ?? {}).sort()) === JSON.stringify(Object.entries(b.when ?? {}).sort())

/**
 * `rule` made at least as narrow as each rule that decided `action` and that
 * it does not already outrank: it takes their repo when theirs is narrower,
 * and each condition it lacks. Those match the request, so the result does
 * too. Returns the policy with the rule added, or with a rule of the same
 * scope set to `allow` in place.
 */
const placed = (policy: Policy, deciding: ReadonlyArray<number>, rule: Rule): { readonly policy: Policy; readonly rule: Rule } => {
  let next = rule
  for (const index of deciding) {
    const winner = policy.rules[index]
    if (winner === undefined || moreSpecific(specificity(next), specificity(winner))) continue
    const repo = specificity(winner)[1] ?? 0
    const when: Conditions = { ...winner.when, ...next.when }
    next = { ...next, repo: repo > (specificity(next)[1] ?? 0) ? winner.repo : next.repo, when }
  }
  const same = policy.rules.findIndex((r) => sameScope(r, next))
  if (same >= 0) {
    return { policy: { ...policy, rules: policy.rules.map((r, i) => (i === same ? { ...r, mode: "allow" } : r)) }, rule: next }
  }
  return { policy: { ...policy, rules: [...policy.rules, next] }, rule: next }
}

const withTarget = (action: ClassifiedAction, targets: ClassifiedAction["targets"]): ClassifiedAction => ({
  ...action,
  targets: { ...action.targets, ...targets },
})

const sampleGateLabel = (policy: Policy): string => {
  const first = policy.gateLabels[0]
  return first === undefined ? "lgtm" : first.replace(/\*/g, "1")
}

/** The variant of the request each case still asks for: the same push forced, to a sensitive path, from a fork, to the default branch; release tags, gate labels, human reviewers; the same rerun of a tag's run. */
const variant = (policy: Policy, action: ClassifiedAction, key: StillAsksKey): ClassifiedAction | undefined => {
  switch (key) {
    case "forced":
      return withTarget(action, { forced: true })
    case "sensitive":
      return withTarget(action, { sensitive: true })
    case "fork":
      return action.targets.repo === undefined ? undefined : withTarget(action, { headRepo: `${ownerOf(action.targets) ?? "x"}-fork/x` })
    case "tagRun":
      return withTarget(action, { tagRun: true })
    case "defaultBranch":
      if (action.targets.defaultBranch === undefined) return undefined
      return action.action === "pr.merge" || action.action === "pr.auto_merge"
        ? withTarget(action, { base: action.targets.defaultBranch })
        : withTarget(action, { branch: action.targets.defaultBranch })
    case "releaseBase":
      return withTarget(action, { base: "release/1.0" })
    case "releaseTags":
      return withTarget(action, { tag: "v1.0.0" })
    case "gateLabels":
      return policy.gateLabels.length === 0 ? undefined : withTarget(action, { label: sampleGateLabel(policy) })
    case "humanReviewer":
      return withTarget(action, { author: "human-reviewer" })
    case "permanentDelete":
      return withTarget(action, { kind: "delete" })
    case "otherAuthors": {
      const taken = new Set([action.targets.author, action.targets.viewer].filter((v): v is string => v !== undefined).map(fold))
      const candidate = ["other-author", "another-author", "third-author"].find((name) => !taken.has(name)) ?? "third-author"
      return withTarget(action, { author: candidate })
    }
  }
}

/** Appends a companion `ask` guard rule when the policy has no rule of the same scope yet. */
const withGuardRule = (policy: Policy, guard: Rule): Policy =>
  policy.rules.some((r) => sameScope(r, guard)) ? policy : { ...policy, rules: [...policy.rules, guard] }

/** Companion `ask` guards and extra `stillAsks` probes needed to keep protected subsets asking when a rule drops a one-off target condition. */
const companionGuards = (
  before: Policy,
  after: Policy,
  agentId: string,
  action: ClassifiedAction,
  added: Rule,
): { readonly policy: Policy; readonly stillAsks: ReadonlyArray<StillAsksKey> } => {
  let next = after
  const stillAsks: Array<StillAsksKey> = []
  const guardIfProtected = (key: StillAsksKey, guards: ReadonlyArray<Rule>) => {
    const probe = variant(before, action, key)
    if (probe === undefined || evaluateAction(before, agentId, probe).mode === "allow") return
    for (const guard of guards) next = withGuardRule(next, guard)
    stillAsks.push(key)
  }

  if (((action.action === "tag.push" && action.targets.forced !== true) || action.action === "tag.delete") && added.when?.tag === undefined) {
    guardIfProtected("releaseTags", [{ action: action.action, repo: added.repo, when: { tag: releaseTagPattern }, mode: "ask" }])
  }
  if (action.action === "label.manage" && added.when?.label === undefined) {
    guardIfProtected("gateLabels", [{ action: "label.manage", repo: added.repo, when: { label: gateLabelToken }, mode: "ask" }])
  }
  if (isStackedBase(action) && added.when?.base === undefined) {
    guardIfProtected("defaultBranch", [{ action: action.action, repo: added.repo, when: { base: defaultBranchToken }, mode: "ask" }])
    guardIfProtected(
      "releaseBase",
      highImpactPushBranches.map((pattern): Rule => ({ action: action.action, repo: added.repo, when: { base: pattern }, mode: "ask" })),
    )
  }
  if (action.action === "review.dismiss") {
    if (added.when?.author === botAuthorToken) guardIfProtected("humanReviewer", [])
    else if (added.when?.author === selfAuthorToken) guardIfProtected("otherAuthors", [])
  }
  if (action.action === "comment.delete") {
    if (added.when?.kind === "minimize") guardIfProtected("permanentDelete", [])
    if (added.when?.author !== undefined) guardIfProtected("otherAuthors", [])
  }
  return { policy: next, stillAsks }
}

/** A draft that allows `action` and keeps asking for every case in `stillAsks`; `undefined` otherwise. */
const checked = (
  agentId: string,
  action: ClassifiedAction,
  draft: StopAskingDraft,
): StopAskingDraft | undefined => {
  if (!isPolicy(draft.policy) || evaluateAction(draft.policy, agentId, action).mode !== "allow") return undefined
  for (const key of draft.stillAsks) {
    const probe = variant(draft.policy, action, key)
    if (probe !== undefined && evaluateAction(draft.policy, agentId, probe).mode === "allow") return undefined
  }
  return draft
}

/**
 * The "Stop asking" drafts for `action`, which `policy` asks about, narrowest
 * reach first; none when the action offers none, the request asks on more
 * than its rules (a fact the gate could not read, an ask label), or no draft
 * would allow it. `credential` is what the request went out with; with
 * none known, an owner the credential map lacks is not listed.
 */
export const stopAskingDrafts = (
  policy: Policy,
  agentId: string,
  action: ClassifiedAction,
  credential: { readonly id: string } | undefined,
  machine?: StopAskingMachineReach,
): ReadonlyArray<StopAskingDraft> => {
  const decision = evaluateAction(policy, agentId, action)
  if (decision.mode !== "ask" || decision.because._tag !== "Rules" || offersNoRule(policy, action)) return []
  if (machine === "thisMachine" && !canScopeRuleToAgent(agentId)) return []
  if (
    (action.action === "label.add" || action.action === "label.remove" || action.action === "label.manage") &&
    isGateLabel(policy, action.targets.label ?? "")
  ) {
    return []
  }
  const owner = ownerOf(action.targets)
  const repo = action.targets.repo
  if (owner === undefined || repo === undefined) return []
  const deciding = decision.because.rules
  const exclusions = ruleExclusions(action)
  const agentWhen: Conditions = machine === "thisMachine" ? { agent: agentId.toLowerCase() } : {}
  const fixed: Conditions = { ...Object.fromEntries(exclusions.map((key) => [key, false])), ...agentWhen }

  if (!policy.owners.includes(owner)) {
    if (action.action === "git.push") {
      const rule: Rule = { action: "git.push", repo: "*", when: { ownerListed: false, forced: false, ...agentWhen }, mode: "allow" }
      const { policy: next, rule: added } = placed(policy, deciding, rule)
      const draft = checked(agentId, action, { reach: "outsideOwners", policy: next, rule: added, stillAsks: ["forced", "defaultBranch"] })
      return draft === undefined ? [] : [draft]
    }
    if (machine === "thisMachine") return []
    // With a credential map, a write on an owner no credential covers is denied (D182): the request's credential gets the owner, if it is free.
    const map = policy.credentials
    const covered = map === undefined || map.some((c) => c.owner === owner)
    if (!covered && (credential === undefined || map.some((c) => c.credential === credential.id))) return []
    const listed: Policy = {
      ...policy,
      owners: [...policy.owners, owner],
      ...(covered || credential === undefined ? {} : { credentials: [...map, { credential: credential.id, owner }] }),
    }
    const draft = checked(agentId, action, { reach: "listOwner", policy: listed, rule: null, stillAsks: [] })
    return draft === undefined ? [] : [draft]
  }

  const when: Conditions = { ...requestConditions(action), ...fixed }
  const hasWhen = Object.keys(when).length > 0
  // N3: a workflow file name belongs to one repo, so reruns never offer owner/* ("all of org").
  const reaches = action.action === "workflow.rerun" ? (["repo"] as const) : (["repo", "owner"] as const)
  return reaches.flatMap((reach) => {
    const rule: Rule = { action: action.action, repo: reach === "repo" ? repo : `${owner}/*`, ...(hasWhen ? { when } : {}), mode: "allow" }
    const { policy: next, rule: added } = placed(policy, deciding, rule)
    const guarded = companionGuards(policy, next, agentId, action, added)
    const draft = checked(agentId, action, {
      reach,
      policy: guarded.policy,
      rule: added,
      stillAsks: [...exclusions, ...guarded.stillAsks],
    })
    return draft === undefined ? [] : [draft]
  })
}
