/**
 * Grants (D26): a signed approval that also covers future matching requests.
 *
 * A grant's scope is an agent, an action, a repo, and the targets that identify
 * what was approved: the PR and its head SHA for a merge, the branch for a
 * push, the label for a label add. Its width (`GrantWidth`) says how many of
 * them it keeps: the exact scope copies them all from the approved action;
 * `anyPr` drops the issue or PR (and its head) but keeps what was done there,
 * such as the label; widening to the whole repo drops them all but the
 * exclusions below, and says so in `wholeRepo`, which the person signs. An
 * exact scope with no targets is never read as a whole-repo one. The approval
 * page offers only the widths `offeredGrantWidths` names.
 *
 * A gate label's add or remove gets only the exact grant, and only on a PR
 * whose head branch is in the repo (spar-10 §2): a wider grant covers fork PRs
 * and PRs opened later, and on a fork's PR every push to the fork would run or
 * merge under the label.
 *
 * Some actions never get a whole-repo grant and pin more than their target
 * (D121, `pinnedGrantTargets`): a merge or auto-merge pins its PR and head, a
 * push to the default branch its commit, a tag push or a release publish its
 * tag and the commit the tag points to, a dispatch its ref and the commit the
 * ref points to, a status its commit and state. An
 * action a bot runs later (a chatops command) or a label rename that relabels
 * every issue carrying the old name is never granted at all.
 *
 * Two widths drop a pin (approval-options §6.5): `anyCommit` keeps the
 * approved branch or PR without its commit, for a push to the default branch
 * and an auto-merge; `anyPr` keeps a merge's or auto-merge's known base
 * without the PR. Each such grant carries its exclusions as targets set to
 * `false` (`grantExclusions`): a push grant never covers a force push, a
 * merge grant never a PR from a fork, and both keep out sensitive paths, but
 * for a grant signed when the page could still let them through. Every rerun grant keeps out a rerun of
 * a tag's run. A fact the gate could not read is not `false`, so the grant
 * does not cover the request.
 *
 * A grant ends at `minutes` or `uses`, whichever comes first, and both must fit
 * under the action's grant cap in the policy. A cap of `none` means the action
 * cannot be granted at all.
 *
 * Grants only turn an `ask` into an `allow`. The authorizer evaluates the policy
 * first; a `deny` stays a `deny` whatever grants exist.
 */
import { Result, Schema } from "effect"
import {
  coveringGrantsWith,
  fitsCap,
  GrantError,
  grantExpiresAt,
  grantGroupContains,
  grantGroupMatches,
  GrantLimit,
  grantSchema,
  grantStatus,
  type GrantStatus,
  type GrantUse,
  useGrant,
} from "../grant"
import { ActionName, actions, type ExclusionKey, exclusionKeys, highImpactPushBranches, isHighImpact } from "./actions"
import { type ClassifiedAction, CommentDeleteKind, CommitSha, ownerOf, RepoName, type Targets } from "./classified-action"
import { globMatches } from "../pattern"
import type { Loophole } from "../policy"
import { type Decision, exclusionFact, grantCapFor, isGateLabel, type Policy } from "./policy"

export { GrantError, grantExpiresAt, grantStatus, type GrantStatus, type GrantUse, useGrant }

/** Targets that identify what a grant covers. Absent keys match anything. */
export const GrantTargets = Schema.Struct({
  pr: Schema.optionalKey(Schema.Int),
  headSha: Schema.optionalKey(CommitSha),
  base: Schema.optionalKey(Schema.String),
  branch: Schema.optionalKey(Schema.String),
  tag: Schema.optionalKey(Schema.String),
  ref: Schema.optionalKey(Schema.String),
  label: Schema.optionalKey(Schema.String),
  environment: Schema.optionalKey(Schema.String),
  workflow: Schema.optionalKey(Schema.String),
  /** A dispatch's inputs: a grant covers the same inputs only. */
  inputs: Schema.optionalKey(Schema.String),
  event: Schema.optionalKey(Schema.String),
  context: Schema.optionalKey(Schema.String),
  secret: Schema.optionalKey(Schema.String),
  author: Schema.optionalKey(Schema.String),
  kind: Schema.optionalKey(CommentDeleteKind),
  /** The commit, only where `pinnedGrantTargets` asks for it (D49, D121). */
  sha: Schema.optionalKey(CommitSha),
  /** The status state, only where `pinnedGrantTargets` asks for it. */
  state: Schema.optionalKey(Schema.String),
  /** An exclusion: the grant covers only pushes that drop no commits. */
  forced: Schema.optionalKey(Schema.Literal(false)),
  /** An exclusion: the grant covers only pushes and PRs that change no sensitive path. */
  sensitive: Schema.optionalKey(Schema.Literal(false)),
  /** An exclusion: the grant covers only PRs whose head branch is in the repo. */
  fork: Schema.optionalKey(Schema.Literal(false)),
  /** An exclusion: the grant covers only reruns of runs that did not run on a tag. */
  tagRun: Schema.optionalKey(Schema.Literal(false)),
})
export type GrantTargets = typeof GrantTargets.Type

/** Targets an exact grant copies whenever the action has them. */
const identifyingKeys = [
  "pr",
  "headSha",
  "base",
  "branch",
  "tag",
  "ref",
  "label",
  "environment",
  "workflow",
  "inputs",
  "event",
  "context",
  "secret",
  "author",
  "kind",
] as const satisfies ReadonlyArray<keyof GrantTargets>

const grantTargetKeys = [...identifyingKeys, "sha", "state"] as const satisfies ReadonlyArray<keyof GrantTargets>
export type GrantTargetKey = (typeof grantTargetKeys)[number]

/**
 * How far a grant reaches, narrowest first: `exact`, the approved action's
 * targets; `anyCommit`, the same without the pinned commit; `anyPr`, the same
 * without the issue or PR it was on; `anyWorkflow`, any workflow's run on this
 * open same-repo PR (for reruns); `anyRef`, the same workflow and trigger on
 * any branch (for reruns); `wholeRepo`, any target in the repo.
 */
export const GrantWidth = Schema.Literals(["exact", "anyCommit", "anyPr", "anyWorkflow", "anyRef", "wholeRepo"])
export type GrantWidth = typeof GrantWidth.Type

/** The pins a width drops: an `anyCommit` grant's commit, an `anyPr` grant's issue or PR and its head. */
const droppedPins = (width: GrantWidth): ReadonlyArray<GrantTargetKey> =>
  width === "anyCommit" ? ["sha", "headSha"] : width === "anyPr" ? ["pr", "headSha"] : []

/** The targets naming the issue or PR a request acts on, which an `anyPr` grant drops. */
const itemKeys: ReadonlyArray<GrantTargetKey> = ["pr", "headSha"]

/** Targets that name what was done on an issue or PR; an `anyPr` grant keeps them, and needs one. */
const kindKeys: ReadonlyArray<GrantTargetKey> = [
  "branch",
  "tag",
  "ref",
  "label",
  "environment",
  "workflow",
  "event",
  "context",
  "secret",
  "author",
  "kind",
]

const isExclusionKey = (key: string): boolean => exclusionKeys.some((exclusion) => exclusion === key)

/**
 * Explicit owner scope (`owner/*`), repo prefix (`owner/prefix*`), or exact
 * repo (`owner/name`) allowed on a `repo.create` grant; never bare `*` or a
 * glob in the owner.
 */
export const RepoCreateGrantScopePattern = Schema.String.check(
  Schema.isPattern(/^[a-z0-9_.-]+\/(?:\*|[a-z0-9_.-]+\*?)$/, {
    message: "expected explicit `owner/*`, `owner/prefix*`, or `owner/name`",
  }),
)

const isExactRepoName = Schema.is(RepoName)

/** Repo-scaffolding actions capped at 15 min / 5 uses with no whole-repo widening. */
const isRepoScaffoldingAction = (action: ActionName): boolean =>
  action === "repo.create" || action === "repo.settings" || action === "repo.protection"

export const GrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: ActionName,
  repo: RepoCreateGrantScopePattern,
  /** The grant covers the action on any target in the repo; `targets` then holds only its exclusions. */
  wholeRepo: Schema.Boolean,
  /**
   * The grant keeps its branch or PR but not the commit the action pins
   * (`anyCommit`), which the person signs. A grant without it that names no
   * commit never covers a request that pins one.
   */
  anyCommit: Schema.optionalKey(Schema.Literal(true)),
  /**
   * For `workflow.rerun`: the grant covers any workflow and trigger on the
   * same open same-repo PR (`anyWorkflow`).
   */
  anyWorkflow: Schema.optionalKey(Schema.Literal(true)),
  /**
   * For `workflow.rerun`: the grant covers the same workflow and trigger on
   * any branch (`anyRef`).
   */
  anyRef: Schema.optionalKey(Schema.Literal(true)),
  targets: GrantTargets,
  limit: GrantLimit,
}).check(
  Schema.makeFilter((scope) => {
    if (scope.action !== "repo.create" && !isExactRepoName(scope.repo)) {
      return "only repo.create grants may use an owner or repo prefix pattern; other grants must name an exact owner/repo"
    }
    if (
      scope.action === "repo.create" &&
      (scope.wholeRepo ||
        Object.keys(scope.targets).length > 0 ||
        scope.anyCommit === true ||
        scope.anyWorkflow === true ||
        scope.anyRef === true)
    ) {
      return "a repo.create grant scopes by explicit owner or repo prefix only, with wholeRepo false and no targets"
    }
    if (
      scope.wholeRepo &&
      (Object.keys(scope.targets).some((key) => !isExclusionKey(key)) ||
        scope.anyCommit === true ||
        scope.anyWorkflow === true ||
        scope.anyRef === true)
    ) {
      return "a whole-repo grant names no targets but its exclusions"
    }
    return undefined
  }),
)
export type GrantScope = typeof GrantScope.Type

export const Grant = grantSchema(GrantScope)
export type Grant = typeof Grant.Type

type GrantableAction = { readonly action: ActionName; readonly targets: Targets }

/** A push the default branch receives; an unknown default branch counts as one. */
const pushesDefaultBranch = (targets: Targets): boolean =>
  targets.defaultBranch === undefined || targets.branch === targets.defaultBranch

/** A push to the default branch or `release/*`, which counts as high-impact (D177). */
export const highImpactPush = (targets: Targets): boolean =>
  pushesDefaultBranch(targets) || highImpactPushBranches.some((pattern) => globMatches(pattern, targets.branch ?? ""))

/** Whether allowing this request counts as high-impact (D177): a high-impact action, or a push to the default branch or `release/*`. */
export const onlyThePerson = (action: Pick<ClassifiedAction, "action" | "targets">): boolean =>
  action.action === "git.push" ? highImpactPush(action.targets) : isHighImpact(action.action)

const isMerge = (action: ActionName): boolean => action === "pr.merge" || action === "pr.auto_merge"

/**
 * The exclusions a grant for this action carries (approval-options §6.5):
 * `fixed` always, `optional` in every grant the page offers now; a grant
 * signed before may have let them through. Every push grant keeps out force
 * pushes and sensitive paths; a merge or auto-merge grant keeps out PRs from
 * forks and sensitive paths; a rerun grant keeps out a rerun of a tag's run,
 * which can publish the tagged commit again (C230).
 */
export const grantExclusions = (
  action: GrantableAction,
): { readonly fixed: ReadonlyArray<ExclusionKey>; readonly optional: ReadonlyArray<ExclusionKey> } => {
  if (action.action === "git.push") return { fixed: ["forced"], optional: ["sensitive"] }
  if (isMerge(action.action)) return { fixed: ["fork"], optional: ["sensitive"] }
  if (action.action === "workflow.rerun") return { fixed: ["tagRun"], optional: [] }
  return { fixed: [], optional: [] }
}

/** What a grant of this action never covers, by the exclusion that keeps it out. */
const keptOutWords = (action: ActionName, key: ExclusionKey): string => {
  switch (key) {
    case "forced":
      return "a push grant never covers a force push"
    case "fork":
      return "a merge grant never covers a PR from a fork"
    case "tagRun":
      return "a rerun grant never covers a run on a tag"
    case "sensitive":
      return action === "git.push"
        ? "a push grant never covers a change to CI, build or dependency files"
        : "a merge grant never covers a PR that changes CI, build or dependency files"
  }
}

/** What scro could not read about a request, by the exclusion that needs it. */
const unreadWords = (key: ExclusionKey): string => {
  switch (key) {
    case "forced":
      return "scro could not tell whether this push drops commits"
    case "fork":
      return "scro could not tell whether this PR comes from a fork"
    case "tagRun":
      return "scro could not tell whether this run was on a tag"
    case "sensitive":
      return "scro could not check every path this changes"
  }
}

/**
 * Why a grant for `action` could not cover `action` itself: an exclusion the
 * grant carries keeps the request out, or the gate could not read its fact.
 * `undefined` when every exclusion but those in `letThrough` holds. A stored
 * grant is checked by its own exclusions instead (`grantCovers`), since one
 * signed before may let sensitive paths through.
 */
const exclusionIssue = (action: GrantableAction, letThrough: ReadonlyArray<ExclusionKey>): string | undefined => {
  const { fixed, optional } = grantExclusions(action)
  const kept = [...fixed, ...optional.filter((key) => !letThrough.includes(key))]
  const met = kept.find((key) => exclusionFact(action, key) === true)
  if (met !== undefined) return keptOutWords(action.action, met)
  const unread = kept.find((key) => exclusionFact(action, key) === undefined)
  return unread === undefined ? undefined : `${unreadWords(unread)}, and ${keptOutWords(action.action, unread)}`
}

/**
 * The loophole warning (glossary) a grant of `scope` needs, if any. A rerun
 * grant keeps out a tag's runs (C251), so once it names the workflow and the
 * trigger it does what the rerun's narrower rule asks: it needs no warning
 * for a `pull_request` run, which repeats CI the agent can start by pushing
 * (D123), and the risk alone for a run of any other trigger, which can
 * redeploy.
 */
export const grantLoophole = (scope: Pick<GrantScope, "action" | "targets">): Loophole | undefined => {
  const { loophole } = actions[scope.action]
  if (loophole === undefined || scope.action !== "workflow.rerun") return loophole
  const { workflow, event, tagRun } = scope.targets
  if (workflow === undefined || event === undefined || tagRun !== false) return loophole
  return event === "pull_request" ? undefined : { risk: loophole.risk }
}

/**
 * The targets a grant must pin for this action (D121), beyond those it names:
 * a merge or auto-merge its PR and head, a push to the default branch its
 * branch and commit, a tag push or a release publish its tag and the commit
 * the tag points to, a dispatch its ref and the commit the ref points to
 * (spar-10 §1a), a status its commit and state. A whole-repo grant pins
 * nothing, so these actions never get one.
 */
export const pinnedGrantTargets = (action: GrantableAction): ReadonlyArray<GrantTargetKey> => {
  switch (action.action) {
    case "pr.merge":
    case "pr.auto_merge":
      return ["pr", "headSha"]
    case "git.push":
      return pushesDefaultBranch(action.targets) ? ["branch", "sha"] : []
    case "tag.push":
    case "release.publish":
      return ["tag", "sha"]
    case "workflow.dispatch":
      return ["ref", "sha"]
    case "status.set":
      return ["sha", "state"]
    default:
      return []
  }
}

/**
 * Why a gate label's add or remove gets no grant of this width (spar-10 §2):
 * only the exact one, on a PR whose head branch is in the repo.
 */
const gateLabelIssue = (action: GrantableAction, label: string, width: GrantWidth): string | undefined => {
  const { repo, pr, headRepo } = action.targets
  const gate = `a grant for the gate label ${JSON.stringify(label)}`
  if (width !== "exact") {
    return `${gate} covers this pull request only; a wider one would cover any PR in ${repo ?? "the repo"}, fork PRs and PRs opened later included`
  }
  if (pr === undefined) return `${gate} covers one pull request, and this request names none`
  if (headRepo === undefined) {
    return `${gate} covers only a pull request whose head branch is in ${repo ?? "the repo"}, and scro could not tell that #${pr} is one; approve each label`
  }
  return headRepo === repo
    ? undefined
    : `the head branch of #${pr} is in the fork ${headRepo}, and ${gate} would cover it after every push to that fork; approve each label`
}

/**
 * Why `action` can get no grant of this width, or `undefined` when it can.
 * `grantScopeFor` and `grantCovers` enforce it; the approval page offers
 * fewer widths still (`offeredGrantWidths`). The policy says which labels
 * are gate labels.
 */
export const grantWidthIssue = (
  policy: Pick<Policy, "gateLabels">,
  action: GrantableAction,
  width: GrantWidth,
): string | undefined => {
  const { command, renamedFrom, label } = action.targets
  const trigger = action.targets.bot ?? command
  if (trigger !== undefined) {
    return `a bot runs ${action.action} later for the command ${JSON.stringify(trigger)}, on whatever it finds then; approve each comment`
  }
  if (renamedFrom !== undefined) {
    return `the rename puts ${JSON.stringify(label ?? "")} on every issue and PR labeled ${JSON.stringify(renamedFrom)}; approve each rename`
  }
  // A fork PR's run, or a run without a workflow file, names no branch: a grant would keep no branch, so it would cover the workflow on every branch, and scro cannot tell such a run from a tag's.
  if (action.action === "workflow.rerun" && action.targets.ref === undefined) {
    return "GitHub names no branch for the run this reruns, as for a fork PR's run, so scro cannot tell whether it ran on a tag; approve each rerun"
  }
  if (width === "anyWorkflow") {
    if (action.action !== "workflow.rerun") return `a ${action.action} grant has no width for any workflow`
    if (action.targets.pr === undefined) {
      return "this workflow run matches no open pull request in the repo, so scro cannot offer a grant for this PR"
    }
    return undefined
  }
  if (width === "anyRef") {
    if (action.action !== "workflow.rerun") return `a ${action.action} grant has no width for any branch`
    if (action.targets.workflow === undefined || action.targets.event === undefined) {
      return "a rerun grant for any branch needs both the workflow and the triggering event"
    }
    return undefined
  }
  if (width === "anyPr" && action.action === "workflow.rerun") {
    return "a rerun grant cannot drop the pull request while keeping its branch"
  }
  if ((action.action === "label.add" || action.action === "label.remove") && label !== undefined && isGateLabel(policy, label)) {
    return gateLabelIssue(action, label, width)
  }
  if (width === "wholeRepo" && isRepoScaffoldingAction(action.action)) {
    return `${action.action} is never granted with wholeRepo widening`
  }
  const mergeIntoBase = isMerge(action.action) && action.targets.base !== undefined
  if (width === "anyPr" && !kindKeys.some((key) => action.targets[key] !== undefined) && !mergeIntoBase) {
    return `a ${action.action} grant for any issue or PR would cover anything in the repo`
  }
  if (width === "anyPr" && isMerge(action.action) && action.targets.pr === undefined) {
    return `a ${action.action} grant needs a request that names its PR`
  }
  if (width === "wholeRepo" && action.action === "git.push" && highImpactPush(action.targets)) {
    return "git.push to the default branch or release/* is never granted for a whole repo"
  }
  const pinned = pinnedGrantTargets(action)
  if (width === "anyCommit") {
    const dropsCommit = pinned.some((key) => key === "sha" || key === "headSha")
    if (!dropsCommit || (action.action !== "git.push" && action.action !== "pr.auto_merge")) {
      return `a ${action.action} grant keeps its commit pin, so it has no width for any commit`
    }
  }
  if (pinned.length === 0) return undefined
  if (width === "wholeRepo") {
    return `${action.action} is never granted for a whole repo`
  }
  if (width === "anyPr" && pinned.some((key) => itemKeys.includes(key)) && !isMerge(action.action)) {
    return `a ${action.action} grant pins its PR and head commit`
  }
  const missing = pinned.filter((key) => !droppedPins(width).includes(key) && action.targets[key] === undefined)
  return missing.length === 0
    ? undefined
    : `a ${action.action} grant pins its ${missing.join(" and ")}, which this request does not name`
}

/** The targets an exact-scope grant copies from an approved action (D26, D121). */
export const grantTargetsOf = (action: GrantableAction): GrantTargets => {
  const out: { -readonly [K in keyof GrantTargets]: GrantTargets[K] } = {}
  for (const key of [...identifyingKeys, ...pinnedGrantTargets(action)]) {
    if (key === "pr") {
      if (action.targets.pr !== undefined) out.pr = action.targets.pr
    } else if (key === "kind") {
      if (action.targets.kind !== undefined) out.kind = action.targets.kind
    } else {
      const value = action.targets[key]
      if (value !== undefined) out[key] = value
    }
  }
  return out
}

/** The targets a grant of `width` keeps from the approved action, before its exclusions. */
export const grantTargetsFor = (action: GrantableAction, width: GrantWidth): GrantTargets => {
  if (width === "wholeRepo") return {}
  const exact = grantTargetsOf(action)
  if (width === "exact") return exact
  if (width === "anyCommit") {
    const { sha: _sha, headSha: _headSha, ...rest } = exact
    return rest
  }
  if (width === "anyWorkflow") {
    return exact.pr === undefined ? {} : { pr: exact.pr }
  }
  if (width === "anyRef") {
    return {
      ...(exact.workflow === undefined ? {} : { workflow: exact.workflow }),
      ...(exact.event === undefined ? {} : { event: exact.event }),
    }
  }
  const { pr: _pr, headSha: _headSha, ...rest } = exact
  return rest
}

/** The exclusion targets of a grant: each of `grantExclusions` but those in `letThrough`, as `false`. */
const exclusionTargets = (action: GrantableAction, letThrough: ReadonlyArray<ExclusionKey>): GrantTargets => {
  const { fixed, optional } = grantExclusions(action)
  const out: { -readonly [K in ExclusionKey]?: false } = {}
  for (const key of [...fixed, ...optional.filter((k) => !letThrough.includes(k))]) out[key] = false
  return out
}

/**
 * The widths `grantWidthIssue` allows, narrowest first, that cover more than
 * the narrower one before them and pin no commit.
 * A width that pins a commit is never offered: a merge at one head, a push
 * of one commit to the default branch, a dispatch at one commit or a status
 * on one commit (D121) could only let this same change through again, which
 * approving once does. A push to the default branch and an auto-merge get
 * `anyCommit` instead, merges `anyPr` into their base; tags, dispatches and
 * statuses keep their pins, so they get no grant.
 */
const widthsWithoutCommit = (
  policy: Pick<Policy, "gateLabels">,
  action: GrantableAction,
): ReadonlyArray<GrantWidth> => {
  const offered: Array<{ readonly width: GrantWidth; readonly scope: GrantScope }> = []
  const anyLimit: GrantLimit = { minutes: 1, uses: 1 }
  for (const width of GrantWidth.literals) {
    if (grantWidthIssue(policy, action, width) !== undefined) continue
    const targets = grantTargetsFor(action, width)
    if (targets.sha !== undefined || targets.headSha !== undefined) continue
    const scope: GrantScope = {
      agentId: "probe",
      action: action.action,
      repo: action.targets.repo ?? "o/r",
      wholeRepo: width === "wholeRepo",
      ...(width === "anyCommit" ? { anyCommit: true } : {}),
      ...(width === "anyWorkflow" ? { anyWorkflow: true } : {}),
      ...(width === "anyRef" ? { anyRef: true } : {}),
      targets,
      limit: anyLimit,
    }
    if (offered.some((prev) => grantContains(prev.scope, scope) && grantContains(scope, prev.scope))) continue
    offered.push({ width, scope })
  }
  return offered.map((entry) => entry.width)
}

/**
 * The widths the approval page offers, narrowest first (`widthsWithoutCommit`).
 * Each one's grant covers the request it is offered on: a request that an
 * exclusion keeps out, or that names no repo, gets none.
 */
export const offeredGrantWidths = (
  policy: Pick<Policy, "gateLabels">,
  action: GrantableAction,
): ReadonlyArray<GrantWidth> =>
  action.action === "repo.create" || action.targets.repo === undefined || exclusionIssue(action, []) !== undefined
    ? []
    : widthsWithoutCommit(policy, action)

/**
 * Why the approval page offers no grant for `action`: that an exclusion
 * keeps the request out of every width it could get, why even the exact
 * grant is impossible, that it would pin a commit, or that its grant cap is
 * `none`.
 */
export const noGrantReason = (
  policy: Pick<Policy, "gateLabels"> & Partial<Pick<Policy, "grantCaps">>,
  action: GrantableAction,
): string | undefined => {
  if (action.action === "repo.create") {
    return "creating one repository cannot be repeated as a single-request grant; approve each creation or use a scoped grant bundle"
  }
  const capOf = (width?: GrantWidth) =>
    policy.grantCaps === undefined ? actions[action.action].grantCap : grantCapFor({ grantCaps: policy.grantCaps }, action.action, width)
  const offered = offeredGrantWidths(policy, action)
  if (offered.length > 0) {
    return offered.every((width) => capOf(width) === "none")
      ? `${action.action} gets no grant: each request needs its own approval`
      : undefined
  }
  if (widthsWithoutCommit(policy, action).length > 0) {
    if (action.targets.repo === undefined) {
      return capOf() === "none"
        ? `${action.action} gets no grant: each request needs its own approval`
        : "a grant covers one repo, and this request names none"
    }
    return exclusionIssue(action, [])
  }
  const issue = grantWidthIssue(policy, action, "exact")
  if (issue !== undefined) return issue
  const exact = grantTargetsFor(action, "exact")
  if (exact.sha !== undefined || exact.headSha !== undefined) {
    return `a ${action.action} grant pins this commit, so it could only let this same change through again, which approving once does`
  }
  if (capOf() !== "none" && action.targets.repo === undefined) return "a grant covers one repo, and this request names none"
  return capOf() === "none" ? `${action.action} gets no grant: each request needs its own approval` : undefined
}

/**
 * The grant scope for an approved action without the policy check: the
 * approval page builds the scope the person signs with it, and `grantScopeFor`
 * checks it against the policy. `letThrough` names the optional exclusions
 * the person left out. `undefined` when the action has no repo.
 */
export const grantScopeOf = (options: {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: GrantableAction
  readonly limit: GrantLimit
  readonly width: GrantWidth
  readonly letThrough?: ReadonlyArray<ExclusionKey>
}): GrantScope | undefined => {
  const { agentId, groupId, action, limit, width } = options
  if (action.targets.repo === undefined) return undefined
  return {
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    action: action.action,
    repo: action.targets.repo,
    wholeRepo: width === "wholeRepo",
    ...(width === "anyCommit" ? { anyCommit: true } : {}),
    ...(width === "anyWorkflow" ? { anyWorkflow: true } : {}),
    ...(width === "anyRef" ? { anyRef: true } : {}),
    targets: { ...grantTargetsFor(action, width), ...exclusionTargets(action, options.letThrough ?? []) },
    limit,
  }
}

/**
 * Builds a grant scope for an approved action and checks it against the policy:
 * the action must have a grant cap, the limit must fit under it, the width
 * must be one `grantWidthIssue` allows, and no exclusion the grant carries may
 * keep the action itself out.
 */
export const grantScopeFor = (
  policy: Policy,
  options: {
    readonly agentId: string
    readonly groupId?: string | undefined
    readonly action: GrantableAction
    readonly limit: GrantLimit
    readonly width: GrantWidth
    readonly letThrough?: ReadonlyArray<ExclusionKey>
  },
): Result.Result<GrantScope, GrantError> => {
  const { action, limit, width } = options
  const cap = grantCapFor(policy, action.action, width)
  if (cap === "none") {
    return Result.fail(
      new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted` }),
    )
  }
  const issue = grantWidthIssue(policy, action, width)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(
      new GrantError({
        reason: "cap-exceeded",
        message: `${action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses`,
      }),
    )
  }
  const optional = grantExclusions(action).optional
  if ((options.letThrough ?? []).some((key) => !optional.includes(key))) {
    return Result.fail(new GrantError({ reason: "not-grantable", message: `a ${action.action} grant keeps every exclusion it cannot leave out` }))
  }
  const scope = grantScopeOf(options)
  if (scope === undefined) return Result.fail(new GrantError({ reason: "no-repo", message: "a grant needs a repo" }))
  const excluded = exclusionIssue(action, options.letThrough ?? [])
  return excluded === undefined ? Result.succeed(scope) : Result.fail(new GrantError({ reason: "not-grantable", message: excluded }))
}

/**
 * The width a grant has for one action: whole-repo, any commit, any workflow,
 * any ref, `anyPr` when it keeps no issue or PR and the action names one, else
 * exact.
 */
const widthFor = (scope: GrantScope, action: GrantableAction): GrantWidth => {
  if (scope.wholeRepo) return "wholeRepo"
  if (scope.anyCommit === true) return "anyCommit"
  if (scope.anyWorkflow === true) return "anyWorkflow"
  if (scope.anyRef === true) return "anyRef"
  return action.targets.pr !== undefined && scope.targets.pr === undefined ? "anyPr" : "exact"
}

/**
 * Whether an active grant covers one classified action: same agent, action and
 * repo, every grant target equal to the action's, no unresolved targets, the
 * grant still fits under the policy's current cap for the action, and the grant
 * is of a width the action may have (`grantWidthIssue`) with every target the
 * action needs pinned. A grant made before the default branch moved, before
 * D121, or before a gate label lost its wider grants (spar-10 §2) therefore
 * stops covering what it may no longer cover.
 */
/** Whether `scope.repo` covers `action`: exact `owner/repo` for all actions except `repo.create`, which also matches explicit `owner/*` and `owner/prefix*`. */
const grantRepoCovers = (scope: Pick<GrantScope, "action" | "repo">, action: GrantableAction): boolean => {
  if (scope.action !== "repo.create") return scope.repo === action.targets.repo
  if (scope.repo.endsWith("/*")) return ownerOf(action.targets) === scope.repo.slice(0, -2)
  if (action.targets.repo === undefined) return false
  return globMatches(scope.repo, action.targets.repo)
}

/** Whether `outer.repo` covers every repo `inner.repo` covers. */
const grantRepoContains = (
  outer: Pick<GrantScope, "action" | "repo">,
  inner: Pick<GrantScope, "action" | "repo">,
): boolean => {
  if (outer.action !== "repo.create") return outer.repo === inner.repo
  if (outer.repo === inner.repo) return true
  if (outer.repo.endsWith("*")) {
    const prefix = outer.repo.slice(0, -1)
    const innerBase = inner.repo.endsWith("*") ? inner.repo.slice(0, -1) : inner.repo
    return innerBase.startsWith(prefix)
  }
  return false
}

const grantRepoOverlaps = (
  a: Pick<GrantScope, "action" | "repo">,
  b: Pick<GrantScope, "action" | "repo">,
): boolean => grantRepoContains(a, b) || grantRepoContains(b, a)

export const grantCovers = (
  policy: Policy,
  grant: Grant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: ClassifiedAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  const width = widthFor(scope, action)
  return (
    grantStatus(grant, request.now) === "active" &&
    fitsCap(scope.limit, grantCapFor(policy, scope.action, width)) &&
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    scope.action === action.action &&
    grantRepoCovers(scope, action) &&
    action.unresolved.length === 0 &&
    grantWidthIssue(policy, action, width) === undefined &&
    pinnedGrantTargets(action).every((key) => droppedPins(width).includes(key) || scope.targets[key] !== undefined) &&
    grantTargetKeys.every((key) => {
      const want = scope.targets[key]
      return want === undefined || want === action.targets[key]
    }) &&
    grantExclusions(action).fixed.every((key) => scope.targets[key] === false) &&
    exclusionKeys.every((key) => scope.targets[key] === undefined || exclusionFact(action, key) === false)
  )
}

/**
 * The targets every request a scope covers pins (`pinnedGrantTargets`), read
 * from the scope alone. A push pins its branch and commit only on the
 * default branch, which a scope does not name, so a push scope shows it by
 * what only a default-branch push grant has: a commit, or `anyCommit`.
 */
const pinsOf = (scope: GrantScope): ReadonlyArray<GrantTargetKey> =>
  scope.action === "git.push"
    ? scope.anyCommit === true || scope.targets.sha !== undefined
      ? ["branch", "sha"]
      : []
    : pinnedGrantTargets({ action: scope.action, targets: {} })

/** The width a scope has for requests that pin `pins`, as `widthFor` reads it for one request. */
const widthAmong = (scope: GrantScope, pins: ReadonlyArray<GrantTargetKey>): GrantWidth => {
  if (scope.wholeRepo) return "wholeRepo"
  if (scope.anyCommit === true) return "anyCommit"
  if (scope.anyWorkflow === true) return "anyWorkflow"
  if (scope.anyRef === true) return "anyRef"
  return pins.includes("pr") && scope.targets.pr === undefined ? "anyPr" : "exact"
}

/** Whether `branch` matches a high-impact push branch pattern such as `release/*`. */
const isHighImpactBranch = (branch: string | undefined): boolean =>
  branch !== undefined && highImpactPushBranches.some((pattern) => globMatches(pattern, branch))

/**
 * Whether `outer` covers every request `inner` covers (in-force-now §4.2):
 * the same agent, action and repo; every target `outer` names, `inner` names
 * with the same value; every target `inner`'s requests pin, `outer` names or
 * drops by its width, as `grantCovers` asks of a request; and every exclusion
 * `outer` keeps out, `inner` keeps out too. So a grant for any branch but
 * the default or `release/*` contains no grant for pushes to those branches,
 * which it never covers. Limits are left out: a new yes replaces a contained
 * one that would have lasted longer, which fails closed, one more ask at worst.
 */
export const grantContains = (outer: GrantScope, inner: GrantScope): boolean => {
  if (outer.action === "git.push" && outer.wholeRepo && isHighImpactBranch(inner.targets.branch)) return false
  const pins = pinsOf(inner)
  return (
    outer.agentId.toLowerCase() === inner.agentId.toLowerCase() &&
    grantGroupContains(outer.groupId, inner.groupId) &&
    outer.action === inner.action &&
    grantRepoContains(outer, inner) &&
    grantTargetKeys.every((key) => outer.targets[key] === undefined || outer.targets[key] === inner.targets[key]) &&
    pins.every((key) => outer.targets[key] !== undefined || droppedPins(widthAmong(outer, pins)).includes(key)) &&
    exclusionKeys.every((key) => outer.targets[key] !== false || inner.targets[key] === false)
  )
}

/**
 * Whether there is any request both `a` and `b` would cover (approval-scopes
 * §6.5, Q7): same agent (with compatible groups), action and repo; no target
 * named by both with different values; for pushes, both or neither are
 * default-branch grants and a whole-repo push grant does not overlap a
 * `release/*` branch grant; and every pin required by either is named or
 * dropped by both.
 */
export const grantOverlaps = (a: GrantScope, b: GrantScope): boolean => {
  if (a.agentId.toLowerCase() !== b.agentId.toLowerCase()) return false
  if (!grantGroupContains(a.groupId, b.groupId) && !grantGroupContains(b.groupId, a.groupId)) return false
  if (a.action !== b.action || !grantRepoOverlaps(a, b)) return false
  if (grantTargetKeys.some((key) => a.targets[key] !== undefined && b.targets[key] !== undefined && a.targets[key] !== b.targets[key])) {
    return false
  }
  if (a.action === "git.push") {
    const aDefault = a.anyCommit === true || a.targets.sha !== undefined
    const bDefault = b.anyCommit === true || b.targets.sha !== undefined
    if (aDefault !== bDefault) return false
    if ((a.wholeRepo && isHighImpactBranch(b.targets.branch)) || (b.wholeRepo && isHighImpactBranch(a.targets.branch))) {
      return false
    }
  }
  const pins = [...new Set([...pinsOf(a), ...pinsOf(b)])]
  const aWidth = widthAmong(a, pins)
  const bWidth = widthAmong(b, pins)
  return pins.every(
    (key) =>
      (a.targets[key] !== undefined || droppedPins(aWidth).includes(key)) &&
      (b.targets[key] !== undefined || droppedPins(bWidth).includes(key)),
  )
}

/**
 * The exclusions that alone keep `scope` from covering `action` of
 * `agentId` (in-force-now §3.2, "Not covered by …"): the same agent, action
 * and repo, every target it names the action has, and the pins its width
 * needs, but an exclusion it keeps out that the action may have. Empty when
 * the grant covers the action, or misses it for another reason.
 */
export const excludedBy = (scope: GrantScope, request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: ClassifiedAction }): ReadonlyArray<ExclusionKey> => {
  const { action } = request
  const near =
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    scope.action === action.action &&
    grantRepoCovers(scope, action) &&
    !(scope.action === "git.push" && scope.wholeRepo && highImpactPush(action.targets)) &&
    pinnedGrantTargets(action).every((key) => droppedPins(widthFor(scope, action)).includes(key) || scope.targets[key] !== undefined) &&
    grantTargetKeys.every((key) => scope.targets[key] === undefined || scope.targets[key] === action.targets[key])
  return near ? exclusionKeys.filter((key) => scope.targets[key] === false && exclusionFact(action, key) !== false) : []
}

/**
 * Turns an `ask` decision into the grants that cover it: each covering grant
 * once, with the uses it spends, one per `ask` action it covers (`coveringGrantsWith`).
 */
export const coveringGrants = (
  policy: Policy,
  decision: Decision,
  grants: ReadonlyArray<Grant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: Grant, action: ClassifiedAction) => grantCovers(policy, grant, { ...request, action }), decision, grants)
