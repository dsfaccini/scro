// What a grant covers, in plain words, for the approval page, the activity
// page and the audit log. Identifiers show invisible characters (D73).
import {
  exclusionKeys,
  type GrantScope,
  type GrantTargets,
  revealInvisible,
  type StillAsksKey,
} from "@scro/core/github"

const short = (sha: string) => sha.slice(0, 7)

/** The grant's targets as phrases: `label deploy-staging`, `on #12 at head 0404040`. */
const grantTargetPhrases = (targets: GrantTargets): ReadonlyArray<string> => {
  const shown = (value: string) => revealInvisible(value)
  const phrases: Array<string> = []
  if (targets.label !== undefined) phrases.push(`label ${shown(targets.label)}`)
  if (targets.branch !== undefined) phrases.push(`branch ${shown(targets.branch)}`)
  if (targets.tag !== undefined) phrases.push(`tag ${shown(targets.tag)}`)
  if (targets.workflow !== undefined) phrases.push(`workflow ${shown(targets.workflow)}`)
  if (targets.ref !== undefined) phrases.push(`on ref ${shown(targets.ref)}`)
  if (targets.inputs !== undefined) phrases.push(`with inputs ${shown(targets.inputs)}`)
  if (targets.event !== undefined) phrases.push(`for runs of ${shown(targets.event)}`)
  if (targets.environment !== undefined) phrases.push(`environment ${shown(targets.environment)}`)
  if (targets.context !== undefined) phrases.push(`status check ${shown(targets.context)}`)
  if (targets.state !== undefined) phrases.push(`state ${shown(targets.state)}`)
  if (targets.secret !== undefined) phrases.push(`secret ${shown(targets.secret)}`)
  if (targets.kind !== undefined) phrases.push(targets.kind === "minimize" ? "minimize" : "permanent delete")
  if (targets.author !== undefined) phrases.push(`by ${shown(targets.author)}`)
  if (targets.base !== undefined) phrases.push(`into ${shown(targets.base)}`)
  if (targets.pr !== undefined) {
    phrases.push(targets.headSha === undefined ? `on #${targets.pr}` : `on #${targets.pr} at head ${short(targets.headSha)}`)
  }
  if (targets.sha !== undefined) phrases.push(`at commit ${short(targets.sha)}`)
  return phrases
}

/** The phrases as one: `label deploy-staging on #12`. */
export const grantTargetText = (targets: GrantTargets): string => grantTargetPhrases(targets).join(" ")

/**
 * A grant's scope in one line: `label.add in acme/web: label deploy-staging
 * on #12`. A whole-repo grant says so; an exact grant without targets covers
 * every such request in the repo too, and says that. A label grant that keeps
 * no issue or PR says it covers any, fork PRs and PRs opened later included.
 */
export const grantScopeText = (scope: Pick<GrantScope, "action" | "repo" | "wholeRepo" | "targets">): string => {
  if (scope.action === "repo.create") {
    if (scope.repo.endsWith("/*")) return `repo.create under ${scope.repo}`
    if (scope.repo.endsWith("*")) return `repo.create matching ${scope.repo}`
    return `repo.create ${scope.repo}`
  }
  const text = grantTargetText(scope.targets)
  const still = grantStillAsks(scope)
  const asks = still.length === 0 ? "" : `; still asks: ${still.join(", ")}`
  if (scope.wholeRepo || text === "") return `${scope.action} on anything in ${scope.repo}${asks}`
  const labels = scope.action === "label.add" || scope.action === "label.remove"
  const anyPr = labels && scope.targets.pr === undefined ? " on any issue or PR, fork PRs and PRs opened later included" : ""
  return `${scope.action} in ${scope.repo}: ${text}${anyPr}${asks}`
}

/** What a grant lets the agent do without asking, after "may": `push to main of pydantic/pydantic-ai`. */
export const grantReach = (
  scope: Pick<GrantScope, "action" | "repo" | "wholeRepo" | "anyCommit" | "anyWorkflow" | "anyRef" | "targets">,
): string => {
  const { action, repo, targets } = scope
  const shown = (value: string) => revealInvisible(value)
  switch (action) {
    case "git.push":
      return scope.wholeRepo || targets.branch === undefined
        ? `push to any branch of ${repo} but its default branch or release/*`
        : `push to ${shown(targets.branch)} of ${repo}`
    case "pr.merge":
      return targets.pr === undefined
        ? `merge any PR into ${shown(targets.base ?? "")} of ${repo}`
        : `merge #${targets.pr} of ${repo}`
    case "pr.auto_merge":
      if (targets.pr === undefined) return `turn on auto-merge for any PR into ${shown(targets.base ?? "")} of ${repo}`
      return `turn on auto-merge for #${targets.pr} of ${repo}${scope.anyCommit === true ? " at any head" : ""}`
    case "workflow.rerun": {
      if (scope.wholeRepo) return `rerun any workflow in ${repo}`
      if (scope.anyWorkflow === true && targets.pr !== undefined) return `rerun any workflow on #${targets.pr} of ${repo}`
      const event = targets.event === undefined ? "" : ` started by ${shown(targets.event)}`
      if (scope.anyRef === true && targets.workflow !== undefined) return `rerun ${shown(targets.workflow)}${event} on any branch of ${repo}`
      if (targets.workflow !== undefined && targets.pr !== undefined) return `rerun ${shown(targets.workflow)}${event} on #${targets.pr} of ${repo}`
      return `do ${grantScopeText(scope)}`
    }
    case "comment.delete": {
      if (scope.wholeRepo) return `delete or minimize any comment in ${repo}`
      const verb = targets.kind === "minimize" ? "minimize" : targets.kind === "delete" ? "permanently delete" : "delete or minimize"
      const by = targets.author === undefined ? "" : ` by ${shown(targets.author)}`
      const on = targets.pr === undefined ? "" : ` on #${targets.pr}`
      return `${verb} comments${by}${on} in ${repo}`
    }
    case "review.dismiss": {
      if (scope.wholeRepo) return `dismiss or delete any review of any pull request in ${repo}`
      const by = targets.author === undefined ? "" : ` by ${shown(targets.author)}`
      const on = targets.pr === undefined ? " of any pull request" : ` of pull request ${targets.pr}`
      return `dismiss or delete any review${by}${on} in ${repo}`
    }
    case "repo.create":
      if (repo.endsWith("/*")) return `create repositories under ${repo.slice(0, -2)}`
      if (repo.endsWith("*")) return `create repositories matching ${repo}`
      return `create repository ${repo}`
    default:
      return `do ${grantScopeText(scope)}`
  }
}

/** What a grant or rule of `action` still asks for, by exclusion or guard: `force pushes`, `moving an existing tag`. */
export const stillAsksWords = (action: string, key: StillAsksKey): string => {
  switch (key) {
    case "forced":
      return action === "tag.push" ? "moving an existing tag" : "force pushes"
    case "sensitive":
      return action === "git.push" ? "pushes that change CI, build or dependency files" : "PRs that change CI, build or dependency files"
    case "fork":
      return "PRs from forks"
    case "tagRun":
      return "reruns of runs on a tag"
    case "defaultBranch":
      return action === "pr.merge" || action === "pr.auto_merge"
        ? "PRs into the default branch"
        : "pushes to a repo's default branch or release/*"
    case "releaseBase":
      return "PRs into release/*"
    case "releaseTags":
      return "release tags (v*)"
    case "gateLabels":
      return "ask labels"
    case "humanReviewer":
      return "reviews by people"
    case "permanentDelete":
      return "permanent comment deletions"
    case "otherAuthors":
      return action === "review.dismiss" ? "reviews by other people" : "comments by other people"
  }
}

/** The exclusions a grant scope names, as `still asks` phrases. */
export const grantStillAsks = (scope: Pick<GrantScope, "action" | "targets">): ReadonlyArray<string> =>
  exclusionKeys.flatMap((key) => (scope.targets[key] === false ? [stillAsksWords(scope.action, key)] : []))
