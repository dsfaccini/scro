/**
 * What a GitHub request, a grant of it and a "From now on" rule do, as the
 * parts of the approval sentence (`@scro/core`'s `sentence`), after the
 * machine's name: `merge pull request 12 into main of octo/hello`. A grant's
 * parts come from its scope only, so they never say less than it covers.
 */
import { approvalTitle, choice, fact, type Sentence, sentence, shownName, titleWords } from "@scro/core"
import { actions, type GrantScope, grantScopeOf, type Intent, intentOperationWords, revealInvisible } from "@scro/core/github"
import { grantTargetText } from "../../lib/grant-words"
import { askedAction } from "./grant-offer"

type Reach = Pick<GrantScope, "action" | "repo" | "wholeRepo" | "anyCommit" | "anyWorkflow" | "anyRef" | "targets">

const pullRequest = (pr: number | undefined) => choice("pr", pr === undefined ? "any pull request" : `pull request ${pr}`)
const item = (pr: number | undefined) => choice("pr", pr === undefined ? "any issue or pull request, forks and later ones included" : `#${pr}`)

/**
 * What an action does to a pull request, in words that end where its name
 * follows: `any` for a grant or a rule, from every operation the action takes,
 * and `once` for a request, where the action has one operation only.
 */
const pullWords: Partial<Readonly<Record<GrantScope["action"], { readonly any: string; readonly once?: string }>>> = {
  "pr.edit": { any: "edit, change the reviewers of, archive, or take out of auto-merge or the merge queue," },
  "pr.retarget": { any: "change the base branch of", once: "change the base branch of" },
  "pr.close": { any: "close", once: "close" },
  "pr.reopen": { any: "reopen", once: "reopen" },
  "pr.update_branch": { any: "merge the base branch into, or rebase, the branch of" },
  "review.comment": { any: "comment on or review, without approving, or edit or delete a pending review of," },
  "review.request_changes": { any: "request changes on", once: "request changes on" },
  "review.approve": { any: "approve", once: "approve" },
  "review.resolve_thread": { any: "resolve or reopen review threads of" },
}

/** The sentence of a scope; `operation` is what the request does, in words, for an action with no words of its own. */
const scopeSentence = (scope: Reach, operation: string, request = false): Sentence => {
  const { action, targets } = scope
  const repo = fact(scope.repo)
  switch (action) {
    case "repo.create":
      if (scope.repo.endsWith("/*")) return sentence`create repositories under ${fact(scope.repo.slice(0, -2))}`
      if (scope.repo.endsWith("*")) return sentence`create repositories matching ${fact(scope.repo)}`
      return sentence`create repository ${fact(scope.repo)}`
    case "git.push":
      return sentence`push to ${choice("branch", scope.wholeRepo || targets.branch === undefined ? "any branch but the default branch or release/*" : targets.branch)} of ${repo}`
    case "branch.delete":
      return sentence`delete ${choice("target", scope.wholeRepo || targets.branch === undefined ? "any branch" : `branch ${shownName(targets.branch)}`)} of ${repo}`
    case "tag.push": {
      const commit = scope.wholeRepo || targets.sha === undefined ? [] : sentence` at commit ${fact(targets.sha.slice(0, 7))}`
      return sentence`push ${choice("target", scope.wholeRepo || targets.tag === undefined ? "any tag" : `tag ${shownName(targets.tag)}`)}${commit} to ${repo}`
    }
    case "tag.delete":
      return sentence`delete ${choice("target", scope.wholeRepo || targets.tag === undefined ? "any tag" : `tag ${shownName(targets.tag)}`)} in ${repo}`
    case "label.manage": {
      if (scope.wholeRepo || targets.label === undefined) {
        return sentence`create, rename or delete ${choice("target", "any label")} in ${repo}`
      }
      const verb = request
        ? operation.replace(/\b(?:a\s+)?(?:repo\s+)?label\b$/i, "").trim() || "manage"
        : "create, rename or delete"
      return sentence`${choice("operation", verb)} ${choice("target", `label ${shownName(targets.label)}`)} in ${repo}`
    }
    case "pr.merge":
      return sentence`merge ${pullRequest(targets.pr)} into ${fact(targets.base ?? "any branch")} of ${repo}`
    case "pr.auto_merge":
      return sentence`turn on auto-merge for ${pullRequest(targets.pr)}${scope.anyCommit === true ? sentence` ${fact("at any head")}` : []} into ${fact(targets.base ?? "any branch")} of ${repo}`
    case "label.add":
    case "label.remove": {
      if (scope.wholeRepo || targets.label === undefined) break
      const label = fact(shownName(targets.label))
      return action === "label.add"
        ? sentence`add the label ${label} to ${item(targets.pr)} in ${repo}`
        : sentence`remove the label ${label} from ${item(targets.pr)} in ${repo}`
    }
    case "workflow.rerun": {
      const event = scope.wholeRepo || scope.anyWorkflow === true || targets.event === undefined ? "" : ` started by ${revealInvisible(targets.event.replaceAll("_", " "))}`
      const workflow = scope.wholeRepo || scope.anyWorkflow === true || targets.workflow === undefined ? "any workflow" : targets.workflow
      const on =
        scope.wholeRepo || scope.anyRef === true
          ? "any branch"
          : targets.pr !== undefined
            ? `pull request ${targets.pr}`
            : targets.ref === undefined
              ? "any branch"
              : targets.ref
      return sentence`rerun ${choice("workflow", workflow)}${{ kind: "word", text: event }} on ${choice("ref", on)} of ${repo}`
    }
    case "comment.delete": {
      if (scope.wholeRepo) {
        return sentence`delete or minimize ${choice("target", "any comment")} in ${repo}`
      }
      const verb =
        targets.kind === "minimize" ? "minimize" : targets.kind === "delete" ? "permanently delete" : "delete or minimize"
      const what = request ? "a comment" : "comments"
      const by = targets.author === undefined ? [] : sentence` by ${fact(shownName(targets.author))}`
      const on = targets.pr === undefined ? [] : sentence` on ${item(targets.pr)}`
      return sentence`${choice("operation", verb)} ${{ kind: "word", text: what }}${by}${on} in ${repo}`
    }
    case "review.dismiss": {
      if (scope.wholeRepo) {
        return sentence`dismiss or delete any review of ${choice("target", "any pull request")} in ${repo}`
      }
      const by = targets.author === undefined ? [] : sentence` by ${fact(shownName(targets.author))}`
      if (request) {
        const on = targets.pr === undefined ? [] : sentence` on ${choice("target", `pull request ${targets.pr}`)}`
        return sentence`${choice("operation", operation)}${by}${on} in ${repo}`
      }
      const of =
        targets.pr === undefined
          ? sentence` of ${choice("target", "any pull request")}`
          : sentence` of ${choice("target", `pull request ${targets.pr}`)}`
      return sentence`${choice("operation", "dismiss or delete any review")}${by}${of} in ${repo}`
    }
  }
  const words = pullWords[action]
  const { pr, headSha, base, ...others } = targets
  if (words !== undefined && (scope.wholeRepo || (pr !== undefined && Object.keys(others).length === 0))) {
    const does = request ? (words.once ?? `${operation} on`) : words.any
    // A grant to approve that names no commit covers the later ones too.
    const head = scope.wholeRepo ? [] : headSha !== undefined ? sentence` at head ${fact(headSha.slice(0, 7))}` : action === "review.approve" && !request ? sentence` ${fact("at any head")}` : []
    const into = scope.wholeRepo || base === undefined ? [] : sentence` ${{ kind: "word", text: action === "pr.retarget" ? "to " : "into " }}${fact(base)}`
    return sentence`${choice("operation", does)} ${choice("target", scope.wholeRepo ? "any pull request" : `pull request ${pr}`)}${head}${into} in ${repo}`
  }
  // The inputs are the agent's own JSON: the request details show them.
  const text = scope.wholeRepo ? "" : grantTargetText({ ...targets, ...(targets.inputs === undefined ? {} : { inputs: "as listed below" }) })
  if (request && text === "") return sentence`${choice("operation", operation)} in ${repo}`
  return sentence`${choice("operation", operation)} ${choice("target", text === "" ? "on anything" : text.startsWith("on ") ? text : `for ${text}`)} in ${repo}`
}

/** The sentence of a grant of `scope`. An action without words of its own reads as its description, which covers all its operations. */
export const grantSentence = (scope: GrantScope): Sentence => scopeSentence(scope, titleWords(actions[scope.action].description))

/**
 * The sentence of the request, once; `undefined` when it asks about several
 * actions, works through a comment command, or misses what it would name, so the page
 * shows its title with the summary under it.
 */
export const requestSentence = (intent: Intent): Sentence | undefined => {
  const action = askedAction(intent)
  if (action === undefined || intent.actions.length !== 1 || action.targets.command !== undefined || action.targets.bot !== undefined) return undefined
  if (action.action === "repo.create") {
    const said = (key: string) => intent.facts.find((f) => f.key === key)?.value
    const [repo, visibility] = [said("repo-create:repo"), said("repo-create:visibility")]
    return repo === undefined || (visibility !== "public" && visibility !== "private" && visibility !== "internal")
      ? undefined
      : sentence`create the ${fact(visibility)} repository ${fact(shownName(repo))}`
  }
  if (action.action === "variable.write") {
    const { variable, repo, owner, environment, variableStore } = action.targets
    if (variable === undefined) return undefined
    const where = repo ?? owner
    if (where === undefined) return undefined
    const verb =
      intent.request.method === "DELETE"
        ? "delete"
        : intent.request.method === "POST"
          ? "create"
          : intent.request.method === "PATCH"
            ? "update"
            : "set"
    const store = variableStore === "actions" ? "Actions " : variableStore === "agents" ? "agent " : ""
    const env = environment === undefined ? [] : sentence` in environment ${fact(shownName(environment))}`
    return sentence`${choice("operation", `${verb} ${store}variable`)} ${fact(shownName(variable))}${env} in ${fact(where)}`
  }
  const scope = grantScopeOf({ agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 }, width: "exact" })
  if (scope === undefined) return undefined
  return scopeSentence(scope, titleWords(approvalTitle(intentOperationWords(intent), actions[action.action].description)), true)
}
