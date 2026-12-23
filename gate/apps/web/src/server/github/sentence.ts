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

/** The sentence of a scope; `operation` is what the request does, in words, for an action with no words of its own. */
const scopeSentence = (scope: Reach, operation: string, request = false): Sentence => {
  const { action, targets } = scope
  const repo = fact(scope.repo)
  switch (action) {
    case "git.push":
      return sentence`push to ${choice("branch", scope.wholeRepo || targets.branch === undefined ? "any branch but the default branch" : targets.branch)} of ${repo}`
    case "pr.merge":
      return sentence`merge ${pullRequest(targets.pr)} into ${fact(targets.base ?? "any branch")} of ${repo}`
    case "pr.auto_merge":
      return sentence`turn on auto-merge for ${pullRequest(targets.pr)}${{ kind: "word", text: scope.anyCommit === true ? " at any head" : "" }} into ${fact(targets.base ?? "any branch")} of ${repo}`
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
  if (action.targets.variable !== undefined) return undefined
  const scope = grantScopeOf({ agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 }, width: "exact" })
  if (scope === undefined) return undefined
  return scopeSentence(scope, titleWords(approvalTitle(intentOperationWords(intent), actions[action.action].description)), true)
}
