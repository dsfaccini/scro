/**
 * The re-check (spar-05 §5): right before an approval or a grant lets a
 * request through, the authorizer classifies the request again with fresh
 * lookups and compares the result with what the person signed. A request
 * whose effect depends on GitHub state can otherwise do something else by the
 * time it runs: a merge onto a moved base, a label set diffed against labels
 * that changed, a release whose assets were swapped.
 *
 * The comparison is one rule for every action: the same actions, and in each
 * the same value for every target in `recheckedTargets`. Which targets an
 * action has follows from its classifier, e.g. base and head for a merge,
 * branch or tag and commit for a push, tag, commit and assets for a release
 * publish, the label for a label action, the environment for a deployment, the
 * run's workflow, event and branch for a rerun. Only context is left out: the
 * repo's default branch, which the evaluator needs, and a PR's head repo,
 * which the grant check needs (spar-10 §2) and which never changes; the
 * person approved neither.
 *
 * A fresh classification that fails, or leaves a target unresolved, never
 * matches.
 */
import {
  type RecheckRules,
  recheckDifferenceWith,
  standingDenyKeyWith,
} from "../recheck"
import type { ActionName } from "./actions"
import { lookupFailedNextStep } from "./agent-words"
import { type ClassifiedAction, type TargetKey, type Targets, targetKeys } from "./classified-action"
import { actionLabel, targetLabel } from "./intent-schema"

/**
 * Targets that are context, not what the action acts on: never re-checked.
 * A push's, a PR's and a rerun's exclusion facts are read for the decision,
 * from GitHub as it is when it decides; the commit, head and run they describe
 * are re-checked.
 */
const contextTargets: ReadonlySet<TargetKey> = new Set(["defaultBranch", "viewer", "headRepo", "forced", "sensitive", "tagRun"])

/** The targets the re-check compares, in every action that has them. */
export const recheckedTargets: ReadonlyArray<TargetKey> = targetKeys.filter((key) => !contextTargets.has(key))

/** An action as the person signed it: an intent action, or a classified action a grant was checked against. */
export interface SignedAction {
  readonly action: ActionName
  readonly operation?: string
  readonly targets: Targets
}

/**
 * A `bot.invoke` without its `command` (persona-03 §4): a text worded
 * otherwise may read as a short command or as free text, and it still makes
 * the same bot act on the same PR.
 */
const withoutBotCommand = (action: SignedAction): SignedAction => {
  if (action.action !== "bot.invoke") return action
  const { command: _, ...targets } = action.targets
  return { ...action, targets }
}

/** GitHub's targets for the re-check and the standing deny. */
export const githubRecheckRules: RecheckRules<TargetKey, SignedAction> = {
  recheckedTargets,
  targetNouns: { headSha: "head", sha: "commit", assets: "asset list", pr: "pull request", kind: "comment action" },
  describe: (action) => `${actionLabel(action)} ${targetLabel(action.targets)}`.trim(),
  cannotRecheck: (described, keys) =>
    `scro cannot re-check ${described}: it could not look up its ${keys.join(", ")} on GitHub\n${lookupFailedNextStep}`,
  standingDenyForm: withoutBotCommand,
  // A rerun's PR is looked up context (`approval-scopes.md` §6.9): if it closes between ask and tap, approve-once still goes through; a grant that keeps `pr` still requires it.
  isContextTarget: (action, key) => action.action === "workflow.rerun" && key === "pr",
}

/**
 * Why `fresh`, the request classified again now, differs from `signed`, or
 * `undefined` when it does not. The message starts with `scro` and names
 * the first difference.
 */
export const recheckDifference = (
  signed: ReadonlyArray<SignedAction>,
  fresh: ReadonlyArray<ClassifiedAction>,
): string | undefined => recheckDifferenceWith(githubRecheckRules, signed, fresh)

/**
 * What a standing deny matches (spar-08 §3): the agent, and each action with
 * every target the re-check compares but a bot's command. A request worded
 * otherwise (another commit title, merge method or comment text) that does
 * the same is the same key; one that pins another head, targets another PR or
 * makes another bot act is not.
 */
export const standingDenyKey = (agentId: string, actions: ReadonlyArray<SignedAction>): string =>
  standingDenyKeyWith(githubRecheckRules, agentId, actions)
