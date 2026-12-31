/**
 * What letting an action through makes merge or approve its PR later, at
 * whatever head the PR's branch holds then. The authorizer freezes that
 * branch (a frozen branch), and the approval page says so.
 *
 * - GitHub's auto-merge (D176).
 * - A bot a chatops command or mention tells to merge, queue or approve the
 *   PR (spar-08 §2, spar-10 §1c): an approving review the bot submits later
 *   counts for whatever head the PR has then. Copilot's Agent Merge too, which
 *   GitHub's `auto_merge` field does not show (C-bot-start-routes).
 * - A merge bot that acts on a merge label (spar-10 §1b): adding one merges
 *   the PR once the bot sees it.
 */
import type { ClassifiedAction } from "./classified-action"
import { isMergeLabel, type Policy } from "./policy"

export type FreezeTrigger =
  | { readonly _tag: "AutoMerge" }
  | { readonly _tag: "BotCommand"; readonly command: string; readonly approves: boolean }
  | { readonly _tag: "MergeLabel"; readonly label: string }

/** What freezes the PR's head branch when `action` goes through, if anything. */
export const freezeTrigger = (
  policy: Pick<Policy, "gateLabels" | "mergeLabels">,
  action: ClassifiedAction,
): FreezeTrigger | undefined => {
  const { command, label, renamedFrom } = action.targets
  if (command !== undefined) {
    if (action.action === "review.approve") return { _tag: "BotCommand", command, approves: true }
    return action.action === "pr.merge" || action.action === "pr.auto_merge"
      ? { _tag: "BotCommand", command, approves: false }
      : undefined
  }
  if (action.action === "pr.auto_merge") return { _tag: "AutoMerge" }
  // A rename puts the label on every issue and PR carrying the old one: it asks, and names no one PR to freeze.
  if (action.action === "label.add" && label !== undefined && renamedFrom === undefined && isMergeLabel(policy, label)) {
    return { _tag: "MergeLabel", label }
  }
  return undefined
}

/** Whether a `BotCommand` action names a PR whose head branch approving it freezes. */
export const botCommandFreezesPr = (action: ClassifiedAction): boolean =>
  action.targets.pr !== undefined &&
  freezeTrigger({ gateLabels: [], mergeLabels: [] }, action)?._tag === "BotCommand"
