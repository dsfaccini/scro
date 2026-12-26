// Read-only views of a policy for the policy, proposal and onboarding pages.
// Pure functions over core's policy model; the browser and the tests share them.
import type { ActionMeta } from "@scro/core"
import { hetznerPolicyRules, type HetznerRule } from "@scro/core/hetzner"
import { llmPolicyRules, type LlmRule } from "@scro/core/llm"
import { mcpPolicyRules, type McpRule } from "@scro/core/mcp"
import {
  type ActionName,
  actionNames,
  actionPatternMatches,
  actions,
  botAuthorToken,
  canonicalJson,
  type ChatopsCommand,
  type ChatopsMatch,
  chatopsMatchOf,
  defaultBranchToken,
  evaluateAction,
  gateLabelToken,
  githubPolicyRules,
  type GrantCap,
  type Loophole,
  loopholesOf,
  type Mode,
  type Policy,
  type PolicyEdit,
  revealInvisible,
  type Rule,
  type RuleBlocker,
  ruleBlockers,
  ruleFixes,
  selfAuthorToken,
  type Targets,
  targetConditionKeys,
} from "@scro/core/github"
import { awsPolicyRules, type AwsRule, secretSuffixWarning } from "@scro/core/aws"
import { cloudflarePolicyRules, type CloudflareRule } from "@scro/core/cloudflare"
import { azurePolicyRules, type AzureRule } from "@scro/core/azure"
import { gcpPolicyRules, type GcpRule } from "@scro/core/gcp"
import { workspacePolicyRules, type WorkspaceRule } from "@scro/core/googleworkspace"
import { flyPolicyRules, type FlyRule } from "@scro/core/fly"
import { railwayPolicyRules, type RailwayRule } from "@scro/core/railway"
import { Result } from "effect"
import type { GateReview, PolicyDiff } from "./api"

export interface ActionCategory {
  readonly title: string
  readonly actions: ReadonlyArray<ActionName>
}

/** Every action, each in one category, in the order the policy page shows them. */
export const actionCategories: ReadonlyArray<ActionCategory> = [
  { title: "Reads", actions: ["read"] },
  {
    title: "Pull requests",
    actions: [
      "pr.create",
      "pr.edit",
      "pr.retarget",
      "pr.close",
      "pr.reopen",
      "pr.update_branch",
      "pr.merge",
      "pr.auto_merge",
    ],
  },
  {
    title: "Reviews",
    actions: [
      "review.comment",
      "review.request_changes",
      "review.approve",
      "review.dismiss",
      "review.resolve_thread",
    ],
  },
  { title: "Comments and reactions", actions: ["comment.create", "comment.edit", "comment.delete", "reaction"] },
  { title: "Issues", actions: ["issue.create", "issue.edit", "issue.close", "issue.delete"] },
  { title: "Labels", actions: ["label.add", "label.remove", "label.manage"] },
  { title: "Branches and tags", actions: ["git.push", "git.create_object", "branch.delete", "tag.push", "tag.delete"] },
  { title: "Releases", actions: ["release.draft", "release.publish", "release.delete"] },
  {
    title: "Security advisories",
    actions: ["advisory.write", "advisory.publish", "advisory.collaborators", "advisory.report"],
  },
  {
    title: "Workflows and checks",
    actions: [
      "workflow.dispatch",
      "workflow.rerun",
      "workflow.cancel",
      "workflow.approve",
      "workflow.manage",
      "status.set",
    ],
  },
  { title: "Bots and AI agents", actions: ["bot.invoke"] },
  { title: "Deployments", actions: ["deployment.create", "environment.approve"] },
  { title: "Secrets and variables", actions: ["secret.write", "variable.write"] },
  {
    title: "Repositories, orgs and account",
    actions: [
      "repo.create",
      "repo.fork",
      "gist.write",
      "repo.settings",
      "repo.protection",
      "repo.admin",
      "org.admin",
      "account.activity",
      "account.write",
    ],
  },
  { title: "Keys, tokens and access removals", actions: ["credential.remove", "access.remove"] },
  { title: "Other writes", actions: ["write.other"] },
  {
    title: "Locked",
    actions: [
      "credential.write",
      "access.invite",
      "workflow.token_permissions",
      "webhook.write",
      "codespace.access",
      "repo.make_public",
      "repo.transfer",
      "repo.delete",
    ],
  },
]

const fresh = "\u{10FFFF}"
const refKeys = new Set(["base", "branch", "ref"])

/**
 * The mode a plain request gets: a repo of `owner` (`undefined`: an owner the
 * policy does not list), and target values no rule names, a branch or base
 * off the default branch, a dispatch on it (as `gh workflow run` dispatches
 * without `--ref`), no gate label, from an agent no rule names.
 */
const plainMode = (policy: Policy, action: ActionName, owner: string | undefined): Mode => {
  const conditions = actions[action].conditions
  const targets: { -readonly [K in keyof Targets]: Targets[K] } = {}
  if (conditions.includes("repo")) targets.repo = `${owner ?? fresh}/${fresh}`
  if (conditions.includes("owner")) targets.owner = owner ?? fresh
  for (const key of targetConditionKeys) {
    if (!conditions.includes(key)) continue
    if (key === "kind") {
      targets.kind = "delete"
      continue
    }
    targets[key] = fresh
    if (refKeys.has(key)) targets.defaultBranch = key === "ref" ? fresh : `${fresh}default`
    if (key === "author") targets.viewer = `${fresh}viewer`
  }
  return evaluateAction(policy, fresh, {
    action,
    targets,
    unresolved: [],
    ...(action === "write.other" ? { operation: fresh } : {}),
  }).mode
}

/**
 * What the matrix shows for an action: `locked`, one mode where owners do not
 * apply, or the mode on each listed owner's repos and on everyone else's.
 * `other` is what happens there: `deny` when no token covers such an owner,
 * and then `otherWithToken` is the mode the rules give once one does.
 */
export type ActionModes =
  | { readonly _tag: "Locked" }
  | { readonly _tag: "Anywhere"; readonly mode: Mode }
  | {
      readonly _tag: "ByOwner"
      readonly listed: ReadonlyArray<{ readonly owner: string; readonly mode: Mode }>
      readonly other: Mode
      readonly otherWithToken?: Mode
    }

/**
 * Whether a request on an owner the policy does not list goes out with no
 * token (D182): once the credential map names a token per owner, only a read
 * has one there, the read credential. Without a map, the proxy process's one token
 * goes out, and GitHub decides whether it reaches that owner.
 */
const noTokenForOtherOwners = (policy: Policy, action: ActionName): boolean =>
  (policy.credentials ?? []).length > 0 && !(action === "read" && policy.readCredential !== undefined)

export const actionModes = (policy: Policy, action: ActionName): ActionModes => {
  const meta = actions[action]
  if (meta.locked) return { _tag: "Locked" }
  if (!meta.conditions.includes("repo") && !meta.conditions.includes("owner")) {
    return { _tag: "Anywhere", mode: plainMode(policy, action, undefined) }
  }
  const listed = policy.owners.map((owner) => ({ owner, mode: plainMode(policy, action, owner) }))
  const other = plainMode(policy, action, undefined)
  return other !== "deny" && noTokenForOtherOwners(policy, action)
    ? { _tag: "ByOwner", listed, other: "deny", otherWithToken: other }
    : { _tag: "ByOwner", listed, other }
}

/** Indexes of the rules whose action is exactly `action` (`write.other:*` for `write.other`). */
export const rulesFor = (policy: Policy, action: ActionName): ReadonlyArray<number> =>
  policy.rules.flatMap((rule, index) =>
    rule.action === action || (action === "write.other" && rule.action.startsWith("write.other:")) ? [index] : [],
  )

/** Indexes of the rules whose action pattern has a wildcard; they cover several actions. */
export const wideRules = (policy: Policy): ReadonlyArray<number> =>
  policy.rules.flatMap((rule, index) => (rule.action.includes("*") ? [index] : []))

/** The actions a wide rule covers. */
export const coveredActions = (rule: Rule): ReadonlyArray<ActionName> =>
  actionNames.filter((name) => !actions[name].locked && actionPatternMatches(rule.action, name, undefined))

const conditionValue = (value: string): string => {
  if (value === "*") return "any"
  if (value === defaultBranchToken) return "the default branch"
  if (value === gateLabelToken) return "a gate label"
  if (value === botAuthorToken) return "any bot"
  if (value === selfAuthorToken) return "the vaulted account"
  return revealInvisible(value)
}

/** A rule's scope in words: `repo acme/web, branch the default branch`. Agent-written values show invisible characters. */
export const ruleScope = (rule: Rule): string => {
  const when = rule.when ?? {}
  const parts = [`repo ${rule.repo === "*" ? "any" : rule.repo}`]
  if (when.agent !== undefined) parts.push(`machine ${revealInvisible(when.agent)}`)
  for (const key of targetConditionKeys) {
    const value = when[key]
    if (value !== undefined) parts.push(`${key} ${conditionValue(value)}`)
  }
  if (when.ownerListed !== undefined) parts.push(when.ownerListed ? "listed owners" : "owners not listed")
  return parts.join(", ")
}

export const capText = (cap: GrantCap): string =>
  cap === "none" ? "no grants" : `${cap.minutes % 60 === 0 ? `${cap.minutes / 60} h` : `${cap.minutes} min`} or ${cap.uses} uses`

/** How a chatops command matches, in words (C187). */
export const chatopsMatchText = (match: ChatopsMatch): string => (match === "word" ? "whole word" : "anywhere")

/** A command's match in an edit's words: nothing for `anywhere`, as the policy shows it unless marked. */
const chatopsEditMatch = (command: ChatopsCommand): string =>
  chatopsMatchOf(command) === "word" ? ` (${chatopsMatchText("word")})` : ""

/** One proposal edit in words: `AddRule allow pr.merge on repo acme/web`. Agent-written values show invisible characters. */
export const editText = (edit: PolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${edit.rule.mode} ${revealInvisible(edit.rule.action)} on ${ruleScope(edit.rule)}`
    case "AddOwner":
    case "RemoveOwner":
      return `${edit._tag} ${edit.owner}`
    case "AddGateLabel":
    case "RemoveGateLabel":
    case "AddMergeLabel":
    case "RemoveMergeLabel":
      return `${edit._tag} ${revealInvisible(edit.label)}`
    case "AddChatopsCommand":
    case "RemoveChatopsCommand":
      return `${edit._tag} “${revealInvisible(edit.chatops.command)}”${chatopsEditMatch(edit.chatops)} → ${edit.chatops.action}`
    case "SetChatopsMatch":
      return `SetChatopsMatch “${revealInvisible(edit.command)}” ${chatopsMatchText(edit.match)}`
    case "SetGrantCap":
      return `SetGrantCap ${edit.override.action} ${capText(edit.override.cap)}`
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
    case "SetReadCredential":
      return `SetReadCredential ${edit.credential}`
  }
}

/** A diff label in words (see core's `proposal-diff.ts` for what the labels mean). */
const labelText = (key: string, value: string): string => {
  switch (value) {
    case "*":
      return `any ${key}`
    case "(none)":
      return `a request naming no ${key}`
    case "(other)":
      return `${/^[aeiou]/.test(key) ? "an" : "a"} ${key} no rule names`
    default:
      return `${key} ${revealInvisible(value)}`
  }
}

const whenText = (when: Readonly<Record<string, string>>): string => {
  const knownDefault = when["defaultBranch"] !== undefined
  const knownViewer = when["viewer"] !== undefined
  const parts = Object.entries(when).flatMap(([key, value]) => {
    if (key === "defaultBranch") {
      if (value === "yes") return ["on the default branch"]
      if (value === "no") return ["off the default branch"]
      if (value === "unknown") return ["when scro cannot look up the default branch"]
      return ["when scro knows the default branch"]
    }
    if (key === "viewer") {
      if (value === "yes") return ["by the vaulted account"]
      if (value === "no") return ["by another account"]
      if (value === "unknown") return ["when scro cannot look up the vaulted account"]
      return ["when scro knows the vaulted account"]
    }
    if (key === "kind") {
      if (value === "minimize") return ["minimize"]
      if (value === "delete") return ["permanent delete"]
    }
    // The default-branch or viewer part already says the request names the branch or author.
    if (value === "*" && ((knownDefault && refKeys.has(key)) || (knownViewer && key === "author"))) return []
    return [labelText(key, value)]
  })
  return parts.length === 0 ? "" : ` (${parts.join(", ")})`
}

const repoText = (repo: string): string => {
  if (repo === "*") return "any repo"
  if (repo === "*/*") return "any repo, but not a request without one"
  if (repo === "(no repo)") return "a request without a repo"
  if (repo === "(other)") return "a repo no rule or owner names"
  return revealInvisible(repo)
}

/** One action's loophole warning. */
export interface ActionLoophole {
  readonly action: string
  readonly loophole: Loophole
}

/** A gate module's action table, as the loophole warnings read it. */
interface ActionTable<A extends string> {
  readonly actionNames: ReadonlyArray<A>
  readonly meta: (action: A) => ActionMeta
  readonly otherAction: string
}

/** The loophole warnings a rule of any gate needs: one per action it allows that carries one; none for `ask` or `deny`. */
export const ruleLoopholesWith = <A extends string>(
  table: ActionTable<A>,
  rule: { readonly action: string; readonly mode: Mode },
): ReadonlyArray<ActionLoophole> => (rule.mode === "allow" ? loopholesOf(table, rule.action) : [])

/** The loophole warning a grant of `action` needs, if any, in any gate. */
export const actionLoopholeWith = <A extends string>(table: ActionTable<A>, action: A): ReadonlyArray<ActionLoophole> => {
  const { loophole } = table.meta(action)
  return loophole === undefined ? [] : [{ action, loophole }]
}

/** The loophole warnings a GitHub rule needs. */
export const ruleLoopholes = (rule: Pick<Rule, "action" | "mode">): ReadonlyArray<ActionLoophole> => ruleLoopholesWith(githubPolicyRules, rule)

/** An AWS rule's loophole warnings: an `allow`'s, per action, and an `ask`'s or `deny`'s on a secret named with AWS's suffix. */
export const awsRuleLoopholes = (rule: AwsRule): ReadonlyArray<ActionLoophole> => {
  const suffix = secretSuffixWarning(rule)
  return [...ruleLoopholesWith(awsPolicyRules, rule), ...(suffix === undefined ? [] : [{ action: rule.action, loophole: suffix }])]
}

/** A Google Cloud rule's loophole warnings: an `allow`'s, per action. */
export const gcpRuleLoopholes = (rule: GcpRule): ReadonlyArray<ActionLoophole> => ruleLoopholesWith(gcpPolicyRules, rule)

/** A Cloudflare rule's loophole warnings: an `allow`'s, per action. */
export const cloudflareRuleLoopholes = (rule: CloudflareRule): ReadonlyArray<ActionLoophole> => ruleLoopholesWith(cloudflarePolicyRules, rule)

/** An Azure rule's loophole warnings: an `allow`'s, per action. */
export const azureRuleLoopholes = (rule: AzureRule): ReadonlyArray<ActionLoophole> => ruleLoopholesWith(azurePolicyRules, rule)

/** A Railway rule's loophole warnings: an `allow`'s, per action. */
export const railwayRuleLoopholes = (rule: RailwayRule): ReadonlyArray<ActionLoophole> => ruleLoopholesWith(railwayPolicyRules, rule)

/** A Google Workspace rule's loophole warnings: an `allow`'s, per action. */
export const workspaceRuleLoopholes = (rule: WorkspaceRule): ReadonlyArray<ActionLoophole> => ruleLoopholesWith(workspacePolicyRules, rule)

/** The loophole warning a grant of a GitHub `action` needs, if any. */
export const actionLoophole = (action: ActionName): ReadonlyArray<ActionLoophole> => actionLoopholeWith(githubPolicyRules, action)

export interface ChangeLine {
  readonly key: string
  readonly text: string
  readonly loosens: boolean
  /** The loophole warnings of a loosening that makes an action `allow`. */
  readonly loopholes: ReadonlyArray<ActionLoophole>
}

/** Another gate's review as change lines: its own lines, after the line saying it was too large to compare. */
export const gateChangeLines = (review: GateReview): ReadonlyArray<ChangeLine> => [
  ...(review.tooLarge
    ? [
        {
          key: "too-large",
          text: "Too large for scro to compare rule by rule. Read the whole policy before you sign; signing counts as giving agents more access.",
          loosens: true,
          loopholes: [],
        },
      ]
    : []),
  ...review.lines.map((line, i) => ({ key: `line-${i}`, ...line })),
]

/** Another gate's rule warnings as `LoopholeWarnings` shows them: each under the rule's few words. */
export const gateRuleWarnings = (review: GateReview): ReadonlyArray<ActionLoophole> =>
  review.ruleWarnings.map(({ change, loophole }) => ({ action: change, loophole }))

/** Every change in a diff as one line, loosening changes first. */
export const changeLines = (diff: PolicyDiff): ReadonlyArray<ChangeLine> => {
  const lines: Array<ChangeLine> = [
    ...(diff.tooLargeToCompare
      ? [
          {
            key: "too-large",
            text: "Too large for scro to compare rule by rule. Read every edit before you sign; signing counts as giving agents more access.",
            loosens: true,
            loopholes: [],
          },
        ]
      : []),
    ...diff.modes.map((change, i) => ({
      key: `mode-${i}`,
      text: `${revealInvisible(change.action)} on ${repoText(change.repo)}${whenText(change.when)}: ${change.before} → ${change.after}`,
      loosens: change.loosens,
      loopholes: change.loosens ? ruleLoopholes({ action: change.action, mode: change.after }) : [],
    })),
    ...diff.grantCaps.map((change, i) => ({
      key: `cap-${i}`,
      text: `${change.action} grant cap: ${capText(change.before)} → ${capText(change.after)}`,
      loosens: change.loosens,
      loopholes: [],
    })),
    ...diff.chatops.map((change, i) => {
      // The match shows only where a side is `word`; every other command matches anywhere, as before.
      const marked = change.beforeMatch === "word" || change.afterMatch === "word"
      const side = (action: string | null, match: ChatopsMatch | null) =>
        action === null ? "not recognized" : marked && match !== null ? `${action}, ${chatopsMatchText(match)}` : action
      const command = `“${revealInvisible(change.command)}”`
      // A match change alone, in what it does to a text that holds the command inside a longer word.
      const effect =
        change.before === null || change.after !== change.before || change.beforeMatch === change.afterMatch
          ? ""
          : change.afterMatch === "word"
            ? `: a ${command} inside a longer word, such as a link, no longer counts as ${change.before}`
            : `: a ${command} inside a longer word counts as ${change.before} too`
      return {
        key: `chatops-${i}`,
        text: `chatops command ${command}: ${side(change.before, change.beforeMatch)} → ${side(change.after, change.afterMatch)}${effect}`,
        loosens: change.loosens,
        loopholes: [],
      }
    }),
    ...diff.mergeLabels.map((change, i) => ({
      key: `merge-label-${i}`,
      text: change.marked
        ? `merge label “${revealInvisible(change.label)}”: adding it freezes the PR's head branch`
        : `merge label “${revealInvisible(change.label)}”: adding it no longer freezes the PR's head branch`,
      loosens: change.loosens,
      loopholes: [],
    })),
    ...diff.credentials.map((change, i) => ({
      key: `credential-${i}`,
      text: `${change.owner === null ? "read credential" : `GitHub token for owner ${change.owner}`}: ${change.before ?? "none"} → ${change.after ?? "none"}`,
      loosens: change.loosens,
      loopholes: [],
    })),
  ]
  return lines.toSorted((a, b) => Number(b.loosens) - Number(a.loosens))
}

/** Whether a filter typed on the policy page matches text: case-insensitive, any part. */
export const filterMatches = (filter: string, ...texts: ReadonlyArray<string>): boolean => {
  const needle = filter.trim().toLowerCase()
  return needle === "" || texts.some((text) => text.toLowerCase().includes(needle))
}

/**
 * Whether an action shows under a filter: its name or description matches,
 * or the repo or a condition of one of its rules does.
 */
export const actionMatchesFilter = (policy: Policy, action: ActionName, filter: string): boolean =>
  filterMatches(filter, action, actions[action].description) ||
  rulesFor(policy, action).some((index) => {
    const rule = policy.rules[index]
    return rule !== undefined && filterMatches(filter, rule.repo, ...Object.values(rule.when ?? {}).map(String))
  })

const ruleText = (rule: Rule): string => Result.getOrElse(canonicalJson(rule), () => "")

/** Indexes of the draft's rules the policy in force does not have. */
export const addedRules = (inForce: Policy, draft: Policy): ReadonlyArray<number> => {
  const before = new Set(inForce.rules.map(ruleText))
  return draft.rules.flatMap((rule, index) => (before.has(ruleText(rule)) ? [] : [index]))
}

/**
 * What a new rule does that the person may not expect: the stricter rules
 * that win or tie where both match and rules that would decide, and whether
 * it denies a dispatch that names no workflow.
 */
export interface RuleNote {
  readonly index: number
  readonly rule: Rule
  /** Empty when the rule decides on its own. */
  readonly blockers: ReadonlyArray<RuleBlocker>
  readonly fixes: ReadonlyArray<Rule>
  /**
   * The rule names a workflow for `workflow.dispatch`. A dispatch that names
   * none, a `repository_dispatch`, cannot be checked against it, and a rule
   * scro cannot check denies (core's `matchRule`), wherever the rule's
   * repo and other conditions match.
   */
  readonly deniesUnnamedDispatch: boolean
}

const deniesUnnamedDispatch = (rule: Rule): boolean =>
  rule.when?.workflow !== undefined && actionPatternMatches(rule.action, "workflow.dispatch", undefined)

/** For each rule the draft adds, why it does not decide on its own (core's `ruleBlockers`), and whether it denies a dispatch that names no workflow. */
export const ruleNotes = (inForce: Policy, draft: Policy): ReadonlyArray<RuleNote> =>
  addedRules(inForce, draft).flatMap((index) => {
    const rule = draft.rules[index]
    if (rule === undefined) return []
    const blockers = ruleBlockers(draft, rule)
    const unnamed = deniesUnnamedDispatch(rule)
    if (blockers.length === 0 && !unnamed) return []
    return [{ index, rule, blockers, fixes: blockers.length === 0 ? [] : ruleFixes(draft, rule), deniesUnnamedDispatch: unnamed }]
  })

/** A rule in one line: `deny workflow.dispatch on repo any, ref any`. */
export const ruleLine = (rule: Rule): string => `${rule.mode} ${revealInvisible(rule.action)} on ${ruleScope(rule)}`

/** Where a blocker is narrower, in words: `names a ref`, `has a narrower repo`. */
export const narrowerWords = (blocker: RuleBlocker): string =>
  blocker.narrower.length === 0
    ? "is as narrow as yours"
    : `is narrower in ${blocker.narrower.map((d) => (d === "ownerListed" ? "listed owners" : d)).join(" and ")}`

/** How many of a category's actions get one mode. */
export interface CategoryShare {
  readonly title: string
  readonly count: number
  readonly of: number
}

/**
 * The defaults a first version adopts, by mode on a plain repo of a listed
 * owner: for each mode, the categories with actions in it and how many. A
 * locked action counts as `locked`. Before any owner is listed, the mode on
 * other owners' repos.
 */
export const adoptionSummary = (policy: Policy): Readonly<Record<Mode | "locked", ReadonlyArray<CategoryShare>>> => {
  const modeOf = (action: ActionName): Mode | "locked" => {
    const shown = actionModes(policy, action)
    switch (shown._tag) {
      case "Locked":
        return "locked"
      case "Anywhere":
        return shown.mode
      case "ByOwner":
        return shown.listed[0]?.mode ?? shown.other
    }
  }
  const out: Record<Mode | "locked", Array<CategoryShare>> = { allow: [], ask: [], deny: [], locked: [] }
  const shownModes: ReadonlyArray<Mode | "locked"> = ["allow", "ask", "deny", "locked"]
  for (const category of actionCategories) {
    for (const mode of shownModes) {
      const count = category.actions.filter((a) => modeOf(a) === mode).length
      if (count > 0) out[mode].push({ title: category.title, count, of: category.actions.length })
    }
  }
  return out
}

/** A Fly rule's loophole warnings: an `allow`'s, per action. */
export const flyRuleLoopholes = (rule: FlyRule): ReadonlyArray<ActionLoophole> => ruleLoopholesWith(flyPolicyRules, rule)

/** A Hetzner Cloud rule's loophole warnings: an `allow`'s, per action. */
export const hetznerRuleLoopholes = (rule: HetznerRule): ReadonlyArray<ActionLoophole> => ruleLoopholesWith(hetznerPolicyRules, rule)

/** A direct LLM rule's loophole warnings: an `allow`'s, per action. */
export const llmRuleLoopholes = (rule: LlmRule): ReadonlyArray<ActionLoophole> => ruleLoopholesWith(llmPolicyRules, rule)

/** An MCP rule's loophole warnings: an `allow`'s, per action. */
export const mcpRuleLoopholes = (rule: McpRule): ReadonlyArray<ActionLoophole> => ruleLoopholesWith(mcpPolicyRules, rule)
