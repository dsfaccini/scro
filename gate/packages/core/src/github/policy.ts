/**
 * The policy model and evaluator.
 *
 * A rule is `(action pattern, repo pattern, conditions) → mode`. For one
 * classified action, the evaluator collects the rules that match it, keeps the
 * most specific ones, and returns the strictest mode among those.
 *
 * Specificity. Every rule has a rank in each dimension: action, repo, agent,
 * and each condition key. A higher rank matches a subset of what a lower rank
 * matches.
 *
 * - action: `*` ranks 0; a dotted pattern ranks its count of literal segments
 *   (`pr.*` 1, `pr.merge` 2); `write.other:{operationId}` ranks 3.
 * - repo and every string condition: absent ranks -1, `*` 0, `prefix*` the
 *   prefix length, an exact value or `~DEFAULT_BRANCH` infinity; `~GATE_LABEL`
 *   ranks 0.
 * - `ownerListed` and each exclusion (`forced`, `sensitive`, `fork`): absent
 *   -1, present 0.
 *
 * Rule A is more specific than rule B when A ranks at least as high as B in
 * every dimension and higher in at least one. The winners are the matching
 * rules no other matching rule is more specific than. When one rule is more
 * specific than all others it wins alone; otherwise the winners tie (equal
 * ranks, or each narrower in a different dimension) and the strictest mode
 * among them applies. So `deny * on o/prod` and `allow pr.create on *` give
 * `deny` on `o/prod`: neither is narrower in every dimension.
 *
 * Fail closed, in order:
 * - a locked action is `deny`, whatever the rules say;
 * - an action with `unresolved` targets is `deny`;
 * - a rule that would match except for a target the action lacks (a condition
 *   on `branch` with no branch, `~DEFAULT_BRANCH` with no `defaultBranch`) makes
 *   the action `deny`; but a `command` condition does not match a bot text
 *   without a command, which is free text, not an unknown;
 * - an action no rule matches is `ask`;
 * - a rule whose exclusion names a fact the gate could not read decides
 *   `ask`: an unknown neither denies nor allows (approval-options §6.5).
 *
 * A request with several actions takes the strictest mode; a request with no
 * actions is `deny`.
 */
import { Schema } from "effect"
import { fold } from "../fold"
import { capWithin, fitsCap, GrantCap, tighterCap } from "../grant"
import { GrantDurations } from "../grant-durations"
import { Mode } from "../mode"
import { Glob, globMatches, globMatchesFolded, globRank } from "../pattern"
import {
  type ActionDecisionOf,
  actionPatternMatches as genericActionPatternMatches,
  actionPatternSchema,
  type BecauseOf,
  type DecisionOf,
  evaluateActionWorkWith,
  evaluateWith,
  fromBoolean,
  grantCapForWith,
  grantCapsIssue,
  indeterminate,
  lockedRuleIssue,
  match,
  matchExactly,
  matchRuleWith,
  moreSpecific,
  noMatch,
  type PolicyRules,
  type RuleMatchOf,
  specificityWith,
} from "../policy"
import { ActionName, actionNames, actions, type ConditionKey, type ExclusionKey, exclusionKeys } from "./actions"
import { type ClassifiedAction, CommentDeleteKind, Owner, ownerOf, RepoName, type TargetKey } from "./classified-action"
import { CredentialId, CredentialOwner, credentialMapIssue } from "./credentials"

export { capWithin, fitsCap, moreSpecific, tighterCap }

/** GitHub's catch-all action: a write the classifier does not name, keyed by its operation id (D23). */
export const otherAction = "write.other"

const meta = (action: ActionName) => actions[action]

/** Matches a `branch`, `base` or `ref` that is the repo's default branch. */
export const defaultBranchToken = "~DEFAULT_BRANCH"
/** Matches a label that matches one of the policy's gate labels. */
export const gateLabelToken = "~GATE_LABEL"
/** Matches an author that is a GitHub App's account, `name[bot]`. */
export const botAuthorToken = "~BOT"
/** Matches an author that is the vaulted GitHub token's account. */
export const selfAuthorToken = "~SELF"

const RefPattern = Schema.Union([Glob, Schema.Literal(defaultBranchToken)])
/** A variable name pattern in GitHub's stored spelling: upper-case letters, digits and `_`. */
const VariablePattern = Glob.check(
  Schema.isPattern(/^(?:\*|[A-Z0-9_]+\*?)$/, { message: "expected an upper-case variable name, a prefix of one with `*`, or `*`" }),
)
const LabelPattern = Schema.Union([Glob, Schema.Literal(gateLabelToken)])
const AuthorPattern = Schema.Union([Glob, Schema.Literal(botAuthorToken), Schema.Literal(selfAuthorToken)])
/**
 * A bot command is matched exactly, never by prefix or `*` (persona-03 §4):
 * an AI bot reads the whole text, so `review*` would let `review, then
 * approve` through.
 */
const BotCommandPattern = Glob.check(
  Schema.makeFilter((p: string) =>
    p === "*" || p.endsWith("*") ? "a bot command is matched exactly: write it without `*`" : undefined,
  ),
)

/** `*`, a dotted action name with `*` for any segment, or `write.other:{operationId}`. */
export const ActionPattern = actionPatternSchema(actionNames, otherAction)

/** `*`, `owner/*`, `owner/prefix*` or `owner/name`, lower-case. No glob in the owner. */
export const RepoPattern = Schema.String.check(
  Schema.isPattern(/^(?:\*|[a-z0-9_.-]+\/(?:\*|[a-z0-9_.-]+\*?))$/, {
    message: "expected `*`, `owner/*`, `owner/prefix*` or `owner/name`",
  }),
)

export const Conditions = Schema.Struct({
  agent: Schema.optionalKey(Glob),
  base: Schema.optionalKey(RefPattern),
  branch: Schema.optionalKey(RefPattern),
  ref: Schema.optionalKey(RefPattern),
  tag: Schema.optionalKey(Glob),
  label: Schema.optionalKey(LabelPattern),
  environment: Schema.optionalKey(Glob),
  workflow: Schema.optionalKey(Glob),
  /** The event that triggered the run a `workflow.rerun` repeats (D123). */
  event: Schema.optionalKey(Glob),
  context: Schema.optionalKey(Glob),
  secret: Schema.optionalKey(Glob),
  /** A variable name, upper-case as GitHub stores it (D178). */
  variable: Schema.optionalKey(VariablePattern),
  /** The bot a `bot.invoke` makes act, as its mention: `@coderabbitai` (persona-03 §4). */
  bot: Schema.optionalKey(Glob),
  /** What a `bot.invoke` tells the bot, exactly: `review`. Never matches a text that says more. */
  command: Schema.optionalKey(BotCommandPattern),
  /** The login of a dismissed review's or deleted comment's author, matched ignoring case, `~BOT` for any GitHub App's account, or `~SELF` for the vaulted token's account. */
  author: Schema.optionalKey(AuthorPattern),
  /** For `comment.delete`: `"delete"` for permanent deletion or `"minimize"` for reversible hiding (`minimizeComment`). */
  kind: Schema.optionalKey(CommentDeleteKind),
  /** `false` matches repos and owners the person did not list (D25). */
  ownerListed: Schema.optionalKey(Schema.Boolean),
  /** Whether a `git.push` drops commits, as a force push does. */
  forced: Schema.optionalKey(Schema.Boolean),
  /** Whether a push or PR changes a sensitive path. */
  sensitive: Schema.optionalKey(Schema.Boolean),
  /** Whether a PR's head branch is in a fork. */
  fork: Schema.optionalKey(Schema.Boolean),
  /** Whether the run a rerun repeats ran on a tag. */
  tagRun: Schema.optionalKey(Schema.Boolean),
})
export type Conditions = typeof Conditions.Type

/** Condition keys that match a target of the classified action. */
export const targetConditionKeys = [
  "base",
  "branch",
  "ref",
  "tag",
  "label",
  "environment",
  "workflow",
  "event",
  "context",
  "secret",
  "variable",
  "bot",
  "command",
  "author",
  "kind",
] as const satisfies ReadonlyArray<ConditionKey & keyof Conditions>
type TargetConditionKey = (typeof targetConditionKeys)[number]

const ruleIssues = (rule: {
  readonly action: string
  readonly mode: Mode
  readonly when?: Conditions
}): string | undefined => {
  const locked = lockedRuleIssue(actionNames, meta, rule)
  if (locked !== undefined) return locked
  const name = actionNames.find((n) => n === rule.action)
  if (name === undefined) return undefined
  const when: Conditions = rule.when ?? {}
  for (const key of [...targetConditionKeys, ...exclusionKeys]) {
    if (when[key] !== undefined && !actions[name].conditions.includes(key)) {
      return `${name} has no ${key} condition`
    }
  }
  return undefined
}

export const Rule = Schema.Struct({
  action: ActionPattern,
  repo: RepoPattern,
  when: Schema.optionalKey(Conditions),
  mode: Mode,
}).check(Schema.makeFilter(ruleIssues))
export type Rule = typeof Rule.Type

export const GrantCapOverride = Schema.Struct({ action: ActionName, cap: GrantCap })
export type GrantCapOverride = typeof GrantCapOverride.Type

/**
 * How a chatops command matches a text (`chatopsCommandsIn`, C187): `anywhere`,
 * its letters anywhere, inside a longer word too; or `word`, only where it
 * stands as a word of its own.
 */
export const ChatopsMatch = Schema.Literals(["anywhere", "word"])
export type ChatopsMatch = typeof ChatopsMatch.Type

const chatopsCommandIssues = (command: { readonly wordRepos?: ReadonlyArray<RepoName> }): string | undefined => {
  if (command.wordRepos === undefined) return undefined
  const seen = new Set<string>()
  for (const repo of command.wordRepos) {
    if (seen.has(repo)) return `duplicate repo ${repo} in wordRepos`
    seen.add(repo)
  }
  return undefined
}

/**
 * A chatops command (D25): a comment, issue or PR body that contains `command`,
 * compared through `fold` and however whitespace is spelled, may make a bot
 * act. The classifier emits `action` for such a text next to the action that
 * posts it, so a command can only make a request stricter. `match` absent is
 * `anywhere`. `wordRepos` names exact repos where the command matches only as
 * a whole word and skips single-line inline backtick code spans
 * (C-chatops-word-repos); every other repo keeps `match`.
 */
export const ChatopsCommand = Schema.Struct({
  command: Schema.String.check(
    Schema.isPattern(/^[^\s\p{C}](?:[^\p{C}\p{Zl}\p{Zp}]{0,98}[^\s\p{C}])?$/u, {
      message: "expected one line of 1 to 100 visible characters without leading or trailing spaces",
    }),
  ),
  action: ActionName,
  match: Schema.optionalKey(ChatopsMatch),
  wordRepos: Schema.optionalKey(Schema.Array(RepoName)),
}).check(Schema.makeFilter(chatopsCommandIssues))
export type ChatopsCommand = typeof ChatopsCommand.Type

/** A command's match: `anywhere` when it names none. */
export const chatopsMatchOf = (command: Pick<ChatopsCommand, "match">): ChatopsMatch => command.match ?? "anywhere"

/** Exact repos where `command` matches only as a whole word and skips inline backtick code spans. */
export const chatopsWordReposOf = (command: Pick<ChatopsCommand, "wordRepos">): ReadonlyArray<RepoName> =>
  command.wordRepos ?? []

const policyIssues = (policy: {
  readonly grantCaps: ReadonlyArray<GrantCapOverride>
  readonly chatops: ReadonlyArray<ChatopsCommand>
  readonly credentials?: ReadonlyArray<CredentialOwner>
}): string | undefined => {
  const caps = grantCapsIssue(meta, policy.grantCaps)
  if (caps !== undefined) return caps
  const commands = new Set<string>()
  for (const { command } of policy.chatops) {
    const key = chatopsKey(command)
    if (commands.has(key)) return `two chatops commands ${key}`
    commands.add(key)
  }
  return credentialMapIssue(policy)
}

export const Policy = Schema.Struct({
  rules: Schema.Array(Rule),
  /** Label patterns treated as gates, matched through `fold`. */
  gateLabels: Schema.Array(Glob),
  /**
   * Gate labels a merge bot acts on, besides `builtInMergeLabels`, matched
   * through `fold` (spar-10 §1b). Adding one freezes the PR's head branch.
   * Absent: none besides the built-in ones.
   */
  mergeLabels: Schema.optionalKey(Schema.Array(Glob)),
  /** Owners the person listed at setup (D25). */
  owners: Schema.Array(Owner),
  /** Per-action grant caps. An override can only tighten the cap in `actions`. */
  grantCaps: Schema.Array(GrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
  /** Comment commands that make a bot act, classified as the action they trigger (D25). */
  chatops: Schema.Array(ChatopsCommand),
  /** The credential whose token covers each owner (D181). Absent: the policy maps none. */
  credentials: Schema.optionalKey(Schema.Array(CredentialOwner)),
  /** The credential reads scro cannot route by owner go out with (D182). */
  readCredential: Schema.optionalKey(CredentialId),
}).check(Schema.makeFilter(policyIssues))
export type Policy = typeof Policy.Type

/** Whether `label` is one of the policy's gate labels, matched through `fold`. */
export const isGateLabel = (policy: Pick<Policy, "gateLabels">, label: string): boolean =>
  policy.gateLabels.some((pattern) => globMatchesFolded(pattern, label))

/**
 * Labels a merge bot merges a PR on (Mergify, Kodiak, Prow, bors), in every
 * policy: adding one that is a gate label freezes the PR's head branch
 * (spar-10 §1b). A policy adds its own with `mergeLabels`.
 */
export const builtInMergeLabels: ReadonlyArray<string> = ["automerge", "auto-merge", "ready-to-merge", "approved", "lgtm"]

/** Whether adding `label` makes a merge bot merge the PR: a gate label that is a built-in or a policy merge label. */
export const isMergeLabel = (policy: Pick<Policy, "gateLabels" | "mergeLabels">, label: string): boolean =>
  isGateLabel(policy, label) &&
  [...builtInMergeLabels, ...(policy.mergeLabels ?? [])].some((pattern) => globMatchesFolded(pattern, label))

export const actionPatternMatches = (pattern: string, action: ActionName, operation: string | undefined): boolean =>
  genericActionPatternMatches(otherAction, pattern, action, operation)

const conditionRank = (pattern: string | boolean | undefined): number => {
  if (pattern === undefined) return -1
  if (typeof pattern === "boolean" || pattern === gateLabelToken || pattern === botAuthorToken) return 0
  if (pattern === defaultBranchToken || pattern === selfAuthorToken) return Number.POSITIVE_INFINITY
  return globRank(pattern)
}

export type RuleMatch = RuleMatchOf<TargetKey>

const repoMatches = (pattern: string, action: ClassifiedAction): boolean => {
  if (pattern === "*") return true
  if (action.targets.repo !== undefined) return globMatches(pattern, action.targets.repo)
  if (action.targets.owner !== undefined) return pattern === `${action.targets.owner}/*`
  return false
}

const matchTargetCondition = (
  policy: Policy,
  key: TargetConditionKey,
  pattern: string,
  action: ClassifiedAction,
): RuleMatch => {
  if (!actions[action.action].conditions.includes(key)) return noMatch
  const value = action.targets[key]
  // A bot text that is more than a mention and a command has none: known free text, not an unknown.
  if (value === undefined) return key === "command" ? noMatch : indeterminate(key)
  if (pattern === defaultBranchToken) {
    const defaultBranch = action.targets.defaultBranch
    return defaultBranch === undefined
      ? indeterminate("defaultBranch")
      : fromBoolean(value === defaultBranch)
  }
  if (key === "label") {
    return fromBoolean(pattern === gateLabelToken ? isGateLabel(policy, value) : globMatchesFolded(pattern, value))
  }
  if (key === "author" && pattern === botAuthorToken) return fromBoolean(fold(value).endsWith("[bot]"))
  if (key === "author" && pattern === selfAuthorToken) {
    const viewer = action.targets.viewer
    return viewer === undefined ? indeterminate("viewer") : fromBoolean(fold(value) === fold(viewer))
  }
  if (key === "kind") return fromBoolean(value === pattern)
  if (key === "bot" || key === "command" || key === "author") return fromBoolean(globMatchesFolded(pattern, value))
  return fromBoolean(globMatches(pattern, value))
}

/**
 * An exclusion's fact about the action: whether it drops commits, changes a
 * sensitive path, or comes from a fork's head branch (`headRepo` other than
 * `repo`). `undefined` when the gate could not read it.
 */
export const exclusionFact = (action: Pick<ClassifiedAction, "targets">, key: ExclusionKey): boolean | undefined => {
  const { targets } = action
  switch (key) {
    case "forced":
      return targets.forced
    case "sensitive":
      return targets.sensitive
    case "fork":
      return targets.headRepo === undefined || targets.repo === undefined ? undefined : targets.headRepo !== targets.repo
    case "tagRun":
      return targets.tagRun
  }
}

/** The repo pattern, the listed owners, the target conditions and the exclusions; the evaluator checked the action and agent. */
const matchScope = (policy: Policy, rule: Rule, action: ClassifiedAction): RuleMatch => {
  if (!repoMatches(rule.repo, action)) return noMatch
  const when: Conditions = rule.when ?? {}
  if (when.ownerListed !== undefined) {
    const owner = ownerOf(action.targets)
    if (owner === undefined || policy.owners.includes(owner) !== when.ownerListed) return noMatch
  }
  let result: RuleMatch = match
  for (const key of targetConditionKeys) {
    const pattern = when[key]
    if (pattern === undefined) continue
    const m = matchTargetCondition(policy, key, pattern, action)
    if (m._tag === "NoMatch") return noMatch
    if (m._tag === "Indeterminate") result = m
  }
  for (const key of exclusionKeys) {
    const want = when[key]
    if (want === undefined) continue
    if (!actions[action.action].conditions.includes(key)) return noMatch
    const fact = exclusionFact(action, key)
    if (fact === undefined) {
      if (result._tag === "Match") result = matchExactly("ask")
    } else if (fact !== want) return noMatch
  }
  return result
}


/**
 * GitHub's vocabulary for the evaluator: the action table, the repo pattern
 * as the rule scope, and the target conditions and `ownerListed`, ranked in
 * that order after the generic action and agent.
 */
export const githubPolicyRules: PolicyRules<ClassifiedAction, Rule, Policy, TargetKey> = {
  actionNames,
  meta,
  otherAction,
  scopeRank: (rule) => globRank(rule.repo),
  conditionRanks: (rule) => {
    const when: Conditions = rule.when ?? {}
    return [
      ...targetConditionKeys.map((key) => conditionRank(when[key])),
      conditionRank(when.ownerListed),
      ...exclusionKeys.map((key) => conditionRank(when[key])),
    ]
  },
  matchRule: matchScope,
}

/** The rule's rank in each dimension; see the module doc. */
export const specificity = (rule: Rule): ReadonlyArray<number> => specificityWith(githubPolicyRules, rule)

/**
 * Whether `rule` decides `action`: `Indeterminate` when it would match but
 * for a target the action lacks. It reads the policy only for `owners` and
 * `gateLabels`.
 */
export const matchRule = (policy: Policy, rule: Rule, agentId: string, action: ClassifiedAction): RuleMatch =>
  matchRuleWith(githubPolicyRules, policy, rule, agentId, action)

/** Why an action got its mode. Rule numbers index `policy.rules`. */
export type Because = BecauseOf<TargetKey>

export type ActionDecision = ActionDecisionOf<ClassifiedAction, TargetKey>

export type Decision = DecisionOf<ClassifiedAction, TargetKey>

/**
 * `evaluateAction`, and the work it did: one unit per rule matched against the
 * action and one per pair of matching rules ranked. The proposal diff budgets
 * with it.
 */
export const evaluateActionWork = (
  policy: Policy,
  agentId: string,
  action: ClassifiedAction,
): { readonly decision: ActionDecision; readonly work: number } =>
  evaluateActionWorkWith(githubPolicyRules, policy, agentId, action)

export const evaluateAction = (policy: Policy, agentId: string, action: ClassifiedAction): ActionDecision =>
  evaluateActionWork(policy, agentId, action).decision

/** The decision for one request: the strictest mode over its actions. */
export const evaluate = (
  policy: Policy,
  request: { readonly agentId: string; readonly actions: ReadonlyArray<ClassifiedAction> },
): Decision => evaluateWith(githubPolicyRules, policy, request)

/** The grant cap in force for an action (and optional width): the built-in cap, or the policy override within the hard ceiling. */
export const grantCapFor = (policy: Pick<Policy, "grantCaps">, action: ActionName, width?: string): GrantCap =>
  grantCapForWith(meta, policy, action, width)

/**
 * A chatops command or text as the matcher compares it: folded (`fold.ts`, so
 * no case, accent, compatibility form or format character hides a command),
 * and every run of whitespace one space, so no tab or line break inside a
 * command hides it either.
 */
export const chatopsKey = (text: string): string => fold(text).replace(/\s+/gu, " ")

/** What joins a `word` command to the text around it: a letter, a digit, `-`, `_` or `/`. */
const wordJoiner = "[\\p{L}\\p{N}_/-]"
const regexSyntax = /[\\^$.*+?()[\]{}|]/g
/** Stands for a format character or a combining mark in the text a `word` command is looked for in. */
const invisible = "\uE000"
const spaceRun = new RegExp(`[\\s${invisible}]*\\s[\\s${invisible}]*`, "gu")
const wordPatterns = new Map<string, RegExp>()
const wordPatternsSize = 1024

/** `key`, a folded command, as a pattern over a `wordText`: an `invisible` may stand between any two of its characters. */
const commandChars = (key: string): string => [...key].map((c) => c.replace(regexSyntax, "\\$&")).join(`${invisible}*`)

/**
 * Finds `key`, a folded command, in a `wordText`, where no word joiner touches
 * it on either side. An `invisible` may stand between any two of its
 * characters, and beside it is an edge.
 */
const wordPattern = (key: string): RegExp => {
  const known = wordPatterns.get(key)
  if (known !== undefined) return known
  const pattern = new RegExp(`(?<!${wordJoiner})${commandChars(key)}(?!${wordJoiner})`, "u")
  if (wordPatterns.size >= wordPatternsSize) wordPatterns.clear()
  wordPatterns.set(key, pattern)
  return pattern
}

/**
 * A body as a `word` command is looked for in it: folded as `chatopsKey`
 * folds, but each format character and combining mark kept as `invisible`,
 * and each run of whitespace one space, with any `invisible` in or next to it.
 */
const wordText = (body: string): string =>
  fold(body.normalize("NFKD").replace(/[\p{M}\p{Cf}]/gu, invisible)).replace(spaceRun, " ")

const fenceOpen = /^ {0,3}(`{3,}|~{3,})(.*)$/

/**
 * Strips single-line CommonMark inline backtick code spans from one line,
 * replacing each span with a single space so adjacent text never glues onto
 * a command. Unclosed or backslash-escaped backticks stay intact (fail closed).
 * Runs in linear time in `line.length`.
 */
const stripInlineCodeLine = (line: string): string => {
  if (!line.includes("`")) return line
  const positionsByLen = new Map<number, Array<number>>()
  for (let i = 0; i < line.length; ) {
    if (line[i] !== "`") {
      i++
      continue
    }
    const start = i
    while (i < line.length && line[i] === "`") i++
    const len = i - start
    const list = positionsByLen.get(len)
    if (list === undefined) positionsByLen.set(len, [start])
    else list.push(start)
  }
  const cursorByLen = new Map<number, number>()
  let out = ""
  for (let i = 0; i < line.length; ) {
    const ch = line[i]
    if (ch === "\\") {
      out += line.slice(i, i + 2)
      i += 2
      continue
    }
    if (ch !== "`") {
      out += ch
      i++
      continue
    }
    const start = i
    while (i < line.length && line[i] === "`") i++
    const len = i - start
    const positions = positionsByLen.get(len)
    let closeStart: number | undefined
    if (positions !== undefined) {
      let cursor = cursorByLen.get(len) ?? 0
      while (cursor < positions.length && (positions[cursor] ?? -1) < i) cursor++
      if (cursor < positions.length) {
        closeStart = positions[cursor]
        cursor++
      }
      cursorByLen.set(len, cursor)
    }
    if (closeStart !== undefined) {
      out += " "
      i = closeStart + len
    } else {
      out += line.slice(start, i)
    }
  }
  return out
}

/**
 * Strips single-line inline backtick code spans outside fenced code blocks
 * (C-chatops-word-repos). Fenced code blocks and multi-line backtick spans are
 * kept intact so a command on its own line inside a fence still asks.
 */
const stripInlineCode = (body: string): string => {
  if (!body.includes("`")) return body
  // Split on all ASCII/Unicode line breaks (matching Python's str.splitlines()) so control
  // line breaks cannot smuggle a standalone command line inside a single-line backtick span.
  // oxlint-disable-next-line no-control-regex
  const lines = body.split(/\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/)
  let fence: { readonly char: "`" | "~"; readonly len: number } | null = null
  return lines
    .map((line) => {
      if (fence !== null) {
        const close = new RegExp(`^ {0,3}${fence.char}{${fence.len},}[ \\t]*$`)
        if (close.test(line)) fence = null
        return line
      }
      const open = fenceOpen.exec(line)
      if (open !== null) {
        const marker = open[1] ?? ""
        const info = open[2] ?? ""
        // CommonMark backtick fences cannot hold a backtick in their info string;
        // e.g. ```/deploy``` on one line is an inline code span, not a fence.
        if (marker.startsWith("~") || !info.includes("`")) {
          fence = { char: marker.startsWith("~") ? "~" : "`", len: marker.length }
          return line
        }
      }
      return stripInlineCodeLine(line)
    })
    .join("\n")
}

/**
 * The chatops commands a comment, issue or PR body carries, in policy order,
 * mid-line and in quoted lines too. An `anywhere` command matches inside a
 * longer word as well: a workflow's
 * `contains(github.event.comment.body, '/deploy')` reads the whole raw body.
 * A `word` command (C187) matches only where no letter, digit, `-`, `_` or `/`
 * touches it on either side, so Markdown never hides it: a backtick, `>` or
 * bracket only ends a word. When `repo` is in a command's `wordRepos`
 * (C-chatops-word-repos), it matches as a whole word and skips single-line
 * inline backtick code spans; when `repo` is absent or not listed, `match`
 * applies. A format character or combining mark reads as whichever asks:
 * nothing inside the command, an edge beside it. So no invisible character
 * hides the command or glues it to the next word. A false match only makes the
 * request `ask`.
 */
export const chatopsCommandsIn = (
  commands: ReadonlyArray<ChatopsCommand>,
  body: string,
  repo?: RepoName,
): ReadonlyArray<ChatopsCommand> => {
  const text = chatopsKey(body)
  let edged: string | undefined
  let edgedNoInlineCode: string | undefined
  return commands.filter((command) => {
    const key = chatopsKey(command.command)
    if (repo !== undefined && chatopsWordReposOf(command).includes(repo)) {
      edgedNoInlineCode ??= wordText(stripInlineCode(body))
      return wordPattern(key).test(edgedNoInlineCode)
    }
    if (chatopsMatchOf(command) === "anywhere") return text.includes(key)
    edged ??= wordText(body)
    return wordPattern(key).test(edged)
  })
}

/** At most this many characters of a longer word show on each side of the command in it. */
export const longerWordSide = 20

const wordJoinerChar = new RegExp(`^${wordJoiner}$`, "u")

/** The word joiners `chars` start with, at most `longerWordSide` of them, and whether more follow. */
const joinedRun = (chars: ReadonlyArray<string>): { readonly run: ReadonlyArray<string>; readonly cut: boolean } => {
  const run: Array<string> = []
  for (const c of chars) {
    if (!wordJoinerChar.test(c)) break
    if (run.length === longerWordSide) return { run, cut: true }
    run.push(c)
  }
  return { run, cut: false }
}

/**
 * The longer word an `anywhere` command sits inside in `body`, when a
 * letter, digit, `-`, `_` or `/` touches it on its left at every place it
 * appears, as in a path, a URL or an email address: no command parser takes
 * a command there, only a workflow's `contains()` (C187). Glue on its right
 * alone does not count, since it can be the command's argument
 * (`bors r=alice`), a longer login of the same bot (`@copilot-swe-agent`) or
 * another slash command (`/deploy-staging`). A format character or combining
 * mark on its left is an edge. The word is folded as the matcher compares
 * it, at most `longerWordSide` characters on each side of the command, and
 * `…` marks a cut, so a long path or URL, which can carry a secret, shows
 * only its part next to the command. `undefined` for a `word` command, for
 * one the body does not carry, and for one with no joiner on its left
 * somewhere in it.
 */
export const chatopsLongerWord = (command: ChatopsCommand, body: string, repo?: RepoName): string | undefined => {
  if (repo !== undefined && chatopsWordReposOf(command).includes(repo)) return undefined
  if (chatopsMatchOf(command) !== "anywhere") return undefined
  const key = chatopsKey(command.command)
  const text = chatopsKey(body)
  const at = text.indexOf(key)
  if (at === -1) return undefined
  const leftEdged = new RegExp(`(?<!${wordJoiner})${commandChars(key)}`, "u")
  if (leftEdged.test(wordText(body))) return undefined
  // Four code units per character hold `longerWordSide` + 1 characters, surrogate pairs too.
  const window = 4 * (longerWordSide + 1)
  const before = joinedRun(Array.from(text.slice(Math.max(0, at - window), at)).reverse())
  const after = joinedRun(Array.from(text.slice(at + key.length, at + key.length + window)))
  return `${before.cut ? "…" : ""}${[...before.run].reverse().join("")}${key}${after.run.join("")}${after.cut ? "…" : ""}`
}

/** One to four words of a bot command: letters, digits and `+_.:#/-`, as bots' commands are. */
const botCommandWords = /^[a-z0-9][a-z0-9+_.:#/-]*(?: [a-z0-9][a-z0-9+_.:#/-]*){0,3}$/

/**
 * The command texts give a bot (persona-03 §4): when every text is the bot's
 * mention and one to four plain words after it, on one line, and the texts
 * agree, those words lower-cased (`@coderabbitai review` → `review`,
 * `@dependabot squash and merge`). Anything else is free instruction an AI
 * bot reads whole, so it has no command: a sentence, an invisible character,
 * a line break, any other text. `bot` is the chatops command that names the
 * bot.
 */
export const botCommandIn = (bot: string, texts: ReadonlyArray<string>): string | undefined => {
  const prefix = `${chatopsKey(bot)} `
  const commands = new Set(
    texts.map((raw) => {
      const text = raw.trim()
      if (!/^[\x20-\x7e]+$/.test(text)) return undefined
      const words = text.replace(/ +/g, " ").toLowerCase()
      const command = words.startsWith(prefix) ? words.slice(prefix.length) : ""
      return botCommandWords.test(command) ? command : undefined
    }),
  )
  const [only] = commands
  return commands.size === 1 ? only : undefined
}

/**
 * Default chatops commands (D25, spar 1.7). The AI agents and review bots
 * (spar-07 H5) act with their own token and secrets when mentioned, and some
 * approve or merge on command. An assignee or requested reviewer reads as the
 * text `@login`, so these mentions also cover assigning those bots.
 *
 * A command is `word` only when its consumer is known to parse commands and
 * never to be a workflow's `contains()` (C187): `/gemini`, which the Gemini
 * Code Assist app reads. A repo's own workflow may test any other slash
 * command with `contains()`, and a longer login may be the same bot, so the
 * rest match anywhere.
 */
export const defaultChatops: ReadonlyArray<ChatopsCommand> = [
  { command: "/deploy", action: "deployment.create" },
  { command: "/merge", action: "pr.merge" },
  { command: "/lgtm", action: "review.approve" },
  { command: "/approve", action: "review.approve" },
  { command: "/ok-to-test", action: "workflow.approve" },
  { command: "bors r+", action: "pr.merge" },
  { command: "bors r=", action: "pr.merge" },
  { command: "bors merge", action: "pr.merge" },
  { command: "bors retry", action: "pr.merge" },
  { command: "bors try", action: "workflow.dispatch" },
  { command: "@mergifyio queue", action: "pr.auto_merge" },
  { command: "@dependabot merge", action: "pr.merge" },
  { command: "@dependabot squash and merge", action: "pr.merge" },
  { command: "@coderabbitai approve", action: "review.approve" },
  { command: "@claude", action: "bot.invoke" },
  { command: "@copilot", action: "bot.invoke" },
  { command: "@codex", action: "bot.invoke" },
  { command: "@coderabbitai", action: "bot.invoke" },
  { command: "@sourcery-ai", action: "bot.invoke" },
  { command: "@gemini-code-assist", action: "bot.invoke" },
  { command: "/gemini", action: "bot.invoke", match: "word" },
  { command: "@devin-ai-integration", action: "bot.invoke" },
  { command: "@cursor", action: "bot.invoke" },
  { command: "@mergifyio", action: "bot.invoke" },
  { command: "@dependabot", action: "bot.invoke" },
  { command: "@renovate", action: "bot.invoke" },
]

/**
 * The commands an agent may propose to match as a whole word (C211): the
 * default policy's `word` commands, whose consumer is a bot known to parse
 * its own commands (C187). A workflow may test any other command with
 * `contains()`, which fires inside a longer word too, and chatops discovery
 * adds those as `bot.invoke` as well, so the action alone cannot tell.
 */
export const agentWordCommands: ReadonlyArray<string> = defaultChatops
  .filter((c) => c.action === "bot.invoke" && chatopsMatchOf(c) === "word")
  .map((c) => chatopsKey(c.command))

/** Default gate label patterns from `docs/actions.md`. */
export const defaultGateLabels: ReadonlyArray<string> = [
  "safe-to-test",
  "safe to test",
  "ok-to-test",
  "lgtm",
  "approved",
  "automerge",
  "auto-merge",
  "ready-to-merge",
  "deploy*",
  "release*",
]

/**
 * Context that makes an action `ask` (`docs/actions.md`): an `allow` default
 * on the default branch, `release/*` or a gate label (D16, D19), and a
 * workflow dispatch on the default branch, which `denyWhen` otherwise denies.
 */
const askWhen: ReadonlyArray<{ readonly action: ActionName; readonly when: Conditions }> = [
  { action: "git.push", when: { branch: defaultBranchToken } },
  { action: "git.push", when: { branch: "release/*" } },
  { action: "branch.delete", when: { branch: defaultBranchToken } },
  { action: "branch.delete", when: { branch: "release/*" } },
  { action: "pr.retarget", when: { base: defaultBranchToken } },
  { action: "pr.retarget", when: { base: "release/*" } },
  { action: "label.add", when: { label: gateLabelToken } },
  { action: "label.remove", when: { label: gateLabelToken } },
  { action: "workflow.dispatch", when: { ref: defaultBranchToken } },
]

/**
 * Context that makes an action `deny` (D178): a workflow dispatched on any ref
 * runs the workflow file and every script it calls as that ref has them, with
 * the workflow's secrets, and the agent pushes freely to any branch but the
 * default. A rule that names the ref is narrower and wins; one that does not
 * name it ties with this one and loses to `deny`.
 */
const denyWhen: ReadonlyArray<{ readonly action: ActionName; readonly when: Conditions }> = [
  { action: "workflow.dispatch", when: { ref: "*" } },
]

/**
 * Context that lowers an `ask` default to `allow` (D123): rerunning a
 * `pull_request` run repeats CI the agent can trigger by pushing anyway. A rerun
 * of any other run (`pull_request_target`, `push`, `workflow_dispatch`, a
 * release, a schedule) can redeploy or republish with the repo's secrets.
 */
const allowWhen: ReadonlyArray<{ readonly action: ActionName; readonly when: Conditions }> = [
  { action: "workflow.rerun", when: { event: "pull_request" } },
]

/** Writes that are `allow` by default or in context and act on a repo or owner: `ask` on unlisted owners (D25). */
const ownerScoped = actionNames.filter((name) => {
  const meta = actions[name]
  return (
    name !== "read" &&
    !meta.locked &&
    (meta.defaultMode === "allow" || allowWhen.some((rule) => rule.action === name)) &&
    (meta.conditions.includes("repo") || meta.conditions.includes("owner"))
  )
})

/** The policy a fresh install starts from, built from the action metadata. */
export const defaultPolicy = (owners: ReadonlyArray<string>): Policy => ({
  rules: [
    ...actionNames
      .filter((name) => !actions[name].locked)
      .map((name): Rule => ({ action: name, repo: "*", mode: actions[name].defaultMode })),
    ...askWhen.map(({ action, when }): Rule => ({ action, repo: "*", when, mode: "ask" })),
    ...denyWhen.map(({ action, when }): Rule => ({ action, repo: "*", when, mode: "deny" })),
    ...allowWhen.map(({ action, when }): Rule => ({ action, repo: "*", when, mode: "allow" })),
    ...ownerScoped.map(
      (action): Rule => ({ action, repo: "*", when: { ownerListed: false }, mode: "ask" }),
    ),
  ],
  gateLabels: defaultGateLabels,
  owners: owners.map((owner) => owner.toLowerCase()),
  grantCaps: [],
  chatops: defaultChatops,
})

/**
 * What a first policy version adopts without changing anything: the default
 * policy for the owners `policy` lists, with its credential map (persona-02
 * §7). The first signature is compared with this, so the defaults the person
 * read about are not a wall of loosening lines; anything else still is.
 */
export const adoptedDefaults = (policy: Policy): Policy => ({
  ...defaultPolicy(policy.owners),
  ...(policy.credentials === undefined ? {} : { credentials: policy.credentials }),
  ...(policy.readCredential === undefined ? {} : { readCredential: policy.readCredential }),
})
