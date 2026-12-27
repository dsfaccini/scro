/**
 * Why a rule the person adds may not decide what it seems to (persona-02 §5).
 *
 * A rule wins alone only where it is at least as narrow as every other
 * matching rule in every dimension; elsewhere the narrowest rules tie and the
 * strictest mode applies (D51). So `allow workflow.dispatch on o/r` with
 * `workflow: docs.yml` decides nothing: the default policy's `deny` on
 * `ref: *` and `ask` on `ref: ~DEFAULT_BRANCH` name a ref, which it does not,
 * and they are stricter. `ruleBlockers` names such rules; `ruleFixes` builds
 * the rules that do decide, by copying each blocker's narrower conditions.
 */
import { Result, Schema } from "effect"
import { actionNames, actions, exclusionKeys } from "./actions"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { strictestMode } from "../mode"
import { globMatches } from "../pattern"
import { agentDimension, makeShadowChecker, type RuleDimension } from "../shadow"
import {
  actionPatternMatches,
  botAuthorToken,
  type Conditions,
  defaultBranchToken,
  gateLabelToken,
  githubPolicyRules,
  moreSpecific,
  type Policy,
  Rule,
  selfAuthorToken,
  specificity,
  targetConditionKeys,
} from "./policy"

export type SpecificityDimension = "action" | "repo" | "agent" | (typeof targetConditionKeys)[number] | "ownerListed"

/** The dimensions `specificity` ranks, in its order. */
export const specificityDimensions: ReadonlyArray<SpecificityDimension> = [
  "action",
  "repo",
  "agent",
  ...targetConditionKeys,
  "ownerListed",
]

/** A rule that keeps another from deciding some request both match. */
export interface RuleBlocker {
  /** Its index in `policy.rules`. */
  readonly index: number
  readonly rule: Rule
  /** Where it is narrower than the rule it blocks; empty when they rank the same. */
  readonly narrower: ReadonlyArray<SpecificityDimension>
}

const operationOf = (pattern: string) => (pattern.startsWith("write.other:") ? pattern.slice("write.other:".length) : undefined)

const actionsOverlap = (a: string, b: string): boolean => {
  const op = operationOf(a) ?? operationOf(b)
  return actionNames.some((name) => actionPatternMatches(a, name, op) && actionPatternMatches(b, name, op))
}

/** Two globs match a common value: one matches the other's text, since globs are nested or disjoint. */
const globsOverlap = (a: string, b: string): boolean => globMatches(a, b) || globMatches(b, a)

const isSpecialToken = (value: string): boolean =>
  value === defaultBranchToken || value === gateLabelToken || value === botAuthorToken || value === selfAuthorToken

const conditionsOverlap = (a: string | boolean | undefined, b: string | boolean | undefined): boolean => {
  if (a === undefined || b === undefined) return true
  if (typeof a === "boolean" || typeof b === "boolean") return a === b
  // Dynamic tokens may resolve to any value a glob names.
  if (isSpecialToken(a) || isSpecialToken(b)) return true
  return globsOverlap(a, b)
}

/** Whether some request could match both rules. */
const rulesOverlap = (a: Rule, b: Rule): boolean => {
  if (!actionsOverlap(a.action, b.action) || !globsOverlap(a.repo, b.repo)) return false
  const x: Conditions = a.when ?? {}
  const y: Conditions = b.when ?? {}
  return (
    conditionsOverlap(x.agent?.toLowerCase(), y.agent?.toLowerCase()) &&
    conditionsOverlap(x.ownerListed, y.ownerListed) &&
    targetConditionKeys.every((key) => conditionsOverlap(x[key], y[key]))
  )
}

const conditionNames: ReadonlyArray<keyof Conditions> = ["agent", "ownerListed", ...targetConditionKeys]

/** Whether pattern `a` matches every value pattern `b` matches; tokens only themselves. */
const covers = (a: string | boolean | undefined, b: string | boolean | undefined): boolean => {
  if (a === undefined) return true
  if (b === undefined || typeof a === "boolean" || typeof b === "boolean") return a === b
  if (a === b) return true
  if (isSpecialToken(a) || isSpecialToken(b)) return false
  return globMatches(a, b)
}

/**
 * Whether `other`, of `rule`'s mode and narrower than `blocker`, matches every
 * request both `rule` and `blocker` match, so it decides there instead: each
 * of its patterns covers `rule`'s or `blocker`'s.
 */
const decidesInstead = (other: Rule, rule: Rule, blocker: Rule): boolean => {
  if (other.mode !== rule.mode || !moreSpecific(specificity(other), specificity(blocker))) return false
  if (![rule.action, blocker.action].some((a) => other.action === "*" || other.action === a)) return false
  if (![rule.repo, blocker.repo].some((r) => covers(other.repo, r))) return false
  const mine: Conditions = other.when ?? {}
  const x: Conditions = rule.when ?? {}
  const y: Conditions = blocker.when ?? {}
  const condOf = (c: Conditions, key: keyof Conditions) => (key === "agent" ? c.agent?.toLowerCase() : c[key])
  return conditionNames.every((key) => covers(condOf(mine, key), condOf(x, key)) || covers(condOf(mine, key), condOf(y, key)))
}

/**
 * The rules of `policy` that keep `rule` from deciding some request it
 * matches: a stricter rule that can match the same request, which `rule` is
 * not narrower than. Where both match, that rule wins alone or ties, and the
 * stricter mode applies, unless another rule of `rule`'s mode is narrower
 * still there. `rule` itself, by value, is skipped.
 */
export const ruleBlockers = (policy: Policy, rule: Rule): ReadonlyArray<RuleBlocker> => {
  const mine = specificity(rule)
  const text = Result.getOrUndefined(canonicalJson(rule))
  return policy.rules.flatMap((other, index) => {
    if (other.mode === rule.mode || strictestMode(other.mode, rule.mode) !== other.mode) return []
    if (Result.getOrUndefined(canonicalJson(other)) === text) return []
    if (!rulesOverlap(rule, other)) return []
    const theirs = specificity(other)
    if (moreSpecific(mine, theirs)) return []
    if (policy.rules.some((third) => third !== other && decidesInstead(third, rule, other))) return []
    const narrower = specificityDimensions.filter((_, i) => (theirs[i] ?? -1) > (mine[i] ?? -1))
    return [{ index, rule: other, narrower }]
  })
}

const decodeRule = Schema.decodeUnknownOption(Rule)

/** The condition keys a fix may copy from a blocker. */
const copyable: ReadonlyArray<"agent" | (typeof targetConditionKeys)[number]> = ["agent", ...targetConditionKeys]

/**
 * Rules that decide where `rule` cannot: for each blocker, `rule` with the
 * blocker's narrower conditions copied in, when that makes it narrower than
 * the blocker. Together they decide what `rule` meant to; a blocker narrower
 * in action, repo or listed owners gives none.
 */
export const ruleFixes = (policy: Policy, rule: Rule): ReadonlyArray<Rule> => {
  const fixes = new Map<string, Rule>()
  for (const blocker of ruleBlockers(policy, rule)) {
    if (blocker.narrower.some((dimension) => !copyable.some((key) => key === dimension))) continue
    const theirs: Conditions = blocker.rule.when ?? {}
    const copied: Record<string, string> = {}
    for (const key of copyable) {
      const value = theirs[key]
      if (value !== undefined && blocker.narrower.includes(key)) copied[key] = value
    }
    if (Object.keys(copied).length === 0) continue
    const fixed = decodeRule({ ...rule, when: { ...rule.when, ...copied } })
    if (fixed._tag === "None" || !moreSpecific(specificity(fixed.value), specificity(blocker.rule))) continue
    const text = Result.getOrUndefined(canonicalJson(fixed.value))
    if (text !== undefined) fixes.set(text, fixed.value)
  }
  return [...fixes.values()]
}

const githubShadowRuleText = (rule: Rule): string => {
  const when = Object.entries(rule.when ?? {}).map(([key, value]) => `${key} ${revealInvisible(String(value))}`)
  const scope = [`repo ${revealInvisible(rule.repo)}`, ...when].join(", ")
  return `${rule.mode} ${revealInvisible(rule.action)} on ${scope}`
}

const githubFoldedConditions: ReadonlySet<string> = new Set(["label", "bot", "command", "author"])

const githubShadows = makeShadowChecker(
  githubPolicyRules,
  [
    { field: "repo", read: (r) => r.repo, rankIndex: 1 },
    agentDimension<Rule>(),
    ...targetConditionKeys.map(
      (key, idx): RuleDimension<Rule> => ({
        field: `when.${key}`,
        read: (r) => r.when?.[key],
        rankIndex: 3 + idx,
        caseInsensitive: githubFoldedConditions.has(key),
        starCoversUndefined: key !== "command" && key !== "kind",
        starAppliesToAction: (a) => actionNames.some((n) => n === a && actions[n].conditions.includes(key)),
      }),
    ),
    {
      field: "when.ownerListed",
      read: (r) => r.when?.ownerListed,
      rankIndex: 3 + targetConditionKeys.length,
      starCoversUndefined: false,
    },
    ...exclusionKeys.map(
      (key, idx): RuleDimension<Rule> => ({
        field: `when.${key}`,
        read: (r) => r.when?.[key],
        rankIndex: 4 + targetConditionKeys.length + idx,
        starCoversUndefined: false,
      }),
    ),
  ],
  githubShadowRuleText,
)

export const githubShadowWarnings = githubShadows.shadowWarnings
export const githubShadowedAddedRules = githubShadows.shadowedAddedRules
