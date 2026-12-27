/**
 * Incomparable stricter-rule shadow detection (`#158`) and empty-diff shadow
 * classification (`#159`), generic over any gate module's `PolicyRules`.
 *
 * In scro's evaluator (`./policy.ts`), an omitted field ranks `-1` while `"*"`
 * ranks `0`, even though both match every request on standard glob dimensions.
 * So when an `allow` omits a field (e.g. `resource`) while a stricter `deny`
 * writes `"resource": "*"` (and matches every request the `allow` matches, e.g.
 * via `"account": "*"`), the two rules are incomparable: neither dominates the
 * other, they always tie, the strictest mode wins, and the `allow` can never
 * decide any request.
 *
 * `findIncomparableShadows` detects every such rule, names the shadowing rule,
 * and lists the concrete `"<field>": "*"` assignments to add so it wins.
 */
import { Result, Schema } from "effect"
import { canonicalJson } from "./intent"
import { revealInvisible } from "./intent-schema"
import { sameCanonical } from "./lower-policy"
import { strictestMode } from "./mode"
import {
  type ActionMeta,
  actionPatternMatches,
  moreSpecific,
  type PolicyRules,
  type PolicyShape,
  type RuleShape,
  specificityWith,
} from "./policy"

/** One concrete field assignment to add to a shadowed rule so it dominates its blocker. */
export const ShadowField = Schema.Struct({
  /** Field path as written in rule JSON: e.g. `"resource"`, `"account"`, `"when.agent"`. */
  field: Schema.String,
  /** Value to set, e.g. `"*"`. */
  value: Schema.String,
})
export type ShadowField = typeof ShadowField.Type

/**
 * A rule that can never decide any request because every request it matches is
 * also matched by an incomparable rule of a stricter mode (absent field ranks
 * below `"*"`).
 */
export const ShadowWarning = Schema.Struct({
  /** 0-based index of the shadowed rule in `policy.rules`. */
  rule: Schema.Int,
  /** Human-readable text of the shadowed rule. */
  ruleText: Schema.String,
  /** 0-based index of the incomparable stricter rule in `policy.rules`. */
  shadowedBy: Schema.Int,
  /** Human-readable text of the shadowing rule. */
  shadowedByText: Schema.String,
  /** Concrete fields to add to the shadowed rule so it beats the shadowing rule. */
  addFields: Schema.Array(ShadowField),
  /** Plain-English explanation naming the shadowing rule and the concrete field(s) to add. */
  message: Schema.String,
})
export type ShadowWarning = typeof ShadowWarning.Type

/** An added or edited rule shadowed by a stricter rule (incomparable, equal-rank tie, or covering). */
export const ShadowedRule = Schema.Struct({
  /** 0-based index of the shadowed rule in `next.rules`. */
  rule: Schema.Int,
  /** Human-readable text of the shadowed rule. */
  ruleText: Schema.String,
  /** 0-based index of the stricter rule in `next.rules` that shadows it. */
  shadowedBy: Schema.Int,
  /** Human-readable text of the shadowing rule. */
  shadowedByText: Schema.String,
})
export type ShadowedRule = typeof ShadowedRule.Type

/** Why a policy review has no effective change against its baseline. */
export const EmptyDiffReason = Schema.Literals(["matches_in_force", "shadowed", "redundant"])
export type EmptyDiffReason = typeof EmptyDiffReason.Type

/** Describes one target or condition field of a gate's rule for coverage and shadow checks. */
export interface RuleDimension<R> {
  /** Field path in rule JSON: e.g. `"account"`, `"resource"`, `"when.agent"`, `"when.recordType"`. */
  readonly field: string
  /** Reads the rule's value on this dimension, or `undefined` when omitted. */
  readonly read: (rule: R) => string | boolean | undefined
  /**
   * Index in the specificity vector returned by `specificityWith(policyRules, rule)`:
   * `1` is `scopeRank`, `2` is `when.agent`, `3 + k` is `conditionRanks[k]`.
   */
  readonly rankIndex: number
  /** Compare string globs ignoring case (default `false`). */
  readonly caseInsensitive?: boolean
  /**
   * Whether `"*"` matches every request that omitting the field matches.
   * Defaults to `true` for standard glob fields; set `false` for boolean,
   * enum, exact-only fields, or fields like Azure `vault` where `"*"` only
   * matches requests that carry that target.
   */
  readonly starCoversUndefined?: boolean
  /**
   * Optional predicate restricting which unlocked actions support `"*"` covering
   * an omitted field (used by GitHub target conditions that only match actions
   * declaring that condition).
   */
  readonly starAppliesToAction?: (action: string) => boolean
}

type RulesSpec<R extends RuleShape> = Pick<
  PolicyRules<never, R, PolicyShape<R>, never>,
  "otherAction" | "scopeRank" | "conditionRanks"
> & {
  readonly actionNames: ReadonlyArray<string>
  readonly meta: (action: string) => ActionMeta
}

const unlockedMatchedActions = (
  spec: { readonly actionNames: ReadonlyArray<string>; readonly meta: (action: string) => ActionMeta; readonly otherAction: string },
  pattern: string,
): ReadonlyArray<string> => {
  const prefix = `${spec.otherAction}:`
  if (pattern.startsWith(prefix)) {
    return spec.meta(spec.otherAction).locked ? [] : [spec.otherAction]
  }
  return spec.actionNames.filter(
    (name) => !spec.meta(name).locked && actionPatternMatches(spec.otherAction, pattern, name, undefined),
  )
}

/** Whether `covering` matches every unlocked action (and operation) that `target` matches. */
const actionCovers = (
  spec: { readonly actionNames: ReadonlyArray<string>; readonly meta: (action: string) => ActionMeta; readonly otherAction: string },
  covering: string,
  target: string,
): boolean => {
  if (covering === "*" || covering === target) return true
  const prefix = `${spec.otherAction}:`
  if (target.startsWith(prefix)) {
    const op = target.slice(prefix.length)
    return actionPatternMatches(spec.otherAction, covering, spec.otherAction, op)
  }
  if (covering.startsWith(prefix)) return false
  const matched = unlockedMatchedActions(spec, target)
  return matched.length > 0 && matched.every((name) => actionPatternMatches(spec.otherAction, covering, name, undefined))
}

const globCovers = (covering: string, target: string, caseInsensitive: boolean): boolean => {
  const c = caseInsensitive ? covering.toLowerCase() : covering
  const t = caseInsensitive ? target.toLowerCase() : target
  if (c === t) return true
  if (c.startsWith("~") || t.startsWith("~")) return false
  if (c === "*") return true
  if (!c.endsWith("*")) return false
  const prefixC = c.slice(0, -1)
  const prefixT = t.endsWith("*") ? t.slice(0, -1) : t
  return prefixT.startsWith(prefixC)
}

const starCovers = <R>(
  dim: RuleDimension<R>,
  targetVal: string | boolean | undefined,
  targetActions: ReadonlyArray<string>,
): boolean => {
  if (dim.starCoversUndefined === false) return targetVal !== undefined
  if (dim.starAppliesToAction !== undefined) {
    return targetActions.length > 0 && targetActions.every((action) => dim.starAppliesToAction?.(action) === true)
  }
  return true
}

const dimCovers = <R>(
  dim: RuleDimension<R>,
  coveringRule: R,
  targetRule: R,
  targetActions: ReadonlyArray<string>,
): boolean => {
  const c = dim.read(coveringRule)
  const t = dim.read(targetRule)
  if (c === undefined) return true
  if (c === "*") return starCovers(dim, t, targetActions)
  if (typeof c === "boolean") return t === c
  if (t === undefined || t === "*" || typeof t !== "string") return false
  return globCovers(c, t, dim.caseInsensitive === true)
}

const ruleCovers = <R extends RuleShape>(
  spec: RulesSpec<R>,
  dimensions: ReadonlyArray<RuleDimension<R>>,
  covering: R,
  target: R,
  targetActions: ReadonlyArray<string>,
): boolean =>
  actionCovers(spec, covering.action, target.action) &&
  dimensions.every((dim) => dimCovers(dim, covering, target, targetActions))

const formatFieldAssignment = ({ field, value }: ShadowField): string => {
  if (field.startsWith("when.")) {
    const key = field.slice("when.".length)
    return `"${key}": ${JSON.stringify(value)} in "when"`
  }
  return `${JSON.stringify(field)}: ${JSON.stringify(value)}`
}

const formatFieldList = (fields: ReadonlyArray<ShadowField>): string => {
  const parts = fields.map(formatFieldAssignment)
  if (parts.length <= 1) return parts[0] ?? ""
  return `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`
}

const canonicalRuleKey = (rule: unknown): string => Result.getOrElse(canonicalJson(rule), () => JSON.stringify(rule))

/**
 * Finds every rule in `rulesList` that can never decide any request because
 * every request it matches is also matched by an incomparable rule of a
 * stricter mode (an omitted field ranks `-1`, below `"*"` at `0`).
 *
 * When one rule dominates the other (narrower on every field, or strictly
 * dominating), no incomparable-shadow warning is emitted.
 */
export const findIncomparableShadows = <R extends RuleShape>(
  spec: RulesSpec<R>,
  dimensions: ReadonlyArray<RuleDimension<R>>,
  ruleText: (rule: R) => string,
  rulesList: ReadonlyArray<R>,
): ReadonlyArray<ShadowWarning> => {
  const warnings: Array<ShadowWarning> = []
  for (const [i, rule] of rulesList.entries()) {
    if (rule.mode === "deny") continue
    const targetActions = unlockedMatchedActions(spec, rule.action)
    if (targetActions.length === 0) continue
    const rankR = specificityWith(spec, rule)
    const seenBlockers = new Set<string>()
    for (const [j, other] of rulesList.entries()) {
      if (j === i) continue
      if (other.mode === rule.mode || strictestMode(other.mode, rule.mode) !== other.mode) continue
      if (!ruleCovers(spec, dimensions, other, rule, targetActions)) continue
      const rankS = specificityWith(spec, other)
      // Must be genuinely incomparable: neither dominates the other, and not an equal-rank tie.
      const rBeatsSome = rankR.some((x, idx) => x > (rankS[idx] ?? -1))
      const sBeatsSome = rankS.some((y, idx) => y > (rankR[idx] ?? -1))
      if (!rBeatsSome || !sBeatsSome) continue
      const addFields: Array<ShadowField> = []
      const rankAfter = [...rankR]
      if ((rankS[0] ?? -1) > (rankR[0] ?? -1)) {
        addFields.push({ field: "action", value: other.action })
        rankAfter[0] = rankS[0] ?? -1
      }
      for (const dim of dimensions) {
        if (
          dim.read(rule) === undefined &&
          dim.read(other) === "*" &&
          (rankS[dim.rankIndex] ?? -1) > (rankR[dim.rankIndex] ?? -1)
        ) {
          addFields.push({ field: dim.field, value: "*" })
          rankAfter[dim.rankIndex] = Math.max(rankAfter[dim.rankIndex] ?? -1, 0)
        }
      }
      if (addFields.length === 0 || !moreSpecific(rankAfter, rankS)) continue
      const shadowedByText = ruleText(other)
      const dedupeKey = `${shadowedByText}\u0000${addFields.map((f) => `${f.field}=${f.value}`).join(",")}`
      if (seenBlockers.has(dedupeKey)) continue
      seenBlockers.add(dedupeKey)
      const actionFix = addFields.find((f) => f.field === "action")
      const omittedFixes = addFields.filter((f) => f.field !== "action")
      const shownActionFix = actionFix === undefined ? "" : JSON.stringify(revealInvisible(actionFix.value))
      const guidance =
        actionFix === undefined
          ? `An omitted field ranks below "*"; add ${formatFieldList(omittedFixes)} to this ${rule.mode} rule.`
          : omittedFixes.length === 0
            ? `A broader action wildcard loses a tie against a specific action; set "action": ${shownActionFix} on this ${rule.mode} rule.`
            : `A broader action wildcard or omitted field loses a tie; set "action": ${shownActionFix} and add ${formatFieldList(omittedFixes)} to this ${rule.mode} rule.`
      warnings.push({
        rule: i,
        ruleText: ruleText(rule),
        shadowedBy: j,
        shadowedByText,
        addFields,
        message: `Never takes effect: shadowed by ${shadowedByText} (rule ${j + 1}). ${guidance}`,
      })
    }
  }
  return warnings
}

/** Indexes of rules in `nextRules` not present in `baselineRules` (multiset difference by canonical JSON). */
export const addedRuleIndexes = <R>(
  baselineRules: ReadonlyArray<R>,
  nextRules: ReadonlyArray<R>,
): ReadonlyArray<number> => {
  const counts = new Map<string, number>()
  for (const rule of baselineRules) {
    const k = canonicalRuleKey(rule)
    counts.set(k, (counts.get(k) ?? 0) + 1)
  }
  const added: Array<number> = []
  for (const [i, rule] of nextRules.entries()) {
    const k = canonicalRuleKey(rule)
    const n = counts.get(k) ?? 0
    if (n > 0) {
      counts.set(k, n - 1)
    } else {
      added.push(i)
    }
  }
  return added
}

/**
 * Finds rules newly added or edited in `nextRules` (compared to `baselineRules`)
 * that can never win because a stricter rule in `nextRules` covers every request
 * they match and is not dominated by them (incomparable, equal-rank tie, or
 * dominating stricter rule).
 */
export const findShadowedAddedRules = <R extends RuleShape>(
  spec: RulesSpec<R>,
  dimensions: ReadonlyArray<RuleDimension<R>>,
  ruleText: (rule: R) => string,
  baselineRules: ReadonlyArray<R>,
  nextRules: ReadonlyArray<R>,
): ReadonlyArray<ShadowedRule> => {
  const added = addedRuleIndexes(baselineRules, nextRules)
  const shadowed: Array<ShadowedRule> = []
  for (const i of added) {
    const rule = nextRules[i]
    if (rule === undefined || rule.mode === "deny") continue
    const targetActions = unlockedMatchedActions(spec, rule.action)
    if (targetActions.length === 0) continue
    const rankR = specificityWith(spec, rule)
    for (const [j, other] of nextRules.entries()) {
      if (j === i) continue
      if (other.mode === rule.mode || strictestMode(other.mode, rule.mode) !== other.mode) continue
      if (!ruleCovers(spec, dimensions, other, rule, targetActions)) continue
      const rankS = specificityWith(spec, other)
      if (moreSpecific(rankR, rankS)) continue
      shadowed.push({
        rule: i,
        ruleText: ruleText(rule),
        shadowedBy: j,
        shadowedByText: ruleText(other),
      })
      break
    }
  }
  return shadowed
}

/**
 * Classifies why a policy review has no effective change against its baseline:
 * - `"matches_in_force"`: canonical JSON matches `baseline` identically;
 * - `"shadowed"`: one or more added/edited rules are shadowed by stricter rules;
 * - `"redundant"`: edits only reorder rules or repeat modes already in force.
 *
 * `shadowedRules` lists shadowed added rules not already covered by `shadowWarnings`
 * so the UI never prints duplicate warnings for the same rule.
 */
export const classifyEmptyDiff = (input: {
  readonly baseline: unknown
  readonly next: unknown
  readonly shadowWarnings: ReadonlyArray<ShadowWarning>
  readonly shadowedAdded: ReadonlyArray<ShadowedRule>
}): { readonly emptyReason: EmptyDiffReason; readonly shadowedRules: ReadonlyArray<ShadowedRule> } => {
  if (sameCanonical(input.baseline, input.next)) {
    return { emptyReason: "matches_in_force", shadowedRules: [] }
  }
  if (input.shadowedAdded.length > 0) {
    const warnedIndexes = new Set(input.shadowWarnings.map((w) => w.rule))
    return {
      emptyReason: "shadowed",
      shadowedRules: input.shadowedAdded.filter((s) => !warnedIndexes.has(s.rule)),
    }
  }
  return { emptyReason: "redundant", shadowedRules: [] }
}

/** Gate-bound shadow inspection helpers built from its `PolicyRules`, dimensions, and `ruleText`. */
export interface ShadowChecker<R extends RuleShape, P extends PolicyShape<R>> {
  readonly shadowWarnings: (policy: P) => ReadonlyArray<ShadowWarning>
  readonly shadowedAddedRules: (baseline: P, next: P) => ReadonlyArray<ShadowedRule>
}

export const makeShadowChecker = <A extends string, C extends { readonly action: A; readonly operation?: string; readonly unresolved: ReadonlyArray<K> }, R extends RuleShape, P extends PolicyShape<R>, K extends string>(
  policyRules: PolicyRules<C, R, P, K>,
  dimensions: ReadonlyArray<RuleDimension<R>>,
  ruleText: (rule: R) => string,
): ShadowChecker<R, P> => {
  const actionSet: ReadonlySet<string> = new Set<string>(policyRules.actionNames)
  const spec: RulesSpec<R> = {
    actionNames: policyRules.actionNames,
    meta: (action) => {
      const matched = policyRules.actionNames.find((a) => a === action)
      if (matched !== undefined) return policyRules.meta(matched)
      return { description: "", defaultMode: "deny", grantCap: "none", locked: !actionSet.has(action), conditions: [] }
    },
    otherAction: policyRules.otherAction,
    scopeRank: policyRules.scopeRank,
    conditionRanks: policyRules.conditionRanks,
  }
  return {
    shadowWarnings: (policy) => findIncomparableShadows(spec, dimensions, ruleText, policy.rules),
    shadowedAddedRules: (baseline, next) =>
      findShadowedAddedRules(spec, dimensions, ruleText, baseline.rules, next.rules),
  }
}

/** Standard `when.agent` dimension (rank index 2 in `specificityWith`, case-insensitive glob). */
export const agentDimension = <R extends RuleShape>(): RuleDimension<R> => ({
  field: "when.agent",
  read: (rule) => rule.when?.agent,
  rankIndex: 2,
  caseInsensitive: true,
})
