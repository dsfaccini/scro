/**
 * The policy evaluator, generic over a gate module's vocabulary
 * (`PolicyRules`).
 *
 * A rule is `(action pattern, scope pattern, conditions) → mode`. For one
 * classified action, the evaluator collects the rules that match it, keeps the
 * most specific ones, and returns the strictest mode among those. The gate
 * module names the actions, says how a rule's scope and conditions match an
 * action, and ranks them; this module owns the action pattern, the `agent`
 * condition, specificity, locked actions and grant caps.
 *
 * Specificity. Every rule has a rank in each dimension: action, scope, agent,
 * and each of the module's conditions. A higher rank matches a subset of what
 * a lower rank matches.
 *
 * - action: `*` ranks 0; a dotted pattern ranks its count of literal segments
 *   (`a.*` 1, `a.b` 2); `{otherAction}:{operation}` ranks 3.
 * - agent: absent ranks -1, `*` 0, `prefix*` the prefix length, an exact value
 *   infinity.
 *
 * Rule A is more specific than rule B when A ranks at least as high as B in
 * every dimension and higher in at least one. The winners are the matching
 * rules no other matching rule is more specific than. When one rule is more
 * specific than all others it wins alone; otherwise the winners tie (equal
 * ranks, or each narrower in a different dimension) and the strictest mode
 * among them applies.
 *
 * Fail closed, in order:
 * - a locked action is `deny`, whatever the rules say;
 * - an action with `unresolved` targets is `deny`;
 * - a rule the module finds `Indeterminate` for an action (it would match but
 *   for a target the action lacks) makes the action `deny`;
 * - an action no rule matches is `ask`;
 * - a rule the module matches `atLeast` a mode decides no looser than it,
 *   and one it matches `atMost` a mode no stricter: a rule whose fact the
 *   gate could not read decides `ask` (approval-options §6.5).
 *
 * A request with several actions takes the strictest mode; a request with no
 * actions is `deny`.
 */
import { Schema } from "effect"
import { capWithin, type GrantCap } from "./grant"
import { loosestMode, type Mode, strictestMode } from "./mode"
import { globMatches, globRank } from "./pattern"

/**
 * A loophole warning (glossary): what allowing the action can leak outside
 * scro or what other harm it can do, and a narrower rule that does the legitimate work. Two plain
 * sentences each; the policy page and the vault page show them as written.
 */
export interface Loophole {
  readonly risk: string
  /** Absent for a grant that already does what the narrower rule asks. */
  readonly narrower?: string
}

/** What a gate module says about each of its actions. */
export interface ActionMeta<K extends string = string> {
  readonly description: string
  /** The mode a fresh policy gives the action. */
  readonly defaultMode: Mode
  /** The largest grant an approval may create; `none` means every request needs its own approval. */
  readonly grantCap: GrantCap
  /** Optional per-width built-in grant caps (e.g. `anyWorkflow` on `workflow.rerun`). */
  readonly widthCaps?: Readonly<Record<string, GrantCap>>
  /** One-sentence reason recorded beside `grantCap`. Required when `grantCap !== "none"`. */
  readonly capReason?: string
  /** The owner may lower `grantCap` and not raise it: the cap bounds what one grant can do, such as move money. */
  readonly fixedCap?: true
  /** `deny` in every policy: no rule, grant or proposal loosens it. */
  readonly locked: boolean
  /** The conditions a rule may name for this action. */
  readonly conditions: ReadonlyArray<K>
  /** Shown beside every rule and grant that allows the action; never on a locked action. */
  readonly loophole?: Loophole
}

/** One action of one request, as every gate module's classifier emits it. */
export interface ClassifiedShape<K extends string = string> {
  readonly action: string
  /** Set exactly on the module's `otherAction`: the operation it names. */
  readonly operation?: string
  /** Target keys still unknown; any makes the action `deny`. */
  readonly unresolved: ReadonlyArray<K>
}

/** What the evaluator reads of a rule. */
export interface RuleShape {
  readonly action: string
  readonly mode: Mode
  readonly when?: { readonly agent?: string }
}

/** What the evaluator reads of a policy. */
export interface PolicyShape<R extends RuleShape = RuleShape> {
  readonly rules: ReadonlyArray<R>
  /** Per-action grant caps. An override can only tighten the action's built-in cap. */
  readonly grantCaps: ReadonlyArray<{ readonly action: string; readonly cap: GrantCap }>
  /** The minutes the approval page offers for a grant (`grant-durations.ts`); absent: the defaults. The evaluator ignores it. */
  readonly grantDurations?: ReadonlyArray<number>
}

export type RuleMatchOf<K> =
  /**
   * `atLeast`: the rule decides no looser than this, whatever its mode: a
   * module check the request fails short of a no-match. `atMost`: no
   * stricter than this.
   */
  | { readonly _tag: "Match"; readonly atLeast?: Mode; readonly atMost?: Mode }
  | { readonly _tag: "NoMatch" }
  | { readonly _tag: "Indeterminate"; readonly key: K }

export const match: RuleMatchOf<never> = { _tag: "Match" }
export const noMatch: RuleMatchOf<never> = { _tag: "NoMatch" }
export const indeterminate = <K>(key: K): RuleMatchOf<K> => ({ _tag: "Indeterminate", key })
export const fromBoolean = (b: boolean): RuleMatchOf<never> => (b ? match : noMatch)
/** A match that decides no looser than `mode`. */
export const matchAtLeast = (mode: Mode): RuleMatchOf<never> => ({ _tag: "Match", atLeast: mode })
/** A match that decides exactly `mode`, whatever the rule's mode. */
export const matchExactly = (mode: Mode): RuleMatchOf<never> => ({ _tag: "Match", atLeast: mode, atMost: mode })

/**
 * A gate module's vocabulary, as the evaluator needs it: its actions, and how
 * a rule's scope and conditions match one classified action.
 */
export interface PolicyRules<C extends ClassifiedShape<K>, R extends RuleShape, P extends PolicyShape<R>, K extends string> {
  /** Every action the classifier can emit. */
  readonly actionNames: ReadonlyArray<C["action"]>
  readonly meta: (action: C["action"]) => ActionMeta
  /** The catch-all action whose rules may name one operation: `{otherAction}:{operation}`. */
  readonly otherAction: string
  /** The rank of the rule's scope pattern. */
  readonly scopeRank: (rule: R) => number
  /** The ranks of the module's conditions on the rule, in a fixed order. */
  readonly conditionRanks: (rule: R) => ReadonlyArray<number>
  /**
   * Whether the rule's scope and the module's conditions match the action:
   * `Indeterminate` when it would match but for a target the action lacks.
   * The action pattern and `agent` are already checked.
   */
  readonly matchRule: (policy: P, rule: R, action: C) => RuleMatchOf<K>
}

/** `*`, a dotted action name with `*` for any segment, or `{otherAction}:{operation}`. */
export const actionPatternMatches = (
  otherAction: string,
  pattern: string,
  action: string,
  operation: string | undefined,
): boolean => {
  if (pattern === "*") return true
  if (pattern.startsWith(`${otherAction}:`)) {
    return action === otherAction && pattern === `${otherAction}:${operation ?? ""}`
  }
  if (!pattern.includes("*")) return pattern === action
  const want = pattern.split(".")
  const have = action.split(".")
  return want.length === have.length && want.every((s, i) => s === "*" || s === have[i])
}

const isActionPattern = (actionNames: ReadonlyArray<string>, otherAction: string, pattern: string): boolean => {
  if (pattern === "*") return true
  if (pattern.startsWith(`${otherAction}:`)) return pattern.length > `${otherAction}:`.length
  // A segment may hold a digit after its first letter, as Cloudflare's `r2` and `d1` do.
  if (!pattern.split(".").every((segment) => /^(?:\*|[a-z][a-z0-9_]*)$/.test(segment))) return false
  return actionNames.some((name) => actionPatternMatches(otherAction, pattern, name, undefined))
}

/** The schema of an action pattern that matches some of `actionNames`. */
export const actionPatternSchema = (actionNames: ReadonlyArray<string>, otherAction: string) =>
  Schema.String.check(
    Schema.makeFilter((p: string) =>
      isActionPattern(actionNames, otherAction, p) ? undefined : "expected an action pattern that matches some action",
    ),
  )

/** Why a rule breaks the locked-action invariant: a mode other than `deny` on a locked action. */
export const lockedRuleIssue = <A extends string>(
  actionNames: ReadonlyArray<A>,
  meta: (action: A) => ActionMeta,
  rule: { readonly action: string; readonly mode: Mode },
): string | undefined => {
  const name = actionNames.find((n) => n === rule.action)
  return name !== undefined && meta(name).locked && rule.mode !== "deny"
    ? `${name} is locked; a rule cannot loosen it`
    : undefined
}

/** Hard ceiling for a person-signed grant cap override on a timed action (24 h, at least 250 uses), unless its cap is fixed. */
export const maxGrantCapMinutes = 24 * 60
export const minGrantCapUsesCeiling = 250

export const grantCapCeiling = (meta: ActionMeta): GrantCap =>
  meta.locked || meta.grantCap === "none"
    ? "none"
    : meta.fixedCap === true
      ? meta.grantCap
      : {
          minutes: Math.max(meta.grantCap.minutes, maxGrantCapMinutes),
          uses: Math.max(meta.grantCap.uses, minGrantCapUsesCeiling),
        }

/**
 * Why a policy's grant cap overrides are not valid: an action named twice,
 * raising a locked action or an action with cap `none`, or exceeding the
 * action's hard ceiling (24 h, or the built-in cap where it is fixed).
 */
export const grantCapsIssue = <A extends string>(
  meta: (action: A) => ActionMeta,
  grantCaps: ReadonlyArray<{ readonly action: A; readonly cap: GrantCap }>,
): string | undefined => {
  const seen = new Set<A>()
  for (const { action, cap } of grantCaps) {
    if (seen.has(action)) return `two grant cap overrides for ${action}`
    seen.add(action)
    const builtIn = meta(action)
    if (builtIn.locked || builtIn.grantCap === "none") {
      if (cap !== "none") return `grant cap override for ${action} cannot be raised; its built-in cap is none`
      continue
    }
    const ceiling = grantCapCeiling(builtIn)
    if (!capWithin(cap, ceiling)) {
      return `grant cap override for ${action} exceeds its hard ceiling (${ceiling === "none" ? "none" : `${ceiling.minutes} min, ${ceiling.uses} uses`})`
    }
  }
  return undefined
}

/**
 * Why an agent proposal may not change grant caps: only the owner may raise a
 * grant cap above its built-in limit on the policy page.
 */
export const raisedGrantCapIssue = <A extends string>(
  actionNames: ReadonlyArray<A>,
  meta: (action: A) => ActionMeta,
  inForce: { readonly grantCaps: ReadonlyArray<{ readonly action: A; readonly cap: GrantCap }> },
  proposed: { readonly grantCaps: ReadonlyArray<{ readonly action: A; readonly cap: GrantCap }> },
): string | undefined => {
  for (const action of actionNames) {
    const before = grantCapForWith(meta, inForce, action)
    const after = grantCapForWith(meta, proposed, action)
    if (capWithin(after, before)) continue
    const builtIn = meta(action).grantCap
    if (!capWithin(after, builtIn)) {
      return `grant cap for ${action} cannot be raised above its built-in limit by an agent proposal; only the owner can raise it on the policy page`
    }
  }
  return undefined
}

const actionRank = (otherAction: string, pattern: string): number => {
  if (pattern === "*") return 0
  if (pattern.startsWith(`${otherAction}:`)) return 3
  return pattern.split(".").filter((s) => s !== "*").length
}

const agentRank = (pattern: string | undefined): number => (pattern === undefined ? -1 : globRank(pattern))

const ranks = new WeakMap<object, ReadonlyArray<number>>()

/** The rule's rank in each dimension: action, scope, agent, then the module's conditions. */
export const specificityWith = <R extends RuleShape>(
  rules: { readonly otherAction: string; readonly scopeRank: (rule: R) => number; readonly conditionRanks: (rule: R) => ReadonlyArray<number> },
  rule: R,
): ReadonlyArray<number> => {
  const known = ranks.get(rule)
  if (known !== undefined) return known
  const rank = [
    actionRank(rules.otherAction, rule.action),
    rules.scopeRank(rule),
    agentRank(rule.when?.agent),
    ...rules.conditionRanks(rule),
  ]
  ranks.set(rule, rank)
  return rank
}

/** Whether `a` is narrower than `b`: at least as high in every dimension, higher in one. */
export const moreSpecific = (a: ReadonlyArray<number>, b: ReadonlyArray<number>): boolean => {
  let higher = false
  for (let i = 0; i < a.length; i++) {
    const x = a[i] ?? -1
    const y = b[i] ?? -1
    if (x < y) return false
    if (x > y) higher = true
  }
  return higher
}

/** Whether `rule` decides `action`: the action pattern, `agent`, then the module's scope and conditions. */
export const matchRuleWith = <C extends ClassifiedShape<K>, R extends RuleShape, P extends PolicyShape<R>, K extends string>(
  rules: PolicyRules<C, R, P, K>,
  policy: P,
  rule: R,
  agentId: string,
  action: C,
): RuleMatchOf<K> => {
  if (!actionPatternMatches(rules.otherAction, rule.action, action.action, action.operation)) return noMatch
  const agent = rule.when?.agent
  if (agent !== undefined && !globMatches(agent.toLowerCase(), agentId.toLowerCase())) return noMatch
  return rules.matchRule(policy, rule, action)
}

/** Why an action got its mode. Rule numbers index `policy.rules`. */
export type BecauseOf<K> =
  | { readonly _tag: "Locked" }
  | { readonly _tag: "Unresolved"; readonly keys: ReadonlyArray<K> }
  | { readonly _tag: "Indeterminate"; readonly rule: number; readonly key: K }
  | { readonly _tag: "NoRule" }
  | { readonly _tag: "Rules"; readonly rules: ReadonlyArray<number> }

export interface ActionDecisionOf<C, K> {
  readonly action: C
  readonly mode: Mode
  readonly because: BecauseOf<K>
}

export interface DecisionOf<C, K> {
  readonly mode: Mode
  readonly actions: ReadonlyArray<ActionDecisionOf<C, K>>
}

/**
 * The decision for one action, and the work it did: one unit per rule matched
 * against the action and one per pair of matching rules ranked. The proposal
 * diff budgets with it.
 */
export const evaluateActionWorkWith = <C extends ClassifiedShape<K>, R extends RuleShape, P extends PolicyShape<R>, K extends string>(
  rules: PolicyRules<C, R, P, K>,
  policy: P,
  agentId: string,
  action: C,
): { readonly decision: ActionDecisionOf<C, K>; readonly work: number } => {
  if (rules.meta(action.action).locked) return { decision: { action, mode: "deny", because: { _tag: "Locked" } }, work: 1 }
  if (action.unresolved.length > 0) {
    return { decision: { action, mode: "deny", because: { _tag: "Unresolved", keys: action.unresolved } }, work: 1 }
  }
  const matching: Array<{
    readonly index: number
    readonly rank: ReadonlyArray<number>
    readonly atLeast: Mode
    readonly atMost: Mode
  }> = []
  for (const [index, rule] of policy.rules.entries()) {
    const m = matchRuleWith(rules, policy, rule, agentId, action)
    if (m._tag === "Indeterminate") {
      const because: BecauseOf<K> = { _tag: "Indeterminate", rule: index, key: m.key }
      return { decision: { action, mode: "deny", because }, work: index + 1 }
    }
    if (m._tag === "Match") {
      matching.push({ index, rank: specificityWith(rules, rule), atLeast: m.atLeast ?? "allow", atMost: m.atMost ?? "deny" })
    }
  }
  const work = policy.rules.length + matching.length * matching.length
  if (matching.length === 0) return { decision: { action, mode: "ask", because: { _tag: "NoRule" } }, work }
  const winners = matching.filter((a) => !matching.some((b) => moreSpecific(b.rank, a.rank)))
  const mode = winners.reduce<Mode>(
    (m, w) => strictestMode(m, loosestMode(w.atMost, strictestMode(w.atLeast, policy.rules[w.index]?.mode ?? "deny"))),
    "allow",
  )
  return { decision: { action, mode, because: { _tag: "Rules", rules: winners.map((w) => w.index) } }, work }
}

/** The decision for one request: the strictest mode over its actions; `deny` for none. */
export const evaluateWith = <C extends ClassifiedShape<K>, R extends RuleShape, P extends PolicyShape<R>, K extends string>(
  rules: PolicyRules<C, R, P, K>,
  policy: P,
  request: { readonly agentId: string; readonly actions: ReadonlyArray<C> },
): DecisionOf<C, K> => {
  const decisions = request.actions.map((a) => evaluateActionWorkWith(rules, policy, request.agentId, a).decision)
  const mode =
    decisions.length === 0
      ? "deny"
      : decisions.reduce<Mode>((m, d) => strictestMode(m, d.mode), "allow")
  return { mode, actions: decisions }
}

/**
 * The grant cap in force for an action (and optional width): the built-in cap
 * (or per-width cap when no override tightens below the built-in cap), or the
 * owner's policy override (within the hard ceiling); `none` for a locked action.
 */
export const grantCapForWith = <A extends string>(
  meta: (action: A) => ActionMeta,
  policy: { readonly grantCaps: ReadonlyArray<{ readonly action: A; readonly cap: GrantCap }> },
  action: A,
  width?: string,
): GrantCap => {
  const builtIn = meta(action)
  if (builtIn.locked) return "none"
  const override = policy.grantCaps.find((o) => o.action === action)
  const widthCap = width === undefined ? undefined : builtIn.widthCaps?.[width]
  if (override === undefined) return widthCap ?? builtIn.grantCap
  if (override.cap === "none" || builtIn.grantCap === "none") return "none"
  // Tightening below built-in lowers every width; raising applies above built-in without shrinking a wider per-width cap.
  if (widthCap !== undefined && widthCap !== "none" && !capWithin(override.cap, builtIn.grantCap)) {
    return {
      minutes: Math.max(override.cap.minutes, widthCap.minutes),
      uses: Math.max(override.cap.uses, widthCap.uses),
    }
  }
  return override.cap
}

const minCap = (a: GrantCap, b: GrantCap): GrantCap =>
  a === "none" || b === "none" ? "none" : { minutes: Math.min(a.minutes, b.minutes), uses: Math.min(a.uses, b.uses) }

/**
 * Grant cap for actions whose per-width caps tighten on widened axes (AWS
 * Bedrock, GCP Vertex AI, Cloudflare Workers AI): `none` always wins (including a built-in
 * `widthCap === "none"`), policy overrides tighten any width further via
 * `minCap`, and overrides never raise a width above its built-in `widthCap`.
 */
export const composableGrantCapForWith = <A extends string>(
  meta: (action: A) => ActionMeta,
  policy: { readonly grantCaps: ReadonlyArray<{ readonly action: A; readonly cap: GrantCap }> },
  action: A,
  width?: string,
): GrantCap => {
  const builtIn = meta(action)
  if (builtIn.locked) return "none"
  const widthCap = width === undefined ? undefined : builtIn.widthCaps?.[width]
  const override = policy.grantCaps.find((o) => o.action === action)
  if (override === undefined) return widthCap ?? builtIn.grantCap
  if (override.cap === "none" || builtIn.grantCap === "none" || widthCap === "none") return "none"
  if (widthCap !== undefined) return minCap(override.cap, widthCap)
  return override.cap
}

/** The actions no policy can make anything but `deny`. */
export const lockedActions = <A extends string>(actionNames: ReadonlyArray<A>, meta: (action: A) => ActionMeta): ReadonlyArray<A> =>
  actionNames.filter((name) => meta(name).locked)

/** The actions `pattern` matches that carry a loophole warning, in table order; a locked action never does. */
export const loopholesOf = <A extends string>(
  rules: { readonly actionNames: ReadonlyArray<A>; readonly meta: (action: A) => ActionMeta; readonly otherAction: string },
  pattern: string,
): ReadonlyArray<{ readonly action: A; readonly loophole: Loophole }> =>
  rules.actionNames.flatMap((action) => {
    const { locked, loophole } = rules.meta(action)
    return !locked && loophole !== undefined && actionPatternMatches(rules.otherAction, pattern, action, undefined)
      ? [{ action, loophole }]
      : []
  })
