/**
 * "From now on" for a gate whose rules name targets (approval-options §7):
 * the policy changes an approval offers, each a rule that allows the asked
 * action at one reach, built from the classified action, never from the
 * agent's text. GitHub's drafts, which also list owners, are
 * `github/stop-asking.ts`.
 *
 * A rule joins the policy's precedence, where a tie goes to the stricter
 * mode. So a draft sets a rule of the same scope to `allow` in place, or
 * adds its rule, and is offered only when the policy it makes allows the
 * request: a narrower `ask` the person wrote, or a tie, leaves it asking,
 * and then that reach is not offered.
 *
 * None for a locked action, nor for an action whose grant cap is `none`,
 * since "`none` means every request needs its own approval"
 * (approval-options §6.4, Q10).
 */
import type { Mode } from "./mode"
import { type ClassifiedShape, evaluateActionWorkWith, grantCapForWith, type PolicyRules, type PolicyShape, type RuleShape } from "./policy"

/** One reach a gate builds from the request: its rule, and what the request left unknown, which the rule leaves out. */
export interface RuleDraftCandidate<R, Reach extends string> {
  readonly reach: Reach
  readonly rule: R
  /** The targets scro could not read, in words: the rule names none of them, so it reaches any. */
  readonly anyOf: ReadonlyArray<string>
}

export interface RuleDraft<P, R, Reach extends string> extends RuleDraftCandidate<R, Reach> {
  /** The policy in force with the rule set to `allow` in place, or added. */
  readonly policy: P
}

const byKey = (a: readonly [string, unknown], b: readonly [string, unknown]): number => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)

/** A rule's scope as one text, keys sorted, its mode left out: two rules with the same text match the same requests. */
const scopeKey = <R extends RuleShape>(rule: R): string => {
  const { mode: _mode, ...scope } = rule
  return JSON.stringify(scope, (_key: string, value: unknown) =>
    value !== null && typeof value === "object" && !Array.isArray(value) ? Object.fromEntries(Object.entries(value).toSorted(byKey)) : value,
  )
}

/** Whether a "From now on" rule names only the asking machine or every machine. */
export type StopAskingMachineReach = "thisMachine" | "everyMachine"

/** Whether `agentId` can be named exactly in `when.agent`. */
export const canScopeRuleToAgent = (agentId: string): boolean => agentId !== "" && !agentId.includes("*")

/** Returns `rule` scoped to `agentId` when `machine === "thisMachine"`. */
export const ruleWithMachine = <R extends RuleShape>(
  rule: R,
  agentId: string,
  machine: StopAskingMachineReach | undefined,
): R =>
  machine === "thisMachine" && canScopeRuleToAgent(agentId)
    ? { ...rule, when: { ...rule.when, agent: agentId.toLowerCase() } }
    : rule

/**
 * Applies `machine` (`thisMachine` narrows the drafted rule to `when.agent`)
 * to `policy` by replacing or adding the rule; keeps existing rules intact.
 */
export const withMachineReach = <R extends RuleShape, P extends PolicyShape<R>>(
  policy: P,
  baseRule: R,
  agentId: string,
  machine: StopAskingMachineReach | undefined,
): P => {
  if (machine !== "thisMachine" || !canScopeRuleToAgent(agentId)) return policy
  const scoped = ruleWithMachine(baseRule, agentId, "thisMachine")
  const key = scopeKey(scoped)
  const same = policy.rules.findIndex((r) => scopeKey(r) === key)
  if (same >= 0) {
    return { ...policy, rules: policy.rules.map((r, i) => (i === same ? { ...r, mode: "allow" as const } : r)) }
  }
  return { ...policy, rules: [...policy.rules, scoped] }
}

/**
 * The drafts of `candidates` that allow `action`, narrowest first as given,
 * one per scope; none when the action offers none or does not ask now.
 * `isPolicy` is the gate's schema check, which a rule naming a value its
 * patterns cannot hold fails.
 */
export const ruleDraftsWith = <C extends ClassifiedShape<K>, R extends RuleShape, P extends PolicyShape<R>, K extends string, Reach extends string>(
  rules: PolicyRules<C, R, P, K>,
  input: {
    readonly policy: P
    readonly agentId: string
    readonly action: C
    readonly candidates: ReadonlyArray<RuleDraftCandidate<R, Reach>>
    readonly isPolicy: (policy: unknown) => boolean
    readonly machine?: StopAskingMachineReach | undefined
  },
): ReadonlyArray<RuleDraft<P, R, Reach>> => {
  const { policy, agentId, action, machine } = input
  const meta = rules.meta(action.action)
  if (meta.locked || grantCapForWith(rules.meta, policy, action.action) === "none") return []
  if (evaluateActionWorkWith(rules, policy, agentId, action).decision.mode !== "ask") return []
  if (machine === "thisMachine" && !canScopeRuleToAgent(agentId)) return []
  const seen = new Set<string>()
  return input.candidates.flatMap((candidate) => {
    const rule = ruleWithMachine(candidate.rule, agentId, machine)
    const key = scopeKey(rule)
    if (seen.has(key)) return []
    seen.add(key)
    const same = policy.rules.findIndex((r) => scopeKey(r) === key)
    const next = {
      ...policy,
      rules: same >= 0 ? policy.rules.map((r, i) => (i === same ? { ...r, mode: "allow" as const } : r)) : [...policy.rules, rule],
    }
    if (!input.isPolicy(next) || evaluateActionWorkWith(rules, next, agentId, action).decision.mode !== "allow") return []
    return [{ ...candidate, rule, policy: next }]
  })
}

/**
 * Whether a policy with these grants lets a stored request through without
 * asking (approval-options §6.7): it allows it, or it asks and a grant
 * covers it.
 */
export const letsThroughWith = (mode: Mode, covered: () => boolean): boolean => mode === "allow" || (mode === "ask" && covered())

/**
 * What a policy version does to a yes made for a stored request (in-force-now
 * §4.4): `policy` when it allows the request; `forbidden` when it denies it,
 * or no longer lets the grant cover it; `null` when the yes stays. `covered`
 * is `null` for an approved request, which has no grant.
 */
export const policyEndsWith = (mode: Mode, covered: (() => boolean) | null): "policy" | "forbidden" | null => {
  if (mode === "allow") return "policy"
  if (mode === "deny") return "forbidden"
  return covered === null || covered() ? null : "forbidden"
}
