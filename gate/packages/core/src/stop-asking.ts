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
 * None for a locked action, nor for an action that asks by default with no
 * grant, since "`none` means every request needs its own approval"
 * (approval-options §6.4, Q10).
 */
import type { Mode } from "./mode"
import { type ClassifiedShape, evaluateActionWorkWith, type PolicyRules, type PolicyShape, type RuleShape } from "./policy"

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
  },
): ReadonlyArray<RuleDraft<P, R, Reach>> => {
  const { policy, agentId, action } = input
  const meta = rules.meta(action.action)
  if (meta.locked || (meta.defaultMode === "ask" && meta.grantCap === "none")) return []
  if (evaluateActionWorkWith(rules, policy, agentId, action).decision.mode !== "ask") return []
  const seen = new Set<string>()
  return input.candidates.flatMap((candidate) => {
    const key = scopeKey(candidate.rule)
    if (seen.has(key)) return []
    seen.add(key)
    const same = policy.rules.findIndex((r) => scopeKey(r) === key)
    const next = {
      ...policy,
      rules: same >= 0 ? policy.rules.map((r, i) => (i === same ? { ...r, mode: "allow" as const } : r)) : [...policy.rules, candidate.rule],
    }
    if (!input.isPolicy(next) || evaluateActionWorkWith(rules, next, agentId, action).decision.mode !== "allow") return []
    return [{ ...candidate, policy: next }]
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
