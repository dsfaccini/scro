/**
 * The re-check (spar-05 §5) and the standing deny key, generic over a gate
 * module's targets (`RecheckRules`).
 *
 * Right before an approval or a grant lets a request through, the gate
 * classifies the request again with fresh lookups and compares the result
 * with what the person signed: the same actions, and in each the same value
 * for every target the module re-checks. A request whose effect depends on
 * the service's state can otherwise do something else by the time it runs.
 * A fresh classification that fails, or leaves a target unresolved, never
 * matches.
 */
import { Result } from "effect"
import { canonicalJson } from "./intent"
import { actionLabel, revealInvisible } from "./intent-schema"

/** An action as the person signed it: an intent action, or a classified action a grant was checked against. */
export interface SignedShape<K extends string> {
  readonly action: string
  readonly operation?: string
  readonly targets: { readonly [P in K]?: string | number | boolean }
}

/** What the re-check and the standing deny key need from a gate module. */
export interface RecheckRules<K extends string, S extends SignedShape<K>> {
  /** The targets the re-check compares, in every action that has them. */
  readonly recheckedTargets: ReadonlyArray<K>
  /** How a target reads in a sentence, where its key does not. */
  readonly targetNouns: Partial<Record<K, string>>
  /** The action and its target in one line. */
  readonly describe: (action: S) => string
  /** Why an action whose targets `keys` stay unresolved cannot be re-checked. */
  readonly cannotRecheck: (described: string, keys: ReadonlyArray<K>) => string
  /** The action as a standing deny compares it: targets a rewording changes left out. */
  readonly standingDenyForm: (action: S) => S
  /** Targets that are context for this action only (never re-checked or matched by standing denies). */
  readonly isContextTarget?: (action: S, key: K) => boolean
}

const isCheckedTarget = <K extends string, S extends SignedShape<K>>(rules: RecheckRules<K, S>, action: S, key: K): boolean =>
  rules.isContextTarget === undefined || !rules.isContextTarget(action, key)

const comparable = <K extends string, S extends SignedShape<K>>(rules: RecheckRules<K, S>, action: S): string => {
  const targets: Record<string, string | number | boolean> = {}
  for (const key of rules.recheckedTargets) {
    if (!isCheckedTarget(rules, action, key)) continue
    const value = action.targets[key]
    if (value !== undefined) targets[key] = value
  }
  return Result.getOrElse(canonicalJson({ action: actionLabel(action), targets }), () => "")
}

const byComparable = <K extends string, S extends SignedShape<K>>(rules: RecheckRules<K, S>, actions: ReadonlyArray<S>) =>
  actions
    .map((action) => ({ action, key: comparable(rules, action) }))
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))

/**
 * Why `fresh`, the request classified again now, differs from `signed`, or
 * `undefined` when it does not. The message starts with `scro` and names
 * the first difference.
 */
export const recheckDifferenceWith = <K extends string, S extends SignedShape<K>>(
  rules: RecheckRules<K, S>,
  signed: ReadonlyArray<S>,
  fresh: ReadonlyArray<S & { readonly unresolved: ReadonlyArray<K> }>,
): string | undefined => {
  const unresolved = fresh.find((a) => a.unresolved.length > 0)
  if (unresolved !== undefined) return rules.cannotRecheck(rules.describe(unresolved), unresolved.unresolved)
  const before = byComparable(rules, signed)
  const after = byComparable(rules, fresh)
  const sameActions =
    before.length === after.length &&
    before.every((b, i) => {
      const a = after[i]
      return a !== undefined && actionLabel(a.action) === actionLabel(b.action)
    })
  if (sameActions) {
    for (const [i, b] of before.entries()) {
      const a = after[i]
      if (a === undefined || a.key === b.key) continue
      for (const key of rules.recheckedTargets) {
        if (!isCheckedTarget(rules, b.action, key)) continue
        const was = b.action.targets[key]
        const now = a.action.targets[key]
        if (was === now) continue
        const noun = rules.targetNouns[key] ?? key
        const show = (value: string | number | boolean | undefined) =>
          value === undefined ? "absent" : revealInvisible(String(value))
        return `scro: denied ${rules.describe(b.action)}: its ${noun} was ${show(was)} and is now ${show(now)}`
      }
    }
    return undefined
  }
  const remaining = new Map<string, number>()
  for (const { key } of before) remaining.set(key, (remaining.get(key) ?? 0) + 1)
  const added: Array<string> = []
  for (const { action, key } of after) {
    const left = remaining.get(key) ?? 0
    if (left > 0) remaining.set(key, left - 1)
    else added.push(rules.describe(action))
  }
  const dropped = before.filter(({ key }) => {
    const left = remaining.get(key) ?? 0
    if (left > 0) remaining.set(key, left - 1)
    return left > 0
  })
  return [
    "scro: denied the request: it no longer does what was approved",
    ...added.map((line) => `Now also: ${line}`),
    ...dropped.map(({ action }) => `No longer: ${rules.describe(action)}`),
  ].join("\n")
}

/**
 * What a standing deny matches (spar-08 §3): the agent, and each action with
 * every target the re-check compares, in the module's standing deny form. A
 * request worded otherwise that does the same is the same key; one that acts
 * on another target is not.
 */
export const standingDenyKeyWith = <K extends string, S extends SignedShape<K>>(
  rules: RecheckRules<K, S>,
  agentId: string,
  actions: ReadonlyArray<S>,
): string =>
  Result.getOrElse(
    canonicalJson({ agentId: agentId.toLowerCase(), actions: byComparable(rules, actions.map(rules.standingDenyForm)).map(({ key }) => key) }),
    () => "",
  )
