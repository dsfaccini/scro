/**
 * Lowering a desired policy JSON document against a base policy into existing
 * typed proposal edits. Every gate's policy proposal still passes through its
 * typed edits, `applyEdits`, high-impact checks, standing denies and passkey
 * signing review.
 */
import { Result } from "effect"
import { canonicalJson } from "./intent"

/** True when `a` and `b` serialize to the same canonical JSON. */
export const sameCanonical = (a: unknown, b: unknown): boolean => {
  const left = canonicalJson(a)
  if (Result.isFailure(left)) return false
  const right = canonicalJson(b)
  return Result.isSuccess(right) && left.success === right.success
}

/** One policy field that has no proposal edit and therefore must stay unchanged. */
export interface UnchangedFieldCheck {
  readonly name: string
  readonly base: unknown
  readonly desired: unknown
  readonly message?: string
}

/** `grantDurations` is owner-only: no proposal edit sets it (C-policy-grant-durations). */
export const grantDurationsUnchanged = (
  base: { readonly grantDurations?: ReadonlyArray<number> },
  desired: { readonly grantDurations?: ReadonlyArray<number> },
) => ({
  name: "grantDurations",
  base: base.grantDurations ?? null,
  desired: desired.grantDurations ?? null,
  message: "grantDurations changes cannot be proposed; only the owner can change them on the policy page",
})

/** Standard 4-variant rule + grant-cap edit union shared by non-GitHub, non-pg gates. */
export type RuleGrantCapEdit<R, A extends string, G extends { readonly action: A }> =
  | { readonly _tag: "AddRule"; readonly rule: R }
  | { readonly _tag: "RemoveRule"; readonly rule: R }
  | { readonly _tag: "SetGrantCap"; readonly override: G }
  | { readonly _tag: "RemoveGrantCap"; readonly action: A }

/**
 * Diffs a rule array into `RemoveRule` and `AddRule` edits by canonical JSON
 * identity. Rejects duplicate desired rules that `AddRule` cannot construct.
 */
export const diffCanonicalRules = <R>(
  baseRules: ReadonlyArray<R>,
  desiredRules: ReadonlyArray<R>,
): Result.Result<
  ReadonlyArray<{ readonly _tag: "AddRule"; readonly rule: R } | { readonly _tag: "RemoveRule"; readonly rule: R }>,
  string
> => {
  const baseKeys: Array<{ readonly key: string; readonly rule: R }> = []
  const baseCounts = new Map<string, number>()
  for (const rule of baseRules) {
    const encoded = canonicalJson(rule)
    if (Result.isFailure(encoded)) return Result.fail("Base policy contains a rule that cannot be canonicalized")
    baseKeys.push({ key: encoded.success, rule })
    baseCounts.set(encoded.success, (baseCounts.get(encoded.success) ?? 0) + 1)
  }

  const desiredKeys: Array<{ readonly key: string; readonly rule: R }> = []
  const desiredCounts = new Map<string, number>()
  for (const rule of desiredRules) {
    const encoded = canonicalJson(rule)
    if (Result.isFailure(encoded)) return Result.fail("Desired policy contains a rule that cannot be canonicalized")
    const nextCount = (desiredCounts.get(encoded.success) ?? 0) + 1
    if (nextCount > 1 && nextCount > (baseCounts.get(encoded.success) ?? 0)) {
      return Result.fail("Duplicate rule in desired policy cannot be represented by proposal edits")
    }
    desiredKeys.push({ key: encoded.success, rule })
    desiredCounts.set(encoded.success, nextCount)
  }

  const edits: Array<{ readonly _tag: "AddRule"; readonly rule: R } | { readonly _tag: "RemoveRule"; readonly rule: R }> = []
  const remainingBase = new Map(baseCounts)
  for (const { key, rule } of baseKeys) {
    const baseLeft = remainingBase.get(key) ?? 0
    const want = desiredCounts.get(key) ?? 0
    if (baseLeft > want) {
      edits.push({ _tag: "RemoveRule", rule })
      remainingBase.set(key, baseLeft - 1)
    }
  }

  const added = new Set<string>()
  for (const { key, rule } of desiredKeys) {
    if ((baseCounts.get(key) ?? 0) === 0 && !added.has(key)) {
      edits.push({ _tag: "AddRule", rule })
      added.add(key)
    }
  }

  return Result.succeed(edits)
}

/**
 * Diffs a `grantCaps` array keyed by `action` into `RemoveGrantCap` and
 * `SetGrantCap` edits. Rejects duplicate actions in `desiredCaps`.
 */
export const diffGrantCaps = <G extends { readonly action: string }>(
  baseCaps: ReadonlyArray<G>,
  desiredCaps: ReadonlyArray<G>,
): Result.Result<
  ReadonlyArray<
    | { readonly _tag: "SetGrantCap"; readonly override: G }
    | { readonly _tag: "RemoveGrantCap"; readonly action: G["action"] }
  >,
  string
> => {
  const baseByAction = new Map<string, G>()
  for (const entry of baseCaps) baseByAction.set(entry.action, entry)

  const desiredByAction = new Map<string, G>()
  for (const entry of desiredCaps) {
    if (desiredByAction.has(entry.action)) {
      return Result.fail(`Duplicate grantCap override for action ${entry.action}`)
    }
    desiredByAction.set(entry.action, entry)
  }

  const edits: Array<
    | { readonly _tag: "SetGrantCap"; readonly override: G }
    | { readonly _tag: "RemoveGrantCap"; readonly action: G["action"] }
  > = []
  for (const entry of baseCaps) {
    if (!desiredByAction.has(entry.action)) {
      edits.push({ _tag: "RemoveGrantCap", action: entry.action })
    }
  }
  for (const entry of desiredCaps) {
    const prev = baseByAction.get(entry.action)
    if (prev === undefined || !sameCanonical(prev, entry)) {
      edits.push({ _tag: "SetGrantCap", override: entry })
    }
  }
  return Result.succeed(edits)
}

/**
 * Lowers a desired policy of a gate whose edits are `AddRule`, `RemoveRule`,
 * `SetGrantCap`, and `RemoveGrantCap`. Any field listed in `ownerFields`,
 * and `grantDurations`, is refused when it differs from `base`.
 */
export const lowerRuleAndGrantCapPolicy = <
  P extends {
    readonly rules: ReadonlyArray<unknown>
    readonly grantCaps: ReadonlyArray<{ readonly action: string }>
    readonly grantDurations?: ReadonlyArray<number>
  },
>(
  base: P,
  desired: P,
  ownerFields: ReadonlyArray<UnchangedFieldCheck> = [],
): Result.Result<
  ReadonlyArray<RuleGrantCapEdit<P["rules"][number], P["grantCaps"][number]["action"], P["grantCaps"][number]>>,
  string
> => {
  const unchangedFields = [...ownerFields, grantDurationsUnchanged(base, desired)]
  const knownKeys = new Set<string>(["rules", "grantCaps", ...unchangedFields.map((field) => field.name)])
  for (const key of new Set([...Object.keys(base), ...Object.keys(desired)])) {
    if (!knownKeys.has(key)) {
      return Result.fail(`${key} changes cannot be represented by policy proposal edits`)
    }
  }
  for (const field of unchangedFields) {
    if (!sameCanonical(field.base, field.desired)) {
      return Result.fail(field.message ?? `${field.name} changes cannot be represented by policy proposal edits`)
    }
  }
  const ruleEdits = diffCanonicalRules<P["rules"][number]>(base.rules, desired.rules)
  if (Result.isFailure(ruleEdits)) return Result.fail(ruleEdits.failure)
  const capEdits = diffGrantCaps<P["grantCaps"][number]>(base.grantCaps, desired.grantCaps)
  if (Result.isFailure(capEdits)) return Result.fail(capEdits.failure)
  const edits: ReadonlyArray<
    RuleGrantCapEdit<P["rules"][number], P["grantCaps"][number]["action"], P["grantCaps"][number]>
  > = [...ruleEdits.success, ...capEdits.success]
  if (edits.length === 0) {
    return Result.fail("Desired policy makes no changes to the base policy")
  }
  return Result.succeed(edits)
}
