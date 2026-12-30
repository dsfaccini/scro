/**
 * The grant durations a signed policy offers (C-policy-grant-durations): the
 * minutes the approval page and the vault page list for a grant. They are
 * choices, not a limit: the grant cap alone bounds a grant, so changing them
 * neither loosens nor tightens a policy. Only the owner sets them, on the policy page.
 */
import { Schema } from "effect"
import { sameCanonical } from "./lower-policy"
import { maxGrantCapMinutes } from "./policy"

/** 15 min, 1 h, 4 h, 8 h and 24 h: what a policy without `grantDurations` offers. */
export const defaultGrantDurations: ReadonlyArray<number> = [15, 60, 240, 480, 1440]

export const maxGrantDurations = 8

/** Whole minutes from 1 to 24 h, 1 to 8 of them, each larger than the one before. */
export const GrantDurations = Schema.Array(
  Schema.Int.check(Schema.isGreaterThanOrEqualTo(1), Schema.isLessThanOrEqualTo(maxGrantCapMinutes)),
).check(
  Schema.isMinLength(1),
  Schema.isMaxLength(maxGrantDurations),
  Schema.makeFilter((minutes: ReadonlyArray<number>) =>
    minutes.every((m, i) => i === 0 || m > (minutes[i - 1] ?? 0)) ? undefined : "expected grant durations in ascending order, each once",
  ),
)
export type GrantDurations = typeof GrantDurations.Type

interface WithGrantDurations {
  readonly grantDurations?: ReadonlyArray<number>
}

/** The durations `policy` offers, before each action's grant cap bounds them. */
export const grantDurationsOf = (policy: WithGrantDurations): ReadonlyArray<number> => policy.grantDurations ?? defaultGrantDurations

export const GrantDurationsChange = Schema.Struct({ before: Schema.Array(Schema.Int), after: Schema.Array(Schema.Int) })
export type GrantDurationsChange = typeof GrantDurationsChange.Type

/** How `next` changes the durations `baseline` offers; `undefined` when it offers the same. */
export const grantDurationsChange = (baseline: WithGrantDurations, next: WithGrantDurations): GrantDurationsChange | undefined => {
  const before = grantDurationsOf(baseline)
  const after = grantDurationsOf(next)
  return sameCanonical(before, after) ? undefined : { before, after }
}
