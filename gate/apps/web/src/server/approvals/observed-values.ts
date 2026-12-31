/**
 * The observed values of every gate (C-observed-values): the names the
 * person endorsed along the dimensions a gate declares
 * (`GateModule.observableDimensions`), in `observed_values`.
 *
 * Only `recordEndorsed` writes, inside the transaction that stores what the
 * person signed: an approval, a grant, a policy version or a grant bundle's
 * template. A request that waits, or was denied, never adds one. The approval
 * page may still offer what the same agent's waiting requests name: those are
 * read from the queue each time and kept only once signed.
 */
import { canonicalValues, type GateTypes, maxObservedValues, type ObservedValue, type SelectionAxis } from "@scro/core"
import { Effect, Schema } from "effect"
import { SqlClient } from "effect/sql"
import type { ApprovalRecordOf, ServedGate } from "../authorize/served-gate"

const Values = Schema.Array(Schema.Struct({ value: Schema.String }))
const PartitionedValues = Schema.Array(Schema.Struct({ dimension: Schema.String, partition: Schema.String, value: Schema.String }))

const keep = (gate: string, dimension: string, { partition, value }: ObservedValue, at: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    yield* sql`INSERT INTO observed_values (gate, partition, dimension, value, endorsed_at)
               VALUES (${gate}, ${partition}, ${dimension}, ${value}, ${at})
               ON CONFLICT (gate, partition, dimension, value) DO UPDATE SET endorsed_at = max(endorsed_at, excluded.endorsed_at)`
    yield* sql`DELETE FROM observed_values
               WHERE gate = ${gate} AND partition = ${partition} AND dimension = ${dimension} AND value NOT IN (
                 SELECT value FROM observed_values WHERE gate = ${gate} AND partition = ${partition} AND dimension = ${dimension}
                 ORDER BY endorsed_at DESC, value LIMIT ${maxObservedValues}
               )`
  }).pipe(Effect.orDie)

/** Records what the person just signed, inside the caller's transaction. */
export const recordEndorsed = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  signed: {
    readonly at: number
    readonly intent?: T["intent"]
    readonly scope?: T["grantScope"] | null
    /** A policy version, and the one it replaces: only what it adds is newly endorsed. */
    readonly policy?: { readonly next: T["policy"]; readonly before: T["policy"] }
  },
) =>
  Effect.forEach(
    gate.module.observableDimensions ?? [],
    (dimension) => {
      const { intent, scope, policy } = signed
      const before = new Set(policy === undefined ? [] : dimension.ofPolicy(policy.before).map((v) => `${v.partition} ${v.value}`))
      const values = [
        ...(intent === undefined ? [] : dimension.ofIntent(intent)),
        ...(scope === undefined || scope === null ? [] : dimension.ofScope(scope)),
        ...(policy === undefined ? [] : dimension.ofPolicy(policy.next).filter((v) => !before.has(`${v.partition} ${v.value}`))),
      ]
      const pattern = new RegExp(dimension.valuePattern)
      return Effect.forEach(
        values.filter((v) => pattern.test(v.value)),
        (value) => keep(gate.module.id, dimension.dimension, value, signed.at),
        { discard: true },
      )
    },
    { discard: true },
  )

/** The endorsed values of one partition, the last endorsed first. */
const observedIn = (gate: string, axis: Pick<SelectionAxis, "dimension" | "partition">) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const rows = yield* Schema.decodeUnknownEffect(Values)(
      yield* sql`SELECT value FROM observed_values
                 WHERE gate = ${gate} AND partition = ${axis.partition} AND dimension = ${axis.dimension}
                 ORDER BY endorsed_at DESC, value`,
    )
    return rows.map((row) => row.value)
  }).pipe(Effect.orDie)

/** Every endorsed value of one gate, for its policy page. */
export const observedOf = (gate: string) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    return yield* Schema.decodeUnknownEffect(PartitionedValues)(
      yield* sql`SELECT dimension, partition, value FROM observed_values WHERE gate = ${gate} ORDER BY dimension, partition, endorsed_at DESC, value`,
    )
  }).pipe(Effect.orDie)

/** A value the approval page offers beside the request's own. */
export interface SelectableValue {
  readonly value: string
  /** Another request of the same agent that waits now names it. */
  readonly waiting: boolean
}

/** The axis of `record` and the values the approval page may offer on it under `policy`; `null` when it offers none. */
export const selectionOf = <T extends GateTypes, R>(gate: ServedGate<T, R>, record: ApprovalRecordOf<T["intent"], T["grantScope"]>, policy: T["policy"]) =>
  Effect.gen(function* () {
    const { selection } = gate.pages
    const axis = selection?.axis(policy, record.intent) ?? null
    const dimension = gate.module.observableDimensions?.find((d) => d.dimension === axis?.dimension)
    if (selection === undefined || axis === null || dimension === undefined) return null
    const pending = yield* (yield* gate.approvals).listByAgent(record.agentId, "pending")
    const namedBy = (other: T["intent"]) => dimension.ofWaiting?.(other, record.intent) ?? dimension.ofIntent(other)
    const waiting = new Set(
      pending.flatMap((other) =>
        other.id === record.id ? [] : namedBy(other.intent).flatMap((v) => (v.partition === axis.partition ? [v.value] : [])),
      ),
    )
    const known = [...new Set([...waiting, ...(yield* observedIn(gate.module.id, axis))])]
    const selectable = new Set(selection.selectable(policy, record.intent, known))
    const values: ReadonlyArray<SelectableValue> = known.flatMap((value) => (selectable.has(value) ? [{ value, waiting: waiting.has(value) }] : []))
    return values.length === 0 ? null : { axis, values }
  })

/**
 * The values a signed grant for `record` may name beside its own: the
 * endorsed ones, and the ones the person picked on the approval page, which
 * `POST /api/approvals/choose` checked when it stored them.
 */
export const knownValues = <T extends GateTypes, R>(gate: ServedGate<T, R>, record: ApprovalRecordOf<T["intent"], T["grantScope"]>, policy: T["policy"]) =>
  Effect.gen(function* () {
    const axis = gate.pages.selection?.axis(policy, record.intent) ?? null
    const dimension = gate.module.observableDimensions?.find((d) => d.dimension === axis?.dimension)
    if (axis === null || dimension === undefined) return []
    return canonicalValues(dimension.valuePattern, [...(yield* observedIn(gate.module.id, axis)), ...(record.chosen?.selected ?? [])])
  })
