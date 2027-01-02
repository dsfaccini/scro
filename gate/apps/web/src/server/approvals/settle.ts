/**
 * Settling (approval-options §6.7): a grant or policy version the person
 * signed for one request can let other waiting requests through. Their
 * approvals end as settled, each with an `approval.settle` audit row, and
 * each held call starts over (`flow.ts` `decideCall`), so it goes through by
 * the grant or the rule, or asks again when its request changed. A held SSH
 * login ends instead (`endsWhenCovered`), and the agent runs it again.
 */
import { contextLine, type ContextLine, type GateTypes, type GrantOf, type SettledBy } from "@scro/core"
import { Clock, Effect, Result } from "effect"
import { SqlClient } from "effect/sql"
import { Audit } from "../audit"
import type { ApprovalRecordOf, ServedGate } from "../authorize/served-gate"
import { endsWhenCovered } from "../../lib/approval-status"
import { hasActiveApprovalReservation } from "./approvals"

/**
 * The pending approvals of `agentId`, or of every agent when it is `null`,
 * that `policy` with `grants` lets through, judged on each stored intent and
 * its facts; `exceptId` is the approval the person is deciding.
 */
export const waitingLetThrough = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  input: {
    readonly agentId: string | null
    readonly policy: T["policy"]
    readonly grants: ReadonlyArray<GrantOf<T["grantScope"]>>
    readonly exceptId?: string
  },
) =>
  Effect.gen(function* () {
    const store = yield* gate.approvals
    const now = yield* Clock.currentTimeMillis
    const pending = input.agentId === null ? yield* store.listPending : yield* store.listByAgent(input.agentId, "pending")
    return pending.filter(
      (record) => record.id !== input.exceptId && gate.pages.letsThrough(input.policy, record.intent, input.grants, now),
    )
  })

/**
 * Settles what `waitingLetThrough` finds, inside the caller's transaction,
 * and returns the ids settled. The caller wakes their held calls once it
 * commits. An approval decided in between stays as it is.
 */
export const settleWaiting = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  input: Parameters<typeof waitingLetThrough<T, R>>[1] & { readonly by: SettledBy },
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const store = yield* gate.approvals
    const audit = yield* Audit
    const now = yield* Clock.currentTimeMillis
    const settled: Array<string> = []
    for (const record of yield* waitingLetThrough(gate, input)) {
      // Never settle an approval that has an active Class 1 reservation in `pending_commits`
      // or an unconsumed deferred block narrowing, so neither an in-flight Proxy authorization
      // nor a recorded C226 block narrowing can be bypassed.
      if (yield* hasActiveApprovalReservation(sql, record.id)) continue
      const deferredBlock = yield* sql`SELECT 1 FROM deferred_block_narrowings WHERE approval_id = ${record.id} LIMIT 1`.pipe(
        Effect.orDie,
      )
      if (deferredBlock.length > 0) continue
      const applied = yield* Effect.result(store.apply(record.id, { _tag: "Settle", at: now, by: input.by }))
      if (Result.isFailure(applied)) continue
      const data = input.by._tag === "Grant" ? { grantId: input.by.grantId } : { version: input.by.version }
      yield* audit.record({
        kind: "approval.settle",
        gate: gate.module.id,
        agentId: record.agentId,
        approvalId: record.id,
        ...(input.by._tag === "Grant" ? { grantId: input.by.grantId } : {}),
        data,
      })
      settled.push(record.id)
    }
    return settled
  })

/**
 * The ceremony's context lines for the approvals it would settle, before the
 * tap: one per approval, then a count past what `room` holds.
 */
export const alsoLetsThrough = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  records: ReadonlyArray<ApprovalRecordOf<T["intent"], T["grantScope"]>>,
  room: number,
  words: readonly [goesOn: string, ends: string] = ["Also lets through, waiting now", "Also covers, once the agent runs it again"],
): ReadonlyArray<ContextLine> => {
  if (records.length === 0 || room <= 0) return []
  const label = endsWhenCovered(gate.module.id) ? words[1] : words[0]
  const shown = records.length <= room ? records : records.slice(0, room - 1)
  const lines = shown.map((record) => contextLine(label, `${record.agentId}, ${gate.module.intentSummary(record.intent)}`, "warning"))
  const rest = records.length - shown.length
  return rest === 0 ? lines : [...lines, contextLine(label, `${rest} more waiting requests`, "warning")]
}
