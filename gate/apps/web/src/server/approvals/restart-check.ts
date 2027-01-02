/**
 * The restart check (`docs/design/upgrade-robustness.md` §3.1). A pending
 * approval has two halves: its row here, which names the request of the
 * latest call that opened or joined it, and the proxy process's request
 * record of that call, which the vault page approves against. The record
 * lives in the proxy process's memory, so a proxy restart drops it, and the
 * person can no longer approve an approval pending across the restart.
 *
 * The check reads, for each pending approval of every served gate, whether
 * the proxy process still holds its record (the request record read,
 * `proxy/docs/seam.md` §11), and ends each one whose record is gone with
 * reason `restart`. The person reads that scro restarted before they
 * decided, the agent reads that it must send the request again, and its next
 * try opens a new approval.
 *
 * It runs at the gate's start and every `pollEvery`. The read answers only
 * while the vault is unlocked, and every proxy start locks the vault, so an
 * approval pending across a proxy restart ends within one poll of the
 * unlock, whether or not a poll saw the restart. A read that fails ends
 * nothing.
 */
import { approvalDeadline } from "@scro/core"
import { Clock, Duration, Effect, Layer, Option, Result, Schedule } from "effect"
import { SqlClient } from "effect/sql"
import { Audit } from "../audit"
import type { ApprovalRecordOf } from "../authorize/served-gate"
import { everyGate } from "../gate-registry"
import { ProxyRequestRecords } from "../proxy-request-records"
import { ProxyVaultState } from "../proxy-vault-state"
import { readLocalMeta } from "../sessions"
import { extendApprovedOnce, hasActiveApprovalReservation } from "./approvals"
import { ApprovalSignals } from "./signals"
import type { ApprovalStoreOf } from "./store"

/** How often the check runs: the vault page refuses an approval whose record is gone until the check ends it. */
export const pollEvery = Duration.seconds(15)

/**
 * Ends `record` with reason `restart` (or as normal deadline expiry when
 * `reason === "expired"`), in one transaction with its audit record, unless it
 * left pending since the read, a retry joined it and named a request the read
 * did not cover, or its wall-clock hour ran out.
 */
const endForGoneRecord = <I, G>(
  store: ApprovalStoreOf<I, G>,
  record: ApprovalRecordOf<I, G>,
  gate: string,
  cause: "restart" | "expired",
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const audit = yield* Audit
    const now = yield* Clock.currentTimeMillis
    return yield* Effect.gen(function* () {
      const meta = yield* readLocalMeta
      if (meta.enforcementMode === "reset_pending" || meta.enforcementMode === "fenced") return false
      if (yield* hasActiveApprovalReservation(sql, record.id)) return false
      const current = yield* store.find(record.id)
      if (Option.isNone(current) || current.value.state._tag !== "Pending" || current.value.requestId !== record.requestId) return false
      if ((approvalDeadline(current.value.state) ?? now) <= now) return false
      const expireEvent =
        cause === "restart" ? { _tag: "Expire" as const, at: now, reason: "restart" as const } : { _tag: "Expire" as const, at: now }
      const ended = yield* Effect.option(store.apply(record.id, expireEvent))
      if (Option.isNone(ended)) return false
      yield* audit.record({
        kind: "approval.expire",
        gate,
        agentId: record.agentId,
        approvalId: record.id,
        data: cause === "restart" ? { reason: "restart", requestId: record.requestId } : { requestId: record.requestId },
      })
      return true
    }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (error) => Effect.die(error)))
  })

/**
 * Gives each unused approval approved before a restart lock its 15 min retry
 * window again from `unlockedAt`, once (docs/design/upgrade-robustness.md §3.4, Q9).
 */
const extendApprovedAfterRestart = <I, G>(store: ApprovalStoreOf<I, G>, startedAt: number, unlockedAt: number, gate: string) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    for (const record of yield* store.listApprovedBefore(startedAt)) {
      if (record.state._tag !== "Approved" || record.state.extendedUntil !== undefined) continue
      yield* Effect.gen(function* () {
        const current = yield* store.find(record.id)
        if (Option.isNone(current)) return
        yield* extendApprovedOnce(store, current.value, startedAt, unlockedAt, gate)
      }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (error) => Effect.die(error)))
    }
  })

/** One round of the check over every served gate's pending approvals. Returns the ids it ended. */
export const restartCheck = Effect.gen(function* () {
  const meta = yield* readLocalMeta
  if (meta.enforcementMode === "reset_pending" || meta.enforcementMode === "fenced") {
    // While Gate is paused or fenced awaiting commit reconciliation, never expire or end pending redo targets!
    return []
  }
  const vaultState = yield* Effect.result((yield* ProxyVaultState).read)
  if (
    Result.isSuccess(vaultState) &&
    vaultState.success.vault === "locked" &&
    (vaultState.success.locked_by === "start" || vaultState.success.locked_by === "upgrade")
  ) {
    // While a restart lock holds, request record reads fail anyway, and unused
    // approvals approved before the restart wait for the unlock to reset their
    // 15-min retry window (Q9).
    return []
  }
  const restartUnlock =
    Result.isSuccess(vaultState) && vaultState.success.vault === "unlocked" && vaultState.success.started_at !== undefined
      ? { startedAt: Date.parse(vaultState.success.started_at), unlockedAt: Date.parse(vaultState.success.since) }
      : undefined
  const records = yield* ProxyRequestRecords
  const perGate = yield* everyGate((gate) =>
    Effect.gen(function* () {
      const store = yield* gate.approvals
      if (restartUnlock !== undefined) {
        yield* extendApprovedAfterRestart(store, restartUnlock.startedAt, restartUnlock.unlockedAt, gate.module.id)
      }
      // An approval past its hour expires by its deadline first, so it never reads as ended by a restart.
      yield* gate.expireOverdue
      const ended: Array<string> = []
      const readStatus = (requestId: string) =>
        records.status !== undefined
          ? records.status(requestId)
          : Effect.map(records.kept(requestId), (ok) => (ok ? ("kept" as const) : ("missing" as const)))
      for (const record of yield* store.listPending) {
        const recordStatus = yield* Effect.result(readStatus(record.requestId))
        if (Result.isFailure(recordStatus) || recordStatus.success === "kept") continue
        const cause = recordStatus.success === "expired" ? "expired" : "restart"
        if (yield* endForGoneRecord(store, record, gate.module.id, cause)) ended.push(record.id)
      }
      return ended
    }),
  )
  const ended = perGate.flat()
  // A held `scro wait` reads the ended approval at once.
  const signals = yield* ApprovalSignals
  yield* Effect.forEach(ended, signals.wake, { discard: true })
  if (ended.length > 0) yield* Effect.logInfo(`restart check: ended ${ended.length} pending approvals whose request record is gone`)
  return ended
})

/** Production only (`runtime.ts`): the check at the start, then every `pollEvery`. */
export const restartCheckPoller = Layer.effectDiscard(
  Effect.forkScoped(
    restartCheck.pipe(
      Effect.catchCause((cause) => Effect.logWarning("restart check failed", cause)),
      Effect.repeat(Schedule.spaced(pollEvery)),
    ),
  ),
)
