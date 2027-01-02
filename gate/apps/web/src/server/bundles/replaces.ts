/**
 * Atomic `--replaces` supersession helpers for grant bundles:
 * - Strict `openedBy` ownership enforcement (`agentId` + `instanceId`)
 * - Reservation check (`hasActiveApprovalReservation` -> `409 approval_in_flight`)
 * - Decided-state guard (`status !== "pending"` -> `409 replacement_conflict`)
 * - Deterministic 4-bucket `ScopeDelta` computation from stored immutable intents
 * - Atomic post-commit withdrawal (`deferWakes`) of covered pending approvals
 */
import {
  approvalDeadline,
  type BundleScopeInput,
  computeScopeDelta,
  type ReplacedApprovalInput,
  type ScopeDelta,
} from "@scro/core"
import { Clock, Effect, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { findApprovalOn, hasActiveApprovalReservation } from "../approvals/approvals"
import { statusOf } from "../approvals/store"
import { Audit } from "../audit"

export class ReplacementError extends Schema.TaggedError<ReplacementError>()("ReplacementError", {
  status: Schema.Literals([404, 409]),
  code: Schema.Literals(["not_found", "approval_in_flight", "replacement_conflict"]),
  message: Schema.String,
}) {}

/**
 * Loads all referenced approvals, verifies `openedBy`, checks that none is
 * reserved (`approval_in_flight`) or already decided (`replacement_conflict`),
 * and computes the deterministic 4-bucket `ScopeDelta` from immutable intents.
 */
export const evaluateReplacesForBundle = (input: {
  readonly replacesApprovalIds: ReadonlyArray<string>
  readonly bundleMembers: ReadonlyArray<BundleScopeInput>
  readonly expectedOwner?: { readonly agentId: string; readonly instanceId: string | null }
  /** Pre-captured evaluation timestamp (ms) so Tx #1 and Tx #2 share identical expiry semantics. */
  readonly now?: number
  readonly redo?: boolean
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const now = input.now ?? (yield* Clock.currentTimeMillis)
    const isRedo = input.redo === true
    const loaded: Array<ReplacedApprovalInput> = []
    for (const approvalId of input.replacesApprovalIds) {
      const found = yield* findApprovalOn(approvalId, (gate, record) =>
        Effect.succeed({
          id: record.id,
          gate: gate.module.id,
          agentId: record.agentId,
          instanceId: record.instanceId,
          status: statusOf(record.state),
          deadline: approvalDeadline(record.state),
          intent: record.intent,
          summary: gate.module.intentSummary(record.intent),
        }),
      )
      if (Option.isNone(found)) {
        return yield* new ReplacementError({
          status: input.expectedOwner !== undefined ? 404 : 409,
          code: input.expectedOwner !== undefined ? "not_found" : "replacement_conflict",
          message:
            input.expectedOwner !== undefined
              ? `No such pending approval for this agent: ${approvalId}.`
              : `Referenced approval ${approvalId} no longer exists.`,
        })
      }
      const rec = found.value
      if (
        input.expectedOwner !== undefined &&
        (rec.agentId.toLowerCase() !== input.expectedOwner.agentId.toLowerCase() ||
          rec.instanceId !== input.expectedOwner.instanceId)
      ) {
        return yield* new ReplacementError({
          status: 404,
          code: "not_found",
          message: `No such pending approval for this agent: ${approvalId}.`,
        })
      }
      if (!isRedo && (yield* hasActiveApprovalReservation(sql, approvalId))) {
        return yield* new ReplacementError({
          status: 409,
          code: "approval_in_flight",
          message: `Approval ${approvalId} has a signing ceremony in progress and cannot be replaced right now.`,
        })
      }
      if (rec.status !== "pending" && !(isRedo && rec.status === "withdrawn")) {
        return yield* new ReplacementError({
          status: 409,
          code: "replacement_conflict",
          message: `Approval ${approvalId} is already ${rec.status} and cannot be replaced.`,
        })
      }
      if (!isRedo && rec.deadline !== undefined && now >= rec.deadline) {
        return yield* new ReplacementError({
          status: 409,
          code: "replacement_conflict",
          message: `Approval ${approvalId} has expired and cannot be replaced.`,
        })
      }
      loaded.push({
        id: rec.id,
        gate: rec.gate,
        instanceId: rec.instanceId,
        intent: rec.intent,
        summary: rec.summary,
      })
    }
    const scopeDelta = computeScopeDelta(loaded, input.bundleMembers)
    return {
      replacesApprovalIds: [...input.replacesApprovalIds],
      scopeDelta,
    }
  })

/**
 * Atomically checks and withdraws every covered pending approval inside the
 * caller's SQLite transaction, collecting withdrawn IDs into `deferWakes`.
 *
 * Refuses the entire transaction with:
 * - `approval_in_flight` (409) if ANY referenced approval has an active reservation
 * - `replacement_conflict` (409) if ANY referenced approval is no longer pending
 *
 * Approvals in `uncoveredOriginal` remain pending (never silently withdrawn).
 */
export const withdrawReplacedApprovalsInTx = (input: {
  readonly replacesApprovalIds: ReadonlyArray<string>
  readonly scopeDelta: ScopeDelta
  readonly replacedBy: string
  readonly now: number
  readonly deferWakes: Set<string>
  readonly redo?: boolean
}) =>
  Effect.gen(function* () {
    if (input.replacesApprovalIds.length === 0) return []
    const sql = yield* SqlClient.SqlClient
    const audit = yield* Audit

    const isRedo = input.redo === true
    // Check ALL referenced approvals first (fail-closed, atomic).
    for (const approvalId of input.replacesApprovalIds) {
      if (!isRedo && (yield* hasActiveApprovalReservation(sql, approvalId))) {
        return yield* new ReplacementError({
          status: 409,
          code: "approval_in_flight",
          message: `Approval ${approvalId} has a signing ceremony in progress and cannot be replaced right now.`,
        })
      }
      const found = yield* findApprovalOn(approvalId, (_gate, record) =>
        Effect.succeed({ status: statusOf(record.state), deadline: approvalDeadline(record.state) }),
      )
      if (Option.isNone(found)) {
        return yield* new ReplacementError({
          status: 409,
          code: "replacement_conflict",
          message: `Approval ${approvalId} is missing and cannot be replaced.`,
        })
      }
      if (found.value.status !== "pending" && !(isRedo && found.value.status === "withdrawn")) {
        return yield* new ReplacementError({
          status: 409,
          code: "replacement_conflict",
          message: `Approval ${approvalId} is already ${found.value.status} and cannot be replaced.`,
        })
      }
      if (!isRedo && found.value.deadline !== undefined && input.now >= found.value.deadline) {
        return yield* new ReplacementError({
          status: 409,
          code: "replacement_conflict",
          message: `Approval ${approvalId} has expired and cannot be replaced.`,
        })
      }
    }

    // Withdraw only approvals covered by the replacement bundle (never silently drop uncovered requests).
    const uncoveredIds = new Set(
      input.scopeDelta.uncoveredOriginal
        .map((e) => e.approvalId)
        .filter((id): id is string => id !== undefined),
    )
    const coveredIds = input.replacesApprovalIds.filter((id) => !uncoveredIds.has(id))
    const withdrawnIds: Array<string> = []

    for (const approvalId of coveredIds) {
      const done = yield* findApprovalOn(approvalId, (gate, record) =>
        Effect.gen(function* () {
          if (isRedo && statusOf(record.state) === "withdrawn") return false
          const store = yield* gate.approvals
          const applied = yield* store.apply(approvalId, { _tag: "Withdraw", at: input.now }).pipe(
            Effect.mapError(
              () =>
                new ReplacementError({
                  status: 409,
                  code: "replacement_conflict",
                  message: `Approval ${approvalId} changed state before it could be withdrawn.`,
                }),
            ),
          )
          yield* audit.record({
            kind: "approval.withdraw",
            gate: gate.module.id,
            agentId: applied.agentId,
            approvalId,
            data: { was: "pending", replacedBy: input.replacedBy },
          })
          return true
        }),
      )
      if (Option.isNone(done)) {
        return yield* new ReplacementError({
          status: 409,
          code: "replacement_conflict",
          message: `Approval ${approvalId} vanished before withdrawal.`,
        })
      }
      if (done.value) {
        withdrawnIds.push(approvalId)
        input.deferWakes.add(approvalId)
      }
    }

    return withdrawnIds
  })
