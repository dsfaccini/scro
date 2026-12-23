/**
 * Store and background sweep for `action_executions` outcome receipts.
 *
 * Rows start in `'dispatched'` inside the same SQLite write transaction that
 * consumes a single-use approval, then transition once via `POST /v1/action-outcome`
 * or to `'outcome_unknown'` when `actionOutcomeSweep` finds a row past
 * `dispatch_deadline_ms + 15_000`.
 */
import type { ActionOutcomeReport } from "@scro/core"
import { Clock, Context, Duration, Effect, Layer, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { Audit } from "../audit"

export const actionOutcomeGraceMs = 15_000
export const actionOutcomeSweepEvery = Duration.seconds(10)

export const ActionExecutionRow = Schema.Struct({
  action_id: Schema.String,
  request_id: Schema.String,
  gate: Schema.String,
  agent_id: Schema.String,
  instance_id: Schema.NullOr(Schema.String),
  tenant_id: Schema.String,
  token_id: Schema.String,
  credential_id: Schema.String,
  target_id: Schema.String,
  target_revision: Schema.Number,
  operation_id: Schema.String,
  requested_role: Schema.String,
  resource_ref: Schema.String,
  policy_version: Schema.Number,
  op_sha256: Schema.String,
  sql_revision: Schema.String,
  idempotency_key_sha256: Schema.String,
  request_commitment: Schema.String,
  approval_id: Schema.NullOr(Schema.String),
  state: Schema.Literals([
    "dispatched",
    "succeeded",
    "succeeded_reconciled",
    "conflict",
    "refused_pre_exec",
    "failed_safe",
    "outcome_unknown",
  ]),
  row_count: Schema.NullOr(Schema.Number),
  result_bytes: Schema.NullOr(Schema.Number),
  duration_ms: Schema.NullOr(Schema.Number),
  refusal_reason: Schema.NullOr(Schema.String),
  authorized_at: Schema.Number,
  dispatch_deadline_ms: Schema.Number,
  settled_at: Schema.NullOr(Schema.Number),
})
export type ActionExecutionRow = typeof ActionExecutionRow.Type

export interface NewActionDispatch {
  readonly actionId: string
  readonly requestId: string
  readonly gate: string
  readonly agentId: string
  readonly instanceId: string | null
  readonly tenantId: string
  readonly tokenId: string
  readonly credentialId: string
  readonly targetId: string
  readonly targetRevision: number
  readonly operationId: string
  readonly requestedRole: string
  readonly resourceRef: string
  readonly policyVersion: number
  readonly opSha256: string
  readonly sqlRevision: string
  readonly idempotencyKeySha256: string
  readonly requestCommitment: string
  readonly approvalId: string | null
  readonly authorizedAt: number
  readonly dispatchDeadlineMs: number
}

export const hasDispatchedOrSettledIdempotencyKey = (
  sql: SqlClient.SqlClient,
  key: {
    readonly tenantId: string
    readonly targetId: string
    readonly operationId: string
    readonly idempotencyKeySha256: string
  },
) =>
  key.idempotencyKeySha256 === ""
    ? Effect.succeed(false)
    : sql<{ readonly found: number }>`
        SELECT 1 AS found
        FROM action_executions
        WHERE tenant_id = ${key.tenantId}
          AND target_id = ${key.targetId}
          AND operation_id = ${key.operationId}
          AND idempotency_key_sha256 = ${key.idempotencyKeySha256}
          AND state IN ('dispatched', 'succeeded', 'succeeded_reconciled', 'outcome_unknown')
        LIMIT 1
      `.pipe(
        Effect.map((rows) => rows.length > 0),
        Effect.orDie,
      )

export const insertActionDispatchInTx = (sql: SqlClient.SqlClient, d: NewActionDispatch) =>
  sql`
    INSERT INTO action_executions (
      action_id, request_id, gate, agent_id, instance_id, tenant_id, token_id, credential_id,
      target_id, target_revision, operation_id, requested_role, resource_ref, policy_version,
      op_sha256, sql_revision, idempotency_key_sha256, request_commitment, approval_id,
      state, authorized_at, dispatch_deadline_ms
    ) VALUES (
      ${d.actionId}, ${d.requestId}, ${d.gate}, ${d.agentId}, ${d.instanceId}, ${d.tenantId},
      ${d.tokenId}, ${d.credentialId}, ${d.targetId}, ${d.targetRevision}, ${d.operationId},
      ${d.requestedRole}, ${d.resourceRef}, ${d.policyVersion}, ${d.opSha256}, ${d.sqlRevision},
      ${d.idempotencyKeySha256}, ${d.requestCommitment}, ${d.approvalId}, 'dispatched',
      ${d.authorizedAt}, ${d.dispatchDeadlineMs}
    )
  `.pipe(Effect.asVoid, Effect.orDie)

export class ActionExecutions extends Context.Service<
  ActionExecutions,
  {
    readonly recordDispatch: (d: NewActionDispatch) => Effect.Effect<void>
    readonly recordOutcome: (report: ActionOutcomeReport) => Effect.Effect<boolean>
    readonly sweepOverdue: (nowMs: number) => Effect.Effect<number>
    readonly listRecent: (limit: number) => Effect.Effect<ReadonlyArray<ActionExecutionRow>>
  }
>()("@scro/web/server/authorize/action-executions/ActionExecutions") {
  static readonly layer = Layer.effect(
    ActionExecutions,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const audit = yield* Audit
      const findById = SqlSchema.findAll({
        Request: Schema.String,
        Result: ActionExecutionRow,
        execute: (id) => sql`SELECT * FROM action_executions WHERE action_id = ${id}`,
      })
      const findOverdue = SqlSchema.findAll({
        Request: Schema.Number,
        Result: ActionExecutionRow,
        execute: (cutoff) =>
          sql`SELECT * FROM action_executions WHERE state = 'dispatched' AND dispatch_deadline_ms < ${cutoff}`,
      })
      const listRecent = SqlSchema.findAll({
        Request: Schema.Number,
        Result: ActionExecutionRow,
        execute: (limit) =>
          sql`SELECT * FROM action_executions ORDER BY authorized_at DESC, action_id DESC LIMIT ${limit}`,
      })
      return ActionExecutions.of({
        recordDispatch: (d) => insertActionDispatchInTx(sql, d),
        recordOutcome: (report) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const settledRow = yield* sql
              .withTransaction(
                Effect.gen(function* () {
                  const existing = yield* findById(report.action_id).pipe(Effect.orDie)
                  const row = existing[0]
                  if (row === undefined || row.request_id !== report.request_id) return undefined
                  if (row.state !== "dispatched") return undefined
                  yield* sql`
                    UPDATE action_executions
                    SET state = ${report.state},
                        row_count = ${report.row_count ?? null},
                        result_bytes = ${report.result_bytes ?? null},
                        duration_ms = ${report.duration_ms},
                        refusal_reason = ${report.refusal_reason ?? null},
                        settled_at = ${now}
                    WHERE action_id = ${report.action_id} AND state = 'dispatched'
                  `.pipe(Effect.orDie)
                  const changed = yield* sql<{ readonly n: number }>`SELECT changes() AS n`.pipe(Effect.orDie)
                  if ((changed[0]?.n ?? 0) !== 1) return undefined
                  return row
                }),
              )
              .pipe(Effect.orDie)
            if (settledRow === undefined) return false
            yield* audit.record({
              kind: report.state === "outcome_unknown" ? "action.outcome_unknown" : "action.outcome",
              gate: settledRow.gate,
              agentId: settledRow.agent_id,
              ...(settledRow.approval_id === null ? {} : { approvalId: settledRow.approval_id }),
              data: {
                actionId: settledRow.action_id,
                requestId: settledRow.request_id,
                state: report.state,
                targetId: settledRow.target_id,
                operationId: settledRow.operation_id,
                requestedRole: settledRow.requested_role,
                resourceRef: settledRow.resource_ref,
                policyVersion: settledRow.policy_version,
                opSha256: settledRow.op_sha256,
                sqlRevision: settledRow.sql_revision,
                ...(report.row_count === undefined ? {} : { rowCount: report.row_count }),
                ...(report.result_bytes === undefined ? {} : { resultBytes: report.result_bytes }),
                durationMs: report.duration_ms,
                ...(report.refusal_reason === undefined ? {} : { refusalReason: report.refusal_reason }),
              },
            })
            return true
          }),
        sweepOverdue: (nowMs) =>
          Effect.gen(function* () {
            const cutoff = nowMs - actionOutcomeGraceMs
            const overdue = yield* findOverdue(cutoff).pipe(Effect.orDie)
            let count = 0
            for (const row of overdue) {
              const updated = yield* sql
                .withTransaction(
                  Effect.gen(function* () {
                    yield* sql`
                      UPDATE action_executions
                      SET state = 'outcome_unknown', refusal_reason = 'dispatch_timeout', settled_at = ${nowMs}
                      WHERE action_id = ${row.action_id} AND state = 'dispatched'
                    `.pipe(Effect.orDie)
                    const changed = yield* sql<{ readonly n: number }>`SELECT changes() AS n`.pipe(Effect.orDie)
                    return (changed[0]?.n ?? 0) === 1
                  }),
                )
                .pipe(Effect.orDie)
              if (!updated) continue
              yield* audit.record({
                kind: "action.outcome_unknown",
                gate: row.gate,
                agentId: row.agent_id,
                ...(row.approval_id === null ? {} : { approvalId: row.approval_id }),
                data: {
                  actionId: row.action_id,
                  requestId: row.request_id,
                  state: "outcome_unknown",
                  targetId: row.target_id,
                  operationId: row.operation_id,
                  requestedRole: row.requested_role,
                  resourceRef: row.resource_ref,
                  policyVersion: row.policy_version,
                  opSha256: row.op_sha256,
                  sqlRevision: row.sql_revision,
                  refusalReason: "dispatch_timeout",
                },
              })
              count++
            }
            return count
          }),
        listRecent: (limit) => listRecent(limit).pipe(Effect.orDie),
      })
    }),
  )
}

export const actionOutcomeSweep = Layer.effectDiscard(
  Effect.gen(function* () {
    const executions = yield* ActionExecutions
    yield* Effect.forkScoped(
      Effect.forever(
        Effect.sleep(actionOutcomeSweepEvery).pipe(
          Effect.andThen(Clock.currentTimeMillis),
          Effect.flatMap((now) => executions.sweepOverdue(now)),
          Effect.catchCause((cause) =>
            Effect.logWarning(`action outcome sweep failed: ${String(cause)}`),
          ),
        ),
      ),
    )
  }),
)
