import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Separate execution-outcome receipt table for non-HTTP `action.v1` operations
 * (such as `gate: "pg"`). Authorization decisions remain in `audit` while
 * dispatch and post-execution receipts live here.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`
    CREATE TABLE IF NOT EXISTS action_executions (
      action_id TEXT PRIMARY KEY,
      request_id TEXT NOT NULL,
      gate TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      instance_id TEXT,
      tenant_id TEXT NOT NULL,
      token_id TEXT NOT NULL,
      credential_id TEXT NOT NULL,
      target_id TEXT NOT NULL,
      target_revision INTEGER NOT NULL,
      operation_id TEXT NOT NULL,
      requested_role TEXT NOT NULL,
      resource_ref TEXT NOT NULL,
      policy_version INTEGER NOT NULL,
      op_sha256 TEXT NOT NULL,
      sql_revision TEXT NOT NULL,
      idempotency_key_sha256 TEXT NOT NULL DEFAULT '',
      request_commitment TEXT NOT NULL,
      approval_id TEXT,
      state TEXT NOT NULL CHECK (state IN ('dispatched', 'succeeded', 'succeeded_reconciled', 'conflict', 'refused_pre_exec', 'failed_safe', 'outcome_unknown')),
      row_count INTEGER,
      result_bytes INTEGER,
      duration_ms INTEGER,
      refusal_reason TEXT,
      authorized_at INTEGER NOT NULL,
      dispatch_deadline_ms INTEGER NOT NULL,
      settled_at INTEGER
    ) STRICT
  `

  yield* sql`
    CREATE INDEX IF NOT EXISTS idx_action_executions_authorized
      ON action_executions (authorized_at DESC, action_id DESC)
  `

  yield* sql`
    CREATE INDEX IF NOT EXISTS idx_action_executions_approval
      ON action_executions (approval_id)
  `

  yield* sql`
    CREATE INDEX IF NOT EXISTS idx_action_executions_agent
      ON action_executions (agent_id, authorized_at DESC)
  `

  yield* sql`
    CREATE INDEX IF NOT EXISTS idx_action_executions_idempotency
      ON action_executions (tenant_id, target_id, operation_id, idempotency_key_sha256)
  `
})
