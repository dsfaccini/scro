import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Adds nullable `audit.gate` and secondary indexes for paginated, filterable
 * history queries across `audit`, `approvals`, and `grants`.
 *
 * Historical `audit.data` and `signature` columns are untouched.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`ALTER TABLE audit ADD COLUMN gate TEXT`

  yield* sql`CREATE INDEX audit_at_id ON audit (at DESC, id DESC)`
  yield* sql`CREATE INDEX audit_agent_id ON audit (agent_id, id DESC)`
  yield* sql`CREATE INDEX audit_kind_id ON audit (kind, id DESC)`
  yield* sql`CREATE INDEX audit_gate_id ON audit (gate, id DESC)`
  yield* sql`CREATE INDEX audit_approval_id ON audit (approval_id) WHERE approval_id IS NOT NULL`

  yield* sql`CREATE INDEX approvals_created_id ON approvals (created_at DESC, id DESC)`
  yield* sql`CREATE INDEX approvals_gate_created ON approvals (gate, created_at DESC, id DESC)`
  yield* sql`CREATE INDEX approvals_agent_created ON approvals (agent_id, created_at DESC, id DESC)`
  yield* sql`CREATE INDEX grants_gate_ended ON grants (gate, revoked_at, expires_at)`
})
