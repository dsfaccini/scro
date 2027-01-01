import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Additive hash-chain and principal/workspace attribution columns on `audit`.
 * Existing rows keep NULL values for backward compatibility; all new rows
 * written by `Audit.record` compute monotonic `seq`, `prev_hash`, and
 * `entry_hash` atomically inside the write transaction.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE audit ADD COLUMN seq INTEGER`
  yield* sql`ALTER TABLE audit ADD COLUMN prev_hash TEXT`
  yield* sql`ALTER TABLE audit ADD COLUMN entry_hash TEXT`
  yield* sql`ALTER TABLE audit ADD COLUMN principal_id TEXT`
  yield* sql`ALTER TABLE audit ADD COLUMN workspace_id TEXT`
  yield* sql`ALTER TABLE audit ADD COLUMN actor_json TEXT`
  yield* sql`CREATE UNIQUE INDEX audit_seq_idx ON audit (seq) WHERE seq IS NOT NULL`
})
