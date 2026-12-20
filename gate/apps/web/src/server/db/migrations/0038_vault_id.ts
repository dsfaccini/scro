import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Records the proxy vault's identity (`vault_id`, SHA-256 hex of vault_check)
// beside state_seq and audit_records so the gate detects a start-over even if
// it missed the uninitialized state and ends every grant and pending approval.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE vault_witness ADD COLUMN vault_id TEXT`
})
