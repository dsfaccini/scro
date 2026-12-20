import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// What the person told the agent when they rejected a proposal; the agent
// reads it with `scro proposals`. Null when they gave no reason.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE proposals ADD COLUMN reject_reason TEXT`
})
