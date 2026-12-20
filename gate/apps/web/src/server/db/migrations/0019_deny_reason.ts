import { Effect } from "effect"
import { SqlClient } from "effect/sql"

export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // What the person told the agent when they denied the approval, invisible
  // characters stripped (persona-03 §7). NULL when they gave no reason.
  yield* sql`ALTER TABLE approvals ADD COLUMN deny_reason TEXT`
})
