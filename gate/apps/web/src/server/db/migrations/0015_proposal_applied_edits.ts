import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// The indexes of the edits the person accepted when they signed only some of
// a proposal's edits, as a JSON array. NULL when they accepted all of them,
// and for proposals not applied.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE proposals ADD COLUMN applied_edits TEXT`
})
