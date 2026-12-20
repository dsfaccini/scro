import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// When the person revoked a grant from the activity page. A revoked grant
// covers nothing, whatever uses and minutes it has left. NULL while live.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE grants ADD COLUMN revoked_at INTEGER`
})
