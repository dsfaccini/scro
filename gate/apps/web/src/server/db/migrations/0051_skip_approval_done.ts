import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Whether approval signings skip the vault page's confirmation screen and
// return straight to the next request or approvals list. Default off (0).
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`
    ALTER TABLE person_settings
      ADD COLUMN skip_approval_done INTEGER NOT NULL DEFAULT 0 CHECK (skip_approval_done IN (0, 1))
  `
})
