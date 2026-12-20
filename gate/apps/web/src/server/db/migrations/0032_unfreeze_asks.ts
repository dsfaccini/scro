import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// An agent's ask to unfreeze a branch (C229): which agent asked first, and
// when. NULL while no agent asked; a new freeze of the PR clears it.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE frozen_branches ADD COLUMN unfreeze_asked_by TEXT`
  yield* sql`ALTER TABLE frozen_branches ADD COLUMN unfreeze_asked_at INTEGER`
})
