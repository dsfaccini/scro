import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// When a notice that names an approval or a proposal went out (C264), so a
// start announces those that wait and no notice named. A row from before
// counts as announced when it was made.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE approvals ADD COLUMN notified_at INTEGER`
  yield* sql`UPDATE approvals SET notified_at = created_at`
  yield* sql`ALTER TABLE proposals ADD COLUMN notified_at INTEGER`
  yield* sql`UPDATE proposals SET notified_at = created_at`
})
