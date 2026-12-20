import { Effect } from "effect"
import { SqlClient } from "effect/sql"

export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // The merge label whose add froze the branch (spar-10 §1b): such a freeze
  // ends when the label is gone from the PR, the PR closes or merges, or the
  // person lifts it. NULL when no merge label froze it.
  yield* sql`ALTER TABLE frozen_branches ADD COLUMN label TEXT`
})
