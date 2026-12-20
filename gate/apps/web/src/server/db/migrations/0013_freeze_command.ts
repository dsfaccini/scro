import { Effect } from "effect"
import { SqlClient } from "effect/sql"

export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // The chatops command whose bot merges the PR (spar-08 §2): such a freeze
  // ends only when the PR closes or merges, or the person lifts it, since
  // GitHub does not show a bot's queue. NULL for GitHub's auto-merge.
  yield* sql`ALTER TABLE frozen_branches ADD COLUMN command TEXT`
})
