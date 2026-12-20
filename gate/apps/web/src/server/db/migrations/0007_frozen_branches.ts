import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Times are unix milliseconds.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // A head branch frozen while GitHub may auto-merge its PR (D176). One row
  // per PR: repo and branch are where the head lives, pr_repo and pr the PR,
  // head_sha the head the auto-merge pinned.
  yield* sql`
    CREATE TABLE frozen_branches (
      pr_repo TEXT NOT NULL,
      pr INTEGER NOT NULL,
      repo TEXT NOT NULL,
      branch TEXT NOT NULL,
      head_sha TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      frozen_at INTEGER NOT NULL,
      PRIMARY KEY (pr_repo, pr)
    ) STRICT
  `
  yield* sql`CREATE INDEX frozen_branches_branch ON frozen_branches (repo, lower(branch))`
})
