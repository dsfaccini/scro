import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Remembers the newest signed grant per kind (agent, action, repo, width, and
 * kept targets excluding PR/commit/exclusions) so option 2 can open at the
 * person's last pick for 7 days without ever preselecting option 2.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`CREATE TABLE remembered_picks (
    gate TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    signed_at INTEGER NOT NULL,
    PRIMARY KEY (gate, agent_id, kind)
  ) STRICT`
  yield* sql`CREATE INDEX remembered_picks_agent ON remembered_picks (agent_id)`
  yield* sql`CREATE INDEX remembered_picks_grant ON remembered_picks (grant_id)`
})
