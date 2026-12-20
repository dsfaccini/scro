import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// One row per proposal an agent made. edits is the canonical JSON of the
// edits; policy is the canonical JSON of those edits applied to policy
// version base (NULL: the default policy). reason is agent-written text with
// invisible characters stripped. closed_at is when it was applied or
// rejected; version is the policy version applying it created.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`
    CREATE TABLE proposals (
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL,
      reason TEXT NOT NULL,
      edits TEXT NOT NULL,
      policy TEXT NOT NULL,
      base INTEGER REFERENCES policy_versions (version),
      status TEXT NOT NULL CHECK (status IN ('open', 'applied', 'rejected')),
      version INTEGER REFERENCES policy_versions (version),
      created_at INTEGER NOT NULL,
      closed_at INTEGER,
      CHECK ((status = 'open') = (closed_at IS NULL)),
      CHECK ((status = 'applied') = (version IS NOT NULL))
    ) STRICT
  `
  yield* sql`CREATE INDEX proposals_by_agent ON proposals (agent_id, created_at)`
})
