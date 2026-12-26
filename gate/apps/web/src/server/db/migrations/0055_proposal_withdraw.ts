import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Policy proposals can end withdrawn by their verified proposer, and record
// `instance_id` alongside `agent_id` so ownership checks isolate instances
// sharing an agent id. SQLite cannot alter a CHECK constraint, so `proposals`
// is rebuilt while preserving all existing rows and foreign keys.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`
    CREATE TABLE proposals_next (
      id TEXT PRIMARY KEY,
      gate TEXT NOT NULL DEFAULT 'github',
      agent_id TEXT NOT NULL,
      instance_id TEXT,
      reason TEXT NOT NULL,
      edits TEXT NOT NULL,
      policy TEXT NOT NULL,
      base INTEGER,
      status TEXT NOT NULL CHECK (status IN ('open', 'applied', 'rejected', 'withdrawn')),
      version INTEGER,
      created_at INTEGER NOT NULL,
      closed_at INTEGER,
      reject_reason TEXT,
      applied_edits TEXT,
      notified_at INTEGER,
      CHECK ((status = 'open') = (closed_at IS NULL)),
      CHECK ((status = 'applied') = (version IS NOT NULL)),
      FOREIGN KEY (gate, base) REFERENCES policy_versions (gate, version),
      FOREIGN KEY (gate, version) REFERENCES policy_versions (gate, version)
    ) STRICT
  `
  yield* sql`
    INSERT INTO proposals_next
      (id, gate, agent_id, instance_id, reason, edits, policy, base, status, version, created_at, closed_at, reject_reason, applied_edits, notified_at)
    SELECT id, gate, agent_id, NULL, reason, edits, policy, base, status, version, created_at, closed_at, reject_reason, applied_edits, notified_at
    FROM proposals
  `
  yield* sql`DROP TABLE proposals`
  yield* sql`ALTER TABLE proposals_next RENAME TO proposals`
  yield* sql`CREATE INDEX proposals_by_agent ON proposals (agent_id, created_at)`
  yield* sql`CREATE INDEX proposals_by_agent_instance ON proposals (agent_id, instance_id, created_at)`
})
