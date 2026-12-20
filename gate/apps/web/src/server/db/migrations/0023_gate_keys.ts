import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Step 7 of phase 5b (C74): every record the policy, approval and grant
// stores keep names its gate (C4), so a second gate's records sit beside
// GitHub's. Each row from before this migration is GitHub's.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`ALTER TABLE approvals ADD COLUMN gate TEXT NOT NULL DEFAULT 'github'`
  yield* sql`ALTER TABLE grants ADD COLUMN gate TEXT NOT NULL DEFAULT 'github'`
  yield* sql`ALTER TABLE policy_drafts ADD COLUMN gate TEXT NOT NULL DEFAULT 'github'`

  // Each gate numbers its own policy versions from 1, so the key is the gate
  // and the version, and a proposal names a version of its own gate. SQLite
  // cannot change a primary key, so both tables are rebuilt: the copies are
  // made first, the old proposals dropped before the versions they name.
  yield* sql`
    CREATE TABLE gate_policy_versions (
      gate TEXT NOT NULL DEFAULT 'github',
      version INTEGER NOT NULL CHECK (version >= 1),
      policy TEXT NOT NULL,
      change TEXT NOT NULL,
      signed_by TEXT NOT NULL,
      signature TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      signer_key TEXT,
      PRIMARY KEY (gate, version)
    ) STRICT
  `
  yield* sql`
    INSERT INTO gate_policy_versions (gate, version, policy, change, signed_by, signature, created_at, signer_key)
    SELECT 'github', version, policy, change, signed_by, signature, created_at, signer_key FROM policy_versions
  `
  yield* sql`
    CREATE TABLE gate_proposals (
      id TEXT PRIMARY KEY,
      gate TEXT NOT NULL DEFAULT 'github',
      agent_id TEXT NOT NULL,
      reason TEXT NOT NULL,
      edits TEXT NOT NULL,
      policy TEXT NOT NULL,
      base INTEGER,
      status TEXT NOT NULL CHECK (status IN ('open', 'applied', 'rejected')),
      version INTEGER,
      created_at INTEGER NOT NULL,
      closed_at INTEGER,
      reject_reason TEXT,
      applied_edits TEXT,
      CHECK ((status = 'open') = (closed_at IS NULL)),
      CHECK ((status = 'applied') = (version IS NOT NULL)),
      FOREIGN KEY (gate, base) REFERENCES gate_policy_versions (gate, version),
      FOREIGN KEY (gate, version) REFERENCES gate_policy_versions (gate, version)
    ) STRICT
  `
  yield* sql`
    INSERT INTO gate_proposals
      (id, gate, agent_id, reason, edits, policy, base, status, version, created_at, closed_at, reject_reason, applied_edits)
    SELECT id, 'github', agent_id, reason, edits, policy, base, status, version, created_at, closed_at, reject_reason, applied_edits
    FROM proposals
  `
  yield* sql`DROP TABLE proposals`
  yield* sql`DROP TABLE policy_versions`
  yield* sql`ALTER TABLE gate_policy_versions RENAME TO policy_versions`
  yield* sql`ALTER TABLE gate_proposals RENAME TO proposals`
  yield* sql`CREATE INDEX proposals_by_agent ON proposals (agent_id, created_at)`
})
