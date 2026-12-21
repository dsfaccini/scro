import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Adds `audit_exports` for passkey-approved, one-off, frozen-snapshot audit
 * exports requested by agents (`decisions/audit-export.md`).
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`CREATE TABLE audit_exports (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    instance_id TEXT,
    display_hint TEXT,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'collected', 'expired', 'withdrawn')),
    requested_scope TEXT NOT NULL,
    approved_scope TEXT,
    snapshot_audit_id INTEGER,
    snapshot_at INTEGER,
    created_at INTEGER NOT NULL,
    deadline INTEGER NOT NULL,
    decided_at INTEGER,
    collected_at INTEGER,
    collected_rows INTEGER,
    signed_by TEXT,
    signer_key TEXT,
    nonce TEXT,
    signature TEXT
  ) STRICT`

  yield* sql`CREATE INDEX audit_exports_agent_status ON audit_exports (agent_id, status)`
})
