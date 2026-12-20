import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// An approval can end withdrawn: the agent withdrew an approval request it no
// longer needs while it was pending, or approved and not yet sent.
// SQLite cannot change a CHECK, so approvals is
// rebuilt, and grants with it, since a grant names its approval. The copies
// are made first and the old grants dropped before the approvals they name.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`
    CREATE TABLE approvals_next (
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      subject TEXT NOT NULL,
      intent TEXT NOT NULL,
      request_id TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'settled', 'withdrawn', 'consumed')),
      state TEXT NOT NULL,
      deadline INTEGER,
      created_at INTEGER NOT NULL,
      approved_at INTEGER,
      signed_by TEXT,
      nonce TEXT,
      grant_scope TEXT,
      signature TEXT,
      denied_until INTEGER,
      agent_addr TEXT,
      deny_key TEXT,
      deny_reason TEXT,
      signer_key TEXT,
      gate TEXT NOT NULL DEFAULT 'github',
      denied_by_person INTEGER,
      chosen TEXT,
      ended_by TEXT,
      notified_at INTEGER
    ) STRICT
  `
  yield* sql`
    INSERT INTO approvals_next
      (id, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at, approved_at, signed_by,
       nonce, grant_scope, signature, denied_until, agent_addr, deny_key, deny_reason, signer_key, gate, denied_by_person,
       chosen, ended_by, notified_at)
    SELECT id, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at, approved_at, signed_by,
       nonce, grant_scope, signature, denied_until, agent_addr, deny_key, deny_reason, signer_key, gate, denied_by_person,
       chosen, ended_by, notified_at
    FROM approvals
  `
  yield* sql`
    CREATE TABLE grants_next (
      id TEXT PRIMARY KEY,
      approval_id TEXT NOT NULL REFERENCES approvals_next (id),
      agent_id TEXT NOT NULL,
      scope TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      uses INTEGER NOT NULL,
      used INTEGER NOT NULL CHECK (used >= 0 AND used <= uses),
      revoked_at INTEGER,
      gate TEXT NOT NULL DEFAULT 'github',
      revoke_reason TEXT
    ) STRICT
  `
  yield* sql`
    INSERT INTO grants_next
      (id, approval_id, agent_id, scope, created_at, expires_at, uses, used, revoked_at, gate, revoke_reason)
    SELECT id, approval_id, agent_id, scope, created_at, expires_at, uses, used, revoked_at, gate, revoke_reason
    FROM grants
  `
  yield* sql`DROP TABLE grants`
  yield* sql`DROP TABLE approvals`
  yield* sql`ALTER TABLE approvals_next RENAME TO approvals`
  yield* sql`ALTER TABLE grants_next RENAME TO grants`
  yield* sql`CREATE UNIQUE INDEX approvals_pending_fingerprint ON approvals (fingerprint) WHERE status = 'pending'`
  yield* sql`CREATE INDEX approvals_agent_status ON approvals (agent_id, status)`
  yield* sql`CREATE INDEX approvals_agent_subject ON approvals (agent_id, subject, approved_at)`
  yield* sql`CREATE INDEX approvals_fingerprint_denied ON approvals (fingerprint, denied_until) WHERE status = 'denied'`
  yield* sql`CREATE INDEX approvals_deny_key ON approvals (deny_key, denied_until) WHERE status = 'denied'`
  yield* sql`CREATE INDEX grants_agent_expiry ON grants (agent_id, expires_at)`
})
