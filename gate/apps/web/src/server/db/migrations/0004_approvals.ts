import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Times are unix milliseconds.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // One approval per pending request fingerprint. state is the core
  // ApprovalState as JSON; status and deadline are copies for queries. intent
  // is the canonical intent JSON the page renders and the signature covers.
  // signed_by, nonce, grant_scope and signature record the approving
  // assertion: the challenge is SHA-256 over intent, grant scope and nonce (D50).
  yield* sql`
    CREATE TABLE approvals (
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      subject TEXT NOT NULL,
      intent TEXT NOT NULL,
      request_id TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'consumed')),
      state TEXT NOT NULL,
      deadline INTEGER,
      created_at INTEGER NOT NULL,
      approved_at INTEGER,
      signed_by TEXT,
      nonce TEXT,
      grant_scope TEXT,
      signature TEXT
    ) STRICT
  `
  yield* sql`CREATE UNIQUE INDEX approvals_pending_fingerprint ON approvals (fingerprint) WHERE status = 'pending'`
  yield* sql`CREATE INDEX approvals_agent_status ON approvals (agent_id, status)`
  yield* sql`CREATE INDEX approvals_agent_subject ON approvals (agent_id, subject, approved_at)`

  // scope is the canonical GrantScope JSON the approval signed. expires_at and
  // uses copy its limit; used counts uses and never passes uses.
  yield* sql`
    CREATE TABLE grants (
      id TEXT PRIMARY KEY,
      approval_id TEXT NOT NULL REFERENCES approvals (id),
      agent_id TEXT NOT NULL,
      scope TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      uses INTEGER NOT NULL,
      used INTEGER NOT NULL CHECK (used >= 0 AND used <= uses)
    ) STRICT
  `
  yield* sql`CREATE INDEX grants_agent_expiry ON grants (agent_id, expires_at)`

  // "Deny all from this agent for 1 h". blocked_by is the passkey whose session asked.
  yield* sql`
    CREATE TABLE agent_blocks (
      agent_id TEXT PRIMARY KEY,
      until INTEGER NOT NULL,
      blocked_by TEXT NOT NULL,
      created_at INTEGER NOT NULL
    ) STRICT
  `

  // Append-only. data is canonical JSON and never holds a body, a header value
  // or a query string. signature is the assertion JSON when a passkey signed.
  yield* sql`
    CREATE TABLE audit (
      id INTEGER PRIMARY KEY,
      at INTEGER NOT NULL,
      kind TEXT NOT NULL,
      agent_id TEXT,
      approval_id TEXT,
      grant_id TEXT,
      passkey_id TEXT,
      data TEXT NOT NULL,
      signature TEXT
    ) STRICT
  `
})
