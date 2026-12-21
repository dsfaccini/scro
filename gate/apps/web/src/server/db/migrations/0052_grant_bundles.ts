import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Grant bundles (`docs/design/grant-bundles.md`, `decisions/grant-bundles.md`):
 *
 * - `grant_bundle_templates`: passkey-signed reusable workflow templates
 *   (`(name, version)` primary key, partial unique index for active name).
 * - `grant_bundle_proposals`: agent-submitted template proposals awaiting sign.
 * - `grant_bundle_activations`: 1-tap activations bound to a template version
 *   and digest.
 * - Rebuilds `grants` so `approval_id` becomes nullable and
 *   `bundle_activation_id` is added with an XOR CHECK constraint (every grant
 *   has exactly one signed provenance: a single approval or a bundle
 *   activation).
 *
 * Note: `PRAGMA foreign_keys = OFF` is managed in `sqlite.ts` before
 * `SqliteMigrator.run` starts its transaction, because SQLite treats
 * `PRAGMA foreign_keys` as a no-op inside an active transaction.
 * `hetzner_grant_servers.grant_id` references `grants (id)`, and `sqlite.ts`
 * runs `PRAGMA foreign_key_check` before re-enabling `PRAGMA foreign_keys = ON`.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`
    CREATE TABLE grant_bundle_templates (
      name TEXT NOT NULL,
      version INTEGER NOT NULL CHECK (version >= 1),
      base_version INTEGER,
      template_digest TEXT NOT NULL,
      description TEXT,
      allowed_agents TEXT NOT NULL,
      members TEXT NOT NULL,
      high_impact INTEGER NOT NULL CHECK (high_impact IN (0, 1)),
      status TEXT NOT NULL CHECK (status IN ('active', 'superseded', 'removed')),
      change TEXT NOT NULL,
      signed_by TEXT NOT NULL,
      signer_key TEXT NOT NULL,
      nonce TEXT NOT NULL,
      signature TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      removed_at INTEGER,
      removed_by TEXT,
      PRIMARY KEY (name, version)
    ) STRICT
  `
  yield* sql`
    CREATE UNIQUE INDEX grant_bundle_templates_active_name
      ON grant_bundle_templates (name) WHERE status = 'active'
  `

  yield* sql`
    CREATE TABLE grant_bundle_proposals (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      base_version INTEGER,
      agent_id TEXT NOT NULL,
      instance_id TEXT,
      display_hint TEXT,
      description TEXT,
      allowed_agents TEXT NOT NULL,
      members TEXT NOT NULL,
      high_impact INTEGER NOT NULL CHECK (high_impact IN (0, 1)),
      status TEXT NOT NULL CHECK (status IN ('pending', 'signed', 'rejected', 'expired', 'withdrawn')),
      created_at INTEGER NOT NULL,
      deadline INTEGER NOT NULL,
      decided_at INTEGER,
      result_version INTEGER,
      result_digest TEXT
    ) STRICT
  `
  yield* sql`CREATE INDEX grant_bundle_proposals_agent_status ON grant_bundle_proposals (agent_id, status)`
  yield* sql`CREATE INDEX grant_bundle_proposals_name_status ON grant_bundle_proposals (name, status)`

  yield* sql`
    CREATE TABLE grant_bundle_activations (
      id TEXT PRIMARY KEY,
      template_name TEXT NOT NULL,
      template_version INTEGER NOT NULL,
      template_digest TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      instance_id TEXT,
      group_id TEXT,
      display_hint TEXT,
      members TEXT NOT NULL,
      high_impact INTEGER NOT NULL CHECK (high_impact IN (0, 1)),
      status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'denied', 'expired', 'withdrawn', 'ended')),
      created_at INTEGER NOT NULL,
      deadline INTEGER NOT NULL,
      decided_at INTEGER,
      ended_at INTEGER,
      end_reason TEXT,
      signed_by TEXT,
      signer_key TEXT,
      nonce TEXT,
      signature TEXT,
      FOREIGN KEY (template_name, template_version) REFERENCES grant_bundle_templates (name, version)
    ) STRICT
  `
  yield* sql`CREATE INDEX grant_bundle_activations_agent_status ON grant_bundle_activations (agent_id, status)`
  yield* sql`CREATE INDEX grant_bundle_activations_status_created ON grant_bundle_activations (status, created_at)`

  yield* sql`
    CREATE TABLE grants_next (
      id TEXT PRIMARY KEY,
      approval_id TEXT REFERENCES approvals (id),
      bundle_activation_id TEXT REFERENCES grant_bundle_activations (id),
      agent_id TEXT NOT NULL,
      scope TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      uses INTEGER NOT NULL,
      used INTEGER NOT NULL CHECK (used >= 0 AND used <= uses),
      revoked_at INTEGER,
      gate TEXT NOT NULL DEFAULT 'github',
      revoke_reason TEXT,
      group_id TEXT,
      CHECK ((approval_id IS NOT NULL) <> (bundle_activation_id IS NOT NULL))
    ) STRICT
  `
  yield* sql`
    INSERT INTO grants_next
      (id, approval_id, bundle_activation_id, agent_id, scope, created_at, expires_at, uses, used, revoked_at, gate, revoke_reason, group_id)
    SELECT
      id, approval_id, NULL, agent_id, scope, created_at, expires_at, uses, used, revoked_at, gate, revoke_reason, group_id
    FROM grants
  `
  yield* sql`DROP TABLE grants`
  yield* sql`ALTER TABLE grants_next RENAME TO grants`
  yield* sql`CREATE INDEX grants_agent_expiry ON grants (agent_id, expires_at)`
  yield* sql`CREATE INDEX grants_agent_group_expiry ON grants (agent_id, group_id, expires_at)`
  yield* sql`CREATE INDEX grants_gate_ended ON grants (gate, revoked_at, expires_at)`
  yield* sql`CREATE INDEX grants_bundle_activation ON grants (bundle_activation_id) WHERE bundle_activation_id IS NOT NULL`
})
