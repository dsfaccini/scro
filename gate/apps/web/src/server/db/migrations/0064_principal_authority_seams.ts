import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Principal and authority seams:
 * - Re-key `person_settings` from singleton `id = 1` to `principal_id TEXT PRIMARY KEY`
 *   (migrating any existing row to `'owner'`).
 * - Add `principal_id TEXT NOT NULL DEFAULT 'owner'` to `remembered_picks`
 *   (re-keying primary key to `(principal_id, gate, agent_id, kind)`).
 * - Add `principal_id TEXT NOT NULL DEFAULT 'owner'` to `sessions` and create
 *   `principal_signout_epochs` for per-principal sign-out-everywhere.
 * - Create `approval_signatures` (`ApprovalProofSet` seam) for multi-signer proofs.
 * - Add additive `workspace_id` and `actor_json` columns on `approvals`.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`
    CREATE TABLE person_settings_next (
      principal_id TEXT PRIMARY KEY,
      after_decision TEXT NOT NULL CHECK (after_decision IN ('next', 'list')),
      skip_approval_done INTEGER NOT NULL DEFAULT 0 CHECK (skip_approval_done IN (0, 1)),
      agent_note_max_chars INTEGER NOT NULL DEFAULT 500 CHECK (agent_note_max_chars >= 0 AND agent_note_max_chars <= 2000),
      default_reply_timeout_seconds INTEGER NOT NULL DEFAULT 45 CHECK (default_reply_timeout_seconds >= 0 AND default_reply_timeout_seconds <= 900),
      org_max_reply_timeout_seconds INTEGER NOT NULL DEFAULT 300 CHECK (org_max_reply_timeout_seconds >= 0 AND org_max_reply_timeout_seconds <= 900)
    ) STRICT
  `
  yield* sql`
    INSERT INTO person_settings_next (
      principal_id,
      after_decision,
      skip_approval_done,
      agent_note_max_chars,
      default_reply_timeout_seconds,
      org_max_reply_timeout_seconds
    )
    SELECT
      'owner',
      after_decision,
      skip_approval_done,
      agent_note_max_chars,
      default_reply_timeout_seconds,
      org_max_reply_timeout_seconds
    FROM person_settings
  `
  yield* sql`DROP TABLE person_settings`
  yield* sql`ALTER TABLE person_settings_next RENAME TO person_settings`

  yield* sql`
    CREATE TABLE remembered_picks_next (
      principal_id TEXT NOT NULL DEFAULT 'owner',
      gate TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      grant_id TEXT NOT NULL,
      signed_at INTEGER NOT NULL,
      PRIMARY KEY (principal_id, gate, agent_id, kind)
    ) STRICT
  `
  yield* sql`
    INSERT INTO remembered_picks_next (principal_id, gate, agent_id, kind, grant_id, signed_at)
    SELECT 'owner', gate, agent_id, kind, grant_id, signed_at FROM remembered_picks
  `
  yield* sql`DROP TABLE remembered_picks`
  yield* sql`ALTER TABLE remembered_picks_next RENAME TO remembered_picks`
  yield* sql`CREATE INDEX remembered_picks_agent ON remembered_picks (agent_id)`
  yield* sql`CREATE INDEX remembered_picks_grant ON remembered_picks (grant_id)`
  yield* sql`CREATE INDEX remembered_picks_principal ON remembered_picks (principal_id)`

  yield* sql`ALTER TABLE sessions ADD COLUMN principal_id TEXT NOT NULL DEFAULT 'owner'`
  yield* sql`ALTER TABLE sessions ADD COLUMN principal_signout_epoch INTEGER NOT NULL DEFAULT 0`
  yield* sql`CREATE INDEX sessions_principal ON sessions (principal_id)`

  yield* sql`ALTER TABLE signins ADD COLUMN principal_id TEXT NOT NULL DEFAULT 'owner'`
  yield* sql`CREATE INDEX signins_principal ON signins (principal_id)`

  yield* sql`
    CREATE TABLE principal_signout_epochs (
      principal_id TEXT PRIMARY KEY,
      epoch INTEGER NOT NULL DEFAULT 0
    ) STRICT
  `

  yield* sql`
    CREATE TABLE approval_signatures (
      id TEXT PRIMARY KEY,
      target_kind TEXT NOT NULL,
      target_id TEXT NOT NULL,
      principal_id TEXT NOT NULL,
      passkey_id TEXT NOT NULL,
      challenge_digest TEXT NOT NULL,
      signature_json TEXT NOT NULL,
      signed_at INTEGER NOT NULL,
      UNIQUE (target_kind, target_id, principal_id)
    ) STRICT
  `
  yield* sql`CREATE INDEX approval_signatures_target ON approval_signatures (target_kind, target_id)`
  yield* sql`CREATE INDEX approval_signatures_principal ON approval_signatures (principal_id)`

  yield* sql`ALTER TABLE approvals ADD COLUMN workspace_id TEXT NOT NULL DEFAULT 'default'`
  yield* sql`ALTER TABLE approvals ADD COLUMN actor_json TEXT`
})
