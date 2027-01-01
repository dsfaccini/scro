import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Approval communication schema:
 * - Orthogonal `turn_state` lifecycle columns on `approvals`,
 *   `grant_bundle_proposals`, and `grant_bundle_activations`
 * - Optional creation-time `agent_note`, `reply_timeout_ms`, and `hold_millis`
 * - Quarantined `approval_messages` table (excluded from `audit_log` and
 *   telemetry; purged 30 days after resolution)
 * - Short-lived `staged_agent_notes` table for non-forwarder CONNECT fallback
 * - `person_settings` defaults/ceilings for notes and reply timeouts
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`ALTER TABLE approvals ADD COLUMN turn_state TEXT NOT NULL DEFAULT 'waiting_for_person' CHECK (turn_state IN ('waiting_for_person', 'waiting_for_agent', 'replied', 'timed_out'))`
  yield* sql`ALTER TABLE approvals ADD COLUMN turn_count INTEGER NOT NULL DEFAULT 0`
  yield* sql`ALTER TABLE approvals ADD COLUMN turn_deadline INTEGER`
  yield* sql`ALTER TABLE approvals ADD COLUMN question_delivered_at INTEGER`
  yield* sql`ALTER TABLE approvals ADD COLUMN agent_note TEXT`
  yield* sql`ALTER TABLE approvals ADD COLUMN reply_timeout_ms INTEGER`
  yield* sql`ALTER TABLE approvals ADD COLUMN hold_millis INTEGER`

  yield* sql`ALTER TABLE grant_bundle_proposals ADD COLUMN turn_state TEXT NOT NULL DEFAULT 'waiting_for_person' CHECK (turn_state IN ('waiting_for_person', 'waiting_for_agent', 'replied', 'timed_out'))`
  yield* sql`ALTER TABLE grant_bundle_proposals ADD COLUMN turn_count INTEGER NOT NULL DEFAULT 0`
  yield* sql`ALTER TABLE grant_bundle_proposals ADD COLUMN turn_deadline INTEGER`
  yield* sql`ALTER TABLE grant_bundle_proposals ADD COLUMN question_delivered_at INTEGER`
  yield* sql`ALTER TABLE grant_bundle_proposals ADD COLUMN reply_timeout_ms INTEGER`

  yield* sql`ALTER TABLE grant_bundle_activations ADD COLUMN turn_state TEXT NOT NULL DEFAULT 'waiting_for_person' CHECK (turn_state IN ('waiting_for_person', 'waiting_for_agent', 'replied', 'timed_out'))`
  yield* sql`ALTER TABLE grant_bundle_activations ADD COLUMN turn_count INTEGER NOT NULL DEFAULT 0`
  yield* sql`ALTER TABLE grant_bundle_activations ADD COLUMN turn_deadline INTEGER`
  yield* sql`ALTER TABLE grant_bundle_activations ADD COLUMN question_delivered_at INTEGER`
  yield* sql`ALTER TABLE grant_bundle_activations ADD COLUMN reply_timeout_ms INTEGER`

  yield* sql`ALTER TABLE person_settings ADD COLUMN agent_note_max_chars INTEGER NOT NULL DEFAULT 500 CHECK (agent_note_max_chars >= 0 AND agent_note_max_chars <= 2000)`
  yield* sql`ALTER TABLE person_settings ADD COLUMN default_reply_timeout_seconds INTEGER NOT NULL DEFAULT 45 CHECK (default_reply_timeout_seconds >= 0 AND default_reply_timeout_seconds <= 900)`
  yield* sql`ALTER TABLE person_settings ADD COLUMN org_max_reply_timeout_seconds INTEGER NOT NULL DEFAULT 300 CHECK (org_max_reply_timeout_seconds >= 0 AND org_max_reply_timeout_seconds <= 900)`

  yield* sql`
    CREATE TABLE approval_messages (
      id TEXT PRIMARY KEY,
      target_kind TEXT NOT NULL CHECK (target_kind IN ('approval', 'bundle_proposal', 'bundle_activation')),
      target_id TEXT NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('question', 'reply', 'note')),
      text TEXT NOT NULL,
      reply_id TEXT,
      created_at INTEGER NOT NULL,
      resolved_at INTEGER
    ) STRICT
  `
  yield* sql`
    CREATE UNIQUE INDEX approval_messages_reply_id_idx
      ON approval_messages (target_kind, target_id, reply_id) WHERE reply_id IS NOT NULL
  `
  yield* sql`
    CREATE INDEX approval_messages_target_idx
      ON approval_messages (target_kind, target_id, created_at)
  `
  yield* sql`
    CREATE INDEX approval_messages_purge_idx
      ON approval_messages (resolved_at) WHERE resolved_at IS NOT NULL
  `

  yield* sql`
    CREATE TABLE staged_agent_notes (
      token TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL,
      instance_id TEXT,
      note TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    ) STRICT
  `
  yield* sql`
    CREATE INDEX staged_agent_notes_expiry_idx
      ON staged_agent_notes (expires_at)
  `
})
