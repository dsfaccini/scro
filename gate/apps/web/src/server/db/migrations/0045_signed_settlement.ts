import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Silent settlement outbox for signed iOS notices v1.
 *
 * - Additive `STRICT` table with NO foreign key and NO `ON DELETE CASCADE`
 *   onto sessions, passkeys, approvals, or retirement tables.
 * - Each row is bound to the exact `launch_generation`, signing `(epoch, key_id)`,
 *   `registration_id`, `pairing_id`, `recipient_fingerprint`, and signed `expires_at_s`.
 * - Deduplicates committed positive decision facts per recipient and signing key
 *   so bursts coalesce into bounded `/v1/send-background` frames without starving
 *   alert sends under the relay's shared aggregate per-device rate limit.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`
    CREATE TABLE notice_settlement_outbox (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      namespace TEXT NOT NULL,
      registration_id TEXT NOT NULL,
      pairing_id TEXT NOT NULL,
      recipient_fingerprint TEXT NOT NULL,
      launch_generation TEXT NOT NULL,
      signing_epoch TEXT NOT NULL,
      signing_key_id TEXT NOT NULL,
      approval_id TEXT NOT NULL,
      decision_state TEXT NOT NULL CHECK (decision_state IN ('approved', 'denied', 'settled_grant', 'settled_policy')),
      decided_at_ms TEXT NOT NULL,
      expires_at_s TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      next_attempt_at_ms INTEGER NOT NULL,
      created_at_ms INTEGER NOT NULL,
      UNIQUE (namespace, registration_id, signing_epoch, signing_key_id, approval_id)
    ) STRICT
  `

  yield* sql`
    CREATE INDEX notice_settlement_outbox_due
      ON notice_settlement_outbox (next_attempt_at_ms, registration_id)
  `

  yield* sql`
    CREATE INDEX notice_settlement_outbox_expires
      ON notice_settlement_outbox (expires_at_s)
  `
})
