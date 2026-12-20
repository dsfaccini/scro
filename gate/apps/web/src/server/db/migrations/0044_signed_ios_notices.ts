import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Signed iOS notices v1 schema:
 * - Additive columns on `push_subscriptions` (no table rebuild) preserving
 *   legacy P-256 APNs and Web Push rows verbatim.
 * - `settlement_capable` remains `0` in this migration (capability negotiation
 *   for silent settlement lives in a later change).
 * - Signing private key material is stored as PKCS#8 (`private_key_pkcs8` and
 *   `successor_private_key_pkcs8`), validated as P-384 on load, wiped on
 *   consume/expire/refuse for proposals, and never projected in any route.
 * - Replay barriers, permanent retirement records, and migrated legacy-key
 *   reservations intentionally have NO foreign key to `sessions` or passkeys
 *   and NO `ON DELETE CASCADE`, so logout/cleanup cannot drop them.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN registration_id TEXT`
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN notice_namespace TEXT`
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN pairing_id TEXT`
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN recipient_public_key TEXT`
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN recipient_fingerprint TEXT`
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN registration_revision INTEGER`
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN send_sequence INTEGER NOT NULL DEFAULT 0`
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN settlement_capable INTEGER NOT NULL DEFAULT 0 CHECK (settlement_capable IN (0, 1))`
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN legacy_device_key_digest TEXT`
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN notice_version INTEGER NOT NULL DEFAULT 0 CHECK (notice_version IN (0, 1))`
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN enrollment_operation_id TEXT`

  yield* sql`
    CREATE UNIQUE INDEX push_subscriptions_registration_id_live
      ON push_subscriptions (registration_id)
      WHERE registration_id IS NOT NULL AND status != 'staged'
  `
  yield* sql`
    CREATE UNIQUE INDEX push_subscriptions_v1_pairing_live
      ON push_subscriptions (notice_namespace, session_hash, pairing_id)
      WHERE notice_version = 1 AND status != 'staged' AND status != 'ended'
  `
  yield* sql`
    CREATE INDEX push_subscriptions_v1_fingerprint
      ON push_subscriptions (recipient_fingerprint)
      WHERE recipient_fingerprint IS NOT NULL
  `

  yield* sql`
    CREATE TABLE notice_signing_state (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      namespace TEXT NOT NULL,
      active_epoch TEXT NOT NULL,
      active_key_id TEXT NOT NULL,
      public_key_b97 TEXT NOT NULL,
      private_key_pkcs8 BLOB NOT NULL,
      last_snapshot_revision TEXT NOT NULL DEFAULT '0',
      fenced_reason TEXT,
      updated_at INTEGER NOT NULL
    ) STRICT
  `

  yield* sql`
    CREATE TABLE notice_key_rotations (
      namespace TEXT NOT NULL,
      predecessor_epoch TEXT NOT NULL,
      predecessor_key_id TEXT NOT NULL,
      successor_epoch TEXT NOT NULL,
      successor_key_id TEXT NOT NULL,
      successor_public_key_b97 TEXT NOT NULL,
      signature_b96 TEXT NOT NULL,
      launch_generation TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      PRIMARY KEY (namespace, predecessor_epoch, predecessor_key_id)
    ) STRICT
  `

  yield* sql`
    CREATE TABLE notice_snapshot_state (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      revision TEXT NOT NULL DEFAULT '0',
      launch_generation TEXT,
      captured_at_ms INTEGER NOT NULL,
      payload_json TEXT NOT NULL
    ) STRICT
  `

  yield* sql`
    CREATE TABLE notice_enrollment_operations (
      namespace TEXT NOT NULL,
      owner_session_hash TEXT NOT NULL,
      operation_id TEXT NOT NULL,
      operation TEXT NOT NULL CHECK (operation IN ('create', 'upgrade', 'refresh', 'mute', 'unregister')),
      pairing_id TEXT NOT NULL,
      registration_id TEXT,
      recipient_fingerprint TEXT,
      request_digest TEXT NOT NULL,
      response_status INTEGER,
      receipt_json TEXT,
      state TEXT NOT NULL CHECK (state IN ('current', 'superseded', 'retired')),
      expires_at_ms INTEGER NOT NULL,
      created_at_ms INTEGER NOT NULL,
      PRIMARY KEY (namespace, owner_session_hash, operation_id)
    ) STRICT
  `
  yield* sql`
    CREATE INDEX notice_enrollment_ops_pairing
      ON notice_enrollment_operations (namespace, owner_session_hash, pairing_id)
  `
  yield* sql`
    CREATE INDEX notice_enrollment_ops_expires
      ON notice_enrollment_operations (expires_at_ms)
  `

  yield* sql`
    CREATE TABLE notice_retired_bindings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      registration_id TEXT,
      namespace TEXT NOT NULL,
      pairing_id TEXT NOT NULL,
      recipient_fingerprint TEXT,
      owner_session_hash TEXT NOT NULL,
      passkey_id TEXT NOT NULL,
      enrollment_operation_id TEXT,
      retired_by_operation_id TEXT,
      legacy_device_key_digest TEXT,
      retired_at_ms INTEGER NOT NULL,
      expires_at_ms INTEGER NOT NULL
    ) STRICT
  `
  yield* sql`
    CREATE INDEX notice_retired_bindings_owner
      ON notice_retired_bindings (namespace, owner_session_hash, pairing_id)
  `
  yield* sql`
    CREATE INDEX notice_retired_bindings_reg
      ON notice_retired_bindings (namespace, registration_id)
      WHERE registration_id IS NOT NULL
  `
  yield* sql`
    CREATE INDEX notice_retired_bindings_passkey
      ON notice_retired_bindings (passkey_id)
  `
  yield* sql`
    CREATE INDEX notice_retired_bindings_expires
      ON notice_retired_bindings (expires_at_ms)
  `

  // Cross-session reservations for migrated or v1-retired legacy P-256 keys (no expiry, no FK).
  yield* sql`
    CREATE TABLE notice_legacy_key_reservations (
      legacy_device_key_digest TEXT PRIMARY KEY,
      namespace TEXT NOT NULL,
      registration_id TEXT NOT NULL,
      reason TEXT NOT NULL CHECK (reason IN ('migrated', 'v1_retired')),
      reserved_at_ms INTEGER NOT NULL
    ) STRICT
  `

  // Same-session barrier for removed unmigrated legacy rows: blocks stale v1 upgrade or
  // upgrading unregister from targeting a same-session same-key legacy replacement.
  yield* sql`
    CREATE TABLE notice_legacy_incarnation_barriers (
      owner_session_hash TEXT NOT NULL,
      legacy_device_key_digest TEXT NOT NULL,
      removed_at_ms INTEGER NOT NULL,
      expires_at_ms INTEGER NOT NULL,
      PRIMARY KEY (owner_session_hash, legacy_device_key_digest)
    ) STRICT
  `
  yield* sql`
    CREATE INDEX notice_legacy_incarnation_expires
      ON notice_legacy_incarnation_barriers (expires_at_ms)
  `

  yield* sql`
    CREATE TABLE notice_recovery_proposals (
      recovery_id TEXT PRIMARY KEY,
      ceremony_id TEXT UNIQUE,
      namespace TEXT NOT NULL,
      registration_id TEXT NOT NULL,
      pairing_id TEXT NOT NULL,
      recipient_fingerprint TEXT NOT NULL,
      registration_revision TEXT NOT NULL,
      owner_session_hash TEXT NOT NULL,
      owner_passkey_id TEXT NOT NULL,
      launch_generation TEXT NOT NULL,
      pinned_key_id TEXT NOT NULL,
      retained_epoch_floor TEXT NOT NULL,
      expected_gate_epoch TEXT NOT NULL,
      successor_epoch TEXT NOT NULL,
      successor_key_id TEXT NOT NULL,
      successor_public_key_b97 TEXT NOT NULL,
      successor_private_key_pkcs8 BLOB,
      signed_change_json TEXT,
      nonce_b16 TEXT,
      state TEXT NOT NULL CHECK (state IN ('pending', 'authorized', 'committed', 'expired', 'consumed_refused')),
      expires_at_s TEXT NOT NULL,
      grant_expires_at_s TEXT,
      committed_at_s TEXT,
      created_at_ms INTEGER NOT NULL
    ) STRICT
  `
  yield* sql`
    CREATE INDEX notice_recovery_owner
      ON notice_recovery_proposals (owner_session_hash, registration_id)
  `
})
