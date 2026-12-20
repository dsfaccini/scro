import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// R21 known-device confirmation, external-witness commit linearization,
// staged Class 2 publication, session reclamation, and security notice ledger.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`
    CREATE TABLE gate_meta (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      vault_id TEXT,
      enforcement_mode TEXT NOT NULL DEFAULT 'staged'
        CHECK (enforcement_mode IN ('uninitialized', 'staged', 'enforced', 'reset_pending', 'fenced')),
      enforcement_generation INTEGER NOT NULL DEFAULT 0,
      global_signout_epoch INTEGER NOT NULL DEFAULT 0,
      last_fence_seq INTEGER NOT NULL DEFAULT 0,
      last_rev_seq INTEGER NOT NULL DEFAULT 0,
      pending_reconcile_vault_id TEXT,
      pending_reconcile_generation INTEGER NOT NULL DEFAULT 0,
      pending_initial_setup_genesis INTEGER NOT NULL DEFAULT 0 CHECK (pending_initial_setup_genesis IN (0, 1)),
      initial_genesis_fence_witness TEXT,
      CHECK (
        (pending_initial_setup_genesis = 0 AND initial_genesis_fence_witness IS NULL) OR
        (pending_initial_setup_genesis = 1 AND (
          initial_genesis_fence_witness IS NULL OR
          (length(initial_genesis_fence_witness) = 64 AND initial_genesis_fence_witness NOT GLOB '*[^0-9a-f]*')
        ))
      )
    ) STRICT
  `
  yield* sql`INSERT INTO gate_meta (id) VALUES (1)`

  yield* sql`
    CREATE TABLE gate_commit_watermarks (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      contiguous_terminal_seq INTEGER NOT NULL DEFAULT 0,
      applied_digest_chain TEXT,
      gc_floor_commit_seq INTEGER NOT NULL DEFAULT 0
    ) STRICT
  `
  yield* sql`INSERT INTO gate_commit_watermarks (id) VALUES (1)`

  yield* sql`
    CREATE TABLE gate_commit_ledger (
      commit_seq INTEGER PRIMARY KEY,
      commit_id TEXT NOT NULL UNIQUE,
      enforcement_generation INTEGER NOT NULL,
      commit_class TEXT NOT NULL
        CHECK (commit_class IN ('historic_decision', 'live_publication', 'generation_boundary')),
      terminal_kind TEXT NOT NULL
        CHECK (terminal_kind IN (
          'applied',
          'publication_refused',
          'terminal_gap_aborted',
          'terminal_gap_rejected',
          'generation_reset_boundary'
        )),
      payload_sha256 TEXT,
      proxy_fence_seq INTEGER NOT NULL,
      proxy_gap_mac TEXT,
      recorded_at INTEGER NOT NULL
    ) STRICT
  `

  yield* sql`
    CREATE TABLE revoked_devices (
      device_id TEXT PRIMARY KEY,
      revoked_at_rev_seq INTEGER NOT NULL,
      revoked_at_fence_seq INTEGER NOT NULL
    ) STRICT
  `

  yield* sql`ALTER TABLE sessions ADD COLUMN device_id TEXT`
  yield* sql`ALTER TABLE sessions ADD COLUMN ui_device_id TEXT`
  yield* sql`ALTER TABLE sessions ADD COLUMN binding_id TEXT`
  yield* sql`ALTER TABLE sessions ADD COLUMN enforcement_generation INTEGER NOT NULL DEFAULT 0`
  yield* sql`ALTER TABLE sessions ADD COLUMN device_revocation_version INTEGER NOT NULL DEFAULT 0`
  yield* sql`ALTER TABLE sessions ADD COLUMN global_signout_epoch INTEGER NOT NULL DEFAULT 0`
  yield* sql`ALTER TABLE sessions ADD COLUMN published INTEGER NOT NULL DEFAULT 0 CHECK (published IN (0, 1))`
  yield* sql`ALTER TABLE sessions ADD COLUMN staged_row_id TEXT`
  // Existing pre-0042 staged sessions remain live until enforcement activates.
  yield* sql`UPDATE sessions SET published = 1 WHERE enforcement_generation = 0`
  yield* sql`CREATE INDEX sessions_device ON sessions (device_id)`
  yield* sql`CREATE UNIQUE INDEX sessions_staged_row ON sessions (staged_row_id) WHERE staged_row_id IS NOT NULL`

  // Rebuild push_subscriptions so staged Class 2 updates never overwrite an active row in place
  // before Tx #3a wins, while live non-staged rows stay unique per endpoint or device_key.
  yield* sql`
    CREATE TABLE push_subscriptions_next (
      subscription_id TEXT,
      endpoint TEXT,
      p256dh TEXT,
      auth TEXT,
      device_key TEXT,
      relay_token TEXT,
      relay_expires_at INTEGER,
      session_hash TEXT NOT NULL,
      passkey_id TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      seen_at INTEGER NOT NULL,
      user_agent TEXT,
      muted TEXT NOT NULL DEFAULT '[]',
      passkey_gone_at INTEGER,
      lapse_noticed_at INTEGER,
      device_id TEXT,
      session_binding_id TEXT,
      enforcement_generation INTEGER NOT NULL DEFAULT 0,
      device_revocation_version INTEGER NOT NULL DEFAULT 0,
      global_signout_epoch INTEGER NOT NULL DEFAULT 0,
      ordinary_eligible INTEGER NOT NULL DEFAULT 0 CHECK (ordinary_eligible IN (0, 1)),
      subscription_revision INTEGER NOT NULL DEFAULT 1,
      destination_sha256 TEXT,
      staged_row_id TEXT UNIQUE,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('staged', 'active', 'ended')),
      CHECK (
        (endpoint IS NOT NULL AND p256dh IS NOT NULL AND auth IS NOT NULL
          AND device_key IS NULL AND relay_token IS NULL AND relay_expires_at IS NULL)
        OR (endpoint IS NULL AND p256dh IS NULL AND auth IS NULL
          AND device_key IS NOT NULL AND relay_token IS NOT NULL AND relay_expires_at IS NOT NULL)
      )
    ) STRICT
  `
  yield* sql`
    INSERT INTO push_subscriptions_next (
      endpoint, p256dh, auth, device_key, relay_token, relay_expires_at,
      session_hash, passkey_id, created_at, seen_at, user_agent, muted, passkey_gone_at, lapse_noticed_at
    )
    SELECT
      endpoint, p256dh, auth, device_key, relay_token, relay_expires_at,
      session_hash, passkey_id, created_at, seen_at, user_agent, muted, passkey_gone_at, lapse_noticed_at
    FROM push_subscriptions
  `
  yield* sql`DROP TABLE push_subscriptions`
  yield* sql`ALTER TABLE push_subscriptions_next RENAME TO push_subscriptions`
  yield* sql`CREATE INDEX push_subscriptions_session ON push_subscriptions (session_hash)`
  yield* sql`CREATE INDEX push_subscriptions_passkey ON push_subscriptions (passkey_id)`
  yield* sql`CREATE INDEX push_subscriptions_device ON push_subscriptions (device_id)`
  yield* sql`
    CREATE UNIQUE INDEX push_subscriptions_endpoint_live
      ON push_subscriptions (endpoint)
      WHERE endpoint IS NOT NULL AND status != 'staged'
  `
  yield* sql`
    CREATE UNIQUE INDEX push_subscriptions_device_key_live
      ON push_subscriptions (device_key)
      WHERE device_key IS NOT NULL AND status != 'staged'
  `
  yield* sql`
    CREATE UNIQUE INDEX push_subscriptions_subscription_id_live
      ON push_subscriptions (subscription_id)
      WHERE subscription_id IS NOT NULL AND status != 'staged'
  `

  yield* sql`ALTER TABLE signins ADD COLUMN ceremony_id TEXT`
  yield* sql`ALTER TABLE signins ADD COLUMN tx_binding_hash TEXT`
  yield* sql`ALTER TABLE signins ADD COLUMN ui_bind_nonce_hash TEXT`
  yield* sql`ALTER TABLE signins ADD COLUMN device_id TEXT`
  yield* sql`ALTER TABLE signins ADD COLUMN ui_device_id TEXT`
  yield* sql`ALTER TABLE signins ADD COLUMN ui_device_public_key TEXT`
  yield* sql`ALTER TABLE signins ADD COLUMN ui_device_key_alg TEXT`
  yield* sql`ALTER TABLE signins ADD COLUMN vault_id TEXT`
  yield* sql`ALTER TABLE signins ADD COLUMN enforcement_generation INTEGER NOT NULL DEFAULT 0`
  yield* sql`ALTER TABLE signins ADD COLUMN device_revocation_version INTEGER NOT NULL DEFAULT 0`
  yield* sql`ALTER TABLE signins ADD COLUMN global_signout_epoch INTEGER NOT NULL DEFAULT 0`
  yield* sql`ALTER TABLE signins ADD COLUMN relay_auth_id TEXT`
  yield* sql`ALTER TABLE signins ADD COLUMN vault_binding_id TEXT`
  yield* sql`CREATE UNIQUE INDEX signins_ceremony ON signins (ceremony_id) WHERE ceremony_id IS NOT NULL`
  yield* sql`CREATE INDEX signins_device ON signins (device_id)`

  yield* sql`
    CREATE TABLE pending_commits (
      commit_id TEXT PRIMARY KEY,
      target_scope TEXT NOT NULL,
      commit_class TEXT NOT NULL CHECK (commit_class IN ('historic_decision', 'live_publication')),
      op_kind TEXT NOT NULL,
      auth_id TEXT,
      body_sha256 TEXT,
      ceremony_id TEXT,
      approval_id TEXT,
      payload_json TEXT NOT NULL,
      payload_sha256 TEXT NOT NULL,
      auth_token_hash TEXT,
      device_id TEXT,
      passkey_id TEXT NOT NULL,
      enforcement_generation INTEGER NOT NULL,
      state TEXT NOT NULL
        CHECK (state IN ('prepared', 'committed', 'staged_unpublished', 'published', 'publication_refused', 'aborted')),
      staged_row_id TEXT,
      staged_row_version INTEGER NOT NULL DEFAULT 0,
      effect_digest TEXT,
      result_sha256 TEXT,
      result_json TEXT,
      refusal_code TEXT,
      commit_seq INTEGER,
      published_fence_seq INTEGER,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    ) STRICT
  `
  yield* sql`
    CREATE UNIQUE INDEX pending_commits_active_scope
      ON pending_commits (target_scope)
      WHERE state IN ('prepared', 'staged_unpublished')
  `
  yield* sql`CREATE INDEX pending_commits_state ON pending_commits (state)`

  yield* sql`
    CREATE TABLE consumed_relay_auths (
      auth_id TEXT PRIMARY KEY,
      purpose TEXT NOT NULL,
      consumed_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    ) STRICT
  `

  yield* sql`
    CREATE TABLE revocation_cursor (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      vault_id TEXT,
      enforcement_generation INTEGER NOT NULL DEFAULT 0,
      last_rev_seq INTEGER NOT NULL DEFAULT 0
    ) STRICT
  `
  yield* sql`INSERT INTO revocation_cursor (id) VALUES (1)`

  yield* sql`
    CREATE TABLE IF NOT EXISTS security_notice_cursor (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      vault_id TEXT NOT NULL,
      enforcement_generation TEXT NOT NULL,
      last_event_seq TEXT NOT NULL
    ) STRICT
  `

  yield* sql`
    CREATE TABLE IF NOT EXISTS security_notice_deliveries (
      event_id TEXT NOT NULL,
      recipient_key TEXT NOT NULL,
      channel TEXT NOT NULL CHECK (channel IN ('webpush', 'apns', 'ntfy')),
      state TEXT NOT NULL CHECK (state IN ('pending', 'delivering', 'acked', 'retry_wait', 'permanent_gone', 'exhausted')),
      attempts INTEGER NOT NULL DEFAULT 0,
      next_retry_at_ms INTEGER,
      last_error_code TEXT,
      acked_at_ms INTEGER,
      created_at_ms INTEGER NOT NULL,
      payload_json TEXT NOT NULL,
      PRIMARY KEY (event_id, recipient_key)
    ) STRICT
  `
  yield* sql`
    CREATE INDEX IF NOT EXISTS idx_security_notice_deliveries_due
      ON security_notice_deliveries (state, next_retry_at_ms)
  `

  yield* sql`
    CREATE TABLE deferred_block_narrowings (
      approval_id TEXT PRIMARY KEY,
      reason TEXT NOT NULL CHECK (reason IN ('block', 'instance-block')),
      recorded_at INTEGER NOT NULL
    ) STRICT
  `

  yield* sql`
    CREATE TABLE poll_watermark (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      vault_id TEXT,
      enforcement_generation INTEGER NOT NULL DEFAULT 0,
      legacy_authority_observed INTEGER NOT NULL DEFAULT 0,
      fence_seq INTEGER NOT NULL DEFAULT 0,
      global_signout_epoch INTEGER NOT NULL DEFAULT 0,
      state_seq INTEGER NOT NULL DEFAULT 0,
      audit_records INTEGER NOT NULL DEFAULT 0,
      blocks_applied_fence_seq INTEGER NOT NULL DEFAULT 0,
      blocks_applied_global_signout_epoch INTEGER NOT NULL DEFAULT 0,
      blocks_applied_state_seq INTEGER NOT NULL DEFAULT 0,
      blocks_applied_audit_records INTEGER NOT NULL DEFAULT 0,
      blocks_applied_rev TEXT,
      blocks_observed_rev TEXT,
      rollback_notified_vault_id TEXT,
      rollback_notified_state_seq INTEGER,
      rollback_notified_audit_records INTEGER
    ) STRICT
  `
  yield* sql`INSERT INTO poll_watermark (id) VALUES (1)`

  yield* sql`
    CREATE TABLE staged_start_over_authorizations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      from_vault_id TEXT NOT NULL,
      to_vault_id TEXT NOT NULL,
      authorized_at INTEGER NOT NULL,
      consumed_at INTEGER,
      UNIQUE (from_vault_id, to_vault_id),
      CHECK (length(from_vault_id) = 64 AND length(to_vault_id) = 64 AND from_vault_id <> to_vault_id)
    ) STRICT
  `

  yield* sql`PRAGMA user_version = 42`
})
