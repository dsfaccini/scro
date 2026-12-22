import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Isolated coalesced breach-canary alert queue (`canary_alert_cursor` and
 * `canary_alert_deliveries`), separate from R21 device/session notices so
 * canary floods never starve approvals or device security notices.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`
    CREATE TABLE IF NOT EXISTS canary_alert_cursor (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      last_event_seq TEXT NOT NULL
    ) STRICT
  `

  yield* sql`
    CREATE TABLE IF NOT EXISTS canary_alert_deliveries (
      incident_id TEXT NOT NULL,
      window_seq TEXT NOT NULL,
      recipient_key TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      channel TEXT NOT NULL CHECK (channel IN ('webpush', 'apns', 'ntfy')),
      state TEXT NOT NULL CHECK (state IN ('pending', 'delivering', 'acked', 'retry_wait', 'permanent_gone', 'exhausted')),
      attempts INTEGER NOT NULL DEFAULT 0,
      next_retry_at_ms INTEGER,
      last_error_code TEXT,
      acked_at_ms INTEGER,
      created_at_ms INTEGER NOT NULL,
      payload_json TEXT NOT NULL,
      PRIMARY KEY (incident_id, window_seq, recipient_key)
    ) STRICT
  `

  yield* sql`
    CREATE INDEX IF NOT EXISTS idx_canary_alert_deliveries_due
      ON canary_alert_deliveries (state, next_retry_at_ms)
  `

  yield* sql`
    CREATE TABLE IF NOT EXISTS canary_alert_budget_sends (
      incident_id TEXT NOT NULL,
      window_seq TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      sent_at_ms INTEGER NOT NULL,
      PRIMARY KEY (incident_id, window_seq)
    ) STRICT
  `

  yield* sql`
    CREATE INDEX IF NOT EXISTS idx_canary_alert_budget_sends_time
      ON canary_alert_budget_sends (sent_at_ms)
  `
})
