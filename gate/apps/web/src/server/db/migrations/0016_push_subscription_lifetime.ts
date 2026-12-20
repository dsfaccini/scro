import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Times are unix milliseconds.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // A Web Push subscription outlives the idle and 7-day end of the session
  // that registered it. It ends at that session's logout, at "sign out
  // everywhere", with the passkey that registered it, or 30 days after
  // `seen_at`, the device's last signed-in visit. `session_hash` names the
  // session that registered or last renewed it; it has no foreign key, so a
  // session swept after its end leaves the subscription in place.
  yield* sql`
    CREATE TABLE push_subscriptions_next (
      endpoint TEXT PRIMARY KEY,
      p256dh TEXT NOT NULL,
      auth TEXT NOT NULL,
      session_hash TEXT NOT NULL,
      passkey_id TEXT NOT NULL REFERENCES passkeys (id) ON DELETE CASCADE,
      created_at INTEGER NOT NULL,
      seen_at INTEGER NOT NULL
    ) STRICT
  `
  yield* sql`
    INSERT INTO push_subscriptions_next (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at)
    SELECT p.endpoint, p.p256dh, p.auth, p.session_hash, s.passkey_id, p.created_at, p.created_at
    FROM push_subscriptions p JOIN sessions s ON s.token_hash = p.session_hash
  `
  yield* sql`DROP TABLE push_subscriptions`
  yield* sql`ALTER TABLE push_subscriptions_next RENAME TO push_subscriptions`
  yield* sql`CREATE INDEX push_subscriptions_session ON push_subscriptions (session_hash)`
  yield* sql`CREATE INDEX push_subscriptions_passkey ON push_subscriptions (passkey_id)`
})
