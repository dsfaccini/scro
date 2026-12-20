import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// An APNs device (`docs/design/push-relay.md` §6) is a second kind of push
// subscription: the scro app's device key, relay token and relay expiry
// (Unix seconds) in place of a Web Push endpoint and its keys, with the same
// session, lifetimes and mutes (C272). Each row is one kind or the other.
// SQLite cannot drop a NOT NULL, so the table is built again.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`
    CREATE TABLE push_subscriptions_next (
      endpoint TEXT UNIQUE,
      p256dh TEXT,
      auth TEXT,
      device_key TEXT UNIQUE,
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
      CHECK (
        (endpoint IS NOT NULL AND p256dh IS NOT NULL AND auth IS NOT NULL
          AND device_key IS NULL AND relay_token IS NULL AND relay_expires_at IS NULL)
        OR (endpoint IS NULL AND p256dh IS NULL AND auth IS NULL
          AND device_key IS NOT NULL AND relay_token IS NOT NULL AND relay_expires_at IS NOT NULL)
      )
    ) STRICT
  `
  yield* sql`
    INSERT INTO push_subscriptions_next
      (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, user_agent, muted, passkey_gone_at, lapse_noticed_at)
    SELECT endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, user_agent, muted, passkey_gone_at, lapse_noticed_at
    FROM push_subscriptions
  `
  yield* sql`DROP TABLE push_subscriptions`
  yield* sql`ALTER TABLE push_subscriptions_next RENAME TO push_subscriptions`
  yield* sql`CREATE INDEX push_subscriptions_session ON push_subscriptions (session_hash)`
  yield* sql`CREATE INDEX push_subscriptions_passkey ON push_subscriptions (passkey_id)`
})
