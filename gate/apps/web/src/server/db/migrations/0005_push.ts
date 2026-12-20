import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Times are unix milliseconds.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // A Web Push subscription of one approver device. Removing the passkey that
  // subscribed removes its subscriptions.
  yield* sql`
    CREATE TABLE push_subscriptions (
      endpoint TEXT PRIMARY KEY,
      p256dh TEXT NOT NULL,
      auth TEXT NOT NULL,
      passkey_id TEXT NOT NULL REFERENCES passkeys (id) ON DELETE CASCADE,
      created_at INTEGER NOT NULL
    ) STRICT
  `

  // The VAPID key pair, generated on first boot. base64url, as Web Push uses it.
  yield* sql`
    CREATE TABLE vapid_keys (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      public_key TEXT NOT NULL,
      private_key TEXT NOT NULL,
      created_at INTEGER NOT NULL
    ) STRICT
  `
})
