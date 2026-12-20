import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Times are unix milliseconds.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // A Web Push subscription belongs to the session that created it (spar-08
  // §4b): ending the session, by logout, "sign out everywhere", removing its
  // passkey or a sign-in sweeping expired ones, deletes it. Subscriptions from
  // before name no session and are dropped; a device registers its own again
  // when it signs in or opens the approvals page.
  yield* sql`DROP TABLE push_subscriptions`
  yield* sql`
    CREATE TABLE push_subscriptions (
      endpoint TEXT PRIMARY KEY,
      p256dh TEXT NOT NULL,
      auth TEXT NOT NULL,
      session_hash TEXT NOT NULL REFERENCES sessions (token_hash) ON DELETE CASCADE,
      created_at INTEGER NOT NULL
    ) STRICT
  `
  yield* sql`CREATE INDEX push_subscriptions_session ON push_subscriptions (session_hash)`
})
