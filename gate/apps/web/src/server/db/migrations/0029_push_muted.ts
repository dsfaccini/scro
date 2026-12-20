import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// The notice kinds a device mutes, as a JSON array of `NoticeKind`s; empty
// for a device that gets every kind, so a kind added later reaches it too.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN muted TEXT NOT NULL DEFAULT '[]'`
})
