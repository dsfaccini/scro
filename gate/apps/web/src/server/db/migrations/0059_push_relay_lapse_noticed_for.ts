import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Tracks the specific `relay_expires_at` Unix-second value for which a signed
 * iOS v1 registration already received its 24-hour relay-expiry lapse alert,
 * so opening scro (which bumps `seen_at`) never re-triggers spam while a
 * renewed relay token with a later `relay_expires_at` arms cleanly again.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN relay_lapse_noticed_for INTEGER`
})
