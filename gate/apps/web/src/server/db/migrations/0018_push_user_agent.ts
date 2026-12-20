import { Effect } from "effect"
import { SqlClient } from "effect/sql"

export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // The browser's User-Agent when it last registered the subscription, cut to
  // 512 characters, so the passkeys page can name the device (spar-10 §3).
  // NULL for a subscription registered before.
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN user_agent TEXT`
})
