import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// No device silences another device's notifications (C272). A subscription
// whose passkey left the proxy process's list still gets lock alerts for a
// day (`passkey_gone_at`); one near its 30-day lapse gets one notice that
// says when (`lapse_noticed_at`).
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN passkey_gone_at INTEGER`
  yield* sql`ALTER TABLE push_subscriptions ADD COLUMN lapse_noticed_at INTEGER`
})
