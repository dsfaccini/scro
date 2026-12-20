import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// The waiting items the person viewed on the Now page (C253): a token at an
// expiry alert or expired, and the window's last hour. Each id names the
// state it waits in, so a later state is a new id and waits again.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`CREATE TABLE waiting_seen (id TEXT PRIMARY KEY, seen_at INTEGER NOT NULL) STRICT`
})
