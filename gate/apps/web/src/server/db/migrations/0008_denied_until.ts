import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Until when the person's deny of an approval stands: a request with the same
// fingerprint is denied at once, with no new approval, until then. Null for
// approvals the person did not deny one by one.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE approvals ADD COLUMN denied_until INTEGER`
  yield* sql`CREATE INDEX approvals_fingerprint_denied ON approvals (fingerprint, denied_until) WHERE status = 'denied'`
})
