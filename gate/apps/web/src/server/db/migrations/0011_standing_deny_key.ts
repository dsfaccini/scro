import { Effect } from "effect"
import { SqlClient } from "effect/sql"

export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // What a standing deny matches besides the fingerprint (spar-08 §3): core's
  // `standingDenyKey` of the agent and the intent's actions. NULL on approvals
  // opened before it, which then match by fingerprint only.
  yield* sql`ALTER TABLE approvals ADD COLUMN deny_key TEXT`
  yield* sql`CREATE INDEX approvals_deny_key ON approvals (deny_key, denied_until) WHERE status = 'denied'`
})
