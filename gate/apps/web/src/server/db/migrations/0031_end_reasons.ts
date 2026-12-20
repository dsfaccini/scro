import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Why a yes ended before its time (C226): `person` (End on the Now page),
// `block` (the person blocked the agent), `replaced` (a wider yes of the same
// agent contains it) or `policy` (a policy version decides it now). NULL for
// a grant that ran out or was used up, and an approval that expired, was used
// or was never approved.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE grants ADD COLUMN revoke_reason TEXT`
  yield* sql`UPDATE grants SET revoke_reason = 'person' WHERE revoked_at IS NOT NULL`
  yield* sql`ALTER TABLE approvals ADD COLUMN ended_by TEXT`
})
