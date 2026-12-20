import { Effect } from "effect"
import { SqlClient } from "effect/sql"

export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // 1 when the person denied the approval itself, NULL when an agent block
  // denied it. A deny covers its request only unless the person made it
  // stand (denied_until), so denied_until no longer tells the two apart.
  // Before this column only the person's denies stood.
  yield* sql`ALTER TABLE approvals ADD COLUMN denied_by_person INTEGER`
  yield* sql`UPDATE approvals SET denied_by_person = 1 WHERE status = 'denied' AND denied_until IS NOT NULL`
})
