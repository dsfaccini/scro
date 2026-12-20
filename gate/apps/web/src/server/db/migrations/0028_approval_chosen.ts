import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// The grant option the person picked on the approval page, as JSON
// {"width", "minutes"}; NULL for approve once. The vault page preselects it
// (approval-options §6.9). Only the signed-in session writes it, so a link
// an agent writes carries no choice.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE approvals ADD COLUMN chosen TEXT`
})
