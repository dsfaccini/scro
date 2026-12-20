import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// The agent connection's peer IP the proxy process reported when the approval opened
// (proxy D114), so the approval page can flag an approver on the
// agent's own machine or network. Approvals opened before it have none.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE approvals ADD COLUMN agent_addr TEXT`
})
