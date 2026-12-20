import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// The rollback witness (C281): the last state_seq and audit record count
// the vault state read served, one row. The lock alerts send one alert when
// either goes down.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`CREATE TABLE vault_witness (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    state_seq INTEGER NOT NULL,
    audit_records INTEGER NOT NULL
  )`
})
