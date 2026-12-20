import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// The person's settings for the gate app, one row (C217). The gate serves one
// person, so a setting here holds on every device and in every session. No
// row means every setting is at its default.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`
    CREATE TABLE person_settings (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      after_decision TEXT NOT NULL CHECK (after_decision IN ('next', 'list'))
    ) STRICT
  `
})
