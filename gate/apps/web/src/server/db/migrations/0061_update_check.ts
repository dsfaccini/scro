import { Effect } from "effect"
import { SqlClient } from "effect/sql"

/**
 * Self-hosted update check state: one row holding the server-side automatic
 * check toggle, the target version dismissed with "Remind me later", the last
 * validated release manifest JSON, when it was checked, and an optional
 * non-sensitive error status.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`
    CREATE TABLE update_check_state (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      auto_check INTEGER NOT NULL DEFAULT 1 CHECK (auto_check IN (0, 1)),
      dismissed_version TEXT,
      latest_json TEXT,
      checked_at INTEGER,
      last_error TEXT
    ) STRICT
  `
  yield* sql`INSERT INTO update_check_state (id, auto_check) VALUES (1, 1)`
})
