import { Effect } from "effect"
import { SqlClient } from "effect/sql"

export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // The workflow scan (spar-07 H9): one row per repo it read, or per listed
  // owner whose repos it could not list. `findings` is the JSON array of
  // core's `SecretFinding`; `failure` says why it could not read the subject.
  yield* sql`
    CREATE TABLE workflow_scans (
      subject TEXT PRIMARY KEY,
      scanned_at INTEGER NOT NULL,
      findings TEXT NOT NULL,
      failure TEXT
    )
  `
})
