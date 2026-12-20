import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// One row per signed policy version; the highest version is the policy in
// force. policy is the canonical policy JSON. change is the canonical change
// JSON the signature (an AuthenticationResponseJSON by passkey signed_by)
// covers; it embeds the policy and the version it replaced.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`
    CREATE TABLE policy_versions (
      version INTEGER PRIMARY KEY CHECK (version >= 1),
      policy TEXT NOT NULL,
      change TEXT NOT NULL,
      signed_by TEXT NOT NULL,
      signature TEXT NOT NULL,
      created_at INTEGER NOT NULL
    ) STRICT
  `
})
