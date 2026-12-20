import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// C85: the AWS gate's account check records, one per credential: what
// GetCallerIdentity last read of the account its key pair is in, and the
// credential stamp of that key pair (`@scro/core/aws` `AccountCheckState`,
// JSON). They sit beside the signed policy, since a key pair is sealed again
// without a policy change, and survive a restart.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`
    CREATE TABLE account_checks (
      credential TEXT PRIMARY KEY,
      state TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    ) STRICT
  `
})
