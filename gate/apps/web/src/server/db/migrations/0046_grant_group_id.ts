import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Optional forwarder/JWT group scope on grants: NULL means machine-wide
// (covers every caller of agent_id), non-NULL covers only callers whose
// groupOf(instance_id) matches group_id.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE grants ADD COLUMN group_id TEXT`
  yield* sql`CREATE INDEX grants_agent_group_expiry ON grants (agent_id, group_id, expires_at)`
  // Records processed vault block episodes (including blocks lifted between
  // /v1/vault-state polls) so pre-block grants are revoked at most once even
  // across rapid block+lift interleavings and gate restarts.
  yield* sql`
    CREATE TABLE block_episodes (
      agent_id TEXT NOT NULL,
      instance_id TEXT NOT NULL,
      started_at INTEGER NOT NULL,
      processed_at INTEGER NOT NULL,
      PRIMARY KEY (agent_id, instance_id, started_at)
    )
  `
})
