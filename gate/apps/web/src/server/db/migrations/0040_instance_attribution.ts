import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Two-tier agent attribution (docs/design/jwt-trust.md §3):
// stores proxy-verified immutable instance_id and sanitized untrusted display_hint
// on approvals, and adds instance_blocks for per-instance blocks alongside fleet blocks.
// An instance block is keyed on its agent too: a block of one agent's instance
// never stands in for, or holds back, a block of another agent's same instance id.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  yield* sql`ALTER TABLE approvals ADD COLUMN instance_id TEXT`
  yield* sql`ALTER TABLE approvals ADD COLUMN display_hint TEXT`
  yield* sql`CREATE TABLE instance_blocks (
    agent_id TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    until INTEGER NOT NULL,
    blocked_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, instance_id)
  )`
  yield* sql`CREATE INDEX idx_instance_blocks_until ON instance_blocks (until)`
})
