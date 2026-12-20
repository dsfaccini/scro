import { canonicalJson } from "@scro/core"
import { Effect, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"

const BlockRow = Schema.Struct({
  agent_id: Schema.String,
  until: Schema.Number,
  blocked_by: Schema.String,
  created_at: Schema.Number,
})

const DenyKeyRow = Schema.Struct({
  id: Schema.String,
  deny_key: Schema.String,
})

const DenyKeyJson = Schema.fromJsonString(
  Schema.Struct({
    agentId: Schema.String,
    actions: Schema.Unknown,
  }),
)

/**
 * Lowercase every stored agent id. Signed JSON
 * blobs (`policy_versions.policy`, `grants.scope`, `approvals.intent`,
 * `audit.data`, `signature`) stay untouched so every stored passkey signature
 * keeps verifying; indexed columns, `agent_blocks`, and `approvals.deny_key`
 * are normalized so pre-existing capitalized agent ids keep matching after the
 * proxy and gate emit lowercase ids.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`UPDATE proposals SET agent_id = lower(agent_id) WHERE agent_id != lower(agent_id)`
  yield* sql`UPDATE approvals SET agent_id = lower(agent_id) WHERE agent_id != lower(agent_id)`
  yield* sql`UPDATE grants SET agent_id = lower(agent_id) WHERE agent_id != lower(agent_id)`
  yield* sql`UPDATE audit SET agent_id = lower(agent_id) WHERE agent_id IS NOT NULL AND agent_id != lower(agent_id)`
  yield* sql`UPDATE frozen_branches SET agent_id = lower(agent_id) WHERE agent_id != lower(agent_id)`
  yield* sql`UPDATE frozen_branches SET unfreeze_asked_by = lower(unfreeze_asked_by) WHERE unfreeze_asked_by IS NOT NULL AND unfreeze_asked_by != lower(unfreeze_asked_by)`

  // Re-key approvals.deny_key where the stored standing deny key held a capitalized agentId.
  const denyRows = yield* sql`SELECT id, deny_key FROM approvals WHERE deny_key IS NOT NULL`.pipe(
    Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(DenyKeyRow))),
  )
  for (const row of denyRows) {
    const parsed = Schema.decodeUnknownOption(DenyKeyJson)(row.deny_key)
    if (Option.isNone(parsed)) continue
    const lower = parsed.value.agentId.toLowerCase()
    if (lower === parsed.value.agentId) continue
    const next = canonicalJson({ agentId: lower, actions: parsed.value.actions })
    if (Result.isSuccess(next)) {
      yield* sql`UPDATE approvals SET deny_key = ${next.success} WHERE id = ${row.id}`
    }
  }

  // Merge agent_blocks rows that collide on lower(agent_id), keeping the longest block.
  const blocks = yield* sql`SELECT agent_id, until, blocked_by, created_at FROM agent_blocks ORDER BY until DESC`.pipe(
    Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(BlockRow))),
  )
  const winners = new Map<string, typeof BlockRow.Type>()
  let hasUpper = false
  for (const row of blocks) {
    const lower = row.agent_id.toLowerCase()
    if (lower !== row.agent_id) hasUpper = true
    if (!winners.has(lower)) winners.set(lower, { ...row, agent_id: lower })
  }
  if (hasUpper) {
    yield* sql`DELETE FROM agent_blocks`
    for (const row of winners.values()) {
      yield* sql`INSERT INTO agent_blocks ${sql.insert(row)}`
    }
  }
})
