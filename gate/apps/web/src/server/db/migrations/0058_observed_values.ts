import { Effect, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"

/** The account and the resource of a Cloudflare action or rule; a member that is not text is left out by the decode. */
const Named = Schema.Struct({ account: Schema.optionalKey(Schema.String), resource: Schema.optionalKey(Schema.String), mode: Schema.String, action: Schema.String })
const IntentText = Schema.fromJsonString(Schema.Struct({ actions: Schema.Array(Named) }))
const PolicyText = Schema.fromJsonString(Schema.Struct({ rules: Schema.Array(Named) }))

const ApprovalRows = Schema.Array(Schema.Struct({ intent: Schema.String, approved_at: Schema.Number }))
const PolicyRows = Schema.Array(Schema.Struct({ policy: Schema.String, created_at: Schema.Number }))

const account = /^[0-9a-f]{32}$/
const worker = /^worker\/[a-z0-9_][a-z0-9_-]{0,127}$/

/**
 * The values the person endorsed along a gate's high-cardinality dimensions
 * (C-observed-values): the Workers of a Cloudflare account, so far. One
 * partition of one dimension keeps the 64 endorsed last.
 *
 * The backfill reads what the person already signed: Cloudflare approvals
 * they approved, and the rules of the policy in force. A row that does not
 * decode adds nothing.
 */
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  yield* sql`
    CREATE TABLE observed_values (
      gate TEXT NOT NULL,
      partition TEXT NOT NULL,
      dimension TEXT NOT NULL,
      value TEXT NOT NULL,
      endorsed_at INTEGER NOT NULL,
      PRIMARY KEY (gate, partition, dimension, value)
    ) STRICT, WITHOUT ROWID
  `

  const add = (entries: ReadonlyArray<typeof Named.Type>, at: number) =>
    Effect.forEach(
      entries,
      (entry) =>
        Effect.gen(function* () {
          if (entry.account === undefined || entry.resource === undefined || !account.test(entry.account) || !worker.test(entry.resource)) return
          yield* sql`INSERT INTO observed_values (gate, partition, dimension, value, endorsed_at)
                     VALUES ('cloudflare', ${entry.account}, 'worker', ${entry.resource}, ${at})
                     ON CONFLICT (gate, partition, dimension, value) DO UPDATE SET endorsed_at = max(endorsed_at, excluded.endorsed_at)`
        }),
      { discard: true },
    )

  const policies = yield* Schema.decodeUnknownEffect(PolicyRows)(
    yield* sql`SELECT policy, created_at FROM policy_versions WHERE gate = 'cloudflare' ORDER BY version DESC LIMIT 1`,
  )
  for (const row of policies) {
    const policy = Schema.decodeUnknownOption(PolicyText)(row.policy)
    if (Option.isSome(policy)) yield* add(policy.value.rules.filter((r) => r.mode !== "deny"), row.created_at)
  }

  const approvals = yield* Schema.decodeUnknownEffect(ApprovalRows)(
    yield* sql`SELECT intent, approved_at FROM approvals
               WHERE gate = 'cloudflare' AND approved_at IS NOT NULL ORDER BY approved_at DESC LIMIT 5000`,
  )
  for (const row of approvals) {
    const intent = Schema.decodeUnknownOption(IntentText)(row.intent)
    if (Option.isSome(intent)) yield* add(intent.value.actions.filter((a) => a.mode === "ask" && a.action !== "worker.delete"), row.approved_at)
  }

  yield* sql`
    DELETE FROM observed_values WHERE (gate, partition, dimension, value) IN (
      SELECT gate, partition, dimension, value FROM (
        SELECT gate, partition, dimension, value,
               row_number() OVER (PARTITION BY gate, partition, dimension ORDER BY endorsed_at DESC, value) AS place
        FROM observed_values
      ) WHERE place > 64
    )
  `
})
