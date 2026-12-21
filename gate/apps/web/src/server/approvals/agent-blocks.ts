import { groupOf } from "@scro/core"
import { Context, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"

export interface AgentBlock {
  readonly agentId: string
  readonly until: number
}

export interface InstanceBlock {
  readonly instanceId: string
  readonly agentId: string
  readonly until: number
}

/** A block of a whole machine or cloud job, or of one run of a cloud job when `instanceId` names it. */
export interface Block extends AgentBlock {
  readonly instanceId: string | null
}

/** What `blocked_by` holds for a block copied from the proxy process, which keeps no passkey for one. */
const copied = "vault page"

/** The gate process's copy of the blocks the proxy process keeps (`vault-blocks.ts`). */
export class AgentBlocks extends Context.Service<
  AgentBlocks,
  {
    /**
     * Makes the copy the blocks `listed`, in one transaction of the caller's.
     * `started` are the ones the copy did not hold with that end; `lifted`
     * the ones it held whose end had not come.
     */
    replace(
      listed: ReadonlyArray<Block>,
      now: number,
    ): Effect.Effect<{ readonly started: ReadonlyArray<Block>; readonly lifted: ReadonlyArray<Block> }>
    /** When the block of the whole machine or cloud job ends, if one is in force at `now`. */
    blockedUntil(agentId: string, now: number): Effect.Effect<Option.Option<number>>
    /** Every block of a whole machine or cloud job in force at `now`. */
    active(now: number): Effect.Effect<ReadonlyArray<AgentBlock>>
    /** When the run's own block ends, if one is in force at `now` for `agentId`. */
    instanceBlockedUntil(agentId: string, instanceId: string, now: number): Effect.Effect<Option.Option<number>>
    /** Every block of one run in force at `now`. */
    activeInstances(now: number): Effect.Effect<ReadonlyArray<InstanceBlock>>
  }
>()("@scro/web/server/approvals/agent-blocks/AgentBlocks") {
  static readonly layer = Layer.effect(
    AgentBlocks,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const find = SqlSchema.findOneOption({
        Request: Schema.Struct({ agentId: Schema.String, now: Schema.Number }),
        Result: Schema.Struct({ until: Schema.Number }),
        execute: ({ agentId, now }) => sql`SELECT until FROM agent_blocks WHERE agent_id = ${agentId} AND until > ${now}`,
      })
      const active = SqlSchema.findAll({
        Request: Schema.Number,
        Result: Schema.Struct({ agent_id: Schema.String, until: Schema.Number }),
        execute: (now) => sql`SELECT agent_id, until FROM agent_blocks WHERE until > ${now} ORDER BY agent_id`,
      })
      const findInstance = SqlSchema.findOneOption({
        Request: Schema.Struct({ agentId: Schema.String, instanceId: Schema.String, groupSelector: Schema.NullOr(Schema.String), now: Schema.Number }),
        Result: Schema.Struct({ until: Schema.NullOr(Schema.Number) }),
        execute: ({ agentId, instanceId, groupSelector, now }) =>
          groupSelector === null
            ? sql`SELECT MAX(until) AS until FROM instance_blocks WHERE instance_id = ${instanceId} AND agent_id = ${agentId} AND until > ${now}`
            : sql`SELECT MAX(until) AS until FROM instance_blocks WHERE (instance_id = ${instanceId} OR instance_id = ${groupSelector}) AND agent_id = ${agentId} AND until > ${now}`,
      })
      const activeInstances = SqlSchema.findAll({
        Request: Schema.Number,
        Result: Schema.Struct({ instance_id: Schema.String, agent_id: Schema.String, until: Schema.Number }),
        execute: (now) => sql`SELECT instance_id, agent_id, until FROM instance_blocks WHERE until > ${now} ORDER BY agent_id, instance_id`,
      })
      const held = SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({
          agent_id: Schema.String,
          instance_id: Schema.NullOr(Schema.String),
          until: Schema.Number,
          blocked_by: Schema.String,
        }),
        execute: () => sql`SELECT agent_id, NULL AS instance_id, until, blocked_by FROM agent_blocks
                           UNION ALL SELECT agent_id, instance_id, until, blocked_by FROM instance_blocks`,
      })
      const same = (a: Block, b: Block) => a.agentId === b.agentId && a.instanceId === b.instanceId
      return AgentBlocks.of({
        replace: (blocks, now) =>
          Effect.gen(function* () {
            const listed = blocks
              .filter((b) => b.until > now)
              .map((b): Block => ({ ...b, agentId: b.agentId.toLowerCase() }))
            const kept = (yield* held()).map((row) => ({
              agentId: row.agent_id.toLowerCase(),
              instanceId: row.instance_id,
              until: row.until,
              blockedBy: row.blocked_by,
            }))
            yield* sql`DELETE FROM agent_blocks`
            yield* sql`DELETE FROM instance_blocks`
            for (const { agentId, instanceId, until } of listed) {
              const row = { agent_id: agentId, until, blocked_by: copied, created_at: now }
              yield* instanceId === null
                ? sql`INSERT INTO agent_blocks ${sql.insert(row)}`
                : sql`INSERT INTO instance_blocks ${sql.insert({ ...row, instance_id: instanceId })}`
            }
            return {
              started: listed.filter((b) => !kept.some((k) => same(k, b) && k.until === b.until)),
              lifted: kept.filter((k) => k.blockedBy === copied && k.until > now && !listed.some((b) => same(k, b))),
            }
          }).pipe(Effect.orDie),
        blockedUntil: (agentId, now) =>
          find({ agentId: agentId.toLowerCase(), now }).pipe(Effect.map(Option.map((row) => row.until)), Effect.orDie),
        active: (now) =>
          active(now).pipe(
            Effect.map((rows) => rows.map((row) => ({ agentId: row.agent_id.toLowerCase(), until: row.until }))),
            Effect.orDie,
          ),
        instanceBlockedUntil: (agentId, instanceId, now) => {
          const group = groupOf(instanceId)
          const groupSelector = group !== undefined && group.startsWith("fw:") ? `${group}/*` : null
          return findInstance({ agentId: agentId.toLowerCase(), instanceId, groupSelector, now }).pipe(
            Effect.map(Option.flatMap((row) => Option.fromNullishOr(row.until))),
            Effect.orDie,
          )
        },
        activeInstances: (now) =>
          activeInstances(now).pipe(
            Effect.map((rows) =>
              rows.map((row) => ({ instanceId: row.instance_id, agentId: row.agent_id.toLowerCase(), until: row.until })),
            ),
            Effect.orDie,
          ),
      })
    }),
  )
}
