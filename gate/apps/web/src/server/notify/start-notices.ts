/**
 * Start notices (C264). An agent's approvals and proposals that wait for
 * its notice window's end are held in memory (`approval-notices.ts`,
 * `proposal-notices.ts`), so a stop loses that notice. At a start the gate
 * announces, per agent and kind, each pending approval and open proposal
 * that no notice named (`notified_at`, set by `markNotified`); one a notice
 * named is not announced again.
 */
import { Clock, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { waitingId } from "../../lib/waiting-api"
import { WebConfig } from "../config"
import { ProxyReads } from "../proxy-reads"
import { Notifier } from "./notifier"

/** How long a start waits for the pollers' first reads, so its pushes carry the whole waiting list. */
export const firstReadsMillis = 30_000

const Unannounced = Schema.Struct({ id: Schema.String, agent_id: Schema.String })

/** Each agent's ids among `rows`, in their order. */
const byAgent = (rows: ReadonlyArray<typeof Unannounced.Type>) => {
  const agents = new Map<string, Array<string>>()
  for (const row of rows) agents.set(row.agent_id, [...(agents.get(row.agent_id) ?? []), row.id])
  return agents
}

/** One notice per agent for its unannounced pending approvals, and one for its unannounced open proposals. */
export const startNotices = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const notifier = yield* Notifier
  const { origin } = yield* WebConfig
  const now = yield* Clock.currentTimeMillis
  const unannounced = (execute: () => Effect.Effect<ReadonlyArray<unknown>, unknown>) =>
    SqlSchema.findAll({ Request: Schema.Void, Result: Unannounced, execute })().pipe(Effect.orDie)
  const approvals = yield* unannounced(
    () => sql`SELECT id, agent_id FROM approvals WHERE status = 'pending' AND deadline > ${now} AND notified_at IS NULL ORDER BY created_at, rowid`,
  )
  const proposals = yield* unannounced(
    () => sql`SELECT id, agent_id FROM proposals WHERE status = 'open' AND notified_at IS NULL ORDER BY created_at, rowid`,
  )
  for (const [agentId, ids] of byAgent(approvals)) {
    yield* notifier.notify({
      kind: "approval",
      title: ids.length === 1 ? "scro: approval needed" : "scro: approvals needed",
      body: `machine ${agentId} has ${ids.length === 1 ? "1 request" : `${ids.length} requests`} to decide`,
      url: ids.length === 1 ? `${origin}/approvals/${ids[0]}` : `${origin}/approvals`,
      waits: ids.map(waitingId.approval),
    })
  }
  for (const [agentId, ids] of byAgent(proposals)) {
    yield* notifier.notify({
      kind: "proposal",
      title: ids.length === 1 ? "scro: proposal to review" : "scro: proposals to review",
      body: `machine ${agentId} proposes ${ids.length === 1 ? "a policy change" : `${ids.length} policy changes`}`,
      url: ids.length === 1 ? `${origin}/proposals/${ids[0]}` : `${origin}/proposals`,
      waits: ids.map(waitingId.proposal),
    })
  }
})

/**
 * Production only (`runtime.ts`): the start notices, once each proxy read
 * has an answer from the pollers or `firstReadsMillis` passed.
 */
export const startNoticeLayer = Layer.effectDiscard(
  Effect.gen(function* () {
    const reads = yield* ProxyReads
    const readsMade = Effect.gen(function* () {
      return Option.isSome(yield* reads.vaultState.latest) && Option.isSome(yield* reads.notices.latest) && Option.isSome(yield* reads.tokens.latest)
    })
    yield* Effect.forkScoped(
      Effect.gen(function* () {
        const deadlineMs = (yield* Clock.currentTimeMillis) + firstReadsMillis
        while (!(yield* readsMade)) {
          const now = yield* Clock.currentTimeMillis
          if (now >= deadlineMs) break
          yield* Effect.sleep(Math.min(deadlineMs - now, 1000))
        }
        yield* startNotices
      }),
    )
  }),
)
