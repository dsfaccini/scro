/**
 * Notifications for new approvals, coalesced per agent (spar-08 §3) across
 * gates. An agent's first approval in a window notifies at once with its
 * summary; the approvals it opens before `noticeWindowMillis` has passed are
 * announced together, in one notification saying how many of its requests
 * wait, and only if one of them still does. That notification goes out when
 * the window ends, or before the earliest hold among them ends when that is
 * sooner (C-approval-notice-deadline). An agent can then notify at most
 * `noticesPerWindow` times a window, however many requests it sends.
 */
import { quoteSuppliedText, revealInvisible, type ViewSection } from "@scro/core"
import { Clock, Context, Deferred, Effect, FiberMap, Layer } from "effect"
import { ApprovalStore } from "../approvals/store"
import { waitingId } from "../../lib/waiting-api"
import { WebConfig } from "../config"
import { awaitUntilWallClock } from "../wall-clock"
import { Notifier } from "./notifier"

/**
 * After a notification, an agent's next approvals are announced together once
 * this long has passed, unless a hold among them ends too soon for that.
 */
export const noticeWindowMillis = 60_000

/** Most approval notifications one agent sends in any `noticeWindowMillis`, over every gate. */
export const noticesPerWindow = 2

/** How long before a hold ends its approval is announced, so the person can still tap while the call holds. */
export const holdLeadMillis = 20_000

/**
 * When an agent's unannounced approvals go out together: at the window's end,
 * or `holdLeadMillis` before the earliest hold ends when that is sooner, held
 * back to when `noticesPerWindow` allows another. A hold that ends before then
 * cannot be announced in time, so it moves nothing. `sent` is when the agent
 * last notified, oldest first; `holdEnds` is when each hold ends, `undefined`
 * for an approval no call holds on.
 */
const batchDueAt = (sent: ReadonlyArray<number>, holdEnds: Iterable<number | undefined>): number => {
  const allowedAt = (sent.at(-noticesPerWindow) ?? -noticeWindowMillis) + noticeWindowMillis
  let dueAt = (sent.at(-1) ?? 0) + noticeWindowMillis
  for (const end of holdEnds) {
    if (end === undefined) continue
    const at = Math.max(end - holdLeadMillis, allowedAt)
    if (at < end) dueAt = Math.min(dueAt, at)
  }
  return dueAt
}

export class ApprovalNotices extends Context.Service<
  ApprovalNotices,
  {
    /**
     * Announces a new approval of any gate: now, with what the request does
     * (the system-owned title of `view`'s first section) and quoted `summary`,
     * the gate module's `intentSummary`; or with the agent's others, before
     * its hold ends when `noticesPerWindow` allows. `holdMillis` is the gate
     * module's: how long the call that opened it waits, 0 when none does.
     */
    opened(record: {
      readonly id: string
      readonly agentId: string
      readonly holdMillis: number
      readonly summary: string
      readonly view: ReadonlyArray<ViewSection>
    }): Effect.Effect<void>
  }
>()("@scro/web/server/notify/approval-notices/ApprovalNotices") {
  static readonly layer = Layer.effect(
    ApprovalNotices,
    Effect.gen(function* () {
      const notifier = yield* Notifier
      const store = yield* ApprovalStore
      const { origin } = yield* WebConfig
      const batches = yield* FiberMap.make<string>()
      /** When each agent last notified, oldest first, at most `noticesPerWindow`. */
      const sent = new Map<string, ReadonlyArray<number>>()
      const noteSent = (agentId: string, at: number) =>
        sent.set(agentId, [...(sent.get(agentId) ?? []), at].slice(-noticesPerWindow))
      /** Approvals each agent opened since, not yet announced, with when each one's hold ends. */
      const unannounced = new Map<string, Map<string, number | undefined>>()
      /** Wakes an agent's waiting batch: an approval joined it, which may be due sooner. */
      const joined = new Map<string, Deferred.Deferred<void>>()

      // Runs once per agent at a time, until none of its approvals is unannounced.
      const announceBatches = (agentId: string) =>
        Effect.gen(function* () {
          for (;;) {
            const batch = unannounced.get(agentId)
            if (batch === undefined) return
            const woken = yield* Deferred.make<void>()
            joined.set(agentId, woken)
            // Approvals already in `batch` when the read starts can be pruned if settled;
            // any that joined concurrently and appear in `pending` are announced too.
            const read = [...batch.keys()]
            const pending = yield* store.pendingIds(agentId)
            for (const id of read) if (!pending.includes(id)) batch.delete(id)
            const now = yield* Clock.currentTimeMillis
            const wait = batchDueAt(sent.get(agentId) ?? [], batch.values()) - now
            if (batch.size > 0 && wait > 0) {
              yield* awaitUntilWallClock(wait, Deferred.await(woken))
              continue
            }
            const announced = [...batch.keys()].filter((id) => pending.includes(id) && batch.delete(id))
            if (batch.size === 0) unannounced.delete(agentId)
            if (announced.length === 0) continue
            noteSent(agentId, now)
            yield* notifier.notify({
              kind: "approval",
              title: "scro: approvals needed",
              body: `machine ${agentId} has ${pending.length === 1 ? "1 request" : `${pending.length} requests`} to decide`,
              url: `${origin}/approvals`,
              waits: pending.map(waitingId.approval),
            })
          }
        }).pipe(
          Effect.ensuring(
            Effect.sync(() => {
              joined.delete(agentId)
            }),
          ),
        )

      return ApprovalNotices.of({
        opened: (record) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const last = sent.get(record.agentId)?.at(-1)
            // Approvals still waiting to be announced go out with this one, not twice.
            const windowOver = last === undefined || now - last >= noticeWindowMillis
            if (windowOver && !unannounced.has(record.agentId)) {
              noteSent(record.agentId, now)
              const action = record.view[0]?.title
              const summary = quoteSuppliedText(record.summary)
              const title = action === undefined ? undefined :
                revealInvisible(action) !== action || /[\t\n\u2028\u2029]/u.test(action) ? quoteSuppliedText(action) : action
              return yield* notifier.notify({
                kind: "approval",
                title: "scro: approval needed",
                body: title === undefined ? summary : `${title}: ${summary}`,
                url: `${origin}/approvals/${record.id}`,
                waits: [waitingId.approval(record.id)],
              })
            }
            const batch = unannounced.get(record.agentId) ?? new Map<string, number | undefined>()
            batch.set(record.id, record.holdMillis === 0 ? undefined : now + record.holdMillis)
            unannounced.set(record.agentId, batch)
            const waiting = joined.get(record.agentId)
            if (waiting !== undefined) yield* Deferred.succeed(waiting, undefined)
            yield* FiberMap.run(batches, record.agentId, { onlyIfMissing: true })(announceBatches(record.agentId))
          }),
      })
    }),
  )
}
