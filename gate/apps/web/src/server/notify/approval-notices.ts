/**
 * Notifications for new approvals, coalesced per agent (spar-08 §3). An
 * agent's first approval in a window notifies at once with its summary; the
 * approvals it opens before `noticeWindowMillis` has passed are announced
 * together when the window ends, in one notification saying how many of its
 * requests wait, and only if one of them still does. An agent can then
 * notify at most once a window, however many requests it sends.
 */
import { quoteSuppliedText, revealInvisible, type ViewSection } from "@scro/core"
import { Clock, Context, Effect, FiberMap, Layer } from "effect"
import { ApprovalStore } from "../approvals/store"
import { waitingId } from "../../lib/waiting-api"
import { WebConfig } from "../config"
import { Notifier } from "./notifier"

/**
 * One agent notifies at most once in this long. Shorter than the hold, so a
 * request opened inside a window is announced while its call still holds.
 */
export const noticeWindowMillis = 60_000

export class ApprovalNotices extends Context.Service<
  ApprovalNotices,
  {
    /**
     * Announces a new approval of any gate: now, with what the request does
     * (the system-owned title of `view`'s first section) and quoted `summary`,
     * the gate module's `intentSummary`; or with the agent's others when its
     * window ends.
     */
    opened(record: {
      readonly id: string
      readonly agentId: string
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
      const windowEnds = yield* FiberMap.make<string>()
      /** When each agent last notified. */
      const lastSent = new Map<string, number>()
      /** Approvals each agent opened since, not yet announced. */
      const unannounced = new Map<string, Set<string>>()

      const announce = (agentId: string) =>
        Effect.gen(function* () {
          const opened = unannounced.get(agentId) ?? new Set<string>()
          unannounced.delete(agentId)
          const pending = yield* store.pendingIds(agentId)
          if (!pending.some((id) => opened.has(id))) return
          lastSent.set(agentId, yield* Clock.currentTimeMillis)
          yield* notifier.notify({
            kind: "approval",
            title: "scro: approvals needed",
            body: `machine ${agentId} has ${pending.length === 1 ? "1 request" : `${pending.length} requests`} to decide`,
            url: `${origin}/approvals`,
            waits: pending.map(waitingId.approval),
          })
        })

      // Runs once per agent at a time; an approval opened while it announces waits for the next window.
      const windowEnd = (agentId: string) =>
        Effect.gen(function* () {
          while (unannounced.has(agentId)) {
            const now = yield* Clock.currentTimeMillis
            yield* Effect.sleep((lastSent.get(agentId) ?? now) + noticeWindowMillis - now)
            yield* announce(agentId)
          }
        })

      return ApprovalNotices.of({
        opened: (record) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const last = lastSent.get(record.agentId)
            // Approvals still waiting for their window's end go out with this one there, not twice.
            const windowOver = last === undefined || now - last >= noticeWindowMillis
            if (windowOver && !unannounced.has(record.agentId)) {
              lastSent.set(record.agentId, now)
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
            const opened = unannounced.get(record.agentId) ?? new Set<string>()
            opened.add(record.id)
            unannounced.set(record.agentId, opened)
            yield* FiberMap.run(windowEnds, record.agentId, { onlyIfMissing: true })(windowEnd(record.agentId))
          }),
      })
    }),
  )
}
