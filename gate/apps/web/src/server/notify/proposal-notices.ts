/**
 * Notifications for new proposals, coalesced per agent: an
 * agent's first proposal in a window notifies at once and opens it; the
 * proposals it files before `noticeWindowMillis` has passed are announced
 * together when the window ends, in one notification that opens the
 * proposals list, and only if one of them is still open. The text names the
 * agent and the gate, never the agent's reason or edits.
 */
import { Clock, Context, Effect, FiberMap, Layer } from "effect"
import { waitingId } from "../../lib/waiting-api"
import { WebConfig } from "../config"
import { sleepUntilWallClock } from "../wall-clock"
import { noticeWindowMillis } from "./approval-notices"
import { Notifier } from "./notifier"

/** A proposal the agent just filed. */
export interface FiledProposal {
  readonly id: string
  readonly agentId: string
  /** The gate whose policy it changes, such as `github`. */
  readonly gate: string
  /** Whether it is still open: neither applied nor rejected. */
  readonly stillOpen: Effect.Effect<boolean>
}

export class ProposalNotices extends Context.Service<
  ProposalNotices,
  {
    /** Announces a proposal that changes what the policy decides: now, or with the agent's others when its window ends. */
    filed(proposal: FiledProposal): Effect.Effect<void>
  }
>()("@scro/web/server/notify/proposal-notices/ProposalNotices") {
  static readonly layer = Layer.effect(
    ProposalNotices,
    Effect.gen(function* () {
      const notifier = yield* Notifier
      const { origin } = yield* WebConfig
      const windowEnds = yield* FiberMap.make<string>()
      /** When each agent last notified. */
      const lastSent = new Map<string, number>()
      /** Proposals each agent filed since, not yet announced. */
      const unannounced = new Map<string, Array<FiledProposal>>()

      const announce = (agentId: string) =>
        Effect.gen(function* () {
          const filed = unannounced.get(agentId) ?? []
          unannounced.delete(agentId)
          const open = yield* Effect.filter(filed, (proposal) => proposal.stillOpen)
          if (open.length === 0) return
          lastSent.set(agentId, yield* Clock.currentTimeMillis)
          yield* notifier.notify({
            kind: "proposal",
            title: "scro: proposals to review",
            body: `machine ${agentId} proposes ${open.length === 1 ? "a policy change" : `${open.length} policy changes`}`,
            url: open.length === 1 && open[0] !== undefined ? `${origin}/proposals/${open[0].id}` : `${origin}/proposals`,
            waits: open.map((proposal) => waitingId.proposal(proposal.id)),
          })
        })

      // Runs once per agent at a time; a proposal filed while it announces waits for the next window.
      const windowEnd = (agentId: string) =>
        Effect.gen(function* () {
          while (unannounced.has(agentId)) {
            const now = yield* Clock.currentTimeMillis
            yield* sleepUntilWallClock((lastSent.get(agentId) ?? now) + noticeWindowMillis)
            yield* announce(agentId)
          }
        })

      return ProposalNotices.of({
        filed: (proposal) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const last = lastSent.get(proposal.agentId)
            const windowOver = last === undefined || now - last >= noticeWindowMillis
            if (windowOver && !unannounced.has(proposal.agentId)) {
              lastSent.set(proposal.agentId, now)
              return yield* notifier.notify({
                kind: "proposal",
                title: "scro: proposal to review",
                body: `machine ${proposal.agentId} proposes a change to the ${proposal.gate} policy`,
                url: `${origin}/proposals/${proposal.id}`,
                waits: [waitingId.proposal(proposal.id)],
              })
            }
            unannounced.set(proposal.agentId, [...(unannounced.get(proposal.agentId) ?? []), proposal])
            yield* FiberMap.run(windowEnds, proposal.agentId, { onlyIfMissing: true })(windowEnd(proposal.agentId))
          }),
      })
    }),
  )
}
