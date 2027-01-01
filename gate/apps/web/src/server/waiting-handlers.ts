/**
 * `GET /api/waiting` and `POST /api/waiting/seen`, apart from `waiting.ts`:
 * the list for the pages reads every gate's approvals, which import the
 * gates, and the notifier imports `waiting.ts` for every push.
 */
import { Clock, Effect, Fiber, Option, Result } from "effect"
import { SqlClient } from "effect/sql"
import { orderWaiting, SeenRequest, type WaitingItem, type WaitingReply, waitingId } from "../lib/waiting-api"
import { expireOverdue } from "./approvals/approvals"
import { expireTimedOutTurns, purgeExpiredComms } from "./approvals/comms"
import { ApprovalSignals } from "./approvals/signals"
import { askedFreezeSummaries, pendingSummaries } from "./approvals/handlers"
import { AuditExports } from "./audit-exports/store"
import { GrantBundles } from "./bundles/store"
import { syncVaultStartOver } from "./approvals/start-over"
import { syncVaultBlocks } from "./approvals/vault-blocks"
import { respond } from "./http"
import { listedNotices, ProxyReads } from "./proxy-reads"
import { protectedRead, readAuthenticatedJson } from "./sessions"
import { UpdateCheck } from "./update-check"
import { isViewedKindId, openProposals, proposalItem, proxyItems, seenIds, seenKeptMillis } from "./waiting"

/** The list for the pages: every source read now, the proxy process's too. */
export const waitingReply = Effect.gen(function* () {
  yield* expireOverdue
  const reads = yield* ProxyReads
  const [vault, notices, tokens] = yield* Effect.all(
    [reads.vaultState.fresh, reads.notices.fresh, reads.tokens.fresh],
    { concurrency: "unbounded" },
  )
  if (Result.isSuccess(vault)) {
    yield* syncVaultStartOver(vault.success)
    yield* syncVaultBlocks(vault.success)
  }
  const now = yield* Clock.currentTimeMillis
  yield* expireTimedOutTurns(now)
  yield* purgeExpiredComms(now)
  const proxy = proxyItems(
    { vault: Result.getSuccess(vault), notices: listedNotices(notices), tokens: Result.getSuccess(tokens), unreachableSince: yield* reads.unreachableSince },
    now,
  )
  const approvals = (yield* pendingSummaries).map(
    ({ agentId, summary }): WaitingItem => ({ kind: "approval", id: waitingId.approval(summary.id), agentId, at: summary.createdAt, approval: summary }),
  )
  const freezes = (yield* askedFreezeSummaries).map(
    (freeze): WaitingItem => ({
      kind: "unfreeze",
      id: waitingId.unfreeze(freeze),
      agentId: freeze.unfreezeAskedBy,
      at: freeze.frozenAt,
      freeze,
    }),
  )
  const exports = (yield* (yield* AuditExports).listPending).map(
    (exp): WaitingItem => ({
      kind: "audit_export",
      id: waitingId.auditExport(exp.id),
      agentId: exp.agentId,
      at: exp.createdAt,
      exportId: exp.id,
      instanceId: exp.instanceId,
      displayHint: exp.displayHint,
      reason: exp.requestedScope.reason,
      allMachines: exp.requestedScope.agents === "all",
      expiresAt: exp.deadline,
    }),
  )
  const bundlesOpt = yield* Effect.serviceOption(GrantBundles)
  const bundleWaiting: Array<WaitingItem> = []
  if (Option.isSome(bundlesOpt)) {
    yield* bundlesOpt.value.expireOverdue
    for (const p of yield* bundlesOpt.value.listPendingProposals) {
      if (p.deadline > now) {
        bundleWaiting.push({
          kind: "bundle_template",
          id: waitingId.bundleTemplate(p.id),
          agentId: p.agentId,
          at: p.createdAt,
          proposalId: p.id,
          name: p.name,
          baseVersion: p.baseVersion,
          memberCount: p.members.length,
          gates: [...new Set(p.members.map((m) => m.gate))].toSorted(),
          highImpact: p.highImpact,
          displayHint: p.displayHint,
        })
      }
    }
    for (const a of yield* bundlesOpt.value.listPendingActivations) {
      if (a.deadline > now) {
        bundleWaiting.push({
          kind: "bundle_activate",
          id: waitingId.bundleActivate(a.id),
          agentId: a.agentId,
          at: a.createdAt,
          activationId: a.id,
          templateName: a.templateName,
          templateVersion: a.templateVersion,
          memberCount: a.members.length,
          gates: [...new Set(a.members.map((m) => m.gate))].toSorted(),
          highImpact: a.highImpact,
          displayHint: a.displayHint,
        })
      }
    }
    for (const r of yield* bundlesOpt.value.listPendingRemovals) {
      if (r.deadline > now) {
        bundleWaiting.push({
          kind: "bundle_remove",
          id: waitingId.bundleRemove(r.id),
          agentId: r.agentId,
          at: r.createdAt,
          removalId: r.id,
          templateName: r.templateName,
          templateVersion: r.templateVersion,
          reason: r.reason,
          activeCount: yield* bundlesOpt.value.countActiveActivationsForTemplate(r.templateName, r.templateVersion, now),
          displayHint: r.displayHint,
        })
      }
    }
  }
  const items = orderWaiting([...proxy.items, ...approvals, ...(yield* openProposals).map(proposalItem), ...freezes, ...exports, ...bundleWaiting], yield* seenIds)
  const updateOpt = yield* Effect.serviceOption(UpdateCheck)
  const updateNotice = Option.isSome(updateOpt) ? yield* updateOpt.value.waitingNotice : null
  const reply: WaitingReply = {
    count: items.length,
    items,
    unread: proxy.unread,
    holding: proxy.holding,
    ...(updateNotice === null ? {} : { updateNotice }),
  }
  return reply
})

/** GET /api/waiting: the waiting list (protected read `gate.read` + `check-live`). */
export const getWaiting = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        return Response.json(yield* waitingReply)
      }),
    ),
  )

/**
 * POST /api/waiting/seen: the person viewed these rows on the Now page. Only
 * a kind whose item ends once viewed is kept; viewing narrows what the list
 * shows, so the session is enough.
 */
export const seeWaiting = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body: { ids } } = yield* readAuthenticatedJson(SeenRequest, request)
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
  yield* expireTimedOutTurns(now)
  yield* purgeExpiredComms(now)
      yield* Effect.forEach(
        ids.filter((id) => isViewedKindId(id) && id.length <= 256),
        (id) => sql`INSERT INTO waiting_seen (id, seen_at) VALUES (${id}, ${now}) ON CONFLICT (id) DO NOTHING`,
        { discard: true },
      ).pipe(Effect.orDie)
      yield* sql`DELETE FROM waiting_seen WHERE seen_at < ${now - seenKeptMillis}`.pipe(Effect.orDie)
      return Response.json({ ok: true })
    }),
  )

/**
 * GET /api/waiting/events: authenticated Server-Sent Events stream pushing
 * waiting/turn-state update ticks so Gate Web `Now` refreshes instantly.
 */
export const getWaitingEvents = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const signals = yield* ApprovalSignals
        const encoder = new TextEncoder()
        let cleanup = () => {}
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            const send = (chunk: string) => {
              try {
                controller.enqueue(encoder.encode(chunk))
              } catch {
                // Stream already closed.
              }
            }
            send(`event: ready\ndata: ${JSON.stringify({ at: Date.now() })}\n\n`)
            const heartbeat = setInterval(() => send(": keepalive\n\n"), 25_000)
            let unsub = Effect.runFork(
              Effect.scoped(
                Effect.gen(function* () {
                  yield* signals.subscribeWaiting(() => {
                    send(`event: waiting\ndata: ${JSON.stringify({ at: Date.now() })}\n\n`)
                  })
                  yield* Effect.never
                }),
              ),
            )
            cleanup = () => {
              clearInterval(heartbeat)
              Effect.runFork(Fiber.interrupt(unsub))
              try {
                controller.close()
              } catch {
                // Already closed.
              }
            }
            request.signal.addEventListener("abort", cleanup, { once: true })
          },
          cancel() {
            cleanup()
          },
        })
        return new Response(stream, {
          status: 200,
          headers: {
            "content-type": "text/event-stream; charset=utf-8",
            "cache-control": "no-store, no-transform",
            connection: "keep-alive",
          },
        })
      }),
    ),
  )
