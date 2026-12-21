/**
 * `GET /api/waiting` and `POST /api/waiting/seen`, apart from `waiting.ts`:
 * the list for the pages reads every gate's approvals, which import the
 * gates, and the notifier imports `waiting.ts` for every push.
 */
import { Clock, Effect, Result } from "effect"
import { SqlClient } from "effect/sql"
import { orderWaiting, SeenRequest, type WaitingItem, type WaitingReply, waitingId } from "../lib/waiting-api"
import { expireOverdue } from "./approvals/approvals"
import { askedFreezeSummaries, pendingSummaries } from "./approvals/handlers"
import { AuditExports } from "./audit-exports/store"
import { syncVaultStartOver } from "./approvals/start-over"
import { syncVaultBlocks } from "./approvals/vault-blocks"
import { respond } from "./http"
import { listedNotices, ProxyReads } from "./proxy-reads"
import { protectedRead, readAuthenticatedJson } from "./sessions"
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
  const items = orderWaiting([...proxy.items, ...approvals, ...(yield* openProposals).map(proposalItem), ...freezes, ...exports], yield* seenIds)
  const reply: WaitingReply = { count: items.length, items, unread: proxy.unread, holding: proxy.holding }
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
      yield* Effect.forEach(
        ids.filter((id) => isViewedKindId(id) && id.length <= 256),
        (id) => sql`INSERT INTO waiting_seen (id, seen_at) VALUES (${id}, ${now}) ON CONFLICT (id) DO NOTHING`,
        { discard: true },
      ).pipe(Effect.orDie)
      yield* sql`DELETE FROM waiting_seen WHERE seen_at < ${now - seenKeptMillis}`.pipe(Effect.orDie)
      return Response.json({ ok: true })
    }),
  )
