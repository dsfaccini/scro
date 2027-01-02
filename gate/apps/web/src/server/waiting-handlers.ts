/**
 * `GET /api/waiting` and `POST /api/waiting/seen`, apart from `waiting.ts`:
 * the list for the pages reads every gate's approvals, which import the
 * gates, and the notifier imports `waiting.ts` for every push.
 */
import { Clock, Deferred, Effect, Option, Result } from "effect"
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
import { awaitUntilWallClock } from "./wall-clock"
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
          ...(p.replacesApprovalIds.length === 0 ? {} : { replacesApprovalIds: p.replacesApprovalIds }),
          ...(p.scopeDelta === null ? {} : { scopeDelta: p.scopeDelta }),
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
          ...(a.replacesApprovalIds.length === 0 ? {} : { replacesApprovalIds: a.replacesApprovalIds }),
          ...(a.scopeDelta === null ? {} : { scopeDelta: a.scopeDelta }),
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

/** Maximum concurrent bounded waiting-events long-pollers globally and per session. */
const maxWaitingPollers = 64
const maxWaitingPollersPerSession = 4
let activeWaitingPollers = 0
const sessionWaitingPollers = new Map<string, number>()

/**
 * GET /api/waiting/events?since=<seq>&wait=<0..25>: R21-compatible bounded
 * long-poll JSON endpoint returning `{ seq, changed }`.
 *
 * Uses `touchSession: false` so passive polling never slides idle session
 * expiry, enforces atomic per-session (`4`) and global (`64`) waiter caps
 * inside `Effect.acquireRelease`, waits against a wall-clock deadline so the
 * host's sleep never stretches it, and runs inside `protectedRead` so R21
 * `snapshotSha256`, `globalSignoutEpoch`, and device revocation hold on every poll.
 */
export const getWaitingEvents = (request: Request) =>
  respond(
    protectedRead(
      request,
      (session) =>
        Effect.gen(function* () {
          const url = new URL(request.url)
          const sinceRaw = url.searchParams.get("since")
          const since = sinceRaw !== null && /^\d{1,12}$/.test(sinceRaw) ? Number(sinceRaw) : null
          const waitRaw = url.searchParams.get("wait")
          const requestedWait = waitRaw !== null && /^\d{1,2}$/.test(waitRaw) ? Number(waitRaw) : 25
          const waitSeconds = Math.max(0, Math.min(25, requestedWait))
          const signals = yield* ApprovalSignals
          const currentSeq = yield* signals.waitingSeq
          if (since === null || currentSeq !== since || waitSeconds === 0 || request.signal.aborted) {
            return Response.json(
              { seq: currentSeq, changed: since !== null && currentSeq !== since },
              { headers: { "cache-control": "no-store" } },
            )
          }
          yield* Effect.scoped(
            Effect.gen(function* () {
              const admitted = yield* Effect.acquireRelease(
                Effect.sync(() => {
                  const perSession = sessionWaitingPollers.get(session.tokenHash) ?? 0
                  if (activeWaitingPollers >= maxWaitingPollers || perSession >= maxWaitingPollersPerSession) {
                    return false
                  }
                  activeWaitingPollers++
                  sessionWaitingPollers.set(session.tokenHash, perSession + 1)
                  return true
                }),
                (didAdmit) =>
                  Effect.sync(() => {
                    if (!didAdmit) return
                    activeWaitingPollers = Math.max(0, activeWaitingPollers - 1)
                    const next = (sessionWaitingPollers.get(session.tokenHash) ?? 1) - 1
                    if (next <= 0) sessionWaitingPollers.delete(session.tokenHash)
                    else sessionWaitingPollers.set(session.tokenHash, next)
                  }),
              )
              if (!admitted) return
              const woken = yield* Effect.sync(() => Deferred.makeUnsafe<void>())
              yield* signals.subscribeWaiting((seq) => {
                if (seq !== since) Deferred.doneUnsafe(woken, Effect.void)
              })
              const afterSub = yield* signals.waitingSeq
              if (afterSub !== since) return
              const aborted = Effect.callback<void>((resume) => {
                if (request.signal.aborted) {
                  resume(Effect.void)
                  return
                }
                const onAbort = () => resume(Effect.void)
                request.signal.addEventListener("abort", onAbort, { once: true })
                return Effect.sync(() => request.signal.removeEventListener("abort", onAbort))
              })
              yield* awaitUntilWallClock(waitSeconds * 1000, Effect.raceFirst(Deferred.await(woken), aborted))
            }),
          )
          // `changed` follows the returned `seq`, so a wake that lands as the deadline passes is never lost.
          const latestSeq = yield* signals.waitingSeq
          return Response.json({ seq: latestSeq, changed: latestSeq !== since }, { headers: { "cache-control": "no-store" } })
        }),
      { touchSession: false },
    ),
  )
