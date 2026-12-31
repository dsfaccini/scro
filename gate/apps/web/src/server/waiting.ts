/**
 * The waiting list (docs/reviews/waiting-items-audit-2026-11-27.md §4, C253):
 * every item that waits for the person, of every kind. It is the one place
 * that decides what waits. `GET /api/waiting` (`waiting-handlers.ts`) serves
 * it to the pages, which
 * show it as the count on the Now icon, the Now page's Waiting for you and
 * the overview's count; every push carries its count and waiting ids for the
 * app badge and the sweep (`waitingSummary`).
 *
 * - An item an agent waits on stays until it is resolved: a pending
 *   approval, an open proposal, a credential offer and request, a passkey
 *   offer, an unfreeze ask, a lock the person did not cause, the proxy
 *   process out of reach.
 * - An item no agent waits on ends once the person viewed it on the Now page
 *   (`POST /api/waiting/seen`): a token at an expiry alert or expired, and
 *   the window's last hour. Each waiting id names the state it waits in, so
 *   a later state, such as the token's expiry after its alert, waits again.
 */
import { Clock, Effect, Option, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { type Entry, orderWaiting, type PushWaiting, type TokenStage, type WaitingItem, type WaitingSource, waitingId } from "../lib/waiting-api"
import { GrantBundles } from "./bundles/store"
import { FrozenBranches } from "./github/frozen-branches"
import { batchPreset, type ProxyNotice } from "./proxy-notices"
import { listedNotices, ProxyReads } from "./proxy-reads"
import type { TokenExpiry } from "./proxy-token-expiries"
import type { VaultState } from "./proxy-vault-state"

const hour = 60 * 60_000

/** The window's last stretch, in which it waits: the lock alerts warn then too (`windowWarningMillis`). */
export const windowWaitsMillis = hour
/** How long past its expiry a token still waits. */
export const expiredWaitsMillis = 24 * hour
/** How long the list remembers a viewed item. Each id names one state, which no token outlives. */
export const seenKeptMillis = 30 * 24 * hour
/** How many bytes of waiting ids a push carries: a Web Push payload holds about 4 KB (C193). */
export const pushWaitingIdsBytes = 2_048

/**
 * The offer's and the request's lifetime from their send (`proxy/internal/keybox`), and the passkey
 * offer's (`OfferTTL`, `proxy/internal/admin/offers.go`), for when each began.
 */
const offerLifetimeMillis = 10 * 60_000
const passkeyOfferLifetimeMillis = 10 * 60_000
const requestLifetimeMillis = hour

/** Whether a waiting id is of a kind whose item ends once viewed: a token's or the window's. */
export const isViewedKindId = (id: string) => id.startsWith("token:") || id.startsWith("vault:window@")

/** The proxy read a waiting id comes from, `null` for the gate's own. */
export const sourceOfId = (id: string): WaitingSource | null =>
  id.startsWith("vault:")
    ? "vault"
    : id.startsWith("offer:") || id.startsWith("request:") || id.startsWith("passkey-offer:") || id.startsWith("machine-offer:")
      ? "keys"
      : id.startsWith("token:")
        ? "tokens"
        : null

/**
 * The stage a token waits in at `now`: the shortest alert its time reached,
 * or `expired` within `expiredWaitsMillis` of its expiry; `None` before its
 * first alert and after that. The expiry alerts notify at the same stages.
 */
export const tokenStage = (token: Pick<TokenExpiry, "expires_at" | "alerts_s">, now: number): Option.Option<TokenStage> => {
  const end = Date.parse(token.expires_at)
  if (now >= end) return now - end < expiredWaitsMillis ? Option.some("expired") : Option.none()
  const reached = token.alerts_s.filter((s) => s * 1000 >= end - now)
  return reached.length === 0 ? Option.none() : Option.some(Math.min(...reached))
}

/** The proxy process's reads as the list takes them: `None` for one it could not make. */
export interface ProxySources {
  readonly vault: Option.Option<VaultState>
  readonly unreachableSince: Option.Option<number>
  readonly notices: Option.Option<ReadonlyArray<ProxyNotice>>
  readonly tokens: Option.Option<ReadonlyArray<TokenExpiry>>
}

/** What the proxy process's reads put on the list. */
export interface ProxyPart {
  readonly items: ReadonlyArray<WaitingItem>
  readonly unread: ReadonlyArray<WaitingSource>
  readonly holding: ReadonlyArray<string>
}

/** The items the proxy process's reads say wait. Pure. */
export const proxyItems = (sources: ProxySources, now: number): ProxyPart => {
  const items: Array<WaitingItem> = []
  const unread: Array<WaitingSource> = []
  const holding: Array<string> = []
  if (Option.isSome(sources.unreachableSince)) {
    const since = sources.unreachableSince.value
    items.push({ kind: "unreachable", id: waitingId.unreachable(since), agentId: null, at: since, since })
  }
  if (Option.isNone(sources.vault)) unread.push("vault")
  else {
    const state = sources.vault.value
    const since = Date.parse(state.since)
    if (state.vault === "locked") {
      const by = state.locked_by
      if (by === "window" || by === "start" || by === "upgrade" || by === "error") {
        items.push({
          kind: "locked",
          id: waitingId.locked(state.since),
          agentId: null,
          at: since,
          lockedBy: by,
          since,
          ...(state.upgrade_version === undefined ? {} : { upgradeVersion: state.upgrade_version }),
        })
      } else if (by === "passkey" || by === "local") holding.push(waitingId.locked(state.since))
    } else if (
      state.vault === "unlocked" &&
      state.enforcement_mode !== "fenced" &&
      state.enforcement_mode !== "reset_pending"
    ) {
      const end = Date.parse(state.window_ends_at)
      if (end > now && end - now <= windowWaitsMillis) {
        items.push({ kind: "window", id: waitingId.window(state.window_ends_at), agentId: null, at: end - windowWaitsMillis, endsAt: end })
      }
    }
  }
  if (Option.isNone(sources.notices)) unread.push("keys")
  else {
    for (const notice of sources.notices.value) {
      const expiresAt = Date.parse(notice.expires_at)
      if (notice.kind === "passkey_offer") {
        items.push({
          kind: "passkey_offer",
          id: waitingId.passkeyOffer(notice.id),
          agentId: null,
          at: expiresAt - passkeyOfferLifetimeMillis,
          offerId: notice.id,
          code: notice.code,
          expiresAt,
        })
      } else if (notice.kind === "machine_offer") {
        items.push({
          kind: "machine_offer",
          id: waitingId.machineOffer(notice.id),
          agentId: null,
          at: expiresAt - offerLifetimeMillis,
          offerId: notice.id,
          code: notice.code,
          keyTier: notice.key_tier,
          expiresAt,
        })
      } else if (notice.kind === "credential_offer") {
        items.push({
          kind: "offer",
          id: waitingId.offer(notice.id),
          agentId: notice.agent_id,
          at: expiresAt - offerLifetimeMillis,
          offerId: notice.id,
          title: notice.title,
          batch: notice.preset === batchPreset,
          sender: notice.token_label === "" ? notice.agent_id : notice.token_label,
          code: notice.code,
          expiresAt,
        })
      } else if ("add" in notice) {
        items.push({
          kind: "request",
          id: waitingId.request(notice.id),
          agentId: notice.agent_id,
          at: expiresAt - requestLifetimeMillis,
          requestId: notice.id,
          title: "",
          names: false,
          change: { add: notice.add, remove: notice.remove },
          expiresAt,
        })
      } else {
        items.push({
          kind: "request",
          id: waitingId.request(notice.id),
          agentId: notice.agent_id,
          at: expiresAt - requestLifetimeMillis,
          requestId: notice.id,
          title: notice.title,
          names: notice.names === true,
          ...(notice.rules === true ? { rules: true } : {}),
          ...(notice.delete === true ? { delete: true } : {}),
          expiresAt,
        })
      }
    }
  }
  if (Option.isNone(sources.tokens)) unread.push("tokens")
  else {
    for (const token of sources.tokens.value) {
      const stage = tokenStage(token, now)
      if (Option.isNone(stage)) continue
      const expiresAt = Date.parse(token.expires_at)
      items.push({
        kind: "token",
        id: waitingId.token(token, stage.value),
        agentId: token.agent_id,
        at: stage.value === "expired" ? expiresAt : expiresAt - stage.value * 1000,
        tokenId: token.id,
        label: token.label,
        expiresAt,
      })
    }
  }
  return { items, unread, holding }
}

const SeenRow = Schema.Struct({ id: Schema.String })
const ProposalRow = Schema.Struct({ id: Schema.String, gate: Schema.String, agent_id: Schema.String, created_at: Schema.Number })
const ApprovalRow = Schema.Struct({ id: Schema.String, agent_id: Schema.String, created_at: Schema.Number })

/** The ids of the items the person viewed. */
export const seenIds = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* SqlSchema.findAll({ Request: Schema.Void, Result: SeenRow, execute: () => sql`SELECT id FROM waiting_seen` })()
  return new Set(rows.map((row) => row.id))
}).pipe(Effect.orDie)

/** Every open proposal of every gate, oldest first. */
export const openProposals = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  return yield* SqlSchema.findAll({
    Request: Schema.Void,
    Result: ProposalRow,
    execute: () => sql`SELECT id, gate, agent_id, created_at FROM proposals WHERE status = 'open' ORDER BY created_at, rowid`,
  })()
}).pipe(Effect.orDie)

export const proposalItem = (row: typeof ProposalRow.Type): WaitingItem => ({
  kind: "proposal",
  id: waitingId.proposal(row.id),
  agentId: row.agent_id,
  at: row.created_at,
  proposalId: row.id,
  gate: row.gate,
})

/** The answer a proxy read last gave, for a push: `None` before the first read and for a failed one. */
const lastSuccess = <A, E>(answer: Option.Option<{ readonly result: Result.Result<A, E> }>) =>
  Option.flatMap(answer, (a) => Result.getSuccess(a.result))

/**
 * What every push carries for the app badge and the sweep: the list's count
 * and waiting ids, from what the gate holds and the pollers last read, so a
 * push never waits on the proxy process or GitHub. A freeze GitHub stopped
 * showing over counts here until a page's read ends it.
 */
export const waitingSummary = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const reads = yield* ProxyReads
  const now = yield* Clock.currentTimeMillis
  const noticeAnswer = yield* reads.notices.latest
  const proxy = proxyItems(
    {
      vault: lastSuccess(yield* reads.vaultState.latest),
      notices: Option.flatMap(noticeAnswer, (a) => listedNotices(a.result)),
      tokens: lastSuccess(yield* reads.tokens.latest),
      unreachableSince: yield* reads.unreachableSince,
    },
    now,
  )
  const approvals = yield* SqlSchema.findAll({
    Request: Schema.Void,
    Result: ApprovalRow,
    execute: () => sql`SELECT id, agent_id, created_at FROM approvals WHERE status = 'pending' AND deadline > ${now} ORDER BY created_at, rowid`,
  })().pipe(Effect.orDie)
  const freezes = (yield* (yield* FrozenBranches).all).flatMap((f): ReadonlyArray<Entry> =>
    f.unfreezeAsked === undefined ? [] : [{ kind: "unfreeze", id: waitingId.unfreeze(f), agentId: f.unfreezeAsked.by, at: f.frozenAt }],
  )
  const pendingExports = (yield* SqlSchema.findAll({
    Request: Schema.Void,
    Result: ApprovalRow,
    execute: () => sql`SELECT id, agent_id, created_at FROM audit_exports WHERE status = 'pending' AND deadline > ${now} ORDER BY created_at, id`,
  })().pipe(Effect.orDie)).map(
    (e): Entry => ({ kind: "audit_export", id: waitingId.auditExport(e.id), agentId: e.agent_id, at: e.created_at }),
  )
  const bundlesOpt = yield* Effect.serviceOption(GrantBundles)
  const bundleWaiting: Array<Entry> = []
  if (Option.isSome(bundlesOpt)) {
    for (const p of yield* bundlesOpt.value.listPendingProposals) {
      if (p.deadline > now) bundleWaiting.push({ kind: "bundle_template", id: waitingId.bundleTemplate(p.id), agentId: p.agentId, at: p.createdAt })
    }
    for (const a of yield* bundlesOpt.value.listPendingActivations) {
      if (a.deadline > now) bundleWaiting.push({ kind: "bundle_activate", id: waitingId.bundleActivate(a.id), agentId: a.agentId, at: a.createdAt })
    }
    for (const r of yield* bundlesOpt.value.listPendingRemovals) {
      if (r.deadline > now) bundleWaiting.push({ kind: "bundle_remove", id: waitingId.bundleRemove(r.id), agentId: r.agentId, at: r.createdAt })
    }
  }
  const entries = orderWaiting<Entry>(
    [
      ...proxy.items,
      ...approvals.map((row): Entry => ({ kind: "approval", id: waitingId.approval(row.id), agentId: row.agent_id, at: row.created_at })),
      ...(yield* openProposals).map(proposalItem),
      ...freezes,
      ...pendingExports,
      ...bundleWaiting,
    ],
    yield* seenIds,
  )
  return { count: entries.length, ...pushIds([...entries.map((entry) => entry.id), ...proxy.holding]), unread: proxy.unread } satisfies PushWaiting
})

/** The first of `all` that fit in `pushWaitingIdsBytes` of JSON, and whether that left some out. Pure. */
export const pushIds = (all: ReadonlyArray<string>): { readonly ids: ReadonlyArray<string>; readonly partial: boolean } => {
  const ids: Array<string> = []
  let bytes = 2
  for (const id of all) {
    bytes += JSON.stringify(id).length + 1
    if (bytes > pushWaitingIdsBytes) break
    ids.push(id)
  }
  return { ids, partial: ids.length < all.length }
}
