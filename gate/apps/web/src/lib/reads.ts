import { infiniteQueryOptions, isServer, QueryClient, queryOptions } from "@tanstack/react-query"
import { Schema } from "effect"
import {
  ActivityReply,
  AuditChainReply,
  AuditReply,
  type AuditFilter,
  type EndedReasonFilter,
  HistoryEndedReply,
  type HistoryOutcomeFilter,
  HistoryRequestsReply,
  WorkflowScanReply,
} from "./activity-api"
import { CloudflareAccounts, KnownCredentials, PasskeyList, PolicyInForce, ProposalList, SessionStatus } from "./api"
import { ApprovalDetail, PushDeviceList, SettingsResponse } from "./approval-api"
import { getJson, RequestFailed } from "./client"
import { signInAgain } from "./landing"
import { NowReply } from "./now-api"
import { UpdateStatusResponse } from "./update-check-api"
import { WaitingReply, waitingId } from "./waiting-api"

// The pages' reads, each with its key in the one query cache (C238). A view
// shows what the cache holds at once and reads again in place: a switch back
// to a view never starts from empty. The cache lives in this page's memory
// only, from its load until the next full load or sign-out; nothing of it
// reaches storage.

export type HistoryRangePreset = "all" | "1h" | "24h" | "7d" | "30d" | "custom"

const rangeDurationsMs: Readonly<Record<Exclude<HistoryRangePreset, "all" | "custom">, number>> = {
  "1h": 60 * 60_000,
  "24h": 24 * 60 * 60_000,
  "7d": 7 * 24 * 60 * 60_000,
  "30d": 30 * 24 * 60 * 60_000,
}

const resolveTimeWindow = (
  range: HistoryRangePreset,
  since: number | undefined,
  until: number | undefined,
): { readonly since?: number; readonly until?: number } => {
  if (range === "all") return {}
  if (range === "custom") {
    return {
      ...(since === undefined ? {} : { since }),
      ...(until === undefined ? {} : { until }),
    }
  }
  return { since: Math.max(0, Date.now() - rangeDurationsMs[range]) }
}

/** A read that answers 401 sends the person to sign in, with this page to come back to (C234). */
const signedIn =
  <T>(read: () => Promise<T>) =>
  async (): Promise<T> => {
    try {
      return await read()
    } catch (cause) {
      if (
        cause instanceof RequestFailed &&
        cause.status === 401 &&
        typeof window !== "undefined" &&
        window.location.pathname !== "/login" &&
        window.location.pathname !== "/signin"
      ) {
        signInAgain()
      }
      throw cause
    }
  }

export const reads = {
  now: queryOptions({ queryKey: ["now"], queryFn: signedIn(() => getJson("/api/now", NowReply)) }),
  /** The waiting list (C253): the Now icon's count, Now's Waiting for you, the overview's count. */
  waiting: queryOptions({ queryKey: ["waiting"], queryFn: signedIn(() => getJson("/api/waiting", WaitingReply)) }),
  session: queryOptions({ queryKey: ["session"], queryFn: () => getJson("/api/session", SessionStatus) }),
  settings: queryOptions({ queryKey: ["settings"], queryFn: signedIn(() => getJson("/api/settings", SettingsResponse)) }),
  update: queryOptions({ queryKey: ["update"], queryFn: signedIn(() => getJson("/api/update", UpdateStatusResponse)) }),
  approval: (id: string) =>
    queryOptions({
      queryKey: ["approval", id],
      queryFn: signedIn(() => getJson(`/api/approval?id=${encodeURIComponent(id)}`, ApprovalDetail)),
    }),
  activity: queryOptions({ queryKey: ["activity"], queryFn: signedIn(() => getJson("/api/activity", ActivityReply)) }),
  workflowScan: queryOptions({
    queryKey: ["workflow-scan"],
    queryFn: signedIn(() => getJson("/api/workflow-scan", WorkflowScanReply)),
  }),
  /** Paginated, filterable approvals across every gate (`GET /api/history/requests`). */
  historyRequests: (filters: {
    readonly range: HistoryRangePreset
    readonly since?: number | undefined
    readonly until?: number | undefined
    readonly agent: string
    readonly gate: string
    readonly outcome: HistoryOutcomeFilter
    readonly q: string
  }) =>
    infiniteQueryOptions({
      queryKey: ["history-requests", filters.range, filters.since ?? null, filters.until ?? null, filters.agent, filters.gate, filters.outcome, filters.q],
      initialPageParam: null,
      queryFn: ({ pageParam }: { readonly pageParam: string | null }) =>
        signedIn(() => {
          const params = new URLSearchParams()
          const window = resolveTimeWindow(filters.range, filters.since, filters.until)
          if (window.since !== undefined) params.set("since", String(window.since))
          if (window.until !== undefined) params.set("until", String(window.until))
          if (filters.agent !== "") params.set("agent", filters.agent)
          if (filters.gate !== "") params.set("gate", filters.gate)
          if (filters.outcome !== "all") params.set("outcome", filters.outcome)
          if (filters.q !== "") params.set("q", filters.q)
          if (pageParam !== null) params.set("before", pageParam)
          const qs = params.toString()
          return getJson(`/api/history/requests${qs === "" ? "" : `?${qs}`}`, HistoryRequestsReply)
        })(),
      getNextPageParam: (last) => last.next,
    }),
  /** Paginated, filterable ended grants across every gate (`GET /api/history/ended`). */
  historyEnded: (filters: {
    readonly range: HistoryRangePreset
    readonly since?: number | undefined
    readonly until?: number | undefined
    readonly agent: string
    readonly gate: string
    readonly reason: EndedReasonFilter
    readonly q: string
  }) =>
    infiniteQueryOptions({
      queryKey: ["history-ended", filters.range, filters.since ?? null, filters.until ?? null, filters.agent, filters.gate, filters.reason, filters.q],
      initialPageParam: null,
      queryFn: ({ pageParam }: { readonly pageParam: string | null }) =>
        signedIn(() => {
          const params = new URLSearchParams()
          const window = resolveTimeWindow(filters.range, filters.since, filters.until)
          if (window.since !== undefined) params.set("since", String(window.since))
          if (window.until !== undefined) params.set("until", String(window.until))
          if (filters.agent !== "") params.set("agent", filters.agent)
          if (filters.gate !== "") params.set("gate", filters.gate)
          if (filters.reason !== "all") params.set("reason", filters.reason)
          if (filters.q !== "") params.set("q", filters.q)
          if (pageParam !== null) params.set("before", pageParam)
          const qs = params.toString()
          return getJson(`/api/history/ended${qs === "" ? "" : `?${qs}`}`, HistoryEndedReply)
        })(),
      getNextPageParam: (last) => last.next,
    }),
  /** The audit log by filter, page by page: each next page is the one before `next`. */
  audit: (filters: {
    readonly show: AuditFilter
    readonly agent: string
    readonly gate?: string
    readonly range?: HistoryRangePreset
    readonly since?: number | undefined
    readonly until?: number | undefined
    readonly q?: string
  }) =>
    infiniteQueryOptions({
      queryKey: [
        "audit",
        filters.show,
        filters.agent,
        filters.gate ?? "",
        filters.range ?? "all",
        filters.since ?? null,
        filters.until ?? null,
        filters.q ?? "",
      ],
      // The newest page names no `before`.
      initialPageParam: null,
      queryFn: ({ pageParam }: { readonly pageParam: number | null }) =>
        signedIn(() => {
          const params = new URLSearchParams({ show: filters.show })
          const window = resolveTimeWindow(filters.range ?? "all", filters.since, filters.until)
          if (window.since !== undefined) params.set("since", String(window.since))
          if (window.until !== undefined) params.set("until", String(window.until))
          if (filters.agent !== "") params.set("agent", filters.agent)
          if (filters.gate !== undefined && filters.gate !== "") params.set("gate", filters.gate)
          if (filters.q !== undefined && filters.q !== "") params.set("q", filters.q)
          if (pageParam !== null) params.set("before", String(pageParam))
          return getJson(`/api/audit?${params.toString()}`, AuditReply)
        })(),
      getNextPageParam: (last) => last.next,
    }),
  auditChain: queryOptions({
    queryKey: ["audit-chain"],
    queryFn: signedIn(() => getJson("/api/audit/chain", AuditChainReply)),
  }),
  proposals: queryOptions({ queryKey: ["proposals"], queryFn: signedIn(() => getJson("/api/proposals", ProposalList)) }),
  proposal: (id: string) =>
    queryOptions({
      queryKey: ["proposal", id],
      queryFn: signedIn(() => getJson(`/api/proposal?id=${encodeURIComponent(id)}`, Schema.Unknown)),
    }),
  policy: queryOptions({ queryKey: ["policy"], queryFn: signedIn(() => getJson("/api/policy", PolicyInForce)) }),
  gatePolicy: <T>(gate: string, schema: Schema.Codec<T, unknown>) =>
    queryOptions({
      queryKey: ["policy", gate],
      queryFn: signedIn(() => getJson(`/api/policy?gate=${encodeURIComponent(gate)}`, schema)),
    }),
  credentials: queryOptions({
    queryKey: ["credentials"],
    queryFn: signedIn(() => getJson("/api/credentials", KnownCredentials)),
  }),
  cloudflareAccounts: (credential: string) =>
    queryOptions({
      queryKey: ["cloudflare-accounts", credential],
      queryFn: signedIn(() =>
        getJson(`/api/cloudflare/accounts?credential=${encodeURIComponent(credential)}`, CloudflareAccounts),
      ),
    }),
  passkeys: queryOptions({ queryKey: ["passkeys"], queryFn: signedIn(() => getJson("/api/passkeys", PasskeyList)) }),
  pushDevices: queryOptions({
    queryKey: ["push-devices"],
    queryFn: signedIn(() => getJson("/api/push/devices", PushDeviceList)),
  }),
}

/**
 * One cache per page load. Every mount reads again (`staleTime` 0) while it
 * shows what the cache holds; a failed read is not retried, as before. A
 * page's own `useReads` reads again when it comes back into view, which also
 * counts `pageshow`, so the cache's own focus and reconnect reads are off.
 * On the server a render reads nothing and its cache keeps no timer: a
 * 30-minute one would hold the process open after SIGTERM.
 */
export const newQueryClient = (): QueryClient =>
  new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 0,
        gcTime: isServer ? Number.POSITIVE_INFINITY : 30 * 60_000,
        retry: false,
        refetchOnWindowFocus: false,
        refetchOnReconnect: false,
      },
    },
  })

/** The waiting list without the items of `ids`, as the app knows it before the server says so. */
export const withoutWaiting = (client: QueryClient, ids: ReadonlyArray<string>): void => {
  client.setQueryData(reads.waiting.queryKey, (list) => {
    if (list === undefined) return list
    const items = list.items.filter((item) => !ids.includes(item.id))
    return { ...list, count: list.count - (list.items.length - items.length), items }
  })
}

/**
 * After a decision on an approval: the approval's detail as read, and the
 * waiting list without it, so a switch to Now shows it gone at once; Now
 * then reads both again in place. Every other approval the cache holds was
 * read before the decision, which can change what its page says, such as a
 * first time on a repo, so the cache drops it: the next request shows once
 * its own read answers, and nothing above Approve moves after it shows (C292).
 */
export const decided = (client: QueryClient, detail: ApprovalDetail): void => {
  client.setQueryData(reads.approval(detail.id).queryKey, detail)
  if (detail.status === "pending") return
  client.removeQueries({ queryKey: ["approval"], predicate: (query) => query.queryKey[1] !== detail.id })
  withoutWaiting(client, [waitingId.approval(detail.id)])
  void client.invalidateQueries({ queryKey: reads.waiting.queryKey })
  void client.invalidateQueries({ queryKey: reads.now.queryKey })
}
