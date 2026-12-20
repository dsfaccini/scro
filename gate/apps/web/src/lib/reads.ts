import { infiniteQueryOptions, isServer, QueryClient, queryOptions } from "@tanstack/react-query"
import { Schema } from "effect"
import { ActivityReply, AuditReply, type AuditFilter, WorkflowScanReply } from "./activity-api"
import { CloudflareAccounts, KnownCredentials, PasskeyList, PolicyInForce, ProposalList, SessionStatus } from "./api"
import { ApprovalDetail, PushDeviceList, SettingsRequest } from "./approval-api"
import { getJson, RequestFailed } from "./client"
import { signInAgain } from "./landing"
import { NowReply } from "./now-api"
import { WaitingReply, waitingId } from "./waiting-api"

// The pages' reads, each with its key in the one query cache (C238). A view
// shows what the cache holds at once and reads again in place: a switch back
// to a view never starts from empty. The cache lives in this page's memory
// only, from its load until the next full load or sign-out; nothing of it
// reaches storage.

/** A read that answers 401 sends the person to sign in, with this page to come back to (C234). */
const signedIn =
  <T>(read: () => Promise<T>) =>
  async (): Promise<T> => {
    try {
      return await read()
    } catch (cause) {
      if (cause instanceof RequestFailed && cause.status === 401) signInAgain()
      throw cause
    }
  }

export const reads = {
  now: queryOptions({ queryKey: ["now"], queryFn: signedIn(() => getJson("/api/now", NowReply)) }),
  /** The waiting list (C253): the Now icon's count, Now's Waiting for you, the overview's count. */
  waiting: queryOptions({ queryKey: ["waiting"], queryFn: signedIn(() => getJson("/api/waiting", WaitingReply)) }),
  session: queryOptions({ queryKey: ["session"], queryFn: () => getJson("/api/session", SessionStatus) }),
  settings: queryOptions({ queryKey: ["settings"], queryFn: signedIn(() => getJson("/api/settings", SettingsRequest)) }),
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
  /** The audit log by filter, page by page: each next page is the one before `next`. */
  audit: (show: AuditFilter, agent: string) =>
    infiniteQueryOptions({
      queryKey: ["audit", show, agent],
      // The newest page names no `before`.
      initialPageParam: null,
      queryFn: ({ pageParam }: { readonly pageParam: number | null }) =>
        signedIn(() => {
          const params = new URLSearchParams({ show })
          if (agent !== "") params.set("agent", agent)
          if (pageParam !== null) params.set("before", String(pageParam))
          return getJson(`/api/audit?${params.toString()}`, AuditReply)
        })(),
      getNextPageParam: (last) => last.next,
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
