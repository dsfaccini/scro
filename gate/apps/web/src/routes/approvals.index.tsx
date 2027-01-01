import { useQuery, useQueryClient } from "@tanstack/react-query"
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router"
import { useCallback, useEffect, useState } from "react"
import { StopEveryAgent } from "../components/AgentBlock"
import { DecidedLine } from "../components/DecidedLine"
import { LiftStatus, useLift } from "../components/Lift"
import { AllowedSection, BlockedSection, useViewed, WaitingSection } from "../components/Now"
import { Page } from "../components/Page"
import { Loading } from "../components/Loader"
import { ErrorBanner } from "../components/ui"
import { ResolveStatus, useResolve } from "../components/Resolve"
import { sectionSearch, SubTabs } from "../components/SubTabs"
import { UpdateNoticeSection } from "../components/UpdateNoticeRow"
import { afterSearch } from "../lib/after-decision"
import { Ok } from "../lib/api"
import { errorMessage, postJson } from "../lib/client"
import { type NowAllowed, type NowNo } from "../lib/now-api"
import { reads, withoutWaiting } from "../lib/reads"
import { orderWaiting, waitingId, type WaitingItem } from "../lib/waiting-api"
import { onReturn, useReads } from "../ui-flows/flow"
import { type LiftTarget, sameTarget } from "../ui-flows/lift"

// Now (docs/design/in-force-now.md §3.1, C226) keeps the queue's address,
// /approvals, so notifications, return paths and C217's moving on still land.
/** Now's parts, each a sub-tab (C509): what waits for the person opens first. */
const nowTabs = [
  { id: "waiting", name: "Waiting" },
  { id: "allowed", name: "Allowed" },
  { id: "blocked", name: "Blocked" },
] as const
type NowTab = (typeof nowTabs)[number]["id"]
const nowSection = sectionSearch(nowTabs.map((t) => t.id))

export const Route = createFileRoute("/approvals/")({
  head: () => ({ meta: [{ title: "Now · scro" }] }),
  validateSearch: (search: Record<string, unknown>) => ({ ...afterSearch(search), ...nowSection(search) }),
  component: Now,
})

/** How many of the requests that wait the page reads before a tap: on a slow link each is a few KB. */
const prefetchedApprovals = 3

const sameYes = (a: NowAllowed, b: NowAllowed) => a.kind === b.kind && a.id === b.id
const sameNo = (a: NowNo, b: NowNo) =>
  a.kind === "deny" && b.kind === "deny" ? a.approvalId === b.approvalId : a.kind === b.kind && JSON.stringify(a) === JSON.stringify(b)

/**
 * What waits for the person, what is allowed for now and what is blocked for
 * now: everything beyond the policy, each part a sub-tab with its count
 * (C509), each row with the one button that ends it (R1). Waiting for you is
 * the waiting list (C253). A row the person ended, or viewed, stays, saying
 * so, until the page is left.
 */
function Now() {
  const { after, section } = Route.useSearch()
  const tab: NowTab = section ?? "waiting"
  const navigate = useNavigate({ from: Route.fullPath })
  const queries = useQueryClient()
  const read = useQuery(reads.now)
  const waitingRead = useQuery(reads.waiting)
  const decided = useQuery({ ...reads.approval(after ?? ""), enabled: after !== undefined })
  const now = read.data ?? null
  const waiting = waitingRead.data ?? null
  const [endedYes, setEndedYes] = useState<ReadonlyArray<NowAllowed>>([])
  const [endedNo, setEndedNo] = useState<ReadonlyArray<NowNo>>([])
  /** The rows viewed on this visit, which the list no longer counts. */
  const [viewed, setViewed] = useState<ReadonlyArray<WaitingItem>>([])
  const failed = [read, waitingRead].find((r) => r.data === undefined && r.error !== null)
  const error = failed === undefined ? null : errorMessage(failed.error)

  const load = useCallback(() => Promise.all([read.refetch(), waitingRead.refetch()]), [read, waitingRead])
  // R4: as it is when the page comes back into view: a request decided, a block or freeze lifted elsewhere.
  useReads(onReturn, load)

  /** A lift's read: Now and the waiting list again, which say whether the block, freeze or lock is still in force. */
  const stillThere = useCallback(async (target: LiftTarget) => {
    const [read, list] = await Promise.all([queries.fetchQuery(reads.now), queries.fetchQuery(reads.waiting)])
    const asked = list.items.some((item) => item.kind === "unfreeze" && sameTarget(target, { _tag: "Freeze", ...item.freeze }))
    return (
      asked ||
      read.blocked.some((no) => {
        switch (no.kind) {
          case "block":
            return sameTarget(target, { _tag: "Block", agentId: no.agentId })
          case "instance-block":
            return sameTarget(target, { _tag: "Block", agentId: no.agentId, instanceId: no.instanceId })
          case "freeze":
            return sameTarget(target, { _tag: "Freeze", ...no.freeze })
          case "lock":
            return sameTarget(target, { _tag: "Lock", since: no.since })
          case "deny":
            return false
        }
      })
    )
  }, [])
  const lift = useLift(stillThere)
  /** A hand-off's read: the waiting list again, which says whether the item still waits. */
  const stillWaiting = useCallback(async (id: string) => (await queries.fetchQuery(reads.waiting)).items.some((item) => item.id === id), [])
  const resolve = useResolve(stillWaiting)
  const see = useCallback(
    (ids: ReadonlyArray<string>) => {
      const items = (queries.getQueryData(reads.waiting.queryKey)?.items ?? []).filter((item) => ids.includes(item.id))
      postJson("/api/waiting/seen", { ids }, Ok).then(
        () => {
          setViewed((list) => [...list, ...items.filter((item) => !list.some((v) => v.id === item.id))])
          withoutWaiting(queries, ids)
        },
        () => undefined,
      )
    },
    [queries],
  )
  const viewedRef = useViewed(see)
  const [keepError, setKeepError] = useState<string | null>(null)
  const [keeping, setKeeping] = useState(false)
  const busy = lift.opening || resolve.opening || keeping
  /** Rejects a request to remove a bundle template: its row leaves at once, then the list is read again. */
  const keepTemplate = (removalId: string) => {
    setKeepError(null)
    setKeeping(true)
    postJson("/api/bundles/removals/reject", { removalId }, Ok).then(
      () => withoutWaiting(queries, [waitingId.bundleRemove(removalId)]),
      (cause: unknown) => setKeepError(errorMessage(cause)),
    ).finally(() => {
      setKeeping(false)
      void queries.invalidateQueries({ queryKey: reads.waiting.queryKey })
    })
  }
  const reload = () => {
    void queries.invalidateQueries({ queryKey: reads.now.queryKey })
  }
  // The first visit shows its rows at once with what the page starts with, the line of what was just decided.
  const ready = now !== null && waiting !== null && (after === undefined || decided.isFetched)
  // The first requests that wait are read before the tap, so one opens at once (C238).
  useEffect(() => {
    for (const item of (waiting?.items ?? []).filter((i) => i.kind === "approval").slice(0, prefetchedApprovals)) {
      void queries.prefetchQuery({ ...reads.approval(item.approval.id), staleTime: 60_000 })
    }
  }, [waiting, queries])

  const allowed =
    now === null
      ? []
      : [...now.allowed, ...endedYes.filter((e) => !now.allowed.some((a) => sameYes(a, e)))].toSorted((a, b) =>
          a.agentId === b.agentId ? a.until - b.until : a.agentId < b.agentId ? -1 : 1,
        )
  const blocked = now === null ? [] : [...now.blocked, ...endedNo.filter((e) => !now.blocked.some((b) => sameNo(b, e)))]
  const waitingItems =
    waiting === null ? [] : orderWaiting([...waiting.items, ...viewed.filter((v) => !waiting.items.some((i) => i.id === v.id))], new Set())
  const allowedCount = now === null ? 0 : now.allowed.filter((a) => !endedYes.some((e) => sameYes(a, e))).length
  const blockedCount = now === null ? 0 : now.blocked.filter((b) => !endedNo.some((e) => sameNo(b, e))).length
  const counts: Record<NowTab, number> = { waiting: waiting?.count ?? 0, allowed: allowedCount, blocked: blockedCount }

  return (
    <Page>
      {/* The Now tab names the page, so its title is for a screen reader only (C506). */}
      <h1 className="visually-hidden">Now</h1>
      {ready && (
        <SubTabs
          label="Now sections"
          tabs={nowTabs.map((t) => ({ ...t, ...(counts[t.id] > 0 ? { count: counts[t.id] } : {}) }))}
          current={tab}
          onPick={(picked) => void navigate({ search: (prev) => ({ ...prev, section: picked }), replace: true })}
        />
      )}
      {after !== undefined && <DecidedLine id={after} />}
      <div className="stack now-view">
        <div {...lift.root} className="flow">
          <LiftStatus lift={lift.state} onCheck={lift.check} />
        </div>
        <div {...resolve.root} className="flow">
          <ResolveStatus resolve={resolve.state} onCheck={resolve.check} />
        </div>
        {error && <ErrorBanner>{error}</ErrorBanner>}
        {keepError && <ErrorBanner>{keepError}</ErrorBanner>}
        {!ready && !error && <Loading page />}
        {now !== null && waiting !== null && ready && (
          <>
            {tab === "waiting" && (
              <>
                <WaitingSection
                  items={waitingItems}
                  count={waiting.count}
                  seen={new Set(viewed.map((v) => v.id))}
                  busy={busy}
                  now={Date.now()}
                  viewed={viewedRef}
                  onResolve={resolve.resolve}
                  onUnfreeze={(freeze) => lift.lift({ _tag: "Freeze", ...freeze })}
                  onKeepTemplate={keepTemplate}
                />
                {waiting.updateNotice !== undefined && waiting.updateNotice !== null && (
                  <UpdateNoticeSection notice={waiting.updateNotice} />
                )}
              </>
            )}
            {tab === "allowed" && (
              <AllowedSection
                allowed={allowed}
                count={allowedCount}
                onEnded={(yes) => {
                  setEndedYes((list) => [...list, yes])
                  reload()
                }}
              />
            )}
            {tab === "blocked" && (
              <BlockedSection
                blocked={blocked}
                count={blockedCount}
                busy={busy}
                onLift={(no) =>
                  lift.lift(
                    no.kind === "block"
                      ? { _tag: "Block", agentId: no.agentId }
                      : no.kind === "instance-block"
                        ? { _tag: "Block", agentId: no.agentId, instanceId: no.instanceId }
                        : no.kind === "freeze"
                          ? { _tag: "Freeze", ...no.freeze }
                          : { _tag: "Lock", since: no.since },
                  )
                }
                onEnded={(no) => {
                  setEndedNo((list) => [...list, no])
                  reload()
                }}
              />
            )}
            <StopEveryAgent vaultUrl={now.vaultUrl} />
            <details className="about-end">
              <summary>About Now</summary>
              <p>
                Requests waiting for you, temporary allowances, and active blocks.{" "}
                <Link to="/policy">Everything else follows your policy.</Link>
              </p>
            </details>
          </>
        )}
      </div>
    </Page>
  )
}
