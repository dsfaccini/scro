import { keepPreviousData, useInfiniteQuery, useQuery, useQueryClient } from "@tanstack/react-query"
import { createFileRoute, useNavigate } from "@tanstack/react-router"
import { useCallback, useState } from "react"
import {
  AuditChainStatus,
  AuditLog,
  auditFilters,
  EndedList,
  endedReasonOptions,
  HistoryFilterBar,
  HistoryList,
  historyOutcomeOptions,
  historyRangeOptions,
} from "../components/Activity"
import { Page } from "../components/Page"
import { sectionSearch, SubTabs } from "../components/SubTabs"
import { Loading } from "../components/Loader"
import { ErrorBanner } from "../components/ui"
import { WorkflowSecrets } from "../components/WorkflowSecrets"
import { ActionExecutionsReply, type AuditFilter, type EndedReasonFilter, type HistoryOutcomeFilter, WorkflowScanStarted } from "../lib/activity-api"
import { errorMessage, getJson, postJson } from "../lib/client"
import { type HistoryRangePreset, reads } from "../lib/reads"
import { onReturn, useReads } from "../ui-flows/flow"

const executionStateLabels: Readonly<Record<string, string>> = {
  succeeded: "Succeeded",
  succeeded_reconciled: "Succeeded (reconciled)",
  conflict: "Conflict",
  refused_pre_exec: "Refused before execution",
  failed_safe: "Failed",
  outcome_unknown: "Outcome unknown",
  dispatched: "In flight",
}

/** What became of an SSH login: scro sees its signature, never whether the server took it. */
const sshStateLabels: Readonly<Record<string, string>> = {
  succeeded: "Login signed",
  refused_pre_exec: "Login not signed",
  outcome_unknown: "Unknown whether signed",
  dispatched: "In flight",
}

/** History's sub-tabs (C239), Requests first. */
const historyTabs = [
  { id: "requests", name: "Requests" },
  { id: "executions", name: "Executions" },
  { id: "ended", name: "Ended" },
  { id: "scan", name: "Workflow scan" },
  { id: "audit", name: "Audit log" },
] as const
type HistoryTab = (typeof historyTabs)[number]["id"]
const historySection = sectionSearch(historyTabs.map((t) => t.id))

type HistorySearchParams = {
  readonly section?: HistoryTab
  readonly range?: HistoryRangePreset
  readonly since?: number | undefined
  readonly until?: number | undefined
  readonly agent?: string
  readonly gate?: string
  readonly q?: string
  readonly outcome?: HistoryOutcomeFilter
  readonly reason?: EndedReasonFilter
  readonly show?: AuditFilter
}

const parseSearchMillis = (value: unknown): number | undefined => {
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return value
  if (typeof value === "string" && /^\d+$/.test(value)) {
    const parsed = Number(value)
    if (Number.isSafeInteger(parsed) && parsed >= 0) return parsed
  }
  return undefined
}

const parseHistorySearch = (search: Record<string, unknown>): HistorySearchParams => {
  const section = historySection(search)
  const range = historyRangeOptions.find((option) => option.value === search["range"])?.value
  const since = range === "custom" ? parseSearchMillis(search["since"]) : undefined
  const until = range === "custom" ? parseSearchMillis(search["until"]) : undefined
  const agent = typeof search["agent"] === "string" && search["agent"].trim() !== "" ? search["agent"].trim().toLowerCase() : undefined
  const rawGate = typeof search["gate"] === "string" ? search["gate"].trim() : ""
  const gate = /^[a-z][a-z0-9-]{0,31}$/.test(rawGate) ? rawGate : undefined
  const rawQ = typeof search["q"] === "string" ? search["q"].trim() : ""
  const q = rawQ !== "" && rawQ.length <= 128 ? rawQ : undefined
  const outcome = historyOutcomeOptions.find((option) => option.value === search["outcome"])?.value
  const reason = endedReasonOptions.find((option) => option.value === search["reason"])?.value
  const show = auditFilters.find((option) => option.value === search["show"])?.value
  return {
    ...section,
    ...(range === undefined || range === "all" ? {} : { range }),
    ...(since === undefined ? {} : { since }),
    ...(until === undefined ? {} : { until }),
    ...(agent === undefined ? {} : { agent }),
    ...(gate === undefined ? {} : { gate }),
    ...(q === undefined ? {} : { q }),
    ...(outcome === undefined || outcome === "all" ? {} : { outcome }),
    ...(reason === undefined || reason === "all" ? {} : { reason }),
    ...(show === undefined || show === "all" ? {} : { show }),
  }
}

export const Route = createFileRoute("/history")({
  head: () => ({ meta: [{ title: "History · scro" }] }),
  validateSearch: parseHistorySearch,
  component: History,
})

/**
 * What happened (in-force-now §3.4, C226): what was asked and how it ended,
 * the yeses for a while that ended and why, the workflow scan and the audit
 * log. It lists nothing in force: that is the Now page's (R1).
 */
function History() {
  const search = Route.useSearch()
  const tab: HistoryTab = search.section ?? "requests"
  const range: HistoryRangePreset = search.range ?? "all"
  const since = range === "custom" ? search.since : undefined
  const until = range === "custom" ? search.until : undefined
  const agent = search.agent ?? ""
  const gate = search.gate ?? ""
  const q = search.q ?? ""
  const outcome: HistoryOutcomeFilter = search.outcome ?? "all"
  const reason: EndedReasonFilter = search.reason ?? "all"
  const show: AuditFilter = search.show ?? "all"
  const navigate = useNavigate({ from: Route.fullPath })
  const queries = useQueryClient()

  // Each sub-tab loads on demand so opening Requests does not block on scan or audit.
  const requests = useInfiniteQuery({
    ...reads.historyRequests({ range, since, until, agent, gate, outcome, q }),
    enabled: tab === "requests",
    placeholderData: keepPreviousData,
  })
  const ended = useInfiniteQuery({
    ...reads.historyEnded({ range, since, until, agent, gate, reason, q }),
    enabled: tab === "ended",
    placeholderData: keepPreviousData,
  })
  const scan = useQuery({
    ...reads.workflowScan,
    enabled: tab === "scan",
  })
  const executions = useQuery({
    queryKey: ["history-executions"],
    queryFn: () => getJson("/api/history/executions", ActionExecutionsReply),
    enabled: tab === "executions",
  })
  const audit = useInfiniteQuery({
    ...reads.audit({ show, agent, gate, range, since, until, q }),
    enabled: tab === "audit",
    placeholderData: keepPreviousData,
  })
  const auditChain = useQuery({
    ...reads.auditChain,
    enabled: tab === "audit",
  })

  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const activeRead =
    tab === "requests" ? requests : tab === "executions" ? executions : tab === "ended" ? ended : tab === "scan" ? scan : audit
  const failed = activeRead.data === undefined && activeRead.error !== null ? activeRead.error : null
  const shown = error ?? (failed === null ? null : errorMessage(failed))

  const sharedParams = (prev: HistorySearchParams): HistorySearchParams => ({
    ...(prev.range === undefined || prev.range === "all" ? {} : { range: prev.range }),
    ...(prev.range === "custom" && prev.since !== undefined ? { since: prev.since } : {}),
    ...(prev.range === "custom" && prev.until !== undefined ? { until: prev.until } : {}),
    ...(prev.agent === undefined ? {} : { agent: prev.agent }),
    ...(prev.gate === undefined ? {} : { gate: prev.gate }),
    ...(prev.q === undefined ? {} : { q: prev.q }),
  })

  const updateSearch = useCallback(
    (patch: Partial<HistorySearchParams>) => {
      void navigate({
        search: (prev) => {
          const merged: HistorySearchParams = { ...prev, ...patch }
          const nextRange = merged.range ?? "all"
          return {
            ...(merged.section === undefined || merged.section === "requests" ? {} : { section: merged.section }),
            ...(nextRange === "all" ? {} : { range: nextRange }),
            ...(nextRange === "custom" && merged.since !== undefined ? { since: merged.since } : {}),
            ...(nextRange === "custom" && merged.until !== undefined ? { until: merged.until } : {}),
            ...(merged.agent === undefined || merged.agent === "" ? {} : { agent: merged.agent }),
            ...(merged.gate === undefined || merged.gate === "" ? {} : { gate: merged.gate }),
            ...(merged.q === undefined || merged.q.trim() === "" ? {} : { q: merged.q.trim() }),
            ...(merged.section === undefined || merged.section === "requests"
              ? merged.outcome === undefined || merged.outcome === "all"
                ? {}
                : { outcome: merged.outcome }
              : {}),
            ...(merged.section === "ended"
              ? merged.reason === undefined || merged.reason === "all"
                ? {}
                : { reason: merged.reason }
              : {}),
            ...(merged.section === "audit"
              ? merged.show === undefined || merged.show === "all"
                ? {}
                : { show: merged.show }
              : {}),
          }
        },
        replace: true,
      })
    },
    [navigate],
  )

  const clearFilters = useCallback(() => {
    void navigate({
      search: (prev) => (prev.section === undefined || prev.section === "requests" ? {} : { section: prev.section }),
      replace: true,
    })
  }, [navigate])

  const load = useCallback(
    () =>
      Promise.all([
        queries.invalidateQueries({ queryKey: ["history-requests"] }),
        queries.invalidateQueries({ queryKey: ["history-executions"] }),
        queries.invalidateQueries({ queryKey: ["history-ended"] }),
        queries.invalidateQueries({ queryKey: reads.workflowScan.queryKey }),
        queries.invalidateQueries({ queryKey: ["audit"] }),
        queries.invalidateQueries({ queryKey: reads.auditChain.queryKey }),
      ]),
    [queries],
  )
  // R4: as it is when the page comes back into view.
  useReads(onReturn, load)

  const run = (action: () => Promise<unknown>) => {
    setBusy(true)
    setError(null)
    action()
      .then(() => load())
      .catch((cause: unknown) => setError(errorMessage(cause)))
      .finally(() => setBusy(false))
  }

  const hasSharedFilters = range !== "all" || agent !== "" || gate !== "" || q !== ""
  const hasFilters =
    hasSharedFilters ||
    (tab === "requests" && outcome !== "all") ||
    (tab === "ended" && reason !== "all") ||
    (tab === "audit" && show !== "all")

  const onSearch = useCallback((nextQ: string) => updateSearch({ q: nextQ }), [updateSearch])
  const onRange = useCallback(
    (nextRange: HistoryRangePreset, nextSince?: number, nextUntil?: number) =>
      updateSearch({ range: nextRange, since: nextSince, until: nextUntil }),
    [updateSearch],
  )
  const onAgent = useCallback((nextAgent: string) => updateSearch({ agent: nextAgent }), [updateSearch])
  const onGate = useCallback((nextGate: string) => updateSearch({ gate: nextGate }), [updateSearch])

  const filterAgents =
    tab === "requests"
      ? (requests.data?.pages[0]?.agents ?? [])
      : tab === "ended"
        ? (ended.data?.pages[0]?.agents ?? [])
        : (audit.data?.pages[0]?.agents ?? [])

  const filterGates =
    tab === "requests"
      ? (requests.data?.pages[0]?.gates ?? [])
      : tab === "ended"
        ? (ended.data?.pages[0]?.gates ?? [])
        : (audit.data?.pages[0]?.gates ?? [])

  const tabControl =
    tab === "requests"
      ? {
          label: "Outcome",
          value: outcome,
          defaultValue: "all",
          options: historyOutcomeOptions,
          onChange: (value: string) => {
            const picked = historyOutcomeOptions.find((option) => option.value === value)?.value
            if (picked !== undefined) updateSearch({ outcome: picked })
          },
        }
      : tab === "ended"
        ? {
            label: "Ended by",
            value: reason,
            defaultValue: "all",
            options: endedReasonOptions,
            onChange: (value: string) => {
              const picked = endedReasonOptions.find((option) => option.value === value)?.value
              if (picked !== undefined) updateSearch({ reason: picked })
            },
          }
        : {
            label: "Show",
            value: show,
            defaultValue: "all",
            options: auditFilters,
            onChange: (value: string) => {
              const picked = auditFilters.find((option) => option.value === value)?.value
              if (picked !== undefined) updateSearch({ show: picked })
            },
          }

  return (
    <Page title="History" about="What your agents asked and how it ended, what you allowed that ended, and everything scro recorded.">
      <div className="stack">
        <SubTabs
          label="History sections"
          tabs={historyTabs}
          current={tab}
          onPick={(section) => {
            void navigate({
              search: (prev) => ({
                ...(section === "requests" ? {} : { section }),
                ...(section === "scan" ? {} : sharedParams(prev)),
              }),
              replace: true,
            })
          }}
        />
        {tab !== "scan" && tab !== "executions" && (
          <HistoryFilterBar
            q={q}
            range={range}
            since={since}
            until={until}
            agent={agent}
            gate={gate}
            agents={filterAgents}
            gates={filterGates}
            tabControl={tabControl}
            onSearch={onSearch}
            onRange={onRange}
            onAgent={onAgent}
            onGate={onGate}
          />
        )}
        {shown && <ErrorBanner>{shown}</ErrorBanner>}
        {tab === "scan" &&
          (scan.data === undefined ? (
            shown ? null : <Loading />
          ) : (
            <WorkflowSecrets
              scan={scan.data}
              busy={busy}
              onScan={() => run(() => postJson("/api/workflow-scan", {}, WorkflowScanStarted))}
            />
          ))}
        {tab === "executions" &&
          (executions.data === undefined ? (
            shown ? null : <Loading />
          ) : executions.data.items.length === 0 ? (
            <p className="hint">No action execution receipts recorded yet.</p>
          ) : (
            <ul className="list" aria-label="Execution receipts">
              {executions.data.items.map((item) => (
                <li key={item.actionId} className="card">
                  <div className="item-main">
                    <p className="item-title">
                      <code translate="no">{item.targetId}/{item.operationId}</code>
                      {" · "}
                      <span>{(item.gate === "ssh" ? sshStateLabels : executionStateLabels)[item.state] ?? item.state}</span>
                    </p>
                    <p className="meta" translate="no">
                      {item.agentId} · role {item.requestedRole} · {item.resourceRef} · policy v{item.policyVersion}
                      {` · op ${item.opSha256.slice(0, 12)} · ${item.gate === "ssh" ? "signature" : "sql"} ${item.sqlRevision}`}
                      {item.rowCount !== null ? ` · ${item.rowCount} ${item.rowCount === 1 ? "row" : "rows"}` : ""}
                      {item.durationMs !== null ? ` · ${item.durationMs} ms` : ""}
                      {item.refusalReason !== null ? ` · reason ${item.refusalReason}` : ""}
                    </p>
                  </div>
                </li>
              ))}
            </ul>
          ))}
        {tab === "requests" &&
          (requests.data === undefined ? (
            shown ? null : <Loading />
          ) : (
            <HistoryList
              history={requests.data.pages.flatMap((page) => page.items)}
              filtered={hasFilters}
              more={requests.hasNextPage}
              busy={busy || requests.isFetchingNextPage || requests.isPlaceholderData}
              onClearFilters={clearFilters}
              onMore={() => {
                requests.fetchNextPage().catch((cause: unknown) => setError(errorMessage(cause)))
              }}
            />
          ))}
        {tab === "ended" &&
          (ended.data === undefined ? (
            shown ? null : <Loading />
          ) : (
            <EndedList
              ended={ended.data.pages.flatMap((page) => page.items)}
              filtered={hasFilters}
              more={ended.hasNextPage}
              busy={busy || ended.isFetchingNextPage || ended.isPlaceholderData}
              onClearFilters={clearFilters}
              onMore={() => {
                ended.fetchNextPage().catch((cause: unknown) => setError(errorMessage(cause)))
              }}
            />
          ))}
        {tab === "audit" &&
          (audit.data === undefined ? (
            shown ? null : <Loading />
          ) : (
            <div className="stack">
              {auditChain.data !== undefined && <AuditChainStatus chain={auditChain.data} />}
              <AuditLog
                entries={audit.data.pages.flatMap((page) => page.entries)}
                filtered={hasFilters}
                more={audit.hasNextPage}
                busy={busy || audit.isFetchingNextPage || audit.isPlaceholderData}
                onClearFilters={clearFilters}
                onMore={() => {
                  audit.fetchNextPage().catch((cause: unknown) => setError(errorMessage(cause)))
                }}
              />
            </div>
          ))}
      </div>
    </Page>
  )
}
