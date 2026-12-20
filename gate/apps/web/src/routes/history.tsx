import { keepPreviousData, useInfiniteQuery, useQuery, useQueryClient } from "@tanstack/react-query"
import { createFileRoute, useNavigate } from "@tanstack/react-router"
import { useCallback, useState } from "react"
import { AuditLog, auditFilters, EndedList, HistoryList } from "../components/Activity"
import { Page } from "../components/Page"
import { sectionSearch, SubTabs } from "../components/SubTabs"
import { ErrorBanner, Loading } from "../components/ui"
import { WorkflowSecrets } from "../components/WorkflowSecrets"
import { type AuditFilter, WorkflowScanStarted } from "../lib/activity-api"
import { errorMessage, postJson } from "../lib/client"
import { reads } from "../lib/reads"
import { onReturn, useReads } from "../ui-flows/flow"

/** History's sub-tabs (C239), Requests first. */
const historyTabs = [
  { id: "requests", name: "Requests" },
  { id: "ended", name: "Ended" },
  { id: "scan", name: "Workflow scan" },
  { id: "audit", name: "Audit log" },
] as const
type HistoryTab = (typeof historyTabs)[number]["id"]
const historySection = sectionSearch(historyTabs.map((t) => t.id))

const auditSearch = (search: Record<string, unknown>): { readonly show?: AuditFilter; readonly agent?: string } => {
  const show = auditFilters.find((f) => f.value === search["show"])?.value
  const agent = typeof search["agent"] === "string" && search["agent"] !== "" ? search["agent"] : undefined
  return {
    ...(show === undefined || show === "all" ? {} : { show }),
    ...(agent === undefined ? {} : { agent }),
  }
}

export const Route = createFileRoute("/history")({
  head: () => ({ meta: [{ title: "History · scro" }] }),
  validateSearch: (search: Record<string, unknown>) => ({ ...historySection(search), ...auditSearch(search) }),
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
  const show: AuditFilter = search.show ?? "all"
  const agent = search.agent ?? ""
  const navigate = useNavigate({ from: Route.fullPath })
  const queries = useQueryClient()
  const activity = useQuery(reads.activity)
  const scan = useQuery(reads.workflowScan)
  // Another filter keeps the list it shows until its own read answers.
  const audit = useInfiniteQuery({ ...reads.audit(show, agent), placeholderData: keepPreviousData })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const failed = [activity, scan, audit].find((read) => read.data === undefined && read.error !== null)
  const shown = error ?? (failed === undefined ? null : errorMessage(failed.error))
  // The first visit waits for every part, so nothing above moves once the page shows.
  const ready = activity.data !== undefined && scan.data !== undefined && audit.data !== undefined

  const load = useCallback(
    () =>
      Promise.all([
        queries.invalidateQueries({ queryKey: reads.activity.queryKey }),
        queries.invalidateQueries({ queryKey: reads.workflowScan.queryKey }),
      ]),
    [queries],
  )
  // R4: as it is when the page comes back into view.
  useReads(onReturn, load)

  const run = (action: () => Promise<unknown>) => {
    setBusy(true)
    setError(null)
    action()
      .then(() => Promise.all([load(), queries.invalidateQueries({ queryKey: ["audit"] })]))
      .catch((cause: unknown) => setError(errorMessage(cause)))
      .finally(() => setBusy(false))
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
                section,
                ...(section === "audit" ? { ...(prev.show === undefined ? {} : { show: prev.show }), ...(prev.agent === undefined ? {} : { agent: prev.agent }) } : {}),
              }),
              replace: true,
            })
          }}
        />
        {shown && <ErrorBanner>{shown}</ErrorBanner>}
        {!ready ? (
          shown ? null : <Loading />
        ) : (
          <>
            {tab === "scan" && (
              <WorkflowSecrets
                scan={scan.data}
                busy={busy}
                onScan={() => run(() => postJson("/api/workflow-scan", {}, WorkflowScanStarted))}
              />
            )}
            {tab === "requests" && <HistoryList history={activity.data.history} />}
            {tab === "ended" && <EndedList ended={activity.data.ended} />}
            {tab === "audit" && (
              <AuditLog
                entries={audit.data.pages.flatMap((page) => page.entries)}
                agents={audit.data.pages[0]?.agents ?? []}
                show={show}
                agent={agent}
                more={audit.hasNextPage}
                busy={busy || audit.isFetchingNextPage}
                onFilter={(nextShow, nextAgent) => {
                  void navigate({
                    search: {
                      section: "audit",
                      ...(nextShow === "all" ? {} : { show: nextShow }),
                      ...(nextAgent === "" ? {} : { agent: nextAgent }),
                    },
                    replace: true,
                  })
                }}
                onMore={() => {
                  audit.fetchNextPage().catch((cause: unknown) => setError(errorMessage(cause)))
                }}
              />
            )}
          </>
        )}
      </div>
    </Page>
  )
}
