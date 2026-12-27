import { AuditExportAgents, AuditExportGates, AuditExportKind, AuditExportRequestedScope, AuditExportStatus, revealInvisible } from "@scro/core"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { createFileRoute, Link } from "@tanstack/react-router"
import { Schema } from "effect"
import { useState } from "react"
import { DisplayHint } from "../components/AgentBlock"
import { AgentText } from "../components/AgentText"
import { Page } from "../components/Page"
import { Loading } from "../components/Loader"
import { Banner, Button, Card, ErrorBanner } from "../components/ui"
import { errorMessage, getJson, httpVaultUrl, postJson } from "../lib/client"
import { formatTime } from "../lib/time"

export const Route = createFileRoute("/audit-exports/$id")({
  head: () => ({ meta: [{ title: "Audit export · scro" }] }),
  component: AuditExportPage,
})

const ExportUiReply = Schema.Struct({
  export: Schema.Struct({
    id: Schema.String,
    agentId: Schema.String,
    instanceId: Schema.NullOr(Schema.String),
    displayHint: Schema.NullOr(Schema.String),
    status: AuditExportStatus,
    requestedScope: AuditExportRequestedScope,
    approvedScope: Schema.NullOr(
      Schema.Struct({
        agents: AuditExportAgents,
        gates: AuditExportGates,
        kinds: Schema.Array(AuditExportKind),
        since: Schema.NullOr(Schema.Int),
        until: Schema.Int,
        includeDenyReasons: Schema.Boolean,
      }),
    ),
    snapshotAt: Schema.NullOr(Schema.Int),
    createdAt: Schema.Int,
    deadline: Schema.Int,
    decidedAt: Schema.NullOr(Schema.Int),
    collectedAt: Schema.NullOr(Schema.Int),
    collectedRows: Schema.NullOr(Schema.Int),
  }),
  vaultUrl: Schema.NullOr(Schema.String),
})

const DenyReply = Schema.Struct({ id: Schema.String, status: AuditExportStatus })

function AuditExportPage() {
  const { id } = Route.useParams()
  const queryClient = useQueryClient()
  const [denying, setDenying] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const query = useQuery({
    queryKey: ["audit-export", id],
    queryFn: () => getJson(`/api/audit-exports/${encodeURIComponent(id)}`, ExportUiReply),
  })

  const deny = async () => {
    setDenying(true)
    setError(null)
    try {
      await postJson("/api/audit-exports/deny", { exportId: id }, DenyReply)
      await queryClient.invalidateQueries({ queryKey: ["audit-export", id] })
      await queryClient.invalidateQueries({ queryKey: ["waiting"] })
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setDenying(false)
    }
  }

  return (
    <Page title="Audit export request">
      {query.isLoading && <Loading page />}
      {query.isError && <ErrorBanner>{errorMessage(query.error)}</ErrorBanner>}
      {query.data !== undefined && (() => {
        const exp = query.data.export
        const req = exp.requestedScope
        const machines = req.agents === "all" ? "All machines" : req.agents === "self" ? exp.agentId : req.agents.join(", ")
        const gates = req.gates === "all" ? "All gates" : req.gates.join(", ")
        const reviewHref = httpVaultUrl(query.data.vaultUrl)?.href ?? null
        return (
          <div className="stack">
            {error !== null && <ErrorBanner>{error}</ErrorBanner>}
            <Card title="Requester">
              <div className="stack stack-sm">
                <p>
                  Machine: <code>{revealInvisible(exp.agentId)}</code>
                  {exp.displayHint !== null && (
                    <>
                      {" "}
                      <DisplayHint hint={exp.displayHint} />
                    </>
                  )}
                </p>
                {exp.instanceId !== null && (
                  <p>
                    Session: <code>{revealInvisible(exp.instanceId)}</code>
                  </p>
                )}
                <p className="small muted">
                  Export ID: <code>{exp.id}</code> · Status: <strong>{exp.status}</strong>
                </p>
                <AgentText label="Reason given by requester" text={req.reason} />
              </div>
            </Card>

            <Card title="Requested scope hints">
              <dl className="facts">
                <dt>Machines requested</dt>
                <dd>{revealInvisible(machines)}</dd>
                <dt>Gates requested</dt>
                <dd>{revealInvisible(gates)}</dd>
                <dt>Record kinds</dt>
                <dd>{req.kinds.join(", ")}</dd>
                <dt>From</dt>
                <dd>{req.since === null ? "Beginning" : formatTime(req.since)}</dd>
                <dt>Through</dt>
                <dd>{req.until === null ? "Approval snapshot time" : formatTime(req.until)}</dd>
                <dt>Deadline</dt>
                <dd>{formatTime(exp.deadline)}</dd>
              </dl>
              <p className="small muted">
                Session, push, recovery, and passkey logs are permanently excluded. You choose the final scope on the vault page before signing.
              </p>
            </Card>

            {exp.status === "pending" && (
              <div className="row wrap">
                {reviewHref !== null ? (
                  <a className="btn btn-primary" href={reviewHref} rel="noreferrer">
                    Review and sign on vault
                  </a>
                ) : (
                  <Banner tone="warning">No vault URL is configured on this gate process.</Banner>
                )}
                <Button variant="danger" disabled={denying} onClick={deny}>
                  {denying ? "Denying…" : "Deny"}
                </Button>
              </div>
            )}

            {exp.status === "approved" && (
              <Banner tone="success">
                Approved. Collectible once before {formatTime(exp.deadline)}.
              </Banner>
            )}
            {exp.status === "collected" && (
              <Banner tone="info">
                Collected{exp.collectedRows === null ? "" : ` (${exp.collectedRows} rows)`}.
              </Banner>
            )}
            {(exp.status === "denied" || exp.status === "withdrawn" || exp.status === "expired") && (
              <Banner tone="info">This export request is {exp.status}.</Banner>
            )}

            <p className="small">
              <Link to="/">Back to Now</Link>
            </p>
          </div>
        )
      })()}
    </Page>
  )
}
