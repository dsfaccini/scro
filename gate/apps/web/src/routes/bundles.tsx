import { revealInvisible } from "@scro/core"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { createFileRoute } from "@tanstack/react-router"
import { Schema } from "effect"
import { useState } from "react"
import { Page } from "../components/Page"
import { Loading } from "../components/Loader"
import { Button, ErrorBanner } from "../components/ui"
import { Ok } from "../lib/api"
import { errorMessage, getJson, postJson } from "../lib/client"
import { clockTime } from "../lib/time"

// Read-only saved bundle templates list (docs/design/grant-bundles.md §9.3).
// Zero builder/editor UI in v1; inline confirmation on Remove per Q1 & Q4.
const SavedTemplate = Schema.Struct({
  name: Schema.String,
  version: Schema.Int,
  description: Schema.NullOr(Schema.String),
  allowedAgents: Schema.Array(Schema.String),
  gates: Schema.Array(Schema.String),
  memberCount: Schema.Int,
  highImpact: Schema.Boolean,
  signedBy: Schema.String,
  createdAt: Schema.Number,
  activeCount: Schema.Int,
  members: Schema.Array(
    Schema.Struct({
      memberKey: Schema.String,
      gate: Schema.String,
      action: Schema.String,
      defaultLimit: Schema.Struct({ minutes: Schema.Int, uses: Schema.Int }),
      maxLimit: Schema.Struct({ minutes: Schema.Int, uses: Schema.Int }),
      highImpact: Schema.Boolean,
    }),
  ),
})

const TemplatesReply = Schema.Struct({
  templates: Schema.Array(SavedTemplate),
})

export const Route = createFileRoute("/bundles")({
  head: () => ({ meta: [{ title: "Bundles · scro" }] }),
  component: BundlesPage,
})

function BundlesPage() {
  const queries = useQueryClient()
  const read = useQuery({
    queryKey: ["bundles", "templates"],
    queryFn: () => getJson("/api/bundles/templates", TemplatesReply),
  })
  const [confirming, setConfirming] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const remove = (name: string, version: number) => {
    const key = `${name}@${version}`
    setBusy(key)
    setError(null)
    postJson("/api/bundles/templates/remove", { name, version }, Ok).then(
      () => {
        setBusy(null)
        setConfirming(null)
        void queries.invalidateQueries({ queryKey: ["bundles", "templates"] })
        void queries.invalidateQueries({ queryKey: ["now"] })
      },
      (cause: unknown) => {
        setBusy(null)
        setError(errorMessage(cause))
      },
    )
  }

  return (
    <Page>
      <div className="stack">
        <h1>Bundles</h1>
        {error !== null && <ErrorBanner>{error}</ErrorBanner>}
        {read.isLoading && read.data === undefined && <Loading />}
        {read.error !== null && read.data === undefined && <ErrorBanner>{errorMessage(read.error)}</ErrorBanner>}
        {read.data !== undefined && read.data.templates.length === 0 && (
          <p className="muted">No saved bundle templates. Propose one with scro bundle propose.</p>
        )}
        {read.data !== undefined && read.data.templates.length > 0 && (
          <ul className="list">
            {read.data.templates.map((t) => {
              const key = `${t.name}@${t.version}`
              const isConfirming = confirming === key
              return (
                <li key={key} className="list-row now-row">
                  <span className="list-main">
                    <details className="now-details">
                      <summary className="list-title">
                        <span>
                          <code>{revealInvisible(t.name)}</code> v{t.version}
                        </span>
                      </summary>
                      <div className="now-more small">
                        {t.description !== null && <p>{revealInvisible(t.description)}</p>}
                        <p>Allowed machines: {t.allowedAgents.map((a) => revealInvisible(a)).join(", ")}.</p>
                        <ul className="plain">
                          {t.members.map((m) => (
                            <li key={m.memberKey}>
                              <code>{revealInvisible(m.gate)}</code> · <code>{revealInvisible(m.action)}</code> · max{" "}
                              {m.maxLimit.minutes} min / {m.maxLimit.uses} uses
                              {m.highImpact ? " · high impact" : ""}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </details>
                    <span className="list-meta">
                      {t.memberCount} {t.memberCount === 1 ? "member" : "members"} · {t.gates.join(", ")} ·{" "}
                      {t.activeCount > 0 ? `${t.activeCount} active · ` : ""}signed {clockTime(t.createdAt)}
                    </span>
                    {isConfirming && (
                      <div className="row" role="group" aria-label={`Confirm removal of ${revealInvisible(t.name)}`}>
                        <span className="small">
                          {t.activeCount > 0
                            ? `Remove template and end ${t.activeCount} active ${t.activeCount === 1 ? "bundle" : "bundles"}?`
                            : "Remove template?"}
                        </span>
                        <Button size="sm" variant="danger" disabled={busy === key} onClick={() => remove(t.name, t.version)}>
                          Remove
                        </Button>
                        <Button size="sm" disabled={busy === key} onClick={() => setConfirming(null)}>
                          Cancel
                        </Button>
                      </div>
                    )}
                  </span>
                  {!isConfirming && (
                    <Button
                      size="sm"
                      disabled={busy !== null}
                      aria-label={`Remove template ${revealInvisible(t.name)}`}
                      onClick={() => setConfirming(key)}
                    >
                      Remove
                    </Button>
                  )}
                </li>
              )
            })}
          </ul>
        )}
        <details className="about-end">
          <summary>About Bundles</summary>
          <p>
            Saved templates signed with your passkey. Removing a template stops future activations and ends active
            bundles minted from that version.
          </p>
        </details>
      </div>
    </Page>
  )
}
