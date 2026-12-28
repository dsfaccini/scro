import { useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query"
import { useEffect, useState } from "react"
import { errorMessage, postJson } from "../lib/client"
import { reads } from "../lib/reads"
import { type TelemetryAnswer, TelemetryView } from "../lib/telemetry-api"
import { browserPlace } from "../lib/telemetry-place"
import { Button, Card, ErrorBanner } from "./ui"

const counterList = "https://github.com/dsfaccini/scro/blob/main/docs/design/telemetry.md#2-the-counter-list"

const show = (queries: QueryClient, telemetry: TelemetryView) =>
  queries.setQueryData(reads.session.queryKey, (session) => (session === undefined ? undefined : { ...session, telemetry }))

/** Whether this page load reported: every route mounts its own `Page`. */
let reported = false

/** Reports once a page load where this browser's time zone puts it, while the gate asks for it. A failed report waits for the next load. */
export function PlaceReport() {
  const queries = useQueryClient()
  const wanted = useQuery(reads.session).data?.telemetry?.wantsPlace === true
  useEffect(() => {
    if (!wanted || reported) return
    reported = true
    postJson("/api/telemetry", { place: browserPlace() }, TelemetryView).then(
      (view) => show(queries, view),
      () => undefined,
    )
  }, [wanted, queries])
  return null
}

export function TelemetryQuestionCard({
  busy,
  error,
  onAnswer,
}: {
  readonly busy: boolean
  readonly error: string | null
  readonly onAnswer: (answer: TelemetryAnswer) => void
}) {
  return (
    <Card
      title="Send weekly usage counts to scro?"
      aboutLabel="About weekly usage counts"
      about={
        <>
          Once a week scro sends counts and its version: never a secret, an address, or the name of a repo, an owner, a host or a person.{" "}
          <a href={counterList} target="_blank" rel="noopener noreferrer">
            The counter list
          </a>
        </>
      }
    >
      <div className="stack stack-sm">
        {error !== null && <ErrorBanner>{error}</ErrorBanner>}
        <div className="row">
          <Button disabled={busy} onClick={() => onAnswer("send")}>
            Send
          </Button>
          <Button disabled={busy} onClick={() => onAnswer("dont_send")}>
            Don't send
          </Button>
        </div>
      </div>
    </Card>
  )
}

/** The telemetry question (`docs/design/telemetry.md` §4.9), the overview's last section until a person answers. */
export function TelemetryQuestion() {
  const queries = useQueryClient()
  const open = useQuery(reads.session).data?.telemetry?.question === true
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  if (!open) return null
  const answer = (value: TelemetryAnswer) => {
    setBusy(true)
    setError(null)
    postJson("/api/telemetry", { answer: value }, TelemetryView)
      .then(
        (view) => show(queries, view),
        (cause: unknown) => setError(errorMessage(cause)),
      )
      .finally(() => setBusy(false))
  }
  return <TelemetryQuestionCard busy={busy} error={error} onAnswer={answer} />
}
