import { revealInvisible } from "@scro/core"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { createFileRoute } from "@tanstack/react-router"
import { Schema } from "effect"
import { useCallback, useEffect, useState } from "react"
import { AgentText } from "../components/AgentText"
import { Page } from "../components/Page"
import { ProposalStatus } from "../components/ProposalStatus"
import { RejectProposal } from "../components/RejectProposal"
import { ReviewAndSign } from "../components/ReviewAndSign"
import { GateProposalView } from "../components/GateProposalView"
import { ProposalEdits } from "../components/ProposalEdits"
import { Loading } from "../components/Loader"
import { Banner, Button, Card, ErrorBanner, OutcomeBanner } from "../components/ui"
import { GateProposalDetail, Ok, ProposalDetail, ProposalEditsReview, type ProposalSummary } from "../lib/api"
import { errorMessage, postJson, signOnVault } from "../lib/client"
import { reads } from "../lib/reads"
import { formatTime } from "../lib/time"
import { onReturn, useReads, useUiFlow } from "../ui-flows/flow"
import { useHandOff } from "../ui-flows/opening"
import { policySignFlow, policySignReads } from "../ui-flows/policy-sign"

export const Route = createFileRoute("/proposals/$id")({
  head: () => ({ meta: [{ title: "Proposal · scro" }] }),
  component: Proposal,
})

// An open proposal is a review to sign or reject; signing hands off to the
// vault page, and the page learns from its reads that the proposal applied
// (docs/design/ui-states.md §4.5). A proposal that changes nothing in effect
// offers Close, which rejects it with no tap (F13).
const proposalFlow = policySignFlow<null, null>("policy-sign")

/** What a read of the proposal says: whether it is open to sign, and the version it applied as. */
interface ProposalRead {
  readonly open: boolean
  readonly applied: number | null
}

function Proposal() {
  const { id } = Route.useParams()
  return <ProposalFlow key={id} id={id} />
}

const decodeProposalReply = (reply: unknown): { readonly github: ProposalDetail | null; readonly other: GateProposalDetail | null; readonly proposal: ProposalSummary } => {
  const { gate } = Schema.decodeUnknownSync(Schema.Struct({ proposal: Schema.Struct({ gate: Schema.String }) }))(reply).proposal
  if (gate === "github") {
    const github = Schema.decodeUnknownSync(ProposalDetail)(reply)
    return { github, other: null, proposal: github.proposal }
  }
  const other = Schema.decodeUnknownSync(GateProposalDetail)(reply)
  return { github: null, other, proposal: other.proposal }
}

function ProposalFlow({ id }: { readonly id: string }) {
  const queries = useQueryClient()
  const proposalQuery = reads.proposal(id)
  const query = useQuery(proposalQuery)
  const [chosen, setChosen] = useState<ReadonlyArray<number> | null>(null)
  /** The review of `chosen`, once fetched. */
  const [subset, setSubset] = useState<ProposalEditsReview | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { state: step, send, peek, root } = useUiFlow(proposalFlow, { _tag: "Viewing" })

  const parsed = query.data === undefined ? null : decodeProposalReply(query.data)
  const detail = parsed?.github ?? null
  const gateDetail = parsed?.other ?? null

  const syncFlow = useCallback(
    (proposal: ProposalSummary): ProposalRead => {
      const { state, stale } = proposal
      const open = state._tag === "Open" && !stale
      const now = peek()
      if (open && now._tag === "Viewing") send({ _tag: "Review", review: null })
      if (!open && now._tag === "Reviewing") send({ _tag: "Close" })
      return { open, applied: state._tag === "Applied" ? state.version : null }
    },
    [peek, send],
  )

  useEffect(() => {
    if (parsed !== null) syncFlow(parsed.proposal)
  }, [parsed, syncFlow])

  const load = useCallback(async (): Promise<ProposalRead> => {
    const reply = await queries.fetchQuery(proposalQuery)
    const decoded = decodeProposalReply(reply)
    setChosen(null)
    setSubset(null)
    return syncFlow(decoded.proposal)
  }, [queries, proposalQuery, syncFlow])

  /** After the hand-off: the proposal again, signed once it applied. */
  const readSigned = useCallback(async () => {
    if (peek()._tag !== "HandedOff") return
    const read = await load()
    if (peek()._tag === "HandedOff") send({ _tag: "Read", signed: read.applied })
  }, [load, peek, send])
  useReads(policySignReads(step), readSigned, () => send({ _tag: "WatchEnded" }))
  useReads(onReturn, async () => {
    if (peek()._tag !== "HandedOff") await query.refetch()
  })
  // Between the tap and the page leaving for the vault page, the screen stays as it was (C218).
  const opening = useHandOff(proposalFlow, peek, send, readSigned)

  /** Signs on the vault page, which takes the draft `draftBody` names. */
  const signDraft = (draftBody: unknown) =>
    opening.handOff(async () => {
      await signOnVault("/api/proposals/draft", draftBody)
      return true
    })
  const handOff = {
    opening: opening.opening,
    handedOff: step._tag === "HandedOff",
    onCheck: () => {
      readSigned().catch(() => undefined)
    },
    error: step._tag === "Reviewing" ? step.error : null,
  }
  const signedBanner = step._tag === "Signed" && (
    <OutcomeBanner>
      <p role="status">Applied as version {step.version}.</p>
    </OutcomeBanner>
  )

  const shownError = error ?? (parsed === null && query.error !== null ? errorMessage(query.error) : null)

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true)
    setError(null)
    try {
      await action()
      await load()
    } catch (cause) {
      setError(errorMessage(cause))
    } finally {
      setBusy(false)
    }
  }

  if (gateDetail !== null) {
    const proposalId = gateDetail.proposal.id
    return (
      <Page
        eyebrow="Proposal"
        title={
          <>
            From <code>{revealInvisible(gateDetail.proposal.agentId)}</code>
          </>
        }
      >
        <div {...root} className="stack">
        {signedBanner}
        <GateProposalView
          detail={gateDetail}
          busy={busy}
          error={error}
          onRebase={() => run(() => postJson("/api/proposals/rebase", { proposalId }, Ok))}
          onReject={(reason) =>
            run(() => postJson("/api/proposals/reject", { proposalId, ...(reason.trim() === "" ? {} : { reason }) }, Ok))
          }
          onSign={() => signDraft({ proposalId })}
          sign={{
            ...handOff,
            onClose: () => run(() => postJson("/api/proposals/reject", { proposalId }, Ok)),
          }}
        />
        </div>
      </Page>
    )
  }

  if (detail === null) {
    return <Page title="Proposal">{shownError ? <ErrorBanner>{shownError}</ErrorBanner> : <Loading page />}</Page>
  }

  const { proposal, version, conflicts } = detail
  const applicable = proposal.edits.flatMap((_, index) => (conflicts.some((c) => c.edit === index) ? [] : [index]))
  const accepted = chosen ?? applicable
  const shown = chosen === null ? { review: detail.review, noEffect: detail.noEffect, inRed: detail.inRed } : subset
  const review = shown?.review ?? null
  const tooLarge = review?.diff.tooLargeToCompare === true
  const state = proposal.state
  const reject = (reason: string) =>
    run(() =>
      postJson("/api/proposals/reject", { proposalId: proposal.id, ...(reason.trim() === "" ? {} : { reason }) }, Ok),
    )
  const rebase = () => run(() => postJson("/api/proposals/rebase", { proposalId: proposal.id }, Ok))
  const sign = () => signDraft({ proposalId: proposal.id, edits: accepted })
  const toggle = (index: number, on: boolean) => {
    const next = proposal.edits.flatMap((_, i) => ((i === index ? on : accepted.includes(i)) ? [i] : []))
    setChosen(next)
    setSubset(null)
    setError(null)
    if (next.length === 0) return
    setBusy(true)
    postJson("/api/proposals/review", { proposalId: proposal.id, edits: next }, ProposalEditsReview)
      .then(setSubset, (cause: unknown) => setError(errorMessage(cause)))
      .finally(() => setBusy(false))
  }
  const all = accepted.length === proposal.edits.length
  const appliedEdits = state._tag === "Applied" ? state.edits : undefined

  return (
    <Page
      eyebrow="Proposal"
      title={
        <>
          From <code>{revealInvisible(proposal.agentId)}</code>
        </>
      }
    >
      <div {...root} className="stack">
        {signedBanner}
        <Card className="stack stack-sm proposal-meta">
          <div className="row">
            <ProposalStatus proposal={proposal} />
            <span className="muted small">
              Made {formatTime(state.createdAt)}
              {state._tag === "Open" && <> · against {state.base === null ? "the default policy" : `version ${state.base}`}</>}
              {state._tag === "Applied" && <> · applied {formatTime(state.appliedAt)}</>}
              {state._tag === "Rejected" && <> · rejected {formatTime(state.rejectedAt)}</>}
              {state._tag === "Withdrawn" && <> · withdrawn {formatTime(state.withdrawnAt)}</>}
            </span>
          </div>
          {appliedEdits !== undefined && (
            <p className="small muted">
              Applied edits {appliedEdits.map((i) => i + 1).join(", ")} of {proposal.edits.length}.
            </p>
          )}
          {state._tag === "Rejected" && state.reason !== undefined && (
            <p className="small">
              <span className="muted">You told the agent:</span> {revealInvisible(state.reason)}
            </p>
          )}
          {state._tag === "Withdrawn" && <p className="small muted">Withdrawn by the agent.</p>}
        </Card>
        {error && <ErrorBanner>{error}</ErrorBanner>}

        {state._tag === "Open" && proposal.stale && (
          <Banner tone="warning" title={`Version ${version} is in force now.`}>
            <p>
              Rebase the proposal to apply its edits to version {version} and see what it would change, or reject it.
            </p>
            <div className="actions">
              <Button variant="primary" disabled={busy} onClick={rebase}>
                Rebase onto version {version}
              </Button>
            </div>
            <RejectProposal busy={busy} onReject={reject} />
          </Banner>
        )}

        {state._tag === "Open" && !proposal.stale && (
          <Card
            title="Edits"
            about="Untick an edit to leave it out. scro shows what the edits you keep change, and your passkey signs which ones they are."
          >
            <ProposalEdits
              edits={proposal.edits}
              chosen={accepted}
              conflicts={conflicts}
              noEffect={shown?.noEffect ?? []}
              busy={busy}
              onToggle={toggle}
            />
          </Card>
        )}

        {state._tag === "Open" && !proposal.stale && accepted.length === 0 && (
          <Banner tone="info">
            <p>No edit is ticked. Tick one to apply, or reject the proposal.</p>
            <RejectProposal busy={busy} onReject={reject} />
          </Banner>
        )}

        {review !== null && accepted.length > 0 && (
          <Card
            title="What signing changes"
            about={`Computed by scro from ${all ? "the edits" : `${accepted.length === 1 ? "edit" : "edits"} ${accepted.map((i) => i + 1).join(", ")}`}, against the policy in force.`}
          >
            <ReviewAndSign
              key={JSON.stringify([review.diff, shown?.inRed ?? []])}
              review={review}
              inRed={shown?.inRed ?? []}
              busy={busy}
              signLabel={all ? "Sign on the vault page to apply" : `Sign ${accepted.length} of ${proposal.edits.length} edits on the vault page`}
              onSign={sign}
              {...handOff}
              onClose={() => reject("")}
              secondary={<RejectProposal busy={busy} onReject={reject} />}
            />
          </Card>
        )}

        <AgentText label="Reason" text={proposal.reason} />

        <details open={tooLarge}>
          <summary>Edits as the agent wrote them</summary>
          <pre>{revealInvisible(JSON.stringify(proposal.edits, null, 2))}</pre>
        </details>
      </div>
    </Page>
  )
}
