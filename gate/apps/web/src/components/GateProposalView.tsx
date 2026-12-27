import { revealInvisible } from "@scro/core"
import type { GateProposalDetail } from "../lib/api"
import { gateName } from "../lib/gate-name"
import { gateChangeLines, gateEmptyMessage, gateRuleWarnings } from "../lib/policy-view"
import { formatTime } from "../lib/time"
import { AgentText } from "./AgentText"
import { ProposalStatus } from "./ProposalStatus"
import { RejectProposal } from "./RejectProposal"
import { ChangesAndSign, type HandOffProps } from "./ReviewAndSign"
import { Badge, Banner, Button, Card, ErrorBanner } from "./ui"

/** Humanizes a leading PascalCase edit tag (e.g. `AddRule allow ...` → `Add rule` + `allow ...`). */
const splitEditLine = (line: string): { readonly label: string | null; readonly rest: string } => {
  const m = /^([A-Z][a-zA-Z]+)\s+(.*)$/.exec(line)
  if (m === null) return { label: null, rest: line }
  const tag = m[1] ?? ""
  const rest = m[2] ?? ""
  const words = tag.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase()
  return { label: words.charAt(0).toUpperCase() + words.slice(1), rest }
}

/**
 * A proposal to a gate's policy other than GitHub's (C74): its edits in the
 * gate's words, which ones apply, what signing every edit that applies
 * changes, and rebase, reject and sign. The person signs all the edits that
 * apply or rejects the proposal; picking a subset is GitHub's page alone.
 */
export function GateProposalView({
  detail,
  busy,
  error,
  onRebase,
  onReject,
  onSign,
  sign = {},
}: {
  readonly detail: GateProposalDetail
  readonly busy: boolean
  readonly error: string | null
  readonly onRebase: () => void
  readonly onReject: (reason: string) => void
  readonly onSign: () => void
  /** The sign button's hand-off and Close. */
  readonly sign?: HandOffProps
}) {
  const { proposal, version, conflicts, review } = detail
  const { state } = proposal
  return (
    <div className="stack">
      <Card className="stack stack-sm proposal-meta">
        <div className="row">
          <ProposalStatus proposal={proposal} />
          <Badge>{gateName(proposal.gate)}</Badge>
          <span className="muted small">
            Made {formatTime(state.createdAt)}
            {state._tag === "Open" && <> · against {state.base === null ? "the default policy" : `version ${state.base}`}</>}
            {state._tag === "Applied" && <> · applied {formatTime(state.appliedAt)}</>}
            {state._tag === "Rejected" && <> · rejected {formatTime(state.rejectedAt)}</>}
            {state._tag === "Withdrawn" && <> · withdrawn {formatTime(state.withdrawnAt)}</>}
          </span>
        </div>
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
          <p>Rebase the proposal to apply its edits to version {version} and see what it would change, or reject it.</p>
          <div className="actions">
            <Button variant="primary" disabled={busy} onClick={onRebase}>
              Rebase onto version {version}
            </Button>
          </div>
          <RejectProposal busy={busy} onReject={onReject} />
        </Banner>
      )}

      <Card title="Edits" about="Signing applies every edit that applies to the policy in force.">
        <ol className="stack stack-sm">
          {detail.editLines.map((line, i) => {
            const conflict = conflicts.find((c) => c.edit === i)
            const parts = splitEditLine(line)
            return (
              <li key={`${i}:${line}`}>
                {parts.label !== null && <strong>{parts.label} </strong>}
                <code>{parts.rest}</code>
                {conflict !== undefined && <span className="muted small"> Does not apply: {conflict.message}</span>}
                {detail.noEffect.includes(i) && <span className="muted small"> Changes nothing.</span>}
              </li>
            )
          })}
        </ol>
      </Card>

      {state._tag === "Open" && !proposal.stale && review !== null && (
        <Card title="What signing changes" about="Computed by scro from the edits that apply, against the policy in force.">
          <ChangesAndSign
            key={JSON.stringify([review, detail.inRed])}
            lines={gateChangeLines(review)}
            loosens={review.loosens}
            ruleWarnings={gateRuleWarnings(review)}
            shadowWarnings={review.shadowWarnings ?? []}
            shadowedRules={review.shadowedRules ?? []}
            empty={gateEmptyMessage(gateName(proposal.gate), version, review)}
            inRed={detail.inRed}
            busy={busy}
            signLabel="Sign on the vault page to apply"
            onSign={onSign}
            {...sign}
            secondary={<RejectProposal busy={busy} onReject={onReject} />}
          />
        </Card>
      )}

      {state._tag === "Open" && !proposal.stale && review === null && (
        <Banner tone="info">
          <p>No edit applies to the policy in force. Reject the proposal.</p>
          <RejectProposal busy={busy} onReject={onReject} />
        </Banner>
      )}

      <AgentText label="Reason" text={proposal.reason} />
      <details>
        <summary>Edits as the agent wrote them</summary>
        <pre>{revealInvisible(JSON.stringify(proposal.edits, null, 2))}</pre>
      </details>
    </div>
  )
}
