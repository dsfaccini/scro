import { formatInstanceScope } from "@scro/core"
import { actionLabel, factNeedsAttention, type Intent, intentTargetLabel, revealInvisible } from "@scro/core/github"
import { Link } from "@tanstack/react-router"
import { type ReactNode, useEffect, useRef } from "react"
import type { ApprovalDetail, ApprovalSummary, AskContext } from "../lib/approval-api"
import { approvalStatus } from "../lib/approval-status"
import { botCommandOf } from "../lib/draft"
import { gateName } from "../lib/gate-name"
import { githubLink } from "../lib/github-link"
import { clockTime, formatTime } from "../lib/time"
import { AgentBlockNotice, DisplayHint, InstanceBlockNotice } from "./AgentBlock"
import type { ApprovalPick } from "../ui-flows/approval"
import { ApprovalDecision, type DenyChoice } from "./ApprovalDecision"
import { Icon } from "./icons"
import {
  AgentWaitIndicator,
  approvalFacts,
  FirstTime,
  IntentActions,
  IntentAgentText,
  IntentBotText,
  IntentChanges,
  IntentFactDetails,
  IntentFacts,
  IntentTitles,
  SameAddressNotice,
  UnshownNotice,
} from "./IntentView"
import { QueueItem } from "./QueueItem"
import { Ago, Badge, Button, Card, ErrorBanner, Hint } from "./ui"

/**
 * A pending approval, rendered only from the canonical intent the passkey
 * signs: the `Deciding` and `Denying` states of the approval
 * page (docs/design/ui-states.md §4.2).
 *
 * A phone shows, in order: the summary (action, target, whether the agent is
 * waiting, the facts that decide most approvals, a link to the change on
 * GitHub, the text a bot reads, firsts), the decision, supporting facts, what
 * changed since the last approval, the request's actions, the other text
 * scro did not check, and the agent's other requests. Facts scro looked up come before any text it did
 * not check (D29). A laptop keeps the decision beside the rest, in view.
 */
export function ApprovalDeciding({
  detail,
  intent,
  busy,
  opening = false,
  error,
  onApprove,
  onDeny,
  onLiftBlock,
  onLiftInstanceBlock,
  desktop = false,
  pick,
  onPick,
  onApproveGroup,
}: {
  readonly detail: ApprovalDetail
  readonly intent: Intent
  /** Approve the approval group, each request once, with one tap (C487). */
  readonly onApproveGroup: () => void
  /** The approval question's pick, and how the person changes it. */
  readonly pick: ApprovalPick
  readonly onPick: (pick: ApprovalPick) => void
  /** A deny runs. */
  readonly busy: boolean
  /** A tap set off for the vault page: every control disabled, nothing moved (C218). */
  readonly opening?: boolean
  readonly error: string | null
  readonly onApprove: () => void
  /** Deny, with what to tell the agent; empty for nothing. */
  readonly onDeny: (choice: DenyChoice) => void
  readonly onLiftBlock: (until: number) => void
  readonly onLiftInstanceBlock?: (instanceId: string, until: number) => void
  /** The page runs in a desktop-class browser, for the same-address warning. */
  readonly desktop?: boolean
}) {
  const askedActions = intent.actions.filter((a) => a.mode === "ask")
  const asked = askedActions.length === 1 ? askedActions[0] : undefined
  const headline = askedActions[0] ?? intent.actions[0]
  const more = (askedActions.length > 0 ? askedActions.length : intent.actions.length) - 1
  const others = detail.agentPending.filter((a) => a.id !== detail.id)
  const status = approvalStatus(detail)
  const agent = revealInvisible(detail.agentId)
  const link = githubLink(intent)
  const facts = approvalFacts(intent.facts, link?.factKey, intent.agentText)
  const alwaysAllow = asked === undefined ? undefined : botCommandOf(asked)
  const { blockedUntil } = detail
  const instanceId = detail.instanceId ?? null
  const displayHint = detail.displayHint ?? null
  const instanceBlockedUntil = detail.instanceBlockedUntil ?? null
  const words = approvalWords(detail)
  const isCommitDisclosure = (fact: Intent["facts"][number]) => fact.code && /^[a-f0-9]{40}(?:[a-f0-9]{24})?$/i.test(fact.value)
  const visibleFacts = facts.summary.filter((fact) => factNeedsAttention(fact) || isCommitDisclosure(fact) || fact.key.startsWith("variable:"))
  const calmSummaryFacts = facts.summary.filter((fact) => !factNeedsAttention(fact) && !isCommitDisclosure(fact) && !fact.key.startsWith("variable:"))
  const subtitleParts = [
    headline?.targets.repo ?? null,
    headline?.targets.pr !== undefined ? `PR #${headline.targets.pr}` : null,
    headline?.targets.branch ?? null,
    headline?.targets.event !== undefined ? headline.targets.event.replaceAll("_", " ") : null,
  ].filter((part): part is string => part !== null)
  const compactSubtitle = subtitleParts.length > 0
    ? subtitleParts.join(" · ")
    : (headline === undefined ? revealInvisible(intent.request.url) : intentTargetLabel(headline, intent))

  return (
    <div className="approval approval-pending">
      <div className="approval-summary stack">
        <header className="card approval-hero stack stack-sm">
          <div className="approval-hero-top">
            <div className="row">
              <Badge tone={status.tone}>{status.badge}</Badge>
            </div>
            <AgentWaitIndicator waiting={detail.waiting} />
          </div>
          <p className="muted small">
            from <code>{agent}</code>
            {instanceId !== null && (() => {
              const scope = formatInstanceScope(instanceId)
              return (
                <>
                  {" "}
                  · {scope.kind} <code translate="no">{revealInvisible(scope.short)}</code>
                </>
              )
            })()}
            {displayHint !== null && (
              <>
                {" "}
                <DisplayHint hint={displayHint} />
              </>
            )}{" "}
            · asked <Ago millis={detail.createdAt} />
          </p>
          <h1 className="approval-action">
            {words === undefined ? (
              <code>{headline === undefined ? intent.request.method : actionLabel(headline)}</code>
            ) : (
              <span>
                {revealInvisible(words)} <code className="approval-action-id">{headline === undefined ? intent.request.method : actionLabel(headline)}</code>
              </span>
            )}
          </h1>
          <div className="approval-subtitle-row">
            <p className="approval-subtitle">{compactSubtitle}</p>
            {calmSummaryFacts.length > 0 && (
              <Hint label="Request metadata">
                <ul className="hint-list">
                  {calmSummaryFacts.map((fact) => (
                    <li key={fact.key}>
                      <strong>{revealInvisible(facts.label(fact))}:</strong> {revealInvisible(fact.value)}
                    </li>
                  ))}
                </ul>
              </Hint>
            )}
          </div>
          {more > 0 && (
            <p className="muted small">
              And {more} more {more === 1 ? "action" : "actions"}, listed under “What the request does”.
            </p>
          )}
          {!detail.waiting && (
            <p className="hold-state">Stopped waiting · approves one retry for 15 min.</p>
          )}
          <IntentFacts facts={visibleFacts} label={facts.label} />
          {link !== undefined && (
            <a className="github-link" href={link.url} target="_blank" rel="noopener noreferrer">
              {link.label}
              <Icon name="external" />
            </a>
          )}
        </header>
        <IntentTitles intent={intent} label={facts.qualifyTargetLabel} />
        <IntentBotText intent={intent} />

        <UnshownNotice facts={intent.facts} />
        <SameAddressNotice match={detail.sameAddressAsAgent} desktop={desktop} />
        {blockedUntil !== null && (
          <AgentBlockNotice
            agentId={detail.agentId}
            until={blockedUntil}
            busy={busy || opening}
            onLift={() => onLiftBlock(blockedUntil)}
          />
        )}
        {instanceId !== null && instanceBlockedUntil !== null && onLiftInstanceBlock !== undefined && (
          <InstanceBlockNotice
            instanceId={instanceId}
            until={instanceBlockedUntil}
            busy={busy || opening}
            onLift={() => onLiftInstanceBlock(instanceId, instanceBlockedUntil)}
          />
        )}
        <FirstTime agentId={detail.agentId} firstTime={detail.firstTime} />
      </div>

      <aside className="approval-aside stack" aria-label="Decision">
        <ApprovalDecision
          approvalId={detail.id}
          gate={detail.gate}
          noGrant={detail.noGrant}
          agentId={detail.agentId}
          instanceId={instanceId}
          busy={busy}
          opening={opening}
          onApprove={onApprove}
          onDeny={onDeny}
          vaultUrl={detail.vaultUrl}
          {...(alwaysAllow === undefined ? {} : { alwaysAllow })}
          error={error}
          options={detail.options}
          context={askContextLine(detail)}
          pick={pick}
          onPick={onPick}
        />
        {detail.group.length > 1 && headline?.targets.repo !== undefined && (
          <Card
            className="stack stack-sm"
            title={`Approval group of ${detail.group.length}`}
            about="One passkey tap approves each of these requests once. The vault page lists each before the tap."
          >
            <p className="small">
              <code>{actionLabel(headline)}</code> on <code>{headline.targets.repo}</code>
            </p>
            <Button disabled={busy || opening} onClick={onApproveGroup}>
              Approve all {detail.group.length}
            </Button>
          </Card>
        )}
      </aside>

      <div className="approval-details stack">
        <IntentFactDetails facts={facts.details} label={facts.label} />
        {detail.previous !== null && (
          <IntentChanges approvedAt={detail.previous.approvedAt} changes={detail.previous.changes} />
        )}
        <IntentActions intent={intent} vaultUrl={detail.vaultUrl} />
        <IntentAgentText intent={intent} />
        {others.length > 0 && (
          <Card
            title={
              <>
                <code>{agent}</code> is also waiting on
              </>
            }
            actions={<Badge tone="ask">{others.length} more</Badge>}
          >
            <ul className="list">
              {others.map((approval) => (
                <li key={approval.id}>
                  <QueueItem approval={approval} />
                </li>
              ))}
            </ul>
          </Card>
        )}
      </div>
    </div>
  )
}

/**
 * What the request does, in the words the vault page's first section opens
 * with: the gate's operation words, such as "Delete repo secret", or the
 * asked action's description; `undefined` when the gate's view has no section.
 */
export const approvalWords = (detail: Pick<ApprovalDetail, "view">): string | undefined => detail.view[0]?.title

/** The words of `approvalWords` as the first line of an approval's heading. */
export function ApprovalWords({ detail }: { readonly detail: Pick<ApprovalDetail, "view"> }) {
  const words = approvalWords(detail)
  if (words === undefined) return null
  return (
    <>
      <span>{revealInvisible(words)}</span>
      <span className="visually-hidden">: </span>
    </>
  )
}

/**
 * A decided approval, of any gate: the `Decided` state (docs/design/ui-states.md
 * §4.2, R5). At the top, scrolled there and focused, one card: the outcome's
 * badge, what it covered, the action and target in the gate's own words,
 * then what the badge does not say, such as a grant with its End (C506).
 * Then the next step as a link: the agent's next pending approval, else the
 * queue. No control or warning of the decision stays (F3). An agent block
 * stays, with its lift: it outlives the decision.
 */
export function ApprovalDecided({
  detail,
  next,
  opening = false,
  endGrantError = null,
  onLiftBlock,
  onLiftInstanceBlock,
  onEndGrant,
}: {
  readonly detail: ApprovalDetail
  readonly next: ApprovalSummary | null
  /** A lift set off for the vault page (C218). */
  readonly opening?: boolean
  readonly endGrantError?: string | null
  readonly onLiftBlock: (until: number) => void
  readonly onLiftInstanceBlock?: (instanceId: string, until: number) => void
  /** Ends the grant this approval created now: the activity page's Revoke. */
  readonly onEndGrant?: (grantId: string) => void
}) {
  const outcome = useRef<HTMLElement>(null)
  useEffect(() => {
    window.scrollTo({ top: 0 })
    outcome.current?.focus({ preventScroll: true })
  }, [])
  const status = approvalStatus(detail)
  const { blockedUntil } = detail
  const instanceId = detail.instanceId ?? null
  const displayHint = detail.displayHint ?? null
  const instanceBlockedUntil = detail.instanceBlockedUntil ?? null
  return (
    <div className="approval approval-decided stack">
      <header ref={outcome} tabIndex={-1} className="card approval-hero stack stack-sm">
        <p className="row" role="status">
          <Badge tone={status.tone}>{status.badge}</Badge>
          {detail.gate !== "github" && <span className="small">{gateName(detail.gate)}</span>}
        </p>
        <p className="muted small">
          from <code>{revealInvisible(detail.agentId)}</code>
          {instanceId !== null && (() => {
            const scope = formatInstanceScope(instanceId)
            return (
              <>
                {" "}
                · {scope.kind} <code translate="no">{revealInvisible(scope.short)}</code>
              </>
            )
          })()}
          {displayHint !== null && (
            <>
              {" "}
              <DisplayHint hint={displayHint} />
            </>
          )}{" "}
          · asked <Ago millis={detail.createdAt} /> · <code>{detail.id}</code>
        </p>
        <h1 className="approval-action">
          <ApprovalWords detail={detail} />
          <code>{revealInvisible(detail.summary)}</code>
        </h1>
        {status.text !== null && <p>{status.text}</p>}
        {detail.status === "denied" && detail.deniedUntil !== null && <p>Until {formatTime(detail.deniedUntil)}.</p>}
        {detail.denyReason !== null && (
          <p>
            You told the agent: <q>{detail.denyReason}</q>
          </p>
        )}
        {detail.grant !== null && (
          <p className="row">
            <span>
              <code>{revealInvisible(detail.agentId)}</code> may {revealInvisible(detail.grant.reach)} until{" "}
              {clockTime(detail.grant.expiresAt)}.
            </span>
            {onEndGrant !== undefined && (
              <Button size="sm" variant="ghost" onClick={() => detail.grant !== null && onEndGrant(detail.grant.id)}>
                End
              </Button>
            )}
          </p>
        )}
        {endGrantError !== null && <ErrorBanner>{endGrantError}</ErrorBanner>}
        {detail.settledBy !== null && <p>Went through: {revealInvisible(detail.settledBy)}.</p>}
      </header>
      {blockedUntil !== null && (
        <AgentBlockNotice agentId={detail.agentId} until={blockedUntil} busy={opening} onLift={() => onLiftBlock(blockedUntil)} />
      )}
      {instanceId !== null && instanceBlockedUntil !== null && onLiftInstanceBlock !== undefined && (
        <InstanceBlockNotice
          instanceId={instanceId}
          until={instanceBlockedUntil}
          busy={opening}
          onLift={() => onLiftInstanceBlock(instanceId, instanceBlockedUntil)}
        />
      )}
      <p className="next-step">
        {next === null ? (
          <Link className="btn btn-primary" to="/approvals">
            Back to Now
          </Link>
        ) : (
          <Link className="btn btn-primary" to="/approvals/$id" params={{ id: next.id }}>
            Next: <code>{revealInvisible(next.summary)}</code>
          </Link>
        )}
      </p>
    </div>
  )
}

/** The words of an `AskContext`. */
const askContextWords = (context: AskContext, agentId: string): ReactNode => {
  switch (context.kind) {
    case "notCovered":
      return `Not covered by "${context.reach}, until ${clockTime(context.until)}": ${context.why}.`
    case "ranOut":
      return context.ended === "used-up"
        ? `Your "${context.reach}" ran out: ${context.uses} used.`
        : `Your "${context.reach}" ran out at ${clockTime(context.endedAt)}.`
    case "deniedBefore":
      return (
        <>
          <code>{revealInvisible(agentId)}</code> is asking again: you denied this at {clockTime(context.deniedAt)}.
        </>
      )
  }
}

/**
 * The one line above the choice that says why the request asks although
 * something like it was decided before (in-force-now §3.2): a repeat of an
 * approved request that never went through first, then `askContext`.
 */
export const askContextLine = (detail: Pick<ApprovalDetail, "agentId" | "repeatOf" | "askContext">): ReactNode => {
  if (detail.repeatOf !== null) {
    return (
      <>
        You approved this same request at {clockTime(detail.repeatOf.approvedAt)}.{" "}
        <code>{revealInvisible(detail.agentId)}</code> did not send it within 15 min.
      </>
    )
  }
  return detail.askContext === null ? null : askContextWords(detail.askContext, detail.agentId)
}
