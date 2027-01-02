import { type Intent, parseIntent } from "@scro/core/github"
import { quoteSuppliedText } from "@scro/core"
import { Result } from "effect"
import { useId, useMemo, useState } from "react"
import type { ApprovalDetail, StopAskingReply } from "../lib/approval-api"
import { type ApprovalPage, type ApprovalPick } from "../ui-flows/approval"
import { type DenyChoice, DenyConfirm, denyOnce } from "./ApprovalDecision"
import { DecidedText } from "./DecidedLine"
import { ApprovalDecided, ApprovalDeciding } from "./ApprovalView"
import { GateApprovalDeciding, isWrittenSection, suppliedText } from "./GateApprovalView"
import { StandingDenies } from "./StandingDenies"
import { Loading } from "./Loader"
import { Banner, Button, ErrorBanner } from "./ui"

/** What the person can do on a pending approval. */
export interface DecidingActions {
  /** Approve as picked: the vault page for once or a grant; the draft of a policy change, reviewed first when high-impact. */
  readonly onApprove: () => void
  /** Approve the approval group, each request once, with one tap on the vault page (C487). */
  readonly onApproveGroup: () => void
  readonly onDeny: (choice: DenyChoice) => void
  readonly onLiftBlock: (until: number) => void
  readonly onLiftInstanceBlock?: (instanceId: string, until: number) => void
  readonly onPick: (pick: ApprovalPick) => void
  /** From the review of a high-impact change: sign it on the vault page, or go back to the question. */
  readonly onSign: (review: StopAskingReply) => void
  readonly onBack: () => void
  readonly onEndGrant: (grantId: string) => void
}

/** The intent this page can show, GitHub's: `undefined` for another gate, `null` when it does not parse. */
export const githubIntentOf = (detail: ApprovalDetail): Intent | null | undefined => {
  if (detail.gate !== "github") return undefined
  const parsed = parseIntent(detail.intent)
  return Result.isSuccess(parsed) ? parsed.success : null
}

/** Whether the page can show what the passkey would sign. */
export const readableApproval = (detail: ApprovalDetail): boolean => githubIntentOf(detail) !== null

/**
 * The approval page's view of each state (docs/design/ui-states.md §4.2), one
 * per state: a state's view gets only the handlers that state allows.
 */
export function ApprovalScreen({
  page,
  deciding,
  onRetry,
  desktop,
  opening = false,
  endGrantError = null,
}: {
  readonly page: ApprovalPage
  readonly deciding: DecidingActions
  readonly onRetry: () => void
  readonly desktop: boolean
  /** A tap set off for the vault page and the page has not come back: every control disabled, nothing moved (C218). */
  readonly opening?: boolean
  readonly endGrantError?: string | null
}) {
  switch (page._tag) {
    case "Loading":
      return (
        <div className="approval stack">
          <h1>Approval</h1>
          <Loading page />
        </div>
      )
    case "Failed":
      return (
        <div className="approval stack">
          <h1>Approval</h1>
          <Banner tone="danger" alert>
            <p>{page.message}</p>
            <p>
              <Button variant="primary" onClick={onRetry}>
                Try again
              </Button>
            </p>
          </Banner>
        </div>
      )
    case "Deciding":
      return (
        <Pending detail={page.detail} error={page.error} busy={false} opening={opening} actions={deciding} desktop={desktop} pick={page.pick} />
      )
    case "PolicyReview":
      return <PolicyReview review={page.review} opening={opening} onSign={() => deciding.onSign(page.review)} onBack={deciding.onBack} />
    case "Denying":
      return page.readable ? (
        <Pending detail={page.detail} error={null} busy opening={false} actions={deciding} desktop={desktop} pick={page.pick} />
      ) : (
        <Unreadable error={null} busy onDeny={() => deciding.onDeny(denyOnce)} />
      )
    case "Decided":
      return (
        <ApprovalDecided
          detail={page.detail}
          next={page.next}
          opening={opening}
          endGrantError={endGrantError}
          onLiftBlock={deciding.onLiftBlock}
          {...(deciding.onLiftInstanceBlock === undefined ? {} : { onLiftInstanceBlock: deciding.onLiftInstanceBlock })}
          onEndGrant={deciding.onEndGrant}
        />
      )
    // The page leaves at once; the line stays at the top of the page it goes to.
    case "MovingOn":
      return (
        <p role="status" className="decided-line">
          <DecidedText detail={page.detail} />
        </p>
      )
    case "Unreadable":
      return <Unreadable error={page.error} busy={false} onDeny={() => deciding.onDeny(denyOnce)} />
  }
}

function Pending({
  detail,
  error,
  busy,
  opening,
  actions,
  desktop,
  pick,
}: {
  readonly detail: ApprovalDetail
  readonly error: string | null
  readonly busy: boolean
  readonly opening: boolean
  readonly actions: DecidingActions
  readonly desktop: boolean
  readonly pick: ApprovalPick
}) {
  // The page renders only from the canonical intent it signs; GitHub's with its own views, another gate's through its presenter.
  const intent = useMemo(() => githubIntentOf(detail), [detail])
  const { onApprove, onDeny, onLiftBlock, onLiftInstanceBlock, onPick } = actions
  const shared = {
    detail,
    busy,
    opening,
    error,
    desktop,
    onApprove,
    onDeny,
    onLiftBlock,
    ...(onLiftInstanceBlock === undefined ? {} : { onLiftInstanceBlock }),
  }
  if (intent === undefined || intent === null) {
    const presented = {
      ...detail,
      summary: quoteSuppliedText(detail.summary),
      view: detail.view.map((section) => {
        const isPureAgentPayload =
          section.title === "What the request carries" &&
          section.items.length > 0 &&
          section.items.every((item) => item.style === "agent")
        return isPureAgentPayload || isWrittenSection(section)
          ? section
          : {
              ...section,
              items: section.items.map((item) => (item.style === "agent" ? { ...item, label: `${item.label}${suppliedText}` } : item)),
            }
      }),
    }
    return <GateApprovalDeciding {...shared} detail={presented} pick={pick} onPick={onPick} onApproveGroup={actions.onApproveGroup} />
  }
  return <ApprovalDeciding {...shared} intent={intent} pick={pick} onPick={onPick} onApproveGroup={actions.onApproveGroup} />
}

/**
 * A high-impact "Stop asking" (approval-options §6.6, D177's path): the
 * drafted change in sentences and its warnings, read here before the vault
 * page signs it. Only the person can make it. A standing deny it would
 * override holds the sign button until it is lifted (C273).
 */
function PolicyReview({
  review,
  opening,
  onSign,
  onBack,
}: {
  readonly review: StopAskingReply
  readonly opening: boolean
  readonly onSign: () => void
  readonly onBack: () => void
}) {
  const titleId = useId()
  const [lifted, setLifted] = useState<ReadonlySet<string>>(new Set())
  const held = review.standingDenies.some((d) => !lifted.has(d.approvalId))
  return (
    <div className="approval">
      <section className="card stack" aria-labelledby={titleId}>
        <h1 id={titleId}>Review the policy change</h1>
        <p>Version {review.version} gives agents more access:</p>
        <ul className="stack stack-sm">
          {review.loosening.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
        {review.warnings.length > 0 && (
          <Banner tone="danger">
            {review.warnings.map((warning) => (
              <p key={warning}>{warning}</p>
            ))}
          </Banner>
        )}
        <StandingDenies denies={review.standingDenies} onLifted={(id) => setLifted((before) => new Set([...before, id]))} />
        <p className="muted small">Waiting requests it allows go through.</p>
        <div className="decision-buttons">
          <Button variant="approve" size="lg" disabled={opening || held} aria-busy={opening || undefined} onClick={onSign}>
            {`Sign version ${review.version} on the vault page`}
          </Button>
          <Button variant="ghost" size="lg" disabled={opening} onClick={onBack}>
            Back
          </Button>
        </div>
      </section>
    </div>
  )
}

/** A pending approval whose intent this page cannot read: it cannot show what the passkey would sign, so it offers Deny. */
function Unreadable({
  error,
  busy,
  onDeny,
}: {
  readonly error: string | null
  readonly busy: boolean
  readonly onDeny: () => void
}) {
  const [asking, setAsking] = useState(false)
  return (
    <div className="approval stack">
      <h1>Approval</h1>
      <Banner tone="danger" alert>
        <p>This page cannot read this request, so it cannot show what you would sign.</p>
        <p>
          {asking ? (
            <Button disabled={busy} onClick={() => setAsking(false)}>
              Cancel
            </Button>
          ) : (
            <Button variant="deny" icon="x" disabled={busy} onClick={() => setAsking(true)}>
              {busy ? "Denying…" : "Deny"}
            </Button>
          )}
        </p>
        {asking && (
          <DenyConfirm
            question="Deny this request?"
            busy={busy}
            onConfirm={() => {
              setAsking(false)
              onDeny()
            }}
          />
        )}
      </Banner>
      {error !== null && <ErrorBanner>{error}</ErrorBanner>}
    </div>
  )
}
