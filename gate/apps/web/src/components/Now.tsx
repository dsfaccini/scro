import { formatInstanceScope, maxGroupSize, offerNoun, revealInvisible, withArticle } from "@scro/core"
import { Link } from "@tanstack/react-router"
import { type ReactNode, useCallback, useEffect, useId, useRef, useState } from "react"
import type { FrozenBranchSummary } from "../lib/approval-api"
import { approveGroupOnVault, errorMessage, postJson } from "../lib/client"
import { Ok } from "../lib/api"
import { gateName } from "../lib/gate-name"
import type { NowAllowed, NowBundle, NowNo, NowYes } from "../lib/now-api"
import { clockTime } from "../lib/time"
import { viewedKinds, type WaitingItem } from "../lib/waiting-api"
import type { ResolveTarget } from "../ui-flows/resolve"
import { endFlow, endStart } from "../ui-flows/end"
import { type FlowRoot, useUiFlow } from "../ui-flows/flow"
import { DisplayHint } from "./AgentBlock"
import { AllowedGrantCard, BundleDraftModal } from "./AllowedGrantCard"
import { Icon } from "./icons"
import { QueueItem } from "./QueueItem"
import { ScopeDeltaView } from "./ScopeDeltaView"
import { Button, ErrorBanner } from "./ui"

// The Now page's sections (docs/design/in-force-now.md §3.1, C226): what
// waits for the person, what is allowed for now and what is blocked for now.
// Each row is one sentence, which opens its details, its end, and the one
// button that ends it.

const agent = (agentId: string) => <code>{revealInvisible(agentId)}</code>

/** A section's heading with how many rows it holds, when any. */
const counted = (title: string, count: number) =>
  count === 0 ? (
    title
  ) : (
    <>
      {title} <span className="heading-count">{count}</span>
    </>
  )

/** One part of Now, under its sub-tab, which names it, so its heading is for a screen reader only (C509): each row its own card, with no box around the part (C506). */
function NowSection({ title, children }: { readonly title: ReactNode; readonly children: ReactNode }) {
  const headingId = useId()
  return (
    <section className="now-section" aria-labelledby={headingId}>
      <h2 id={headingId} className="visually-hidden">
        {title}
      </h2>
      {children}
    </section>
  )
}

/**
 * One row: the sentence opens the details; under it the end line, or what
 * holds it back; at its side the button that ends it.
 */
function Row({
  sentence,
  details,
  meta,
  button,
  error = null,
  root,
}: {
  readonly sentence: ReactNode
  readonly details: ReactNode
  readonly meta: ReactNode
  readonly button: ReactNode
  readonly error?: string | null
  readonly root?: FlowRoot
}) {
  return (
    <li {...root} className="list-row now-row">
      <span className="list-main">
        <details className="now-details">
          <summary className="list-title">{sentence}</summary>
          <div className="now-more small">{details}</div>
        </details>
        <span className="list-meta">{meta}</span>
        {error !== null && <ErrorBanner>{error}</ErrorBanner>}
      </span>
      {button}
    </li>
  )
}

/**
 * A row that one session call ends, and its line once it ended
 * (in-force-now §3.1, Q11): no confirm and no undo, since undoing would
 * widen; a stray tap costs one later ask.
 */
export function EndingRow({
  sentence,
  details,
  meta,
  label,
  name,
  path,
  body,
  endedWords,
  onEnded,
  flow = endFlow,
}: {
  readonly sentence: ReactNode
  readonly details: ReactNode
  readonly meta: ReactNode
  readonly label: string
  /** The button's accessible name, which names the row. */
  readonly name: string
  readonly path: string
  readonly body: object
  readonly endedWords: ReactNode
  readonly onEnded: () => void
  readonly flow?: typeof endFlow
}) {
  const { state, send, root } = useUiFlow(flow, endStart)
  const end = () => {
    send({ _tag: "End" })
    postJson(path, body, Ok).then(
      () => {
        send({ _tag: "Done" })
        onEnded()
      },
      (cause: unknown) => send({ _tag: "Failed", message: errorMessage(cause) }),
    )
  }
  const ended = state._tag === "Ended"
  return (
    <Row
      root={root}
      sentence={sentence}
      details={details}
      meta={
        ended ? (
          <span className="now-ended" role="status">
            {endedWords}
          </span>
        ) : (
          meta
        )
      }
      error={state._tag === "Failed" ? state.message : null}
      button={
        ended ? null : (
          <Button size="sm" disabled={state._tag === "Ending"} aria-label={name} onClick={end}>
            {label}
          </Button>
        )
      }
    />
  )
}

/** What one waiting item's row says and does: its sentence, details, line and button. */
interface WaitingRowParts {
  readonly sentence: ReactNode
  readonly details: ReactNode
  readonly meta: string
  readonly button: ReactNode
  /** The row's No, under its text, where the request can be turned down without opening it. */
  readonly decline?: ReactNode
}

/** How much of a row must show for it to count as viewed. */
const viewedShare = 0.5

/**
 * The ref for the rows of a kind that ends once viewed (C253): once half of
 * one shows while the page is in view, `onViewed` gets its waiting id, once,
 * a few at a time. A row seen while the page was hidden counts when the page
 * comes back into view. A browser without IntersectionObserver counts a row
 * once it shows on the page.
 */
export function useViewed(onViewed: (ids: ReadonlyArray<string>) => void): (element: HTMLElement | null) => void {
  const latest = useRef(onViewed)
  useEffect(() => {
    latest.current = onViewed
  })
  const observer = useRef<IntersectionObserver | null>(null)
  const watched = useRef(new Set<HTMLElement>())
  const pending = useRef(new Set<string>())
  const timer = useRef<number | undefined>(undefined)
  const counted = useCallback((element: Element) => {
    if (!(element instanceof HTMLElement)) return
    const id = element.dataset["waitingId"]
    watched.current.delete(element)
    observer.current?.unobserve(element)
    if (id === undefined) return
    pending.current.add(id)
    window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => {
      const ids = [...pending.current]
      pending.current.clear()
      if (ids.length > 0) latest.current(ids)
    }, 300)
  }, [])
  useEffect(() => {
    // Watching again makes the observer report each row that shows now.
    const back = () => {
      if (document.visibilityState !== "visible") return
      for (const element of watched.current) {
        observer.current?.unobserve(element)
        observer.current?.observe(element)
      }
    }
    document.addEventListener("visibilitychange", back)
    return () => {
      document.removeEventListener("visibilitychange", back)
      observer.current?.disconnect()
      window.clearTimeout(timer.current)
    }
  }, [])
  return useCallback(
    (element: HTMLElement | null) => {
      if (element === null || watched.current.has(element)) return
      if (typeof IntersectionObserver === "undefined") return counted(element)
      observer.current ??= new IntersectionObserver(
        (entries) => {
          if (document.visibilityState !== "visible") return
          for (const entry of entries) if (entry.intersectionRatio >= viewedShare) counted(entry.target)
        },
        { threshold: viewedShare },
      )
      watched.current.add(element)
      observer.current.observe(element)
    },
    [counted],
  )
}

/** The time left before `end`, as a person says it: `42 min`, `4 h`, `3 d`. */
const timeLeft = (millis: number) => {
  const minutes = Math.max(1, Math.ceil(millis / 60_000))
  if (minutes < 120) return `${minutes} min`
  const hours = Math.round(minutes / 60)
  return hours < 48 ? `${hours} h` : `${Math.round(hours / 24)} d`
}

const lockWords = (
  item: Extract<WaitingItem, { readonly kind: "locked" }>,
): { readonly sentence: string; readonly details: string } => {
  switch (item.lockedBy) {
    case "upgrade":
      return {
        sentence:
          item.upgradeVersion === undefined
            ? "The vault is locked: upgrade"
            : `The vault is locked: upgrade to ${item.upgradeVersion}`,
        details: "Locked by the upgrade. Until you unlock it, agents' requests and approvals fail.",
      }
    case "start":
      return {
        sentence: "The vault is locked: the proxy process restarted",
        details: "The proxy process restarted, and no upgrade announced it. Find out why before you unlock.",
      }
    case "window":
      return {
        sentence: "The vault is locked: its window ended",
        details: "Agents' requests fail until you unlock it.",
      }
    case "error":
      return {
        sentence: "The vault locked after a failed write",
        details: "The proxy process could not write its audit log or state. Check its log before you unlock.",
      }
  }
}

/**
 * Waiting for you (C253): every waiting item, the vault's first, then by
 * agent, under the agent's name when more than one agent has items. Each row
 * is one sentence with its details, its line, and the one button that
 * resolves it; an approval's whole row opens it. A row of a kind that ends
 * once viewed reports itself through `viewed`; one viewed on this visit
 * stays, its line saying so, but no longer counts.
 */
export function WaitingSection({
  items,
  count,
  seen,
  busy,
  now,
  viewed,
  onResolve,
  onUnfreeze,
  onKeepTemplate,
}: {
  readonly items: ReadonlyArray<WaitingItem>
  /** How many wait: the Now icon's count and the badge's. */
  readonly count: number
  /** The ids of the rows viewed on this visit. */
  readonly seen: ReadonlySet<string>
  readonly busy: boolean
  readonly now: number
  /** The ref of a row that ends once viewed. */
  readonly viewed: (element: HTMLElement | null) => void
  readonly onResolve: (target: ResolveTarget) => void
  readonly onUnfreeze: (freeze: FrozenBranchSummary) => void
  /** Rejects an agent's request to remove a bundle template, by its id. */
  readonly onKeepTemplate: (removalId: string) => void
}) {
  const agents = new Set(items.flatMap((item) => (item.agentId === null ? [] : [item.agentId])))
  const grouped = agents.size > 1
  const groups: Array<{ readonly agentId: string | null; readonly items: Array<WaitingItem> }> = []
  for (const item of items) {
    const last = groups.at(-1)
    if (last !== undefined && last.agentId === item.agentId) last.items.push(item)
    else groups.push({ agentId: item.agentId, items: [item] })
  }
  const [escalationConfirmed, setEscalationConfirmed] = useState<ReadonlySet<string>>(() => new Set())
  const [burstBusyKey, setBurstBusyKey] = useState<string | null>(null)
  const [burstError, setBurstError] = useState<string | null>(null)
  const toggleEscalation = (id: string, checked: boolean) => {
    setEscalationConfirmed((prev) => {
      const next = new Set(prev)
      if (checked) next.add(id)
      else next.delete(id)
      return next
    })
  }
  const resolveButton = (target: ResolveTarget, label: string, name: string, extraDisabled = false) => (
    <Button size="sm" disabled={busy || extraDisabled} aria-label={name} onClick={() => onResolve(target)}>
      {label}
    </Button>
  )
  // A no-break space ties the separator to the name, so it never starts a line.
  const lead = (item: WaitingItem) => (grouped || item.agentId === null ? null : <>{agent(item.agentId)}{"\u00a0· "}</>)

  const parts = (item: Exclude<WaitingItem, { readonly kind: "approval" }>): WaitingRowParts => {
    switch (item.kind) {
      case "proposal":
        return {
          sentence: <>Proposes a change to the {gateName(item.gate)} policy</>,
          details: <p>Nothing changes until you sign it.</p>,
          meta: `filed ${clockTime(item.at)}`,
          button: (
            <Link to="/proposals/$id" params={{ id: item.proposalId }} className="btn btn-secondary btn-sm" aria-label={`Review the proposal from ${revealInvisible(item.agentId ?? "")}`}>
              Review
            </Link>
          ),
        }
      case "offer": {
        const noun = offerNoun(item)
        return {
          sentence: (
            <>
              {noun.charAt(0).toUpperCase()}
              {noun.slice(1)} from {revealInvisible(item.sender)}
            </>
          ),
          details: <p>Check that the code is the one {item.batch ? "scro key add-batch" : "scro key add"} printed.</p>,
          meta: `code ${item.code} · waits until ${clockTime(item.expiresAt)}`,
          button: resolveButton(item, "Review", `Review: ${noun} from ${revealInvisible(item.sender)}`),
        }
      }
      case "passkey_offer":
        return {
          sentence: <>A passkey offer waits</>,
          details: <p>Check that the code is the one the offer printed. The passkey approves only.</p>,
          meta: `code ${item.code} · waits until ${clockTime(item.expiresAt)}`,
          button: resolveButton(item, "Review", "Review the passkey offer"),
        }
      case "machine_offer":
        return {
          sentence: <>A machine enrollment waits</>,
          details: <p>Check that the code is the one scro setup printed on that machine.</p>,
          meta: `code ${item.code} · waits until ${clockTime(item.expiresAt)}`,
          button: resolveButton(item, "Review", "Review the machine enrollment offer"),
        }
      case "request":
        if (item.change !== undefined) {
          if (item.change.add === 0) {
            const what = item.change.remove === 1 ? "a credential" : `${item.change.remove} credentials`
            return {
              sentence: <>Asks to release {what}</>,
              details: <p>Its machine loses {item.change.remove === 1 ? "it" : "them"} until you give {item.change.remove === 1 ? "it" : "them"} back. The vault keeps {item.change.remove === 1 ? "it" : "them"}.</p>,
              meta: `open until ${clockTime(item.expiresAt)}`,
              button: resolveButton(item, "Review", `Review the release for ${revealInvisible(item.agentId ?? "")}`),
            }
          }
          const parts: Array<string> = []
          if (item.change.add > 0) parts.push(`Add ${item.change.add}`)
          if (item.change.remove > 0) parts.push(`remove ${item.change.remove}`)
          const summary = parts.join(", ") || "Change credentials"
          return {
            sentence: <>Asks to change its credentials</>,
            details: <p>Review the credential changes on the vault page.</p>,
            meta: `${summary} · open until ${clockTime(item.expiresAt)}`,
            button: resolveButton(item, "Review", `Review credential change for ${revealInvisible(item.agentId ?? "")}`),
          }
        }
        if (item.rules === true) {
          return {
            sentence: <>Asks to change its {item.title} key's rules</>,
            details: <p>Review the proposed rules diff on the vault page. Its secret and placeholder stay.</p>,
            meta: `open until ${clockTime(item.expiresAt)}`,
            button: resolveButton(item, "Review", `Review rule changes for ${revealInvisible(item.agentId ?? "")}'s ${item.title} key`),
          }
        }
        if (item.delete === true) {
          return {
            sentence: <>Asks to delete {withArticle(item.title)} key</>,
            details: <p>Review the machines that use it on the vault page.</p>,
            meta: `open until ${clockTime(item.expiresAt)}`,
            button: resolveButton(item, "Review", `Review deleting ${withArticle(item.title)} key for ${revealInvisible(item.agentId ?? "")}`),
          }
        }
        if (item.names) {
          return {
            sentence: <>Asks to rename its {item.title} key's names</>,
            details: <p>Review the names on the vault page. Its secret and rules stay.</p>,
            meta: `open until ${clockTime(item.expiresAt)}`,
            button: resolveButton(item, "Review", `Review new names for ${revealInvisible(item.agentId ?? "")}'s ${item.title} key`),
          }
        }
        return {
          sentence: <>Asks for a {item.title} key</>,
          details: <p>Send one with scro key add on your computer, or let it use a key you stored.</p>,
          meta: `open until ${clockTime(item.expiresAt)}`,
          button: resolveButton(item, "Add", `Add ${withArticle(item.title)} key for ${revealInvisible(item.agentId ?? "")}`),
        }
      case "unfreeze": {
        const f = item.freeze
        return {
          sentence: (
            <>
              Asks you to unfreeze <code>{revealInvisible(f.branch)}</code> of {f.repo}
            </>
          ),
          details: (
            <>
              <p>Pushes to it are denied while {freezeWhile(f)}; it {freezeEnds(f)}.</p>
              <p>Unfreezing lets pushes through: if the PR is still queued, whatever the branch then holds merges.</p>
            </>
          ),
          meta: `frozen for #${f.pr} · since ${clockTime(f.frozenAt)}`,
          button: (
            <Button size="sm" disabled={busy} aria-label={`Unfreeze ${revealInvisible(f.branch)}`} onClick={() => onUnfreeze(f)}>
              Unfreeze
            </Button>
          ),
        }
      }
      case "audit_export":
        return {
          sentence: (
            <>
              Asks to export audit history{item.allMachines ? " (all machines requested)" : ""}
              {item.displayHint !== null && (
                <>
                  {" "}
                  <DisplayHint hint={item.displayHint} />
                </>
              )}
            </>
          ),
          details: (
            <>
              {item.instanceId !== null && (
                <p>
                  Session: <code>{revealInvisible(item.instanceId)}</code>
                </p>
              )}
              <p>Reason (untrusted): {revealInvisible(item.reason)}</p>
              <p>Review the scope and sign on the vault page for a one-off snapshot.</p>
            </>
          ),
          meta: `export · expires ${clockTime(item.expiresAt)}`,
          button: (
            <Link
              to="/audit-exports/$id"
              params={{ id: item.exportId }}
              className="btn btn-secondary btn-sm"
              aria-label={`Review audit export request from ${revealInvisible(item.agentId ?? "")}`}
            >
              Review
            </Link>
          ),
        }
      case "token": {
        const expired = item.expiresAt <= now
        const name = item.label === "" ? "Token" : `Token “${item.label}”`
        return {
          sentence: expired ? <>{name} expired</> : <>{name} expires in {timeLeft(item.expiresAt - now)}</>,
          details: <p>{expired ? "Its machine's requests fail until you renew it." : "Renewing it takes a passkey tap on the vault page."}</p>,
          meta: `at ${clockTime(item.expiresAt)}`,
          button: resolveButton(item, "Renew", `Renew: ${name} of ${revealInvisible(item.agentId ?? "")}`),
        }
      }
      case "locked":
        const words = lockWords(item)
        return {
          sentence: words.sentence,
          details: <p>{words.details}</p>,
          meta: `since ${clockTime(item.since)}`,
          button: resolveButton(item, "Unlock", "Unlock the vault"),
        }
      case "window":
        return {
          sentence: <>The vault locks in {timeLeft(item.endsAt - now)}</>,
          details: <p>Extending it keeps agents' requests going.</p>,
          meta: `at ${clockTime(item.endsAt)}`,
          button: resolveButton(item, "Extend", "Extend the vault's window"),
        }
      case "unreachable":
        return {
          sentence: "scro cannot reach the proxy process",
          details: <p>No answer to the vault state read. Check the proxy process on its VM.</p>,
          meta: `since ${clockTime(item.since)} · check it on its VM`,
          button: null,
        }
      case "bundle_template": {
        const needsEscalation = item.scopeDelta?.requiresEscalationConfirm === true
        const isConfirmed = escalationConfirmed.has(item.id)
        return {
          sentence: (
            <>
              Sign bundle template: <code>{revealInvisible(item.name)}</code>
            </>
          ),
          details: (
            <>
              <p>
                {item.baseVersion === null ? "New template" : `Updates v${item.baseVersion}`} · {item.memberCount}{" "}
                {item.memberCount === 1 ? "member" : "members"} · {item.gates.map(gateName).join(", ")}.
              </p>
              {item.displayHint !== null && <p>Session label (untrusted): {revealInvisible(item.displayHint)}</p>}
              {item.highImpact && <p>Contains high-impact member actions.</p>}
              {item.scopeDelta !== undefined && (
                <ScopeDeltaView
                  delta={item.scopeDelta}
                  confirmed={isConfirmed}
                  onConfirmedChange={(next) => toggleEscalation(item.id, next)}
                  disabled={busy}
                />
              )}
            </>
          ),
          meta: `${item.memberCount} ${item.memberCount === 1 ? "member" : "members"} · ${item.gates.map(gateName).join(", ")} · filed ${clockTime(item.at)}`,
          button: resolveButton(
            item,
            "Review",
            `Review bundle template ${revealInvisible(item.name)}`,
            needsEscalation && !isConfirmed,
          ),
        }
      }
      case "bundle_activate": {
        const needsEscalation = item.scopeDelta?.requiresEscalationConfirm === true
        const isConfirmed = escalationConfirmed.has(item.id)
        return {
          sentence: (
            <>
              Activate bundle: <code>{revealInvisible(item.templateName)}</code>
            </>
          ),
          details: (
            <>
              <p>
                Template v{item.templateVersion} · {item.memberCount} {item.memberCount === 1 ? "member" : "members"} ·{" "}
                {item.gates.map(gateName).join(", ")}.
              </p>
              {item.displayHint !== null && <p>Session label (untrusted): {revealInvisible(item.displayHint)}</p>}
              {item.highImpact && <p>Contains high-impact member actions.</p>}
              {item.scopeDelta !== undefined && (
                <ScopeDeltaView
                  delta={item.scopeDelta}
                  confirmed={isConfirmed}
                  onConfirmedChange={(next) => toggleEscalation(item.id, next)}
                  disabled={busy}
                />
              )}
            </>
          ),
          meta: `${item.memberCount} ${item.memberCount === 1 ? "member" : "members"} · ${item.gates.map(gateName).join(", ")} · asked ${clockTime(item.at)}`,
          button: resolveButton(
            item,
            "Review",
            `Review bundle activation ${revealInvisible(item.templateName)}`,
            needsEscalation && !isConfirmed,
          ),
        }
      }
      case "bundle_remove":
        return {
          sentence: <>Asks to remove bundle template: <code>{revealInvisible(item.templateName)}</code></>,
          details: (
            <>
              <p>Reason (untrusted): {revealInvisible(item.reason)}</p>
              {item.displayHint !== null && <p>Session label (untrusted): {revealInvisible(item.displayHint)}</p>}
            </>
          ),
          meta: `v${item.templateVersion} · ${item.activeCount === 0 ? "" : `ends ${item.activeCount} active ${item.activeCount === 1 ? "bundle" : "bundles"} · `}asked ${clockTime(item.at)}`,
          button: resolveButton(item, "Review", `Review removing bundle template ${revealInvisible(item.templateName)}`),
          decline: (
            <Button size="sm" disabled={busy} aria-label={`Keep template ${revealInvisible(item.templateName)}`} onClick={() => onKeepTemplate(item.removalId)}>
              Keep template
            </Button>
          ),
        }
    }
  }

  const row = (item: WaitingItem) => {
    if (item.kind === "approval") {
      return (
        <li key={item.id}>
          <QueueItem approval={item.approval} agentId={grouped ? undefined : (item.agentId ?? undefined)} />
        </li>
      )
    }
    const p = parts(item)
    const ends = viewedKinds.includes(item.kind)
    const wasSeen = seen.has(item.id)
    const hasScopeDelta =
      (item.kind === "bundle_template" || item.kind === "bundle_activate") && item.scopeDelta !== undefined
    const defaultOpen =
      (item.kind === "bundle_template" || item.kind === "bundle_activate") &&
      item.scopeDelta?.requiresEscalationConfirm === true
    if (hasScopeDelta) {
      return (
        <li
          key={item.id}
          ref={ends && !wasSeen ? viewed : undefined}
          data-waiting-id={item.id}
          className={wasSeen ? "list-row now-row now-row-stacked now-seen" : "list-row now-row now-row-stacked"}
        >
          <span className="list-main">
            <details className="now-details" open={defaultOpen || undefined}>
              <summary className="list-title">
                <span>
                  {lead(item)}
                  {p.sentence}
                </span>
              </summary>
              <div className="now-more small">{p.details}</div>
            </details>
            <span className="list-meta">{wasSeen ? `${p.meta} · seen` : p.meta}</span>
            {p.decline}
          </span>
          <div className="now-stacked-actions">{p.button}</div>
        </li>
      )
    }
    return (
      <li
        key={item.id}
        ref={ends && !wasSeen ? viewed : undefined}
        data-waiting-id={item.id}
        className={wasSeen ? "list-row now-row now-seen" : "list-row now-row"}
      >
        <span className="list-main">
          <details className="now-details">
            {/* One span, so the name and the sentence wrap as one line of text, not as two columns of the flex summary. */}
            <summary className="list-title">
              <span>
                {lead(item)}
                {p.sentence}
              </span>
            </summary>
            <div className="now-more small">{p.details}</div>
          </details>
          <span className="list-meta">{wasSeen ? `${p.meta} · seen` : p.meta}</span>
          {p.decline}
        </span>
        {p.button}
      </li>
    )
  }

  return (
    <NowSection title={counted("Waiting for you", count)}>
      {items.length === 0 ? (
        <p className="muted">Nothing is waiting for you.</p>
      ) : (
        <div className="stack stack-sm">
          {burstError !== null && <ErrorBanner>{burstError}</ErrorBanner>}
          {groups.map((group, n) => {
            const allApprovals = group.items.filter(
              (it): it is Extract<WaitingItem, { readonly kind: "approval" }> => it.kind === "approval",
            )
            const sliced = allApprovals.slice(0, maxGroupSize)
            const approvalIds = sliced.map((it) => it.approval.id)
            const isTruncated = allApprovals.length > maxGroupSize
            const batchHasHighImpact = sliced.some((it) => it.approval.highImpact === true)
            const groupKey = `${group.agentId ?? "vault"}-${n}`
            const burstBusy = burstBusyKey !== null
            return (
              <div key={groupKey} className="now-agent">
                {((grouped && group.agentId !== null) || approvalIds.length >= 2) && (
                  <div className="now-agent-head">
                    {grouped && group.agentId !== null && (
                      <h3 className="now-agent-name row">
                        <Icon name="agent" />
                        <code className="machine-chip" translate="no">
                          {revealInvisible(group.agentId)}
                        </code>
                      </h3>
                    )}
                    {approvalIds.length >= 2 && (
                      <Button
                        size="sm"
                        className={batchHasHighImpact ? "now-burst-btn is-high-impact" : "now-burst-btn"}
                        disabled={busy || burstBusy}
                        aria-busy={burstBusyKey === groupKey || undefined}
                        onClick={() => {
                          setBurstError(null)
                          setBurstBusyKey(groupKey)
                          approveGroupOnVault(approvalIds, "batch").then(
                            () => setBurstBusyKey(null),
                            (cause: unknown) => {
                              setBurstBusyKey(null)
                              setBurstError(errorMessage(cause))
                            },
                          )
                        }}
                      >
                        Review &amp; approve {isTruncated ? `first ${maxGroupSize} of ${allApprovals.length}` : `all ${approvalIds.length}`}
                        {batchHasHighImpact ? " · high\u2011impact" : ""}
                      </Button>
                    )}
                  </div>
                )}
                <ul className="list">{group.items.map(row)}</ul>
              </div>
            )
          })}
        </div>
      )}
    </NowSection>
  )
}

const yesDetails = (yes: NowYes) => {
  const scope = yes.groupId === undefined ? undefined : formatInstanceScope(yes.groupId)
  return (
    <>
      {scope !== undefined && yes.groupId !== undefined && (
        <p>
          Scope: {scope.kind} (<code>{revealInvisible(yes.groupId)}</code>).
        </p>
      )}
    {yes.stillAsks.length > 0 && <p>Still asks: {yes.stillAsks.join(", ")}.</p>}
    {yes.uses !== null && yes.used !== null && (
      <p>
        {yes.used} of {yes.uses} used.
      </p>
    )}
    <p>
      <code>{yes.action}</code> ·{" "}
      <Link to="/approvals/$id" params={{ id: yes.approvalId }}>
        the approval it came from
      </Link>
    </p>
    </>
  )
}

const bundleEndFlow = { ...endFlow, name: "bundle-end" }

const bundleDetails = (bundle: NowBundle) => (
  <>
    <p>
      Template <code>{revealInvisible(bundle.templateName)}</code> v{bundle.templateVersion}.
    </p>
    <ul className="plain">
      {bundle.members.map((m) => (
        <li key={m.memberKey}>
          <code>{revealInvisible(m.gate)}</code> · <code>{revealInvisible(m.action)}</code> —{" "}
          {m.status === "already_allowed"
            ? "already allowed by policy · no grant minted"
            : m.status === "ended"
              ? `ended (${m.endedReason ?? "ended"})`
              : `${m.used ?? 0}/${m.uses ?? 0} used · until ${clockTime(m.until)}${m.onHold ? ` · ${m.onHold}` : ""}`}
        </li>
      ))}
    </ul>
  </>
)

/**
 * Allowed for now: each yes or active bundle that holds until a time, as one
 * sentence, with End (in-force-now §3.1, Q4, Q11). End needs only the session: it narrows.
 */
export function AllowedSection({
  allowed,
  count,
  onEnded,
}: {
  readonly allowed: ReadonlyArray<NowAllowed>
  /** How many are still in force: a row the person ended stays until the page is left. */
  readonly count: number
  readonly onEnded: (yes: NowAllowed) => void
}) {
  const [selectedIds, setSelectedIds] = useState<ReadonlySet<string>>(() => new Set())
  const [bundleOpen, setBundleOpen] = useState(false)

  const toggleGrant = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const selectableGrants = allowed.filter(
    (item): item is NowYes => item.kind === "until",
  )
  const pickedGrants = selectableGrants.filter((g) => selectedIds.has(g.id))

  return (
    <NowSection title={counted("Allowed for now", count)}>
      {allowed.length === 0 ? (
        <p className="muted">Nothing beyond your policy is allowed.</p>
      ) : (
        <ul className="allowed-cards-list">
          {allowed.map((item) => {
            if (item.kind === "bundle") {
              const scope = item.groupId === undefined ? undefined : formatInstanceScope(item.groupId)
              const scopeNote = scope === undefined ? "" : `${scope.kind} ${revealInvisible(scope.short)} · `
              const meta =
                item.onHold !== null
                  ? `${item.onHold} · ${item.activeCount} active · until ${clockTime(item.until)}`
                  : `${scopeNote}${item.activeCount} active · until ${clockTime(item.until)}`
              return (
                <EndingRow
                  key={item.id}
                  flow={bundleEndFlow}
                  sentence={
                    <>
                      {agent(item.agentId)} · {revealInvisible(item.templateName)}{" "}
                      <span className="meta">bundle</span>
                    </>
                  }
                  details={bundleDetails(item)}
                  meta={meta}
                  label="End"
                  name={`End bundle ${revealInvisible(item.templateName)} for ${revealInvisible(item.agentId)}`}
                  path="/api/bundles/revoke"
                  body={{ activationId: item.activationId }}
                  endedWords={<>Ended. Remaining grants in {revealInvisible(item.templateName)} were revoked.</>}
                  onEnded={() => onEnded(item)}
                />
              )
            }
            if (item.kind === "until") {
              return (
                <AllowedGrantCard
                  key={item.id}
                  yes={item}
                  selected={selectedIds.has(item.id)}
                  onToggle={() => toggleGrant(item.id)}
                  onEnded={(ended) => {
                    setSelectedIds((prev) => {
                      const next = new Set(prev)
                      next.delete(ended.id)
                      return next
                    })
                    onEnded(ended)
                  }}
                />
              )
            }
            const yes = item
            const scope = yes.groupId === undefined ? undefined : formatInstanceScope(yes.groupId)
            const scopeNote = scope === undefined ? "" : `${scope.kind} ${revealInvisible(scope.short)} · `
            const meta = yes.onHold ?? `not sent yet · until ${clockTime(yes.until)}`
            return (
              <EndingRow
                key={yes.id}
                sentence={
                  <>
                    {agent(yes.agentId)} may {yes.reach}, once
                  </>
                }
                details={yesDetails(yes)}
                meta={`${scopeNote}${meta}`}
                label="End"
                name={`End: ${revealInvisible(yes.agentId)} may ${yes.reach}`}
                path="/api/approvals/end"
                body={{ approvalId: yes.id }}
                endedWords={<>Ended. {agent(yes.agentId)}&apos;s next request like this asks you.</>}
                onEnded={() => onEnded(yes)}
              />
            )
          })}
        </ul>
      )}
      {pickedGrants.length > 0 && (
        <div className="draft-bar selection-bar">
          <div className="selection-bar-inner row row-between">
            <span className="small">
              <strong>{pickedGrants.length} selected</strong>
            </span>
            <div className="actions">
              <Button onClick={() => setSelectedIds(new Set())}>Clear</Button>
              <Button variant="primary" onClick={() => setBundleOpen(true)}>
                Save as bundle…
              </Button>
            </div>
          </div>
        </div>
      )}
      <BundleDraftModal
        open={bundleOpen}
        grants={pickedGrants}
        onClose={() => setBundleOpen(false)}
        onCreated={() => setSelectedIds(new Set())}
      />
    </NowSection>
  )
}

/** While what a frozen branch waits for: `#12 may auto-merge`. */
const freezeWhile = (f: FrozenBranchSummary) => {
  const pr = `#${f.pr}`
  if (f.command !== null) return <>the bot command <code>{revealInvisible(f.command)}</code> may merge {pr}</>
  if (f.label !== null) return <>{pr} has the merge label <code>{revealInvisible(f.label)}</code></>
  return f.mergeQueue ? `${pr} is in the merge queue` : `${pr} may auto-merge`
}

/** When a frozen branch unfreezes by itself. */
const freezeEnds = (f: FrozenBranchSummary) => {
  const pr = `#${f.pr}`
  if (f.label !== null) return `ends when the label goes, or ${pr} merges or closes`
  if (f.command === null && f.mergeQueue) return `ends when ${pr} merges, closes or leaves the queue`
  if (f.command === null) return `ends when ${pr} merges or closes, or auto-merge is off`
  return `ends when ${pr} merges or closes`
}

/**
 * Blocked for now: agent blocks, frozen branches no agent asked to unfreeze
 * and a vault lock the person made, whose Unblock, Unfreeze and Unlock take
 * the passkey on the vault page, and denies that stand for an hour, whose
 * Ask me again needs only the session (in-force-now §3.1, Q5). A freeze an
 * agent asked to unfreeze waits for the person instead (C253).
 */
export function BlockedSection({
  blocked,
  count,
  busy,
  onLift,
  onEnded,
}: {
  readonly blocked: ReadonlyArray<NowNo>
  /** How many are still in force. */
  readonly count: number
  readonly busy: boolean
  readonly onLift: (no: Exclude<NowNo, { readonly kind: "deny" }>) => void
  readonly onEnded: (no: NowNo) => void
}) {
  return (
    <NowSection title={counted("Blocked for now", count)}>
      {blocked.length === 0 ? (
        <p className="muted">Nothing is blocked.</p>
      ) : (
        <ul className="list">
          {blocked.map((no) => {
            switch (no.kind) {
              case "block":
                return (
                  <Row
                    key={`block:${no.agentId}`}
                    sentence={<>{agent(no.agentId)}: every request is denied</>}
                    details={<p>Unblocking early takes a passkey that unlocks.</p>}
                    meta={`until ${clockTime(no.until)}`}
                    button={
                      <Button size="sm" disabled={busy} aria-label={`Unblock ${revealInvisible(no.agentId)}`} onClick={() => onLift(no)}>
                        Unblock
                      </Button>
                    }
                  />
                )
              case "instance-block": {
                const scope = formatInstanceScope(no.instanceId)
                return (
                  <Row
                    key={`instance-block:${no.agentId}:${no.instanceId}`}
                    sentence={
                      <>
                        {agent(no.agentId)} {scope.kind} <code translate="no">{revealInvisible(scope.short)}</code>: every request is denied
                      </>
                    }
                    details={<p>Other sessions and runs of {agent(no.agentId)} keep running. Unblocking early takes a passkey that unlocks.</p>}
                    meta={`until ${clockTime(no.until)}`}
                    button={
                      <Button
                        size="sm"
                        disabled={busy}
                        aria-label={`Unblock ${scope.kind} ${revealInvisible(scope.short)}`}
                        onClick={() => onLift(no)}
                      >
                        Unblock
                      </Button>
                    }
                  />
                )
              }
              case "deny":
                return (
                  <EndingRow
                    key={`deny:${no.approvalId}`}
                    sentence={
                      <>
                        {agent(no.agentId)}: {no.reach} is denied without asking
                      </>
                    }
                    details={
                      <p>
                        <Link to="/approvals/$id" params={{ id: no.approvalId }}>
                          The request you denied
                        </Link>
                      </p>
                    }
                    meta={`until ${clockTime(no.until)}`}
                    label="Ask me again"
                    name={`Ask me again: ${revealInvisible(no.agentId)}: ${no.reach}`}
                    path="/api/approvals/ask-again"
                    body={{ approvalId: no.approvalId }}
                    endedWords={<>Ended. {agent(no.agentId)}'s next try asks you.</>}
                    onEnded={() => onEnded(no)}
                  />
                )
              case "freeze": {
                const f = no.freeze
                return (
                  <Row
                    key={`freeze:${f.prRepo}#${f.pr}`}
                    sentence={
                      <>
                        Pushes to <code>{revealInvisible(f.branch)}</code> of {f.repo} are denied while {freezeWhile(f)}
                      </>
                    }
                    details={
                      <>
                        <p>
                          Frozen at {clockTime(f.frozenAt)} for the head <code>{f.headSha.slice(0, 7)}</code> of {f.prRepo}#{f.pr}, after{" "}
                          {agent(f.agentId)}'s request.
                        </p>
                        <p>Unfreezing lets pushes through: if the PR is still queued, whatever the branch then holds merges.</p>
                      </>
                    }
                    meta={freezeEnds(f)}
                    button={
                      <Button size="sm" disabled={busy} aria-label={`Unfreeze ${revealInvisible(f.branch)}`} onClick={() => onLift(no)}>
                        Unfreeze
                      </Button>
                    }
                  />
                )
              }
              case "lock":
                return (
                  <Row
                    key={`lock:${no.since}`}
                    sentence={<>Every agent: the vault is locked</>}
                    details={<p>{no.lockedBy === "passkey" ? "Locked with a passkey." : "Locked on the proxy VM."} Unlocking takes your passkey.</p>}
                    meta={`since ${clockTime(no.since)}`}
                    button={
                      <Button size="sm" disabled={busy} aria-label="Unlock the vault" onClick={() => onLift(no)}>
                        Unlock
                      </Button>
                    }
                  />
                )
            }
          })}
        </ul>
      )}
    </NowSection>
  )
}
