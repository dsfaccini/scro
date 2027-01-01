import {
  formatAgentText,
  hasBlockedLinkOrFragment,
  maxAskQuestionLength,
  maxAskTurnsPerItem,
  revealInvisible,
  secretShape,
  type TurnState,
} from "@scro/core"
import { type PointerEvent as ReactPointerEvent, type ReactNode, createContext, useContext, useEffect, useId, useRef, useState } from "react"
import { Schema } from "effect"
import type { ApprovalDetail } from "../lib/approval-api"
import { postJson } from "../lib/client"
import { AgentText } from "./AgentText"
import { Icon } from "./icons"
import { Button, ErrorBanner } from "./ui"

export type SheetTab = "ask" | "note" | "payload"
export type SheetDetent = "medium" | "full"

/** Optional initial sheet tab override (used by SSR component tests to inspect the Payload tab). */
export const DefaultCommsSheetTab = createContext<SheetTab | null>(null)

const OkAsk = Schema.Struct({
  ok: Schema.Boolean,
  turnState: Schema.Literals(["waiting_for_agent"]),
  turnCount: Schema.Number,
  turnDeadline: Schema.Number,
  question: Schema.String,
})

const OkCancel = Schema.Struct({
  ok: Schema.Boolean,
  turnState: Schema.Literals(["waiting_for_person"]),
})

/** Per-`request_id` / `bundle_id` localStorage key for unsent `Ask agent` drafts. */
export const askDraftStorageKey = (requestId: string): string => `scro:ask-draft:${requestId}`

/** Reads a saved draft for `requestId` (safe when storage is unavailable). */
export const loadAskDraft = (requestId: string): string => {
  try {
    return typeof localStorage === "undefined" ? "" : (localStorage.getItem(askDraftStorageKey(requestId)) ?? "")
  } catch {
    return ""
  }
}

/** Saves or clears a draft for `requestId` (safe when storage is unavailable). */
export const saveAskDraft = (requestId: string, value: string): void => {
  try {
    if (typeof localStorage === "undefined") return
    const key = askDraftStorageKey(requestId)
    if (value === "") localStorage.removeItem(key)
    else localStorage.setItem(key, value)
  } catch {
    // Private browsing or quota errors must not break the composer.
  }
}

/** Clears the draft when a request reaches a terminal state or sends successfully. */
export const clearAskDraft = (requestId: string): void => saveAskDraft(requestId, "")

/** Client-side validation error message matching the Gate 422 quarantine engine. */
export const draftValidationError = (text: string, agentId: string): string | null => {
  const secret = secretShape(text)
  if (secret !== undefined) {
    return `Looks like ${secret} — never paste secrets here. ${agentId} reads this.`
  }
  const link = hasBlockedLinkOrFragment(text)
  if (link !== undefined) {
    return `Plain text only — ${link}.`
  }
  return null
}

/** Pure helper computing which unified sheet tabs are available for an approval. */
export const availableSheetTabs = (input: {
  readonly interactive: boolean
  readonly hasNote: boolean
  readonly hasPayload?: boolean
}): ReadonlyArray<SheetTab> => {
  const tabs: Array<SheetTab> = []
  if (input.interactive) tabs.push("ask")
  if (input.hasNote) tabs.push("note")
  if (input.hasPayload !== false) tabs.push("payload")
  return tabs
}

/** Pure axis-locked horizontal swipe tab decision (`|dx| >= 48` and `|dx| > |dy| * 1.35`). */
export const resolveHorizontalTabSwipe = (input: {
  readonly dx: number
  readonly dy: number
  readonly tabs: ReadonlyArray<SheetTab>
  readonly activeTab: SheetTab
  readonly insideHorizScroller: boolean
  readonly insideTextInput: boolean
}): SheetTab | null => {
  if (input.insideHorizScroller || input.insideTextInput) return null
  if (Math.abs(input.dx) < 48 || Math.abs(input.dx) <= Math.abs(input.dy) * 1.35) return null
  const idx = input.tabs.indexOf(input.activeTab)
  if (idx < 0) return null
  if (input.dx < 0 && idx < input.tabs.length - 1) return input.tabs[idx + 1] ?? null
  if (input.dx > 0 && idx > 0) return input.tabs[idx - 1] ?? null
  return null
}

/** Pure 2-detent vertical gesture transition (`full` -> `medium` NEVER dismisses straight to closed). */
export const resolveVerticalDetentSwipe = (input: {
  readonly detent: SheetDetent
  readonly dy: number
  readonly canDrag: boolean
}): SheetDetent | "close" | null => {
  if (!input.canDrag) return null
  if (input.detent === "medium" && input.dy <= -40) return "full"
  if (input.detent === "full" && input.dy >= 40) return "medium"
  if (input.detent === "medium" && input.dy >= 48) return "close"
  return null
}

const isInsideHorizScroller = (target: EventTarget | null, boundary: Element | null): boolean => {
  if (!(target instanceof Element)) return false
  let cur: Element | null = target
  while (cur !== null && cur !== boundary) {
    const overflowX = typeof window !== "undefined" ? window.getComputedStyle(cur).overflowX : ""
    if (
      cur.classList.contains("comms-quick-strip") ||
      cur.tagName === "PRE" ||
      cur.tagName === "CODE" ||
      overflowX === "auto" ||
      overflowX === "scroll"
    ) {
      if (cur.scrollWidth > cur.clientWidth + 2) return true
    }
    cur = cur.parentElement
  }
  return false
}

const quickSuggestions = (gate: string): ReadonlyArray<string> => {
  if (gate === "github") {
    return ["Why is this needed?", "Did you verify it's empty?", "Use narrower scope", "Wait — don't run yet"]
  }
  return ["Why is this needed?", "Point at staging instead", "Use narrower scope", "Wait — don't run yet"]
}

const tabLabels: Readonly<Record<SheetTab, string>> = {
  ask: "Ask",
  note: "Note",
  payload: "Payload",
}

/** Quiet inline coordination status card shown above `.ask-foot` while active/replied/timed_out. */
export function CoordinationCard({
  agentId,
  turnState,
  question,
  reply,
  questionDeliveredAt,
  busy,
  error = null,
  onCancel,
}: {
  readonly agentId: string
  readonly turnState: TurnState
  readonly question: string | null
  readonly reply: string | null
  readonly questionDeliveredAt: number | null
  readonly busy: boolean
  readonly error?: string | null
  readonly onCancel: () => void
}) {
  const safeAgent = revealInvisible(agentId)
  if (turnState === "waiting_for_person") return null
  if (turnState === "waiting_for_agent") {
    return (
      <section className="comms-coord-card" aria-label={`Waiting on ${safeAgent}`}>
        <div className="comms-coord-head">
          <span className="comms-coord-status">
            <span className="comms-pulse-dot" aria-hidden="true" />
            <span>Waiting on {safeAgent}</span>
          </span>
          <span className="comms-coord-meta">{questionDeliveredAt !== null ? "✓ Seen" : "Sending…"}</span>
        </div>
        {question !== null && (
          <p className="comms-coord-you">
            <strong>You:</strong> {question}
          </p>
        )}
        {error !== null && <ErrorBanner>{error}</ErrorBanner>}
        <div>
          <button type="button" className="comms-quiet-link" disabled={busy} onClick={onCancel}>
            Cancel question
          </button>
        </div>
      </section>
    )
  }
  if (turnState === "replied") {
    return (
      <section className="comms-coord-card is-replied" aria-label={`Reply from ${safeAgent}`}>
        {question !== null && (
          <p className="comms-coord-you">
            <strong>You:</strong> {question}
          </p>
        )}
        {reply !== null && <AgentText label={`Reply from ${safeAgent}`} text={formatAgentText(reply)} source="agent" compact />}
      </section>
    )
  }
  return (
    <section className="comms-coord-card is-timeout" aria-label={`No reply from ${safeAgent}`}>
      <div className="comms-coord-head">
        <span className="comms-coord-status comms-coord-warn">No reply from {safeAgent}</span>
      </div>
      {question !== null && (
        <p className="comms-coord-you">
          <strong>You:</strong> {question}
        </p>
      )}
    </section>
  )
}

/** Shared optimistic comms state between `CoordinationCard` and `ApprovalCommsOrbAndSheet`. */
export function useApprovalComms(detail: ApprovalDetail) {
  const [localTurnState, setLocalTurnState] = useState<TurnState>(detail.turnState ?? "waiting_for_person")
  const [localQuestion, setLocalQuestion] = useState<string | null>(detail.question ?? null)
  const [localReply, setLocalReply] = useState<string | null>(detail.reply ?? null)
  const [localDeliveredAt, setLocalDeliveredAt] = useState<number | null>(detail.questionDeliveredAt ?? null)
  const [localTurnCount, setLocalTurnCount] = useState<number>(detail.turnCount ?? 0)
  const [unreadReply, setUnreadReply] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const prevServerTurnStateRef = useRef<TurnState>(detail.turnState ?? "waiting_for_person")

  useEffect(() => {
    const nextState = detail.turnState ?? "waiting_for_person"
    if (nextState === "replied" && prevServerTurnStateRef.current === "waiting_for_agent") {
      setUnreadReply(true)
    }
    prevServerTurnStateRef.current = nextState
    setLocalTurnState(nextState)
    setLocalQuestion(detail.question ?? null)
    setLocalReply(detail.reply ?? null)
    setLocalDeliveredAt(detail.questionDeliveredAt ?? null)
    setLocalTurnCount(detail.turnCount ?? 0)
  }, [detail.id, detail.turnState, detail.question, detail.reply, detail.questionDeliveredAt, detail.turnCount])

  return {
    localTurnState,
    setLocalTurnState,
    localQuestion,
    setLocalQuestion,
    localReply,
    setLocalReply,
    localDeliveredAt,
    setLocalDeliveredAt,
    localTurnCount,
    setLocalTurnCount,
    unreadReply,
    setUnreadReply,
    busy,
    setBusy,
    error,
    setError,
  }
}

/**
 * Single floating orb (48px) above `.ask-foot` opening the unified
 * 3-tab (`Ask | Note | Payload`) 2-detent swipeable bottom sheet.
 */
export function ApprovalCommsOrbAndSheet({
  detail,
  payloadContent,
  disabled = false,
  onCommsChange,
  externalState,
  hideCoordCard = false,
}: {
  readonly detail: ApprovalDetail
  readonly payloadContent: ReactNode
  readonly disabled?: boolean
  readonly onCommsChange?: () => void
  readonly externalState?: ReturnType<typeof useApprovalComms>
  readonly hideCoordCard?: boolean
}) {
  const interactive = detail.interactive !== false
  const hasNote = (detail.agentNoteMaxChars ?? 500) > 0 && detail.agentNote !== undefined && detail.agentNote !== null && detail.agentNote !== ""
  const hasPayload = payloadContent !== null && payloadContent !== undefined && payloadContent !== false
  const tabs = availableSheetTabs({ interactive, hasNote, hasPayload })
  const initialTab = useContext(DefaultCommsSheetTab)
  const [open, setOpen] = useState(initialTab !== null)
  const [detent, setDetent] = useState<SheetDetent>("medium")
  const [activeTab, setActiveTab] = useState<SheetTab>(initialTab ?? tabs[0] ?? "payload")
  const [draft, setDraft] = useState<string>(() => (detail.status === "pending" ? loadAskDraft(detail.id) : ""))
  const internalState = useApprovalComms(detail)
  const {
    localTurnState,
    setLocalTurnState,
    localQuestion,
    setLocalQuestion,
    localReply,
    setLocalReply,
    localDeliveredAt,
    setLocalDeliveredAt,
    localTurnCount,
    setLocalTurnCount,
    unreadReply,
    setUnreadReply,
    busy,
    setBusy,
    error,
    setError,
  } = externalState ?? internalState
  const sheetRef = useRef<HTMLDivElement>(null)
  const bodyRef = useRef<HTMLDivElement>(null)
  const orbRef = useRef<HTMLButtonElement>(null)
  const closeBtnRef = useRef<HTMLButtonElement>(null)
  const wasOpenRef = useRef(open)
  const dragRef = useRef<{
    tracking: boolean
    startX: number
    startY: number
    lastDx: number
    lastDy: number
    axis: "x" | "y" | null
    fromChrome: boolean
    insideScroller: boolean
    insideInput: boolean
  }>({
    tracking: false,
    startX: 0,
    startY: 0,
    lastDx: 0,
    lastDy: 0,
    axis: null,
    fromChrome: false,
    insideScroller: false,
    insideInput: false,
  })
  const titleId = useId()
  const safeAgent = revealInvisible(detail.agentId)

  // Clear persisted draft when request reaches a terminal state; reload when switching approval ID.
  useEffect(() => {
    if (detail.status !== "pending") {
      clearAskDraft(detail.id)
      setDraft("")
      return
    }
    setDraft(loadAskDraft(detail.id))
  }, [detail.id, detail.status])

  // Ensure active tab stays within the dynamic available tabs list.
  useEffect(() => {
    if (!tabs.includes(activeTab)) {
      setActiveTab(tabs[0] ?? "payload")
    }
  }, [tabs, activeTab])

  // Escape key closes sheet without losing draft; move/restore focus on open/close.
  useEffect(() => {
    if (open && !wasOpenRef.current) {
      closeBtnRef.current?.focus()
    } else if (!open && wasOpenRef.current) {
      orbRef.current?.focus()
    }
    wasOpenRef.current = open
    if (!open) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false)
        setDetent("medium")
      }
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [open])

  const updateDraft = (value: string) => {
    setDraft(value)
    setError(null)
    // Never persist secret-shaped text into localStorage.
    if (secretShape(value) !== undefined) clearAskDraft(detail.id)
    else saveAskDraft(detail.id, value)
  }

  const sendQuestion = async (text: string) => {
    const clean = text.trim()
    if (clean === "" || localTurnCount >= maxAskTurnsPerItem) return
    const validationErr = draftValidationError(clean, safeAgent)
    if (validationErr !== null) {
      setError(validationErr)
      return
    }
    setBusy(true)
    setError(null)
    try {
      const reply = await postJson(`/api/approvals/${encodeURIComponent(detail.id)}/ask`, { text: clean }, OkAsk)
      setLocalTurnState(reply.turnState)
      setLocalTurnCount(reply.turnCount)
      setLocalQuestion(reply.question)
      setLocalReply(null)
      setLocalDeliveredAt(null)
      setUnreadReply(false)
      clearAskDraft(detail.id)
      setDraft("")
      setOpen(false)
      setDetent("medium")
      onCommsChange?.()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not send question.")
    } finally {
      setBusy(false)
    }
  }

  const cancelQuestion = async () => {
    setBusy(true)
    setError(null)
    try {
      const reply = await postJson(`/api/approvals/${encodeURIComponent(detail.id)}/cancel-ask`, {}, OkCancel)
      setLocalTurnState(reply.turnState)
      setLocalDeliveredAt(null)
      onCommsChange?.()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not cancel question.")
    } finally {
      setBusy(false)
    }
  }

  const openSheet = () => {
    setDetent("medium")
    if (unreadReply && interactive) {
      setActiveTab("ask")
      setUnreadReply(false)
    } else if (draft.trim() !== "" && interactive) {
      setActiveTab("ask")
    } else if (interactive) {
      setActiveTab("ask")
    } else if (hasNote) {
      setActiveTab("note")
    } else {
      setActiveTab("payload")
    }
    setOpen(true)
  }

  const closeSheet = () => {
    setOpen(false)
    setDetent("medium")
  }

  const onPointerDown = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (event.pointerType === "mouse" && event.button !== 0) return
    const target = event.target instanceof Element ? event.target : null
    const inChrome = target?.closest(".comms-sheet-grabber-btn, .comms-sheet-head") !== null && target?.closest(".comms-sheet-grabber-btn, .comms-sheet-head") !== undefined
    const inInput = target?.closest("textarea, input") !== null && target?.closest("textarea, input") !== undefined
    dragRef.current = {
      tracking: true,
      startX: event.clientX,
      startY: event.clientY,
      lastDx: 0,
      lastDy: 0,
      axis: null,
      fromChrome: inChrome,
      insideScroller: isInsideHorizScroller(event.target, sheetRef.current),
      insideInput: inInput,
    }
  }

  const onPointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current
    if (!drag.tracking) return
    const dx = event.clientX - drag.startX
    const dy = event.clientY - drag.startY
    drag.lastDx = dx
    drag.lastDy = dy
    if (drag.axis === null && (Math.abs(dx) > 10 || Math.abs(dy) > 10)) {
      if (Math.abs(dx) > Math.abs(dy) * 1.35) {
        if (!drag.insideScroller && !drag.insideInput && tabs.length > 1) {
          drag.axis = "x"
        } else {
          drag.tracking = false
        }
      } else if (Math.abs(dy) > Math.abs(dx) * 1.1) {
        const atTop = (bodyRef.current?.scrollTop ?? 0) <= 1
        const canMove = drag.fromChrome || atTop
        if (canMove && ((dy > 0) || (dy < 0 && detent === "medium"))) {
          drag.axis = "y"
          sheetRef.current?.classList.add("is-dragging")
        } else {
          drag.tracking = false
        }
      }
    }
  }

  const finishPointer = () => {
    const drag = dragRef.current
    if (!drag.tracking) return
    drag.tracking = false
    sheetRef.current?.classList.remove("is-dragging")
    if (drag.axis === "x") {
      const nextTab = resolveHorizontalTabSwipe({
        dx: drag.lastDx,
        dy: drag.lastDy,
        tabs,
        activeTab,
        insideHorizScroller: drag.insideScroller,
        insideTextInput: drag.insideInput,
      })
      if (nextTab !== null) {
        setActiveTab(nextTab)
        if (nextTab === "ask") setUnreadReply(false)
      }
      return
    }
    if (drag.axis === "y") {
      const atTop = (bodyRef.current?.scrollTop ?? 0) <= 1
      const outcome = resolveVerticalDetentSwipe({
        detent,
        dy: drag.lastDy,
        canDrag: drag.fromChrome || atTop,
      })
      if (outcome === "close") closeSheet()
      else if (outcome !== null) setDetent(outcome)
    }
  }

  const hasDraft = draft.trim() !== "" && interactive
  const isWaiting = localTurnState === "waiting_for_agent"
  const validationErr = draft.trim() === "" ? null : draftValidationError(draft, safeAgent)
  const dotClass = unreadReply ? "comms-orb-dot" : isWaiting ? "comms-orb-dot is-waiting" : hasDraft || hasNote ? "comms-orb-dot" : null
  const orbAria = hasDraft
    ? "Ask (draft saved), note, and payload"
    : unreadReply
      ? `New reply from ${safeAgent}`
      : isWaiting
        ? `Waiting on ${safeAgent}`
        : "Ask, note, and payload"

  return (
    <>
      {!hideCoordCard && (
        <CoordinationCard
          agentId={detail.agentId}
          turnState={localTurnState}
          question={localQuestion}
          reply={localReply}
          questionDeliveredAt={localDeliveredAt}
          busy={busy || disabled}
          error={error}
          onCancel={cancelQuestion}
        />
      )}

      <div className="comms-dock-bar" aria-label="Open details and messaging">
        <button
          ref={orbRef}
          type="button"
          className={
            unreadReply
              ? "comms-orb is-unread"
              : isWaiting
                ? "comms-orb is-waiting"
                : "comms-orb"
          }
          disabled={disabled}
          aria-label={orbAria}
          aria-haspopup="dialog"
          aria-expanded={open}
          data-has-draft={hasDraft ? "true" : undefined}
          title={hasDraft ? "Draft saved · Ask · Note · Payload" : "Ask · Note · Payload"}
          onClick={openSheet}
        >
          <span className="comms-orb-dots" aria-hidden="true">
            <span />
            <span />
            <span />
          </span>
          {dotClass !== null && <span className={dotClass} aria-hidden="true" />}
        </button>
      </div>

      {open && (
        <div
          className="comms-sheet-backdrop"
          onClick={(event) => {
            if (event.target === event.currentTarget) closeSheet()
          }}
        >
          <div
            ref={sheetRef}
            className={detent === "full" ? "comms-sheet is-full" : "comms-sheet is-medium"}
            data-detent={detent}
            role="dialog"
            aria-modal="true"
            aria-labelledby={titleId}
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={finishPointer}
            onPointerCancel={finishPointer}
          >
            <button
              type="button"
              className="comms-sheet-grabber-btn"
              aria-label={detent === "full" ? "Return sheet to medium height" : "Expand sheet to full height"}
              aria-expanded={detent === "full"}
              onClick={() => setDetent((cur) => (cur === "full" ? "medium" : "full"))}
            >
              <span className="comms-sheet-grabber" aria-hidden="true" />
            </button>

            <div className="comms-sheet-head">
              <span id={titleId} className="visually-hidden">
                Approval details and messaging
              </span>
              <div
                className="comms-sheet-tabs"
                role="tablist"
                aria-label="Details"
                onKeyDown={(event) => {
                  const idx = tabs.indexOf(activeTab)
                  if (idx < 0 || tabs.length <= 1) return
                  let nextIdx: number | null = null
                  if (event.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length
                  else if (event.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length
                  else if (event.key === "Home") nextIdx = 0
                  else if (event.key === "End") nextIdx = tabs.length - 1
                  if (nextIdx === null) return
                  event.preventDefault()
                  const nextTab = tabs[nextIdx]
                  if (nextTab !== undefined) {
                    setActiveTab(nextTab)
                    if (nextTab === "ask") setUnreadReply(false)
                    const el = event.currentTarget.querySelector<HTMLButtonElement>(`#${CSS.escape(`${titleId}-tab-${nextTab}`)}`)
                    el?.focus()
                  }
                }}
              >
                {tabs.map((tab) => (
                  <button
                    key={tab}
                    id={`${titleId}-tab-${tab}`}
                    type="button"
                    role="tab"
                    tabIndex={activeTab === tab ? 0 : -1}
                    className="comms-sheet-tab"
                    aria-selected={activeTab === tab}
                    aria-controls={`${titleId}-panel-${tab}`}
                    onClick={() => {
                      setActiveTab(tab)
                      if (tab === "ask") setUnreadReply(false)
                    }}
                  >
                    {tab === "ask" && <Icon name="message" />}
                    {tab === "note" && <Icon name="agent" />}
                    {tab === "payload" && <Icon name="code" />}
                    <span>{tabLabels[tab]}</span>
                    {tab === "ask" && hasDraft && (
                      <>
                        <span className="comms-tab-dot" aria-hidden="true" />
                        <span className="visually-hidden"> (draft saved)</span>
                      </>
                    )}
                  </button>
                ))}
              </div>
              <button ref={closeBtnRef} type="button" className="comms-sheet-close" aria-label="Close" onClick={closeSheet}>
                <Icon name="x" />
              </button>
            </div>

            <div ref={bodyRef} className="comms-sheet-body">
              {activeTab === "ask" && interactive && (
                <div
                  id={`${titleId}-panel-ask`}
                  role="tabpanel"
                  aria-labelledby={`${titleId}-tab-ask`}
                  className="comms-ask-panel"
                >
                  {isWaiting && (
                    <div className="comms-coord-card" aria-label={`Waiting on ${safeAgent}`}>
                      <div className="comms-coord-head">
                        <span className="comms-coord-status">
                          <span className="comms-pulse-dot" aria-hidden="true" />
                          <span>Waiting on {safeAgent}</span>
                        </span>
                        <span className="comms-coord-meta">{localDeliveredAt !== null ? "✓ Seen" : "Sending…"}</span>
                      </div>
                      {localQuestion !== null && (
                        <p className="comms-coord-you">
                          <strong>You:</strong> {localQuestion}
                        </p>
                      )}
                      <div>
                        <button type="button" className="comms-quiet-link" disabled={busy} onClick={cancelQuestion}>
                          Cancel question
                        </button>
                      </div>
                    </div>
                  )}
                  <div className="comms-quick-strip-wrap">
                    <div className="comms-quick-strip" role="group" aria-label="Quick suggestions">
                      {quickSuggestions(detail.gate).map((chip) => (
                        <button
                          key={chip}
                          type="button"
                          className="comms-quick-chip"
                          disabled={busy || isWaiting || localTurnCount >= maxAskTurnsPerItem}
                          onClick={() => sendQuestion(chip)}
                        >
                          {chip}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="comms-composer">
                    <label className="visually-hidden" htmlFor={`${titleId}-composer`}>
                      Ask {safeAgent}
                    </label>
                    <textarea
                      id={`${titleId}-composer`}
                      className="comms-composer-input"
                      rows={3}
                      maxLength={maxAskQuestionLength}
                      placeholder={`Ask ${safeAgent}…`}
                      disabled={busy || isWaiting || localTurnCount >= maxAskTurnsPerItem}
                      value={draft}
                      onChange={(event) => updateDraft(event.target.value)}
                    />
                    {validationErr !== null && <ErrorBanner>{validationErr}</ErrorBanner>}
                    {error !== null && <ErrorBanner>{error}</ErrorBanner>}
                    <div className="comms-composer-meta">
                      <p className="comms-foot-note">
                        Never type a key, password or code. {safeAgent} reads this.
                      </p>
                      {hasDraft && <span className="comms-draft-pill">Draft saved</span>}
                    </div>
                  </div>
                  <Button
                    variant="primary"
                    size="lg"
                    disabled={busy || isWaiting || draft.trim() === "" || validationErr !== null || localTurnCount >= maxAskTurnsPerItem}
                    onClick={() => sendQuestion(draft)}
                  >
                    {busy ? "Sending…" : isWaiting ? `Waiting on ${safeAgent}` : `Send to ${safeAgent}`}
                  </Button>
                  {localTurnCount >= maxAskTurnsPerItem && (
                    <p className="comms-foot-note">Question limit reached ({maxAskTurnsPerItem}/{maxAskTurnsPerItem}).</p>
                  )}
                </div>
              )}

              {activeTab === "note" && hasNote && detail.agentNote != null && (
                <div
                  id={`${titleId}-panel-note`}
                  role="tabpanel"
                  aria-labelledby={`${titleId}-tab-note`}
                  className="comms-note-panel"
                >
                  <AgentText label={`Note from ${safeAgent}`} text={formatAgentText(detail.agentNote)} source="agent" />
                </div>
              )}

              {activeTab === "payload" && hasPayload && (
                <div
                  id={`${titleId}-panel-payload`}
                  role="tabpanel"
                  aria-labelledby={`${titleId}-tab-payload`}
                  className="comms-payload-panel"
                >
                  {payloadContent}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  )
}
