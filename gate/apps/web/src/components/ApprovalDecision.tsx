import { formatInstanceScope, revealInvisible, sentenceText } from "@scro/core"
import { hetznerNameMatchesPrefix, isValidHetznerPrefix } from "@scro/core/hetzner"
import { Fragment, type ReactNode, useEffect, useId, useLayoutEffect, useRef, useState } from "react"
import { Ok } from "../lib/api"
import type { ApprovalDetail, ForAWhileWidth } from "../lib/approval-api"
import {
  axisName,
  countChoices,
  customTimePick,
  effectiveCapReason,
  formatCount,
  type FormChoice,
  formParts,
  isPairedDeleteWidth,
  notOffered,
  pickedReach,
  pickedWidth,
  pickWidth,
  requestParts,
  stillAsksLine,
  stillAsksOf,
  spokenSelection,
  takesSeveral,
  timeChoices,
  whoChoices,
  widthCapOf,
} from "../lib/approval-form"
import { machineFragment, postJson, vaultHref, httpVaultUrl } from "../lib/client"
import { alwaysAllowHref, type BotCommand } from "../lib/draft"
import { chipWords, endsAbout, otherUnit, parseDurationInput, spanWords } from "../lib/duration"
import type { ApprovalPick } from "../ui-flows/approval"
import { DisplayHint } from "./AgentBlock"
import { AgentWaitIndicator } from "./AgentWaitIndicator"
import { ApprovalCommsOrbAndSheet, CoordinationCard, useApprovalComms } from "./ApprovalCommsSheet"
import { Icon } from "./icons"
import { ProviderLabel } from "./ProviderIcon"
import { SeveralWord } from "./SeveralWord"
import { Ago, Button, ErrorBanner, Field, Hint } from "./ui"

/**
 * A deny: what to tell the agent, empty for nothing, and whether it stands,
 * so scro denies the same request for an hour without asking (D208).
 */
export interface DenyChoice {
  readonly reason: string
  readonly standing: boolean
}

/** A deny of this request only, with nothing for the agent. */
export const denyOnce: DenyChoice = { reason: "", standing: false }

/** The minutes a standing deny and a block last. */
const standingMinutes = 60

/**
 * The second tap a deny of an unreadable approval takes: the question, with
 * Deny under it. The tapped deny turns into Cancel in place, so a double tap
 * or a shaky thumb lands on Cancel.
 */
export function DenyConfirm({ question, busy, onConfirm }: { readonly question: string; readonly busy: boolean; readonly onConfirm: () => void }) {
  return (
    <div className="confirm stack stack-sm" role="group" aria-label={question}>
      <p role="status" aria-live="polite">
        <strong>{question}</strong>
      </p>
      <Button variant="deny" icon="x" disabled={busy} onClick={onConfirm}>
        Deny
      </Button>
    </div>
  )
}

/** Approve's label, which follows the pick (approval-options §6.1). */
export const approveWords = (pick: ApprovalPick): string => (pick._tag === "StopAsking" ? "Review the policy change" : "Review and approve")

/** Short date for the remembered pick: e.g. `26 Nov`. */
const shortDate = (millis: number): string => new Date(millis).toLocaleDateString(undefined, { day: "numeric", month: "short" })

const prefixErrorOf = (width: ForAWhileWidth | undefined, prefix: string | undefined): string | null => {
  if (width?.prefixDefault === undefined || prefix === undefined) return null
  if (!isValidHetznerPrefix(prefix)) return "Use 3 to 59 lowercase letters, digits or hyphens, ending in -."
  if (width.serverName !== undefined && !hetznerNameMatchesPrefix(width.serverName, prefix)) {
    return `Must match the approved server name ${width.serverName}.`
  }
  return null
}

const custom = "custom"
const notOfferedSuffix = " (not offered)"

const withPeriod = (text: string): string => (/[.!?]$/.test(text) ? text : `${text}.`)

/** A long name breaks after a slash before it breaks inside a word. */
const breakable = (text: string): ReactNode =>
  /\S{25}/.test(text)
    ? text.split(/(?<=\/)/).map((part, i) => (
        <Fragment key={i}>
          {i > 0 && <wbr />}
          {part}
        </Fragment>
      ))
    : text

/**
 * A word of the sentence. With more than one choice it opens the device's own
 * picker, a `<select>` laid over the word; with one it is plain text.
 */
function Word({
  label,
  text,
  choices,
  disabled,
  onPick,
  other,
}: {
  readonly label: string
  readonly text: string
  readonly choices: ReadonlyArray<FormChoice>
  readonly disabled: boolean
  readonly onPick: (pick: ApprovalPick) => void
  /** A last choice that opens a field instead of picking. */
  readonly other?: { readonly text: string; readonly run: () => void }
}) {
  if (choices.length < 2 && other === undefined) return <b translate="no">{breakable(text)}</b>
  const selected = choices.findIndex((c) => c.selected)
  return (
    <span className="ask-word">
      <span aria-hidden="true">
        <b translate="no">{breakable(text)}</b>
        <Icon name="chevron" />
      </span>
      <select
        aria-label={label}
        disabled={disabled}
        value={String(selected)}
        onChange={(event) => {
          if (event.target.value === custom) {
            other?.run()
            return
          }
          const picked = choices[Number(event.target.value)]
          if (picked !== undefined && picked.pick !== null) onPick(picked.pick)
        }}
      >
        {choices.map((choice, i) => (
          <option key={i} value={i} disabled={choice.pick === null}>
            {choice.text}
          </option>
        ))}
        {other !== undefined && <option value={custom}>{other.text}</option>}
      </select>
    </span>
  )
}

/** The field a typed time takes: a number, a span such as `2h30m`, or the clock time the yes ends. */
function OtherTime({ cap, minutes, disabled, onMinutes }: { readonly cap: number; readonly minutes: number; readonly disabled: boolean; readonly onMinutes: (minutes: number) => void }) {
  const unit = otherUnit(cap)
  const [typed, setTyped] = useState(String(minutes / unit.minutes))
  const field = useRef<HTMLInputElement>(null)
  useEffect(() => {
    field.current?.focus()
    field.current?.select()
  }, [])
  const parsed = parseDurationInput(typed, cap, { allowClock: true })
  return (
    <Field
      label={`For how many ${unit.name}, or until what time`}
      hint={`Such as 2 or 18:40, at most ${chipWords(cap)}.`}
      error={parsed._tag === "Refused" ? parsed.error : undefined}
    >
      {(control) => (
        <input
          {...control}
          ref={field}
          type="text"
          autoComplete="off"
          disabled={disabled}
          value={typed}
          onChange={(event) => {
            setTyped(event.target.value)
            const next = parseDurationInput(event.target.value, cap, { allowClock: true })
            if (next._tag === "Minutes") onMinutes(next.minutes)
          }}
        />
      )}
    </Field>
  )
}

/** A line under the sentence: calm `info` has no warning icon; `warning` uses amber; `danger` uses red. */
export function AskNote({
  tone = "warning",
  children,
  className = "",
}: {
  readonly tone?: "info" | "warning" | "danger"
  readonly children: ReactNode
  readonly className?: string
}) {
  const toneClass = tone === "info" ? "ask-note-info is-calm" : tone === "danger" ? "ask-note-danger" : ""
  return (
    <div className={`ask-note ${toneClass} ${className}`.trim()} role={tone === "danger" ? "alert" : undefined}>
      {tone !== "info" && <Icon name="alert" />}
      <p>{children}</p>
    </div>
  )
}

/**
 * The pick the person signed last for this kind of request, to apply with one
 * tap or forget. Never preselected.
 */
function LastPick({ detail, pick, disabled, onPick }: { readonly detail: ApprovalDetail; readonly pick: ApprovalPick; readonly disabled: boolean; readonly onPick: (pick: ApprovalPick) => void }) {
  const [state, setState] = useState<"shown" | "forgetting" | "forgotten" | "failed">("shown")
  const { options } = detail
  const remembered = options?.forAWhile?.rememberedPick
  const width = options?.forAWhile?.widths.find((w) => w.key === remembered?.key)
  if (state === "forgotten" || options === null || options.forAWhile === null || remembered == null || width === undefined) return null
  const cap = widthCapOf(options.forAWhile, width)
  const uses = Math.min(Math.max(1, remembered.uses), cap.uses)
  const minutes = Math.min(remembered.minutes, cap.minutes)
  if (pick._tag === "ForAWhile" && pick.key === width.key && pick.minutes === minutes && pick.uses === uses) return null
  const forget = () => {
    setState("forgetting")
    postJson("/api/remembered-picks/forget", { gate: detail.gate, agentId: detail.agentId, kind: remembered.kind }, Ok)
      .then(() => setState("forgotten"))
      .catch(() => setState("failed"))
  }
  return (
    <div className="ask-last" role="region" aria-label="Last pick">
      <p>
        On {shortDate(remembered.signedAt)} you picked {width.chip} for {spanWords(minutes)}, {uses === 1 ? "once" : `up to ${formatCount(uses)} times`}.
      </p>
      <div className="ask-last-actions">
        <button type="button" className="ask-link" disabled={disabled} onClick={() => {
            const again = pickWidth(options, width, { _tag: "Once" }, minutes)
            onPick(again._tag === "ForAWhile" ? { ...again, uses } : again)
          }}>
          Pick it again
        </button>
        <button type="button" className="ask-link" disabled={disabled || state === "forgetting"} onClick={forget}>
          Forget it
        </button>
      </div>
      {state === "failed" && <ErrorBanner>Couldn’t forget your last pick. Try again.</ErrorBanner>}
    </div>
  )
}

/** How far a no reaches: this request, the same request for an hour, the machine, or every machine. */
export type NoReach = "once" | "hour" | "block" | "stop"

/**
 * The Deny screen: the request's sentence as its no, whose last word says how
 * far it reaches. Cancel stands where Deny was, so a double tap denies
 * nothing. A block and the vault lock happen on the vault page.
 */
export function DenyForm({
  detail,
  busy,
  opening,
  error,
  reach,
  note,
  onReach,
  onNote,
  onCancel,
  onDeny,
}: {
  readonly detail: ApprovalDetail
  readonly busy: boolean
  readonly opening: boolean
  readonly error: string | null
  readonly reach: NoReach
  readonly note: string
  readonly onReach: (reach: NoReach) => void
  readonly onNote: (note: string) => void
  readonly onCancel: () => void
  readonly onDeny: (choice: DenyChoice) => void
}) {
  const heading = useRef<HTMLHeadingElement>(null)
  useEffect(() => {
    window.scrollTo({ top: 0 })
    heading.current?.focus({ preventScroll: true })
  }, [])
  const held = busy || opening
  const agent = revealInvisible(detail.agentId)
  const vaultUrl = httpVaultUrl(detail.vaultUrl) === null ? null : detail.vaultUrl
  const until = `until ${endsAbout(standingMinutes)}`
  const words: Record<NoReach, { readonly chip: string; readonly option: string }> = {
    once: { chip: "this time", option: "this time" },
    hour: { chip: until, option: `${until}, without asking me` },
    block: { chip: "do anything for 1 h", option: "do anything for 1 h" },
    stop: { chip: "do anything, nor any other machine", option: "do anything, nor any other machine" },
  }
  const reaches: ReadonlyArray<NoReach> = vaultUrl === null ? ["once", "hour"] : ["once", "hour", "block", "stop"]
  const others = detail.group.length - 1
  const denies = reach === "once" || reach === "hour"
  return (
    <div className="approval ask ask-no">
      <div className="ask-body">
        <h1 className="ask-sentence" ref={heading} tabIndex={-1}>
          Don’t let <b translate="no">{agent}</b>{" "}
          {denies && (
            <>
              {requestParts(detail).map((part, i) => (part.kind === "fact" ? <b key={i} translate="no">{part.text}</b> : <Fragment key={i}>{part.text}</Fragment>))}{" "}
            </>
          )}
          <span className="ask-word">
            <span aria-hidden="true">
              <b>{words[reach].chip}</b>
              <Icon name="chevron" />
            </span>
            <select
              aria-label="How far this goes"
              disabled={held}
              value={reach}
              onChange={(event) => {
                const next = reaches.find((r) => r === event.target.value)
                if (next !== undefined) onReach(next)
              }}
            >
              {reaches.map((r) => (
                <option key={r} value={r}>
                  {words[r].option}
                </option>
              ))}
            </select>
          </span>
        </h1>
        {reach === "hour" && <p className="muted">If it tries this again before then, scro denies it without asking you.</p>}
        {reach === "block" && <p className="muted">You block it on the vault page. This request is denied too.</p>}
        {reach === "stop" && <AskNote>You lock the vault on the vault page. Every agent waits until you unlock it with a passkey.</AskNote>}
        {vaultUrl === null && <p className="muted">To stop every agent, lock the vault, with Lock on the vault page.</p>}
        {denies && others > 0 && <p className="muted">{others === 1 ? "The other request like it keeps waiting." : `The other ${others} requests like it keep waiting.`}</p>}
        {denies && (
          <Field label="Tell it what to do instead (optional)">
            {(control) => (
              <textarea {...control} rows={4} maxLength={500} disabled={held} {...(detail.gate === "github" ? { placeholder: "Fix CI first, then ask again" } : {})} value={note} onChange={(event) => onNote(event.target.value)} />
            )}
          </Field>
        )}
        {error !== null && <ErrorBanner>{error}</ErrorBanner>}
      </div>
      <div className="ask-foot is-sticky">
        <div className="ask-buttons">
          <Button size="lg" className="ask-grey" disabled={held} onClick={onCancel}>
            Cancel
          </Button>
          {denies || vaultUrl === null ? (
            <Button size="lg" className="ask-red" disabled={held} onClick={() => onDeny({ reason: note, standing: reach === "hour" })}>
              {busy ? "Denying…" : reach === "hour" ? `Deny ${until}` : "Deny"}
            </Button>
          ) : reach === "block" ? (
            <a className="btn btn-lg ask-red" href={vaultHref(vaultUrl, machineFragment(detail.agentId, `/approvals/${detail.id}`, detail.instanceId))}>
              Go to the block
            </a>
          ) : (
            <a className="btn btn-lg ask-red" href={vaultUrl} target="_blank" rel="noopener noreferrer">
              Go to the lock
            </a>
          )}
        </div>
      </div>
    </div>
  )
}

/**
 * Approve or deny one approval, of any gate (C-sentence-approval-form). The
 * sentence says what a yes covers, and each word the person can change is a
 * picker in it; under it stand the warnings, the facts, then the request
 * details. "Review and approve" hands off to the vault page, which shows what
 * the passkey signs (C3, C287): this origin never asks the passkey. Deny opens
 * its own screen, and the picks survive the way back.
 */
export function ApprovalDecision({
  detail,
  pick,
  busy,
  opening = false,
  error = null,
  onPick,
  onApprove,
  onApproveGroup,
  onDeny,
  alwaysAllow,
  context = null,
  also = null,
  warnings = null,
  stillAsksSaid = false,
  facts = null,
  details = null,
}: {
  readonly detail: ApprovalDetail
  readonly pick: ApprovalPick
  /** A deny runs: every control disabled. */
  readonly busy: boolean
  /**
   * A tap set off for the vault page and the page has not come back: every
   * control disabled and nothing else changes, so nothing invites a second tap (C218).
   */
  readonly opening?: boolean
  /** A failed deny or hand-off. */
  readonly error?: string | null
  readonly onPick: (pick: ApprovalPick) => void
  /** Opens the vault page for this approval. */
  readonly onApprove: () => void
  /** Opens the vault page for the approval group, each request once (C487). */
  readonly onApproveGroup?: () => void
  /** Deny this request, or for an hour, with what to tell the agent. */
  readonly onDeny: (choice: DenyChoice) => void
  /** A bot command this approval asks for, which the person may always allow on its repo with a rule. */
  readonly alwaysAllow?: BotCommand
  /** Why the request asks although something like it was decided before, only when true (in-force-now §3.2). */
  readonly context?: ReactNode
  /** What the sentence leaves out, such as the request's other actions. */
  readonly also?: ReactNode
  readonly warnings?: ReactNode
  /** A warning already says what the pick still asks for. */
  readonly stillAsksSaid?: boolean
  readonly facts?: ReactNode
  /** Everything else about the request, one tap away. */
  readonly details?: ReactNode
}) {
  const [denying, setDenying] = useState(false)
  const [noReach, setNoReach] = useState<NoReach>("once")
  const [note, setNote] = useState("")
  const [otherTime, setOtherTime] = useState(false)
  const [picked, setPicked] = useState(false)
  const [footSticky, setFootSticky] = useState(false)
  const denyButton = useRef<HTMLButtonElement>(null)
  const topRef = useRef<HTMLDivElement>(null)
  const footRef = useRef<HTMLDivElement>(null)
  const cancelled = useRef(false)
  const factsId = useId()
  const comms = useApprovalComms(detail)
  useEffect(() => {
    if (!denying && cancelled.current) denyButton.current?.focus()
    cancelled.current = denying
  }, [denying])

  useLayoutEffect(() => {
    if (denying) return
    const phoneQuery = typeof window.matchMedia === "function" ? window.matchMedia("(width < 45rem)") : null
    const measure = () => {
      if (phoneQuery !== null && !phoneQuery.matches) {
        setFootSticky(false)
        return
      }
      const top = topRef.current
      const foot = footRef.current
      if (top === null || foot === null) return
      const topBottom = top.getBoundingClientRect().bottom + window.scrollY
      const footHeight = foot.getBoundingClientRect().height
      setFootSticky(topBottom + 12 <= window.innerHeight - footHeight)
    }
    measure()
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(measure)
    if (observer !== null) {
      if (topRef.current !== null) observer.observe(topRef.current)
      if (footRef.current !== null) observer.observe(footRef.current)
      const main = topRef.current?.closest("main")
      if (main != null) observer.observe(main)
    }
    window.addEventListener("resize", measure)
    phoneQuery?.addEventListener("change", measure)
    return () => {
      observer?.disconnect()
      window.removeEventListener("resize", measure)
      phoneQuery?.removeEventListener("change", measure)
    }
  }, [denying, pick, error, detail.id])

  if (denying) {
    return (
      <DenyForm
        detail={detail}
        busy={busy}
        opening={opening}
        error={error}
        reach={noReach}
        note={note}
        onReach={setNoReach}
        onNote={setNote}
        onCancel={() => setDenying(false)}
        onDeny={onDeny}
      />
    )
  }

  const { options } = detail
  const held = busy || opening
  const choose = (next: ApprovalPick) => {
    setPicked(true)
    if (next._tag !== "ForAWhile") setOtherTime(false)
    onPick(next)
  }
  const width = pickedWidth(options, pick)
  const reach = pickedReach(options, pick)
  const prefix = pick._tag === "ForAWhile" ? (pick.prefix ?? width?.prefixDefault) : undefined
  const prefixError = prefixErrorOf(width, prefix)
  const parts = formParts(detail, pick)
  const time = timeChoices(detail, pick)
  const count = countChoices(options, pick)
  const who = whoChoices(detail, pick)
  const stillAsks = stillAsksOf(options, pick)
  const preselected = options?.forAWhile?.preselected
  const opensWider = pick._tag === "ForAWhile" && preselected?.key === pick.key && preselected.minutes === pick.minutes ? preselected.why : undefined
  const cap = options?.forAWhile == null || width === undefined ? null : widthCapOf(options.forAWhile, width).minutes
  const machine = pick._tag === "StopAsking" ? reach?.machines?.find((m) => m.reach === pick.machine) : undefined
  const times = count.count === 1 ? "1 time" : `${formatCount(count.count)} times`
  const spoken = `Let ${who.text} ${sentenceText(parts)}${spokenSelection(options, pick)} ${time.text}${count.choices.length === 0 ? "" : ` up to ${times}`}`
  const customTime = () => {
    const first = customTimePick(options, pick, time.choices)
    if (first != null) onPick(first)
    setOtherTime(true)
  }
  const instance = detail.instanceId == null ? null : formatInstanceScope(detail.instanceId)
  const locked = notOffered(detail)
  const activeLockedTexts = new Set(
    parts.flatMap((part) =>
      part.choices.length < 2
        ? []
        : part.choices.flatMap((choice) =>
            choice.pick === null && choice.text.endsWith(notOfferedSuffix)
              ? [choice.text.slice(0, -notOfferedSuffix.length)]
              : [],
          ),
    ),
  )
  const activeLocked = locked.filter(({ text }) => activeLockedTexts.has(text))
  const noTime = options?.forAWhile == null ? detail.noGrant : null
  const capReason = effectiveCapReason(options?.forAWhile, width)
  const scopeSubtitle = pick._tag === "Once" ? undefined : (width?.scopeDetail ?? reach?.scopeDetail)

  return (
    <div className="approval ask" data-foot={footSticky ? "sticky" : "inline"}>
      <div className="ask-top" ref={topRef}>
        <div className="ask-anchor">
          <div className="ask-head">
            <span className="ask-head-meta">
              <ProviderLabel gate={detail.gate} providerHint={detail.targetChips} />
              <span className="ask-head-sep" aria-hidden="true">
                ·
              </span>
              <span>
                asked <Ago millis={detail.createdAt} />
              </span>
              {instance !== null && (
                <>
                  {" "}
                  by {instance.kind} <code translate="no">{revealInvisible(instance.short)}</code>
                </>
              )}
              {detail.displayHint != null && detail.displayHint !== "" && (
                <>
                  {" "}
                  <DisplayHint hint={detail.displayHint} />
                </>
              )}
            </span>
            <AgentWaitIndicator waiting={detail.waiting} once={pick._tag === "Once"} />
          </div>
          <h1 className="ask-sentence">
            Let <Word label="Who" text={who.text} choices={who.choices} disabled={held} onPick={choose} />{" "}
            {parts.map((part, i) =>
              part.kind === "word" ? (
                <Fragment key={i}>{part.text}</Fragment>
              ) : options !== null && takesSeveral(options, pick, part) ? (
                <SeveralWord key={i} text={part.text} options={options} pick={pick} choices={part.choices} disabled={held} onPick={choose} />
              ) : (
                <Word key={i} label={axisName(part.axis ?? "")} text={part.text} choices={part.choices} disabled={held} onPick={choose} />
              ),
            )}{" "}
            <Word
              label="How long"
              text={time.text}
              choices={time.choices}
              disabled={held}
              onPick={(next) => {
                setOtherTime(false)
                choose(next)
              }}
              {...(time.custom ? { other: { text: "another time…", run: customTime } } : {})}
            />
            {count.choices.length > 0 && (
              <>
                {" up to "}
                <Word
                  label="How many times"
                  text={times}
                  choices={count.choices.map((c) => ({ ...c, text: c.text === "1" ? "1 time" : `${c.text} times` }))}
                  disabled={held}
                  onPick={choose}
                />
              </>
            )}
          </h1>
          {scopeSubtitle !== undefined && (
            <p className="ask-scope-detail">{revealInvisible(scopeSubtitle)}</p>
          )}
          <p className="visually-hidden" role="status">
            {picked ? spoken : ""}
          </p>
          {detail.parts === undefined && (
            <p className="ask-summary">
              <code translate="no">{revealInvisible(detail.summary)}</code>
            </p>
          )}
          {also}
          {context !== null && <p>{context}</p>}
        </div>

        {otherTime && cap !== null && pick._tag === "ForAWhile" && (
          <OtherTime key={cap} cap={cap} minutes={pick.minutes} disabled={held} onMinutes={(minutes) => choose({ ...pick, minutes })} />
        )}
        {prefix !== undefined && pick._tag === "ForAWhile" && (
          <Field
            label="Server name prefix"
            hint={width?.serverName === undefined ? "Ends with -." : `Must match ${width.serverName} and end with -.`}
            error={prefixError ?? undefined}
          >
            {(control) => (
              <input
                {...control}
                type="text"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                disabled={held}
                value={prefix}
                onChange={(event) => onPick({ ...pick, prefix: event.target.value })}
              />
            )}
          </Field>
        )}
        <LastPick detail={detail} pick={pick} disabled={held} onPick={choose} />

        <div className="ask-notes">
          {reach !== undefined && (
            <AskNote className="ask-policy">
              {reach.highImpact
                ? "This changes your policy. Only you can make this change. You read it next, then sign it."
                : "This changes your policy until you change it back."}
            </AskNote>
          )}
          {pick._tag === "ForAWhile" && isPairedDeleteWidth(width) && (
            <AskNote>
              Also deletes the servers this grant created{width?.pinnedDetails === undefined ? "" : ` (${width.pinnedDetails})`}, and no others. Keeps the approved image, SSH keys, and other create settings pinned.
            </AskNote>
          )}
          {warnings}
          {reach !== undefined && (reach.parts === undefined || reach.note !== undefined) && <p className="muted">{reach.note ?? machine?.sentence ?? reach.sentence}</p>}
          {stillAsks.length > 0 && !stillAsksSaid && <p className="muted">{stillAsksLine(stillAsks)}</p>}
          {opensWider !== undefined && <p className="muted">{opensWider}</p>}
          {noTime !== null && (
            <p className="muted">
              {options?.stopAsking == null ? "Only once" : "No timed grant"}: {withPeriod(noTime)}
            </p>
          )}
          {activeLocked.map(({ text, reason }) => (
            <p key={text} className="muted">
              Not offered ({text}): {withPeriod(reason)}
            </p>
          ))}
        </div>
      </div>

      <CoordinationCard
        agentId={detail.agentId}
        turnState={comms.localTurnState}
        question={comms.localQuestion}
        reply={comms.localReply}
        questionDeliveredAt={comms.localDeliveredAt}
        busy={comms.busy || held}
        error={comms.error}
        onCancel={async () => {
          comms.setBusy(true)
          comms.setError(null)
          try {
            await postJson(`/api/approvals/${encodeURIComponent(detail.id)}/cancel-ask`, {}, Ok)
            comms.setLocalTurnState("waiting_for_person")
            comms.setLocalDeliveredAt(null)
          } catch (cause) {
            comms.setError(cause instanceof Error ? cause.message : "Could not cancel question.")
          } finally {
            comms.setBusy(false)
          }
        }}
      />

      {facts !== null && (
        <section className="ask-facts" aria-label="About this request" id={factsId}>
          {facts}
        </section>
      )}

      <div className={footSticky ? "ask-bottom-rail is-sticky" : "ask-bottom-rail is-inline"}>
        <ApprovalCommsOrbAndSheet
          detail={detail}
          disabled={held}
          externalState={comms}
          hideCoordCard
          payloadContent={
            <div className="ask-more-body">
              <h2 className="visually-hidden">Request details</h2>
              {alwaysAllow !== undefined && (
                <div className="ask-always">
                  <a className="ask-link" href={alwaysAllowHref(alwaysAllow)}>
                    <span>
                      Always allow{" "}
                      <code>
                        {revealInvisible(alwaysAllow.bot)} {revealInvisible(alwaysAllow.command)}
                      </code>{" "}
                      on <code>{alwaysAllow.repo}</code>
                    </span>
                  </a>
                  <Hint label="About always allowing this">It opens a draft rule you review and sign. Any other text to the bot still asks.</Hint>
                </div>
              )}
              <dl className="ask-list">
                <dt>Approval</dt>
                <dd>
                  <code>{detail.id}</code>
                </dd>
                {width !== undefined && (
                  <>
                    <dt>The grant</dt>
                    <dd>{revealInvisible(width.reach)}</dd>
                  </>
                )}
                {reach !== undefined && (
                  <>
                    <dt>The policy change</dt>
                    <dd>{revealInvisible(machine?.sentence ?? reach.sentence)}</dd>
                  </>
                )}
                {noTime !== null && (
                  <>
                    <dt>Why only once</dt>
                    <dd>{noTime}</dd>
                  </>
                )}
                {capReason !== null && (
                  <>
                    <dt>Time limit</dt>
                    <dd>{capReason}</dd>
                  </>
                )}
                {locked.map(({ text, reason }) => (
                  <Fragment key={text}>
                    <dt>Not offered: {text}</dt>
                    <dd>{reason}</dd>
                  </Fragment>
                ))}
              </dl>
              {details}
            </div>
          }
        />

        <div
          className={footSticky ? "ask-foot is-sticky" : "ask-foot is-inline"}
          ref={footRef}
          role="group"
          aria-label="Your decision"
        >
          {error !== null && <ErrorBanner>{error}</ErrorBanner>}
          {onApproveGroup !== undefined &&
            pick._tag === "Once" &&
            (() => {
              const batchIds = detail.batchIds ?? []
              const useBatch = batchIds.length > 1 && (detail.batchHeterogeneous === true || batchIds.length > detail.group.length)
              const count = useBatch ? batchIds.length : detail.group.length
              if (count <= 1) return null
              const label = useBatch
                ? `Review & approve all ${count}${detail.batchHasHighImpact === true ? " (includes high-impact)" : ""}`
                : `Review and approve all ${count}`
              return (
                <Button size="lg" className="ask-grey" disabled={held} onClick={onApproveGroup}>
                  {label}
                </Button>
              )
            })()}
          <div className="ask-buttons">
            <Button size="lg" className="ask-grey" ref={denyButton} disabled={held} onClick={() => setDenying(true)}>
              Deny
            </Button>
            <Button size="lg" variant="primary" disabled={held || prefixError !== null} aria-busy={opening || undefined} onClick={onApprove}>
              {approveWords(pick)}
            </Button>
          </div>
        </div>
      </div>
    </div>
  )
}
