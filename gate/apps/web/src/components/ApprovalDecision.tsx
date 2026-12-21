import { type GrantWidth, grantTargetsFor, type IntentAction, revealInvisible } from "@scro/core/github"
import { hetznerNameMatchesPrefix, isValidHetznerPrefix } from "@scro/core/hetzner"
import { type ReactNode, useEffect, useId, useRef, useState } from "react"
import { type ApprovalOptions, maxDenyReasonLength } from "../lib/approval-api"
import { type ApprovalPick, capMinutes } from "../ui-flows/approval"
import { alwaysAllowHref, type BotCommand } from "../lib/draft"
import { grantTargetText } from "../lib/grant-words"
import { clockTime } from "../lib/time"
import { BlockMachineLink, StopEveryAgent } from "./AgentBlock"
import { Icon } from "./icons"
import { Badge, Button, ErrorBanner, Field } from "./ui"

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

const large: { readonly size: "lg" } = { size: "lg" }

/**
 * The second tap a deny takes: the question, with Deny under it. The tapped
 * deny turns into Cancel in place, so a double tap or a shaky thumb lands on
 * Cancel, and this Deny sits below every button the page had.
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

/** `1 h`, `4 h`, `30 min`: a duration chip. */
export const chipWords = (minutes: number): string => (minutes % 60 === 0 ? `${minutes / 60} h` : `${minutes} min`)

/** About when a grant of `minutes` from now ends: `18:40`, with the day when it is not today: `27 Nov, 08:40`. */
export const endsAbout = (minutes: number, now: number = Date.now()): string => clockTime(now + minutes * 60_000, now)

/** The unit "Other" takes a time in: minutes under a grant cap of 1 h or less, hours above. */
export const otherUnit = (cap: number): { readonly minutes: number; readonly word: "min" | "h"; readonly name: "minutes" | "hours" } =>
  cap <= 60 ? { minutes: 1, word: "min", name: "minutes" } : { minutes: 60, word: "h", name: "hours" }

/** A time typed under "Other", in `otherUnit(cap)`: its minutes, nothing yet, or why it is refused, which names the cap. */
export const typedMinutes = (
  text: string,
  cap: number,
): { readonly _tag: "Minutes"; readonly minutes: number } | { readonly _tag: "Empty" } | { readonly _tag: "Refused"; readonly error: string } => {
  const unit = otherUnit(cap)
  const trimmed = text.trim().replace(",", ".")
  if (trimmed === "") return { _tag: "Empty" }
  const exact = Number(trimmed) * unit.minutes
  const minutes = Math.round(exact)
  if (!/^\d*\.?\d*$/.test(trimmed) || Number.isNaN(minutes) || minutes < 1) return { _tag: "Refused", error: `Type a number of ${unit.name}, at most ${chipWords(cap)}.` }
  // The typed time, not its rounded minutes, is held to the cap, so 24.001 h is over a 24 h cap.
  return exact > cap ? { _tag: "Refused", error: `At most ${chipWords(cap)}.` } : { _tag: "Minutes", minutes }
}

/**
 * "For": a chip for each offered duration, then "Other", which turns into a
 * field in its place for a time up to the grant cap. A valid time is the pick
 * at once; one over the cap is refused, and the pick stays the last valid one.
 * A typed time that matches a chip turns into that chip when the field is
 * left. Its caller keys it by the cap, so a read that changes the cap starts
 * the field again from the pick, in the cap's unit.
 */
function ForDuration({ durations, minutes, onMinutes }: { readonly durations: ReadonlyArray<number>; readonly minutes: number; readonly onMinutes: (minutes: number) => void }) {
  const cap = capMinutes(durations)
  const unit = otherUnit(cap)
  const chips = durations.toSorted((a, b) => a - b)
  // The text in the field while it is open; `null` while a chip is the pick.
  const [typed, setTyped] = useState<string | null>(chips.includes(minutes) ? null : String(minutes / unit.minutes))
  const [error, setError] = useState<string | null>(null)
  const field = useRef<HTMLInputElement>(null)
  // A tap on Other moves focus into the field it opens; a page that opens with a typed time does not.
  const tapped = useRef(false)
  const errorId = useId()
  const opened = typed !== null
  useEffect(() => {
    if (opened && tapped.current) field.current?.focus()
    tapped.current = false
  }, [opened])
  const close = () => {
    setTyped(null)
    setError(null)
  }
  return (
    <>
      <div className="row chips durations" role="group" aria-label="For">
        {chips.map((m) => (
          <Button
            key={m}
            size="sm"
            variant={!opened && m === minutes ? "primary" : "ghost"}
            aria-pressed={!opened && m === minutes}
            onClick={() => {
              close()
              onMinutes(m)
            }}
          >
            {chipWords(m)}
          </Button>
        ))}
        {typed === null ? (
          <Button
            size="sm"
            variant="ghost"
            aria-pressed={false}
            onClick={() => {
              tapped.current = true
              setTyped(String(minutes / unit.minutes))
            }}
          >
            Other
          </Button>
        ) : (
          // The Other chip turned into its field, in place: the pill keeps the picked chip's look and carries the focus ring.
          <label className="btn btn-sm btn-primary other-duration">
            <input
              ref={field}
              inputMode="decimal"
              autoComplete="off"
              size={Math.min(5, Math.max(3, typed.length))}
              aria-label={`For how many ${unit.name}, at most ${chipWords(cap)}`}
              value={typed}
              {...(error === null ? {} : { "aria-invalid": true, "aria-describedby": errorId })}
              onChange={(event) => {
                const text = event.target.value
                const read = typedMinutes(text, cap)
                setTyped(text)
                setError(read._tag === "Refused" ? read.error : null)
                if (read._tag === "Minutes") onMinutes(read.minutes)
              }}
              onBlur={() => {
                const read = typedMinutes(typed, cap)
                if (read._tag === "Empty" || (read._tag === "Minutes" && chips.includes(read.minutes))) close()
              }}
            />
            <span className="other-unit">{unit.word}</span>
          </label>
        )}
      </div>
      {error !== null && (
        <p className="field-error" id={errorId} role="alert">
          <Icon name="alert" />
          <span>{error}</span>
        </p>
      )}
    </>
  )
}

/** Approve's label, which follows the pick (approval-options §6.1, in-force-now §3.2). */
export const approveWords = (pick: ApprovalPick): string => {
  switch (pick._tag) {
    case "Once":
      return "Review and approve"
    case "ForAWhile":
      return `Review: allow until ${endsAbout(pick.minutes)}`
    case "StopAsking":
      return "Review the policy change"
  }
}

/**
 * "Allow" (in-force-now §3.2, approval-options §6.1): one sentence at three
 * lengths, "This push only", picked on every open, "Pushes to main, until
 * 18:40" and "Pushes to main, from now on". A pick opens its choices in
 * place: durations, and behind a fold the widths and the one exclusion the
 * person may let through, for a time; where, for from now on. The fold reads
 * "Change what it covers" when it holds widths, else "Change what still
 * asks". Who and what still asks are stated under the pick, not chosen. No
 * wider reach is ever preselected. On an instance's approval the for-a-while
 * choice names the agent id: the grant covers every instance of it.
 */
function ApprovalQuestion({
  options,
  pick,
  agentId,
  instanceId,
  busy,
  onPick,
}: {
  readonly options: ApprovalOptions
  readonly pick: ApprovalPick
  readonly agentId: string
  readonly instanceId: string | null
  readonly busy: boolean
  readonly onPick: (pick: ApprovalPick) => void
}) {
  const name = useId()
  const { forAWhile, stopAsking } = options
  const firstWidth = forAWhile?.widths[0]
  const firstMinutes = firstWidth?.durations?.[0] ?? forAWhile?.durations[0]
  const width = pick._tag === "ForAWhile" ? forAWhile?.widths.find((w) => w.key === pick.key) : undefined
  const activeDurations = width?.durations ?? forAWhile?.durations ?? []
  const activeUses = width?.uses ?? forAWhile?.uses ?? 0
  const activePrefix = pick._tag === "ForAWhile" && width?.prefixDefault !== undefined ? (pick.prefix ?? width.prefixDefault) : undefined
  const prefixError =
    width?.prefixDefault !== undefined && activePrefix !== undefined
      ? !isValidHetznerPrefix(activePrefix)
        ? "Use 3 to 59 lowercase letters, digits or hyphens, ending in -."
        : width.serverName !== undefined && !hetznerNameMatchesPrefix(width.serverName, activePrefix)
          ? `Must match the approved server name ${width.serverName}.`
          : null
      : null
  const reach = pick._tag === "StopAsking" ? stopAsking?.reaches.find((r) => r.reach === pick.reach) : undefined
  const letThrough = pick._tag === "ForAWhile" && pick.letThrough ? (width?.letThrough ?? null) : null
  const still = letThrough === null ? (width?.stillAsks ?? []) : letThrough.stillAsks
  const agent = revealInvisible(agentId)
  const minutes = pick._tag === "ForAWhile" ? pick.minutes : firstMinutes
  const group = forAWhile?.group
  const audience = pick._tag === "ForAWhile" ? (pick.audience ?? (group !== undefined ? "group" : undefined)) : group !== undefined ? "group" : undefined
  const pickWidth = (target: NonNullable<typeof forAWhile>["widths"][number]) => {
    if (pick._tag !== "ForAWhile") return
    const durs = target.durations ?? forAWhile?.durations ?? []
    const maxMin = capMinutes(durs)
    const nextMinutes = maxMin > 0 && pick.minutes > maxMin ? (durs[0] ?? maxMin) : pick.minutes
    onPick({
      ...pick,
      key: target.key,
      minutes: nextMinutes,
      letThrough: false,
      ...(target.prefixDefault === undefined ? { prefix: undefined } : { prefix: target.prefixDefault }),
    })
  }
  return (
    <fieldset className="choices approval-question" disabled={busy}>
      <legend>Allow</legend>
      <label className="check choice">
        <input type="radio" name={name} checked={pick._tag === "Once"} onChange={() => onPick({ _tag: "Once" })} />
        <span>{options.once}</span>
      </label>
      {forAWhile !== null && firstWidth !== undefined && firstMinutes !== undefined && (
        <label className="check choice">
          <input
            type="radio"
            name={name}
            checked={pick._tag === "ForAWhile"}
            onChange={() =>
              onPick({
                _tag: "ForAWhile",
                key: firstWidth.key,
                minutes: firstMinutes,
                letThrough: false,
                ...(group === undefined ? {} : { audience: "group" }),
                ...(firstWidth.prefixDefault === undefined ? {} : { prefix: firstWidth.prefixDefault }),
              })
            }
          />
          <span>
            {forAWhile.label}, until {endsAbout(minutes ?? firstMinutes)}
            {group !== undefined ? (
              audience === "machine" ? (
                <>
                  , for all of <code>{agent}</code>
                </>
              ) : (
                <>, for {group.label.toLowerCase()}</>
              )
            ) : (
              instanceId !== null && (
                <>
                  , for all of <code>{agent}</code>
                </>
              )
            )}
          </span>
        </label>
      )}
      {forAWhile !== null && pick._tag === "ForAWhile" && width !== undefined && (
        <div className="option-detail" data-option="for-a-while">
          {forAWhile.widths.length > 1 && width.prefixDefault === undefined && forAWhile.widths.some((w) => w.prefixDefault !== undefined) && (
            <div className="row chips" role="group" aria-label="Width">
              {forAWhile.widths.map((w) => (
                <Button
                  key={w.key}
                  size="sm"
                  variant={w.key === pick.key ? "primary" : "ghost"}
                  aria-pressed={w.key === pick.key}
                  onClick={() => pickWidth(w)}
                >
                  {w.chip}
                </Button>
              ))}
            </div>
          )}
          {forAWhile.widths.length > 1 && width.prefixDefault !== undefined && (
            <div className="row chips" role="group" aria-label="Width">
              {forAWhile.widths.map((w) => (
                <Button
                  key={w.key}
                  size="sm"
                  variant={w.key === pick.key ? "primary" : "ghost"}
                  aria-pressed={w.key === pick.key}
                  onClick={() => pickWidth(w)}
                >
                  {w.chip}
                </Button>
              ))}
            </div>
          )}
          {width.prefixDefault !== undefined && activePrefix !== undefined && (
            <div className="stack stack-sm prefix-editor">
              <Field label="Server name prefix" hint="Matches names starting with this prefix (lowercase letters, digits, hyphens; ends with -)." error={prefixError ?? undefined}>
                {(control) => (
                  <input
                    {...control}
                    className="prefix-input"
                    type="text"
                    value={activePrefix}
                    autoCapitalize="none"
                    autoCorrect="off"
                    autoComplete="off"
                    spellCheck={false}
                    onChange={(event) => onPick({ ...pick, prefix: event.target.value })}
                  />
                )}
              </Field>
              <p className="option-warning-box small" role="note">
                <strong>
                  Creates up to {activeUses} servers matching <code>{revealInvisible(activePrefix)}*</code>
                  {width.pinnedDetails === undefined ? "" : ` (${width.pinnedDetails})`} until {endsAbout(pick.minutes)}, and deletes only servers this grant created.
                </strong>{" "}
                Pre-existing or console-created servers with the same prefix still ask. Renaming a server out of the prefix ends delete cover.
              </p>
            </div>
          )}
          <ForDuration
            key={`${width.key}:${capMinutes(activeDurations)}`}
            durations={activeDurations}
            minutes={pick.minutes}
            onMinutes={(m) => onPick({ ...pick, minutes: m })}
          />
          {group !== undefined && (
            <div className="row chips" role="group" aria-label="Scope">
              <Button
                size="sm"
                variant={audience !== "machine" ? "primary" : "ghost"}
                aria-pressed={audience !== "machine"}
                onClick={() => onPick({ ...pick, audience: "group" })}
              >
                {group.label}
              </Button>
              <Button
                size="sm"
                variant={audience === "machine" ? "primary" : "ghost"}
                aria-pressed={audience === "machine"}
                onClick={() => onPick({ ...pick, audience: "machine" })}
              >
                All of {agent}
              </Button>
            </div>
          )}
          <p className="small option-sentence">
            {group !== undefined && audience !== "machine" ? (
              <>
                Only {group.label.toLowerCase()} on <code>{agent}</code>.
              </>
            ) : (
              <>
                Only <code>{agent}</code>.
              </>
            )}
            {width.prefixDefault !== undefined && <> Up to {activeUses} creates.</>}
            {still.length > 0 && <> Still asks: {still.join(", ")}.</>} End it any time on Now.
          </p>
          {((forAWhile.widths.length > 1 && !forAWhile.widths.some((w) => w.prefixDefault !== undefined)) || width.letThrough !== null) && (
            <details className="still-asks">
              <summary>{forAWhile.widths.length > 1 ? "Change what it covers" : "Change what still asks"}</summary>
              <div className="stack stack-sm">
                {forAWhile.widths.length > 1 && (
                  <div className="row chips" role="group" aria-label="Width">
                    {forAWhile.widths.map((w) => (
                      <Button
                        key={w.key}
                        size="sm"
                        variant={w.key === pick.key ? "primary" : "ghost"}
                        aria-pressed={w.key === pick.key}
                        onClick={() => pickWidth(w)}
                      >
                        {w.chip}
                      </Button>
                    ))}
                  </div>
                )}
                <p className="small muted">
                  <code>{agent}</code> may {width.reach}.
                </p>
                {width.letThrough !== null && (
                  <label className="check">
                    <input type="checkbox" checked={pick.letThrough} onChange={(event) => onPick({ ...pick, letThrough: event.target.checked })} />
                    <span>
                      {width.letThrough.label} <Badge tone="deny">loophole</Badge>
                      {pick.letThrough && <span className="muted small option-warning">{width.letThrough.warning}</span>}
                    </span>
                  </label>
                )}
              </div>
            </details>
          )}
        </div>
      )}
      {stopAsking !== null && (
        <label className="check choice">
          <input
            type="radio"
            name={name}
            checked={pick._tag === "StopAsking"}
            onChange={() => onPick({ _tag: "StopAsking", reach: stopAsking.reaches[0]?.reach ?? "repo" })}
          />
          <span>{stopAsking.label}</span>
        </label>
      )}
      {stopAsking !== null && pick._tag === "StopAsking" && reach !== undefined && (
        <div className="option-detail" data-option="stop-asking">
          {stopAsking.reaches.length > 1 && (
            <div className="row chips" role="group" aria-label="Where">
              {stopAsking.reaches.map((r) => (
                <Button
                  key={r.reach}
                  size="sm"
                  variant={r.reach === pick.reach ? "primary" : "ghost"}
                  aria-pressed={r.reach === pick.reach}
                  onClick={() => onPick({ _tag: "StopAsking", reach: r.reach })}
                >
                  {r.chip}
                </Button>
              ))}
            </div>
          )}
          <p className="small option-sentence">{reach.sentence}</p>
          {reach.highImpact && <p className="muted small">Only you can make this change. You read it next, then sign it with your passkey.</p>}
        </div>
      )}
    </fieldset>
  )
}

/**
 * What a grant of `width` covers, in words: `label lgtm on #12 in
 * octo/hello`, `label lgtm on any issue or PR in octo/hello, fork PRs and
 * PRs opened later included`, `anything in octo/hello`. An exact grant with
 * no targets covers anything in the repo, and says so.
 */
export const widthWords = (action: IntentAction, width: GrantWidth): string => {
  const repo = action.targets.repo ?? ""
  const text = grantTargetText(grantTargetsFor(action, width))
  if (text === "") return `anything in ${repo}`
  return width === "anyPr"
    ? `${text} on any issue or PR in ${repo}, fork PRs and PRs opened later included`
    : `${text} in ${repo}`
}

/**
 * Approve or deny one approval (D26, spar 3.2), compact enough to sit near
 * the top of a phone screen. "Review and approve" hands off to the vault
 * page, which shows what the passkey signs and the grant picked here, if
 * any (C3, C287); the only button labelled Approve is the vault page's,
 * which signs (D6). This origin never asks the passkey. Deny
 * stays here: it only narrows access. Approve and deny are the same size.
 * There is no countdown. "Deny all" sits below, behind a confirm step, and
 * the vault lock under it. Back from the vault page, the decision is as the
 * person left it, and the page reads the approval itself
 * (docs/design/ui-states.md §4.2). An error shows here, at the control that
 * failed (R6).
 */
export function ApprovalDecision({
  approvalId,
  noGrant,
  agentId,
  instanceId = null,
  busy,
  opening = false,
  onApprove,
  onDeny,
  vaultUrl,
  alwaysAllow,
  error = null,
  options = null,
  pick = { _tag: "Once" },
  onPick,
  context = null,
}: {
  /** Why the action gets no grant, when it is the action and not the cap. */
  readonly noGrant: string | null
  readonly agentId: string
  /** The proxy-verified instance id, when present. */
  readonly instanceId?: string | null
  /** A deny runs: every control disabled, Deny reads "Denying…". */
  readonly busy: boolean
  /**
   * A tap set off for the vault page and the page has not come back: every
   * control disabled and nothing else changes, so the pressed button stays
   * where it is with its words and nothing invites a second tap (C218).
   */
  readonly opening?: boolean
  /** The approval's id, which the person can quote to an agent. */
  readonly approvalId: string
  /** Opens the vault page for this approval. */
  readonly onApprove: () => void
  /** Deny this request, or for an hour, with what to tell the agent. */
  readonly onDeny: (choice: DenyChoice) => void
  /** The vault page, for the vault lock and the machine's block; `null` when scro is not told it. */
  readonly vaultUrl: string | null
  /** A bot command this approval asks for, which the person may always allow on its repo with a rule. */
  readonly alwaysAllow?: BotCommand
  /** A failed deny or hand-off. */
  readonly error?: string | null
  /** The approval question's options; `null` for approve once only. */
  readonly options?: ApprovalOptions | null
  readonly pick?: ApprovalPick
  readonly onPick?: (pick: ApprovalPick) => void
  /** One line of context above the choice, only when true, so a repeat is never a surprise (in-force-now §3.2). */
  readonly context?: ReactNode
}) {
  const headingId = useId()
  const [reason, setReason] = useState("")
  const [noteError, setNoteError] = useState<string | null>(null)
  const noteRef = useRef<HTMLTextAreaElement>(null)
  // The deny that waits for its second tap: the buttons', the note's or the hour's.
  const [asking, setAsking] = useState<"buttons" | "note" | "hour" | null>(null)

  const size = pick._tag === "Once" ? large : {}
  const selectedWidth = pick._tag === "ForAWhile" ? options?.forAWhile?.widths.find((w) => w.key === pick.key) : undefined
  const selectedPrefix = pick._tag === "ForAWhile" && selectedWidth?.prefixDefault !== undefined ? (pick.prefix ?? selectedWidth.prefixDefault) : undefined
  const invalidPrefix =
    selectedWidth?.prefixDefault !== undefined &&
    (selectedPrefix === undefined ||
      !isValidHetznerPrefix(selectedPrefix) ||
      (selectedWidth.serverName !== undefined && !hetznerNameMatchesPrefix(selectedWidth.serverName, selectedPrefix)))
  const held = busy || opening
  const deny = (choice: DenyChoice) => {
    setAsking(null)
    onDeny(choice)
  }
  const cancel = (size: { readonly size?: "sm" | "lg" }) => (
    <Button {...size} disabled={held} onClick={() => setAsking(null)}>
      Cancel
    </Button>
  )

  return (
    <section className="card decision" aria-labelledby={headingId}>
      <div className="stack stack-sm">
        <h2 id={headingId} className="visually-hidden">
          Your decision
        </h2>
        {context !== null && <p className="decision-context">{context}</p>}
        {options !== null && onPick !== undefined && (
          <ApprovalQuestion options={options} pick={pick} agentId={agentId} instanceId={instanceId} busy={held} onPick={onPick} />
        )}
        <div className="decision-buttons">
          <Button variant="approve" {...size} disabled={held || invalidPrefix} aria-busy={opening || undefined} onClick={onApprove}>
            {approveWords(pick)}
          </Button>
          {asking === "buttons" ? (
            cancel(size)
          ) : (
            <Button variant="deny" {...size} icon="x" disabled={held} onClick={() => setAsking("buttons")}>
              {busy ? "Denying…" : "Deny"}
            </Button>
          )}
        </div>
        {asking === "buttons" && <DenyConfirm question="Deny this request?" busy={held} onConfirm={() => deny({ reason, standing: false })} />}
        {error !== null && <ErrorBanner>{error}</ErrorBanner>}
        {/* Below the buttons, so Approve stays on a phone's first screen (persona-03 §8). */}
        <p className="muted small">
          Approval <code>{approvalId}</code>
        </p>
        {options?.forAWhile == null && noGrant !== null && <p className="muted small">Once only: {noGrant}.</p>}
        {alwaysAllow !== undefined && (
          <p className="always-allow">
            <a href={alwaysAllowHref(alwaysAllow)}>
              Always allow{" "}
              <code>
                {revealInvisible(alwaysAllow.bot)} {revealInvisible(alwaysAllow.command)}
              </code>{" "}
              on <code>{alwaysAllow.repo}</code>
            </a>
            <span className="muted small"> A draft rule you review and sign; any other text to the bot still asks.</span>
          </p>
        )}
        {/* in-force-now §3.2: the other ways to say no, closed until tapped, below the buttons. */}
        <details className="deny-more">
          <summary>Other ways to say no</summary>
          <div className="decision-more">
            <details className="deny-reason">
              <summary>
                Deny with a note for <code>{revealInvisible(agentId)}</code>
              </summary>
              <div className="stack stack-sm">
                <Field
                  label="Note (optional)"
                  hint="The agent reads it with your deny. Say what to do instead, such as “fix CI first”."
                  error={noteError ?? undefined}
                >
                  {(control) => (
                    <textarea
                      {...control}
                      ref={noteRef}
                      rows={2}
                      maxLength={maxDenyReasonLength}
                      value={reason}
                      onChange={(event) => {
                        setReason(event.target.value)
                        if (noteError !== null) setNoteError(null)
                      }}
                    />
                  )}
                </Field>
                {asking === "note" ? (
                  cancel({})
                ) : (
                  <Button
                    variant="deny"
                    icon="x"
                    disabled={held}
                    onClick={() => {
                      if (reason.trim() === "") {
                        setNoteError("Write a note for the agent first, or use Deny above.")
                        noteRef.current?.focus()
                        noteRef.current?.scrollIntoView({ block: "center" })
                        return
                      }
                      setNoteError(null)
                      setAsking("note")
                    }}
                  >
                    Deny with this note
                  </Button>
                )}
                {asking === "note" && <DenyConfirm question="Deny with this note?" busy={held} onConfirm={() => deny({ reason, standing: false })} />}
              </div>
            </details>
            {asking === "hour" ? (
              cancel({ size: "sm" })
            ) : (
              <Button variant="ghost" size="sm" disabled={held} onClick={() => setAsking("hour")}>
                Deny, and don't ask me again for 1 h
              </Button>
            )}
            {asking === "hour" && (
              <DenyConfirm question="Deny, and don't ask again for 1 h?" busy={held} onConfirm={() => deny({ reason, standing: true })} />
            )}
            <StopEveryAgent vaultUrl={vaultUrl} />
          </div>
        </details>
        <BlockMachineLink agentId={agentId} vaultUrl={vaultUrl} returnPath={`/approvals/${approvalId}`} />
      </div>
    </section>
  )
}
