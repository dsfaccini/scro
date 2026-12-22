import { type GrantWidth, grantTargetsFor, type IntentAction, revealInvisible } from "@scro/core/github"
import { hetznerNameMatchesPrefix, isValidHetznerPrefix } from "@scro/core/hetzner"
import { type ReactNode, useEffect, useId, useRef, useState } from "react"
import { Ok } from "../lib/api"
import type { ApprovalOptions, ForAWhileWidth, RememberedPickHint } from "../lib/approval-api"
import {
  buildComposableDofState,
  buildDofSwitches,
  buildMailSwitches,
  isPairedDeleteWidth,
  policyEligibility,
  slackPolicyReach,
  widthCapOf,
  switchIsGrantOnly,
} from "../lib/approval-dof"
import { postJson } from "../lib/client"
import { alwaysAllowHref, type BotCommand } from "../lib/draft"
import { chipWords, endsAbout, hasCustomDuration, otherUnit, parseDurationInput, spanWords, timeRowPresets } from "../lib/duration"
import { grantTargetText } from "../lib/grant-words"
import { type ApprovalPick } from "../ui-flows/approval"
import { BlockMachineLink, StopEveryAgent } from "./AgentBlock"
import { Icon } from "./icons"
import { Button, ErrorBanner, Field, Hint } from "./ui"

export { chipWords, endsAbout, otherUnit }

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

/** A time typed under "Other": its minutes, nothing yet, or why it is refused, which names the cap. */
export const typedMinutes = (
  text: string,
  cap: number,
  now: number = Date.now(),
): { readonly _tag: "Minutes"; readonly minutes: number } | { readonly _tag: "Empty" } | { readonly _tag: "Refused"; readonly error: string } => {
  const parsed = parseDurationInput(text, cap, { allowClock: true, now })
  return parsed._tag === "Minutes" ? { _tag: "Minutes", minutes: parsed.minutes } : parsed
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

/** Short date for the remembered-pick bar: e.g. `26 Nov`. */
const shortDate = (millis: number): string =>
  new Date(millis).toLocaleDateString(undefined, { day: "numeric", month: "short" })

const prefixErrorOf = (width: ForAWhileWidth | undefined, prefix: string | undefined): string | null => {
  if (width?.prefixDefault === undefined || prefix === undefined) return null
  if (!isValidHetznerPrefix(prefix)) return "Use 3 to 59 lowercase letters, digits or hyphens, ending in -."
  if (width.serverName !== undefined && !hetznerNameMatchesPrefix(width.serverName, prefix)) {
    return `Must match the approved server name ${width.serverName}.`
  }
  return null
}

interface LockedNote {
  readonly id: string
  readonly text: string
  readonly actions: ReadonlyArray<{ readonly label: string; readonly run: () => void }>
}

/**
 * Pattern A Time presets + optional custom duration/clock field + conditional `From now on`.
 * - Prints the active width's limit in the header (`limit 1 h ⓘ` or `limit 24 h ⓘ`).
 * - Shows presets above the cap as dashed/locked (`aria-disabled="true"`), never changing the pick on tap.
 * - Renders the custom input ONLY when `hasCustomDuration(cap)` (dropped when cap equals the largest quick preset).
 * - Omits timed duration chips completely when `forAWhile === null` (`tag.push`, `workflow.dispatch`, etc.).
 */
function TimePresets({
  options,
  pick,
  activeWidth,
  widthCap,
  onPickOnce,
  onSelectMinutes,
  onPickPolicy,
  onLockedNote,
  onSwitchToWidth,
  noGrant,
  busy,
}: {
  readonly options: ApprovalOptions
  readonly pick: ApprovalPick
  readonly activeWidth: ForAWhileWidth | undefined
  readonly widthCap: { readonly minutes: number; readonly uses: number } | null
  readonly onPickOnce: () => void
  readonly onSelectMinutes: (minutes: number) => void
  readonly onPickPolicy: () => void
  readonly onLockedNote: (note: LockedNote | null) => void
  readonly onSwitchToWidth: (widthKey: string) => void
  readonly noGrant: string | null
  readonly busy: boolean
}) {
  const { forAWhile } = options
  const cap = widthCap?.minutes ?? 0
  const unit = otherUnit(cap || 60)
  const allowCustom = forAWhile !== null && cap > 0 && hasCustomDuration(cap)
  const offeredDurations = activeWidth?.durations ?? forAWhile?.durations ?? []
  const presets = forAWhile !== null && cap > 0 ? timeRowPresets(cap, offeredDurations) : []
  const currentMinutes = pick._tag === "ForAWhile" ? pick.minutes : null
  const customActive = allowCustom && currentMinutes !== null && !presets.includes(currentMinutes)
  const [typed, setTyped] = useState<string | null>(
    customActive && currentMinutes !== null ? String(currentMinutes / unit.minutes) : null,
  )
  const [error, setError] = useState<string | null>(null)
  const field = useRef<HTMLInputElement>(null)
  const tapped = useRef(false)
  const errorId = useId()
  const opened = typed !== null

  useEffect(() => {
    if (opened && tapped.current) field.current?.focus()
    tapped.current = false
  }, [opened])

  const closeOther = () => {
    setTyped(null)
    setError(null)
  }

  const eligibility = policyEligibility(options, activeWidth?.key ?? null)
  const capReason = forAWhile?.capReason ?? null

  return (
    <div className="dof-group">
      <div className="dof-head">
        <span className="dof-label">
          <span className={`dof-swatch ${pick._tag === "StopAsking" ? "dof-swatch-p" : "dof-swatch-t"}`} aria-hidden="true" />
          Time
        </span>
        <span className="dof-cap-meta">
          {forAWhile !== null && cap > 0 ? (
            <>
              <span>limit {spanWords(cap)}</span>
              {capReason !== null && (
                <Hint label="About this time limit">{capReason}</Hint>
              )}
            </>
          ) : (
            <>
              <span>Once only</span>
              {noGrant !== null && (
                <Hint label="Why no timed grant is offered">{noGrant}</Hint>
              )}
            </>
          )}
        </span>
      </div>

      <div className="time-row" role="group" aria-label="For">
        <button
          type="button"
          className="time-chip"
          disabled={busy}
          aria-pressed={pick._tag === "Once"}
          onClick={() => {
            closeOther()
            onLockedNote(null)
            onPickOnce()
          }}
        >
          Once
        </button>

        {presets.map((m) => {
          const over = m > cap
          const lab = chipWords(m)
          if (over) {
            const note: LockedNote = {
              id: `preset-${m}`,
              text: `${lab} exceeds the ${spanWords(cap)} limit.${capReason !== null ? ` ${capReason}` : ""} Current pick unchanged.`,
              actions: [
                {
                  label: `Use ${spanWords(cap)}`,
                  run: () => {
                    closeOther()
                    onLockedNote(null)
                    onSelectMinutes(cap)
                  },
                },
                ...(eligibility.eligible
                  ? [
                      {
                        label: "Switch to From now on",
                        run: () => {
                          closeOther()
                          onLockedNote(null)
                          onPickPolicy()
                        },
                      },
                    ]
                  : []),
              ],
            }
            return (
              <button
                key={m}
                type="button"
                className="time-chip is-locked"
                aria-disabled="true"
                onClick={() => onLockedNote(note)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault()
                    onLockedNote(note)
                  }
                }}
              >
                <Icon name="lock" />
                {lab}
              </button>
            )
          }
          const active = !opened && pick._tag === "ForAWhile" && pick.minutes === m
          return (
            <button
              key={m}
              type="button"
              className="time-chip"
              disabled={busy}
              aria-pressed={active}
              onClick={() => {
                closeOther()
                onLockedNote(null)
                onSelectMinutes(m)
              }}
            >
              {lab}
            </button>
          )
        })}

        {allowCustom && (
          typed === null ? (
            <button
              type="button"
              className="time-chip time-chip-other"
              disabled={busy}
              aria-pressed={false}
              onClick={() => {
                onLockedNote(null)
                tapped.current = true
                const seed = currentMinutes ?? Math.min(cap, offeredDurations[0] ?? cap)
                setTyped(String(seed / unit.minutes))
                if (pick._tag !== "ForAWhile") onSelectMinutes(seed)
              }}
            >
              Other
            </button>
          ) : (
            <label className="other-duration">
              <input
                ref={field}
                inputMode="text"
                autoComplete="off"
                size={Math.min(8, Math.max(6, typed.length))}
                aria-label={`For how many ${unit.name} (or HH:MM end time), at most ${chipWords(cap)}`}
                placeholder={unit.word}
                value={typed}
                {...(error === null ? {} : { "aria-invalid": true, "aria-describedby": errorId })}
                onChange={(event) => {
                  const text = event.target.value
                  setTyped(text)
                  const parsed = parseDurationInput(text, cap, { allowClock: true })
                  setError(parsed._tag === "Refused" ? parsed.error : null)
                  if (parsed._tag === "Minutes") {
                    onSelectMinutes(parsed.minutes)
                  }
                }}
                onBlur={() => {
                  const parsed = parseDurationInput(typed, cap, { allowClock: true })
                  if (parsed._tag === "Empty" || (parsed._tag === "Minutes" && presets.includes(parsed.minutes))) {
                    closeOther()
                  }
                }}
              />
              <span className="other-unit">{unit.word}</span>
            </label>
          )
        )}

        {options.stopAsking !== null &&
          (eligibility.eligible ? (
            <button
              type="button"
              className="time-chip policy-chip"
              disabled={busy}
              aria-pressed={pick._tag === "StopAsking"}
              onClick={() => {
                closeOther()
                onLockedNote(null)
                onPickPolicy()
              }}
            >
              From now on
            </button>
          ) : (
            <button
              type="button"
              className="time-chip policy-chip is-locked"
              aria-disabled="true"
              onClick={() =>
                onLockedNote({
                  id: "policy-locked",
                  text: eligibility.reason,
                  actions:
                    eligibility.switchToKey !== undefined && eligibility.switchLabel !== undefined
                      ? [
                          {
                            label: eligibility.switchLabel,
                            run: () => {
                              const key = eligibility.switchToKey
                              if (key === undefined) return
                              onLockedNote(null)
                              onSwitchToWidth(key)
                            },
                          },
                        ]
                      : [],
                })
              }
            >
              <Icon name="lock" />
              From now on
            </button>
          ))}
      </div>

      {error !== null && (
        <p className="field-error" id={errorId} role="alert">
          <Icon name="alert" />
          <span>{error}</span>
        </p>
      )}
    </div>
  )
}

/**
 * Pattern A approval decision panel:
 * 1. Optional remembered-pick bar (`Last (<date>): ... [Apply] [Forget]`). Never preselected.
 * 2. Live signed sentence card (`THIS TAP SIGNS`) with calm non-semantic entity highlights + `Still asks:`.
 * 3. 0–2 color-linked DoF segmented switches (locked widths stay visible, dashed, with tooltip reason).
 *    Hetzner `namePrefix` shows an editable prefix input and warning-tone paired-delete clause.
 * 4. Omnipresent Time row with dynamic limit, custom duration only past presets, and animated warm-amber `From now on`.
 * 5. Choosable Count stepper when a timed grant is active.
 */
function PatternAQuestion({
  gate,
  options,
  pick,
  agentId,
  instanceId,
  noGrant,
  busy,
  onPick,
}: {
  readonly gate: string
  readonly options: ApprovalOptions
  readonly pick: ApprovalPick
  readonly agentId: string
  readonly instanceId: string | null
  readonly noGrant: string | null
  readonly busy: boolean
  readonly onPick: (pick: ApprovalPick) => void
}) {
  const { forAWhile, stopAsking } = options
  const agent = revealInvisible(agentId)
  const group = forAWhile?.group
  const firstWidth = forAWhile?.widths[0]
  const [lastWidthKey, setLastWidthKey] = useState<string | null>(null)
  const isPolicy = pick._tag === "StopAsking"
  const activeWidthKey =
    pick._tag === "ForAWhile"
      ? pick.key
      : pick._tag === "StopAsking"
        ? (lastWidthKey ?? slackPolicyReach(options, pick.reach)?.reach ?? forAWhile?.widths.find((w) => w.key === "anyRef")?.key ?? firstWidth?.key ?? "")
        : (firstWidth?.key ?? "")
  const composableKey = pick._tag === "StopAsking" ? pick.reach : activeWidthKey
  const composable = buildComposableDofState(options, composableKey, isPolicy)
  const activeWidth = forAWhile?.widths.find((w) => w.key === activeWidthKey) ?? firstWidth
  const widthCap = forAWhile !== null ? widthCapOf(forAWhile, activeWidth) : null
  const activeUses = pick._tag === "ForAWhile" ? (pick.uses ?? widthCap?.uses ?? 1) : 1
  const activePrefix =
    pick._tag === "ForAWhile" && activeWidth?.prefixDefault !== undefined
      ? (pick.prefix ?? activeWidth.prefixDefault)
      : undefined
  const prefixError = prefixErrorOf(activeWidth, activePrefix)
  const audience =
    pick._tag === "ForAWhile"
      ? (pick.audience ?? (group !== undefined ? "group" : undefined))
      : group !== undefined
        ? "group"
        : undefined
  const activeLetThrough = pick._tag === "ForAWhile" && pick.letThrough ? (activeWidth?.letThrough ?? null) : null
  const stillAsks = activeLetThrough === null ? (activeWidth?.stillAsks ?? []) : activeLetThrough.stillAsks

  const activeReach = pick._tag === "StopAsking" ? stopAsking?.reaches.find((r) => r.reach === pick.reach) : undefined
  const activeMachine =
    pick._tag !== "StopAsking" || activeReach?.machines === undefined
      ? undefined
      : (activeReach.machines.find((m) => m.reach === pick.machine) ?? activeReach.machines[activeReach.machines.length - 1])

  const [lockedNote, setLockedNote] = useState<LockedNote | null>(null)
  const [forgotten, setForgotten] = useState(false)
  const [forgetError, setForgetError] = useState<string | null>(null)
  const [forgetting, setForgetting] = useState(false)

  const policyPick = pick._tag === "StopAsking" && stopAsking !== null ? { reaches: stopAsking.reaches, reach: pick.reach } : undefined
  const mailSwitches = composable !== null || (forAWhile === null && !isPolicy) ? null : buildMailSwitches(options, isPolicy ? pick.reach : (activeWidth?.key ?? ""))
  const switches =
    composable !== null
      ? composable.switches
      : mailSwitches !== null
        ? mailSwitches
        : forAWhile === null || (isPolicy && switchIsGrantOnly(options.scopeAxes))
          ? []
          : buildDofSwitches(forAWhile, activeWidth?.key ?? "", options.scopeAxes, policyPick)
  const placeInSwitches = switches.some((sw) => sw.options.some((o) => o.reachKey !== undefined))
  const remembered: RememberedPickHint | null =
    !forgotten && forAWhile?.rememberedPick != null ? forAWhile.rememberedPick : null
  const rememberedWidth =
    remembered === null ? undefined : forAWhile?.widths.find((w) => w.key === remembered.key)
  const rememberedCap =
    remembered !== null && forAWhile !== null && rememberedWidth !== undefined
      ? widthCapOf(forAWhile, rememberedWidth)
      : null
  const rememberedUses =
    remembered !== null && rememberedCap !== null
      ? Math.min(Math.max(1, remembered.uses), rememberedCap.uses)
      : null

  const selectWidth = (nextKey: string) => {
    if (forAWhile === null) return
    const nextWidth = forAWhile.widths.find((w) => w.key === nextKey)
    if (nextWidth === undefined) return
    const nextCap = widthCapOf(forAWhile, nextWidth)
    const nextDurations = nextWidth.durations ?? forAWhile.durations
    setLastWidthKey(nextWidth.key)
    const nextMinutes =
      pick._tag === "ForAWhile"
        ? Math.min(pick.minutes, nextCap.minutes)
        : Math.min(nextDurations[0] ?? nextCap.minutes, nextCap.minutes)
    const nextUses = pick._tag === "ForAWhile" && pick.uses !== undefined ? Math.min(pick.uses, nextCap.uses) : undefined
    onPick({
      _tag: "ForAWhile",
      key: nextWidth.key,
      minutes: nextMinutes,
      ...(nextUses === undefined ? {} : { uses: nextUses }),
      letThrough: false,
      ...(group === undefined ? {} : { audience: audience ?? "group" }),
      ...(nextWidth.prefixDefault === undefined ? {} : { prefix: nextWidth.prefixDefault }),
    })
  }

  const selectMinutes = (minutes: number) => {
    if (forAWhile === null || activeWidth === undefined) return
    const cap = widthCapOf(forAWhile, activeWidth)
    const clamped = Math.min(Math.max(1, minutes), cap.minutes)
    const nextUses = pick._tag === "ForAWhile" && pick.uses !== undefined ? Math.min(pick.uses, cap.uses) : undefined
    onPick({
      _tag: "ForAWhile",
      key: activeWidth.key,
      minutes: clamped,
      ...(nextUses === undefined ? {} : { uses: nextUses }),
      letThrough: pick._tag === "ForAWhile" ? pick.letThrough : false,
      ...(group === undefined ? {} : { audience: audience ?? "group" }),
      ...(activePrefix === undefined ? {} : { prefix: activePrefix }),
    })
  }

  const selectUses = (uses: number) => {
    if (forAWhile === null || activeWidth === undefined || pick._tag !== "ForAWhile") return
    const cap = widthCapOf(forAWhile, activeWidth)
    const clamped = Math.min(Math.max(1, uses), cap.uses)
    onPick({ ...pick, uses: clamped })
  }

  const selectReach = (reachKey: string) => {
    const targetReach = stopAsking?.reaches.find((r) => r.reach === reachKey)
    if (targetReach === undefined) return
    const nextMachine =
      pick._tag === "StopAsking"
        ? (targetReach.machines?.find((m) => m.reach === pick.machine)?.reach ??
          targetReach.machines?.find((m) => m.reach === "everyMachine")?.reach)
        : targetReach.machines?.find((m) => m.reach === "everyMachine")?.reach
    if (composable !== null) {
      setLastWidthKey(composable.widthKeyFor(composable.model, composable.where, "any"))
    } else {
      setLastWidthKey(targetReach.reach)
    }
    onPick({
      _tag: "StopAsking",
      reach: targetReach.reach,
      ...(nextMachine === undefined ? {} : { machine: nextMachine }),
    })
  }

  const pickPolicy = () => {
    if (composable !== null) {
      const desiredReach = composable.reachKeyFor(composable.model, composable.where)
      const matched = stopAsking?.reaches.find((r) => r.reach === desiredReach) ?? stopAsking?.reaches[0]
      if (matched === undefined) return
      setLastWidthKey(activeWidthKey)
      const defaultMachine = matched.machines?.find((m) => m.reach === "everyMachine")?.reach
      onPick({
        _tag: "StopAsking",
        reach: matched.reach,
        ...(defaultMachine === undefined ? {} : { machine: defaultMachine }),
      })
      return
    }
    const samePlace = slackPolicyReach(options, activeWidthKey)
    const firstReach = samePlace ?? stopAsking?.reaches[0]
    if (firstReach === undefined) return
    if (activeWidth !== undefined) setLastWidthKey(samePlace?.reach ?? activeWidth.key)
    const defaultMachine = firstReach.machines?.find((m) => m.reach === "everyMachine")?.reach
    onPick({
      _tag: "StopAsking",
      reach: firstReach.reach,
      ...(defaultMachine === undefined ? {} : { machine: defaultMachine }),
    })
  }

  const forgetRemembered = () => {
    if (remembered === null || forgetting) return
    setForgetting(true)
    setForgetError(null)
    postJson("/api/remembered-picks/forget", { gate, agentId, kind: remembered.kind }, Ok)
      .then(() => {
        setForgotten(true)
        setForgetting(false)
      })
      .catch(() => {
        setForgetError("Couldn't forget your last pick. Try again.")
        setForgetting(false)
      })
  }

  const pairedDelete = pick._tag === "ForAWhile" && isPairedDeleteWidth(activeWidth)
  const usesLabel = forAWhile?.usesNoun ?? "uses"

  return (
    <fieldset className="dof-stack approval-question" disabled={busy}>
      <legend className="visually-hidden">Allow</legend>

      {remembered !== null && forAWhile !== null && rememberedWidth !== undefined && rememberedCap !== null && rememberedUses !== null && (
        <div className="last-pick" role="region" aria-label="Last pick">
          <span className="last-pick-text">
            Last ({shortDate(remembered.signedAt)}): <strong>{rememberedWidth.chip}</strong> · {spanWords(remembered.minutes)} · {rememberedUses} {rememberedUses === 1 ? "use" : usesLabel}
          </span>
          <span className="last-pick-actions">
            <Button
              size="sm"
              variant="ghost"
              disabled={busy}
              onClick={() => {
                setLockedNote(null)
                onPick({
                  _tag: "ForAWhile",
                  key: rememberedWidth.key,
                  minutes: Math.min(remembered.minutes, rememberedCap.minutes),
                  uses: rememberedUses,
                  letThrough: false,
                  ...(group === undefined ? {} : { audience: "group" }),
                  ...(rememberedWidth.prefixDefault === undefined ? {} : { prefix: rememberedWidth.prefixDefault }),
                })
              }}
            >
              Apply
            </Button>
            <Button size="sm" variant="ghost" disabled={busy || forgetting} onClick={forgetRemembered}>
              Forget
            </Button>
          </span>
          {forgetError !== null && (
            <p className="field-error" role="alert">
              <Icon name="alert" />
              <span>{forgetError}</span>
            </p>
          )}
        </div>
      )}

      {/* Live signed sentence hero */}
      <div className={`sentence-panel${isPolicy ? " is-policy" : ""}`} aria-live="polite">
        <div className="sentence-kicker">
          <span>{isPolicy ? "Policy change" : "This tap signs"}</span>
          <span>
            {isPolicy
              ? activeMachine?.chip ?? "Every machine"
              : pick._tag === "Once"
                ? "1 use"
                : `up to ${activeUses} ${activeUses === 1 ? "use" : usesLabel}`}
          </span>
        </div>

        <p className="live-sentence">
          {pick._tag === "Once" && (
            <>
              <code>{agent}</code> may do{" "}
              <span className="ent ent-t">
                {options.once.toLowerCase().replace(/\s+only$/, "")} once
              </span>
              .
            </>
          )}
          {pick._tag === "ForAWhile" && activeWidth !== undefined && (
            <>
              {group !== undefined && audience !== "machine" ? (
                <span>{group.label}</span>
              ) : (
                <code>{agent}</code>
              )}{" "}
              may{" "}
              {composable !== null ? (
                <>
                  run{" "}
                  <span className={`ent ent-${composable.opTone}`}>
                    {composable.op === "exact"
                      ? composable.exactOp
                      : `any ${composable.action} ${composable.kind === "vertex" ? "method" : "op"}`}
                  </span>{" "}
                  on{" "}
                  <span className={`ent ent-${composable.modelTone}`}>
                    {composable.hasModelAxis
                      ? composable.model === "any"
                        ? "any model"
                        : composable.model === "baseModel"
                          ? composable.kind === "cloudflare" || composable.kind === "llm"
                            ? (composable.baseModelName ?? "")
                            : `${composable.baseModelName ?? ""} (any region prefix)`
                          : (composable.modelName ?? "this model")
                      : `${composable.kind === "vertex" ? "endpoint" : "guardrail"} ${composable.secondaryTargetName ?? ""}`}
                  </span>
                  {composable.bucketText !== "" && (
                    <>
                      {" "}
                      to <code>{composable.keyPrefix ? activeWidth.reach.split(" to ")[1]?.split(" in ")[0] ?? composable.bucketText : composable.bucketText}</code>
                    </>
                  )}
                  {composable.hasWhereAxis && (
                    <>
                      {" "}
                      <span className={`ent ent-${composable.whereTone}`}>
                        {composable.where === "any" ? `in any ${composable.whereKind}` : `in ${composable.whereName}`}
                      </span>
                    </>
                  )}
                  {composable.scopeValue !== "" && (
                    <>
                      {" "}
                      {composable.kind === "cloudflare" ? "in" : composable.kind === "llm" ? "on" : "of"} {composable.scopeWord} <code>{composable.scopeValue}</code>
                    </>
                  )}{" "}
                  <span className="ent ent-t">until {endsAbout(pick.minutes)}</span>
                  {group !== undefined ? (
                    audience === "machine" ? (
                      <>
                        {" "}
                        for all of <code>{agent}</code>
                      </>
                    ) : null
                  ) : (
                    instanceId !== null && (
                      <>
                        {" "}
                        for all of <code>{agent}</code>
                      </>
                    )
                  )}
                  .
                </>
              ) : pairedDelete ? (
                <>
                  <span className="ent ent-b">
                    create Hetzner servers matching <code>{activePrefix ?? activeWidth.prefixDefault ?? "prefix-"}*</code>
                  </span>{" "}
                  <span className="ent ent-t">until {endsAbout(pick.minutes)}</span>
                  .{" "}
                  <span className="ent ent-policy">
                    Also deletes only servers this grant created (
                    {activeWidth.pinnedDetails !== undefined ? `${activeWidth.pinnedDetails}, ` : ""}
                    up to {activeUses} {usesLabel}, until {endsAbout(pick.minutes)}).
                  </span>
                </>
              ) : (
                <>
                  <span className="ent ent-b">{activeWidth.reach}</span>{" "}
                  <span className="ent ent-t">until {endsAbout(pick.minutes)}</span>
                  {group !== undefined ? (
                    audience === "machine" ? (
                      <>
                        {" "}
                        for all of <code>{agent}</code>
                      </>
                    ) : null
                  ) : (
                    instanceId !== null && (
                      <>
                        {" "}
                        for all of <code>{agent}</code>
                      </>
                    )
                  )}
                  .
                </>
              )}
            </>
          )}
          {pick._tag === "StopAsking" && activeReach !== undefined && (
            <>
              <span className="ent ent-policy">
                {activeReach.highImpact
                  ? (activeMachine?.sentence ?? activeReach.sentence)
                  : (activeMachine?.sentence ?? activeReach.sentence).replace(/\s+until you change it back(?=\.|$)/i, "")}
              </span>
            </>
          )}
        </p>

        {pick._tag === "Once" && <p className="still-asks-line">Every other request asks again.</p>}
        {pick._tag === "ForAWhile" && stillAsks.length > 0 && (
          <p className="still-asks-line">Still asks: {stillAsks.join(", ")}.</p>
        )}
        {pick._tag === "StopAsking" && (
          <p className="still-asks-line">
            {activeReach?.highImpact
              ? "Only you can make this change. You read it next, then sign it with your passkey."
              : "Permanent policy change until you change it back."}
          </p>
        )}
      </div>

      {/* 0–2 Color-linked DoF switches */}
      {switches.map((sw) => (
        <div key={sw.id} className="dof-group">
          <div className="dof-head">
            <span className="dof-label">
              <span className={`dof-swatch dof-swatch-${sw.tone}`} aria-hidden="true" />
              {sw.label}
            </span>
          </div>
            <div
              className={`seg-group${sw.options.length > 2 ? " seg-wrap" : ""}`}
              role="group"
              aria-label={sw.label}
            >
              {sw.options.map((opt) => {
                if (opt.lockedReason !== undefined || (opt.widthKey === undefined && opt.reachKey === undefined)) {
                  const reason = opt.lockedReason ?? "This option is not offered."
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      className={`seg-btn ent-${sw.tone}-btn is-locked`}
                      aria-disabled="true"
                      onClick={() =>
                        setLockedNote({
                          id: `${sw.id}-${opt.id}`,
                          text: reason,
                          actions: [],
                        })
                      }
                    >
                      <Icon name="lock" />
                      <span>{opt.label}</span>
                    </button>
                  )
                }
                const targetWidthKey = opt.widthKey
                const targetReachKey = opt.reachKey
                return (
                  <button
                    key={opt.id}
                    type="button"
                    className={`seg-btn ent-${sw.tone}-btn`}
                    disabled={busy}
                    aria-pressed={opt.active}
                    onClick={() => {
                      setLockedNote(null)
                      if (isPolicy && targetReachKey !== undefined) {
                        selectReach(targetReachKey)
                      } else if (targetWidthKey !== undefined) {
                        selectWidth(targetWidthKey)
                      }
                    }}
                  >
                    <span>{opt.label}</span>
                    {opt.badge !== undefined && <span className="seg-badge">{opt.badge}</span>}
                  </button>
                )
              })}
            </div>
          </div>
        ))}

      {/* Compact secondary chip-toggles for composable Operation / Output key & Machine (keeps <= 2 primary segmented switches on phone) */}
      {composable !== null && (composable.secondary !== null || (isPolicy && activeReach?.machines !== undefined && activeReach.machines.length > 1)) && (
        <div className="secondary-toggle-row">
          {composable.secondary !== null && (
            <div className="secondary-group" role="group" aria-label={composable.secondary.label}>
              <span className="dof-label secondary-label">
                <span className={`dof-swatch dof-swatch-${composable.secondary.tone}`} aria-hidden="true" />
                {composable.secondary.label}
              </span>
              {composable.secondary.lockedActiveLabel !== undefined ? (
                <button
                  type="button"
                  className={`secondary-chip ent-${composable.secondary.tone}-chip is-locked-on`}
                  aria-disabled="true"
                  aria-pressed="true"
                  onClick={() =>
                    setLockedNote({
                      id: "composable-secondary-locked",
                      text: composable.secondary?.lockedActiveReason ?? "Locked on widened scopes.",
                      actions: [],
                    })
                  }
                >
                  <Icon name="lock" />
                  <span>{composable.secondary.lockedActiveLabel}</span>
                </button>
              ) : (
                composable.secondary.options.map((opt) => {
                  const targetKey = opt.widthKey
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      className={`secondary-chip ent-${composable.secondary?.tone ?? "c"}-chip`}
                      disabled={busy}
                      aria-pressed={opt.active}
                      onClick={() => {
                        setLockedNote(null)
                        if (targetKey !== undefined) selectWidth(targetKey)
                      }}
                    >
                      {opt.label}
                    </button>
                  )
                })
              )}
            </div>
          )}
          {isPolicy && activeReach?.machines !== undefined && activeReach.machines.length > 1 && (
            <div className="secondary-group" role="group" aria-label="Which machines">
              {activeReach.machines.map((m) => (
                <button
                  key={m.reach}
                  type="button"
                  className="secondary-chip ent-p-chip"
                  disabled={busy}
                  aria-pressed={(activeMachine?.reach ?? "everyMachine") === m.reach}
                  onClick={() => onPick({ _tag: "StopAsking", reach: activeReach.reach, machine: m.reach })}
                >
                  {m.chip}
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Editable Hetzner server name prefix input */}
      {pick._tag === "ForAWhile" && activeWidth?.prefixDefault !== undefined && (
        <div className="prefix-editor">
          <Field
            label="Server name prefix"
            hint={activeWidth.serverName !== undefined ? `Must match ${activeWidth.serverName} and end with -.` : "Ends with -."}
            error={prefixError ?? undefined}
          >
            {(control) => (
              <input
                {...control}
                className="prefix-input"
                type="text"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                value={activePrefix ?? activeWidth.prefixDefault}
                onChange={(event) => onPick({ ...pick, prefix: event.target.value })}
              />
            )}
          </Field>
        </div>
      )}

      {/* Optional session/group/run audience when instanceId is group-scoped */}
      {forAWhile !== null && pick._tag === "ForAWhile" && group !== undefined && (
        <div className="dof-group">
          <div className="dof-head">
            <span className="dof-label">
              <span className="dof-swatch dof-swatch-b" aria-hidden="true" />
              Scope
            </span>
          </div>
          <div className="seg-group" role="group" aria-label="Scope">
            <button
              type="button"
              className="seg-btn ent-b-btn"
              disabled={busy}
              aria-pressed={audience !== "machine"}
              onClick={() => onPick({ ...pick, audience: "group" })}
            >
              {group.label}
            </button>
            <button
              type="button"
              className="seg-btn ent-b-btn"
              disabled={busy}
              aria-pressed={audience === "machine"}
              onClick={() => onPick({ ...pick, audience: "machine" })}
            >
              All of {agent}
            </button>
          </div>
        </div>
      )}

      {/* Omnipresent Time row (omits timed presets when forAWhile === null) */}
      <TimePresets
        key={`${activeWidth?.key ?? "none"}:${widthCap?.minutes ?? 0}`}
        options={options}
        pick={pick}
        activeWidth={activeWidth}
        widthCap={widthCap}
        onPickOnce={() => onPick({ _tag: "Once" })}
        onSelectMinutes={selectMinutes}
        onPickPolicy={pickPolicy}
        onLockedNote={setLockedNote}
        onSwitchToWidth={selectWidth}
        noGrant={noGrant}
        busy={busy}
      />

      {/* Tooltip / inline reason for locked controls */}
      {lockedNote !== null && (
        <div className="locked-note" role="status" aria-live="polite">
          <p>{lockedNote.text}</p>
          <div className="locked-note-actions">
            {lockedNote.actions.map((action) => (
              <Button key={action.label} size="sm" variant="primary" onClick={action.run}>
                {action.label}
              </Button>
            ))}
            <Button size="sm" variant="ghost" onClick={() => setLockedNote(null)}>
              Dismiss
            </Button>
          </div>
        </div>
      )}

      {/* Optional exclusion let-through checkbox (no loophole warning on approval view) */}
      {pick._tag === "ForAWhile" && activeWidth?.letThrough != null && (
        <label className="let-through-row">
          <input
            type="checkbox"
            checked={pick.letThrough}
            onChange={(event) => onPick({ ...pick, letThrough: event.target.checked })}
          />
          <span>{activeWidth.letThrough.label}</span>
        </label>
      )}

      {/* Choosable Count stepper inline when timed grant is active */}
      {pick._tag === "ForAWhile" && widthCap !== null && widthCap.uses > 1 && (
        <div className="count-row">
          <span className="dof-label">
            <span className="dof-swatch dof-swatch-t" aria-hidden="true" />
            Count
          </span>
          <div className="stepper" role="group" aria-label="Count">
            <button
              type="button"
              aria-label="Decrease count"
              disabled={busy || activeUses <= 1}
              onClick={() => selectUses(activeUses - (activeUses > 20 ? 10 : activeUses > 5 ? 5 : 1))}
            >
              −
            </button>
            <output aria-live="polite">{activeUses}</output>
            <button
              type="button"
              aria-label="Increase count"
              disabled={busy || activeUses >= widthCap.uses}
              onClick={() => selectUses(activeUses + (activeUses >= 20 ? 10 : activeUses >= 5 ? 5 : 1))}
            >
              +
            </button>
          </div>
          <span className="dof-cap-meta">
            limit {widthCap.uses} {usesLabel}
          </span>
        </div>
      )}

      {/* Conditional From now on reach & machine reach (composable gates and Slack pick the place in the switches above) */}
      {composable === null && pick._tag === "StopAsking" && stopAsking !== null && activeReach !== undefined && (
        <div className="policy-inline" data-option="stop-asking">
          {mailSwitches === null && stopAsking.reaches.length > 1 && !placeInSwitches && (
            <div className="seg-group seg-wrap" role="group" aria-label="Where">
              {stopAsking.reaches.map((r) => (
                <button
                  key={r.reach}
                  type="button"
                  className="seg-btn ent-p-btn"
                  disabled={busy}
                  aria-pressed={r.reach === pick.reach}
                  onClick={() => {
                    const nextMachine =
                      r.machines?.find((m) => m.reach === pick.machine)?.reach ??
                      r.machines?.find((m) => m.reach === "everyMachine")?.reach
                    onPick({
                      _tag: "StopAsking",
                      reach: r.reach,
                      ...(nextMachine === undefined ? {} : { machine: nextMachine }),
                    })
                  }}
                >
                  {r.chip}
                </button>
              ))}
            </div>
          )}
          {activeReach.machines !== undefined && activeReach.machines.length > 1 && (
            <div className="seg-group" role="group" aria-label="Which machines">
              {activeReach.machines.map((m) => (
                <button
                  key={m.reach}
                  type="button"
                  className="seg-btn ent-p-btn"
                  disabled={busy}
                  aria-pressed={(activeMachine?.reach ?? "everyMachine") === m.reach}
                  onClick={() => onPick({ _tag: "StopAsking", reach: activeReach.reach, machine: m.reach })}
                >
                  {m.chip}
                </button>
              ))}
            </div>
          )}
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
 * which signs (D6). This origin never asks the passkey. Deny stays here: it
 * only narrows access. Approve and deny are the same size.
 */
export function ApprovalDecision({
  approvalId,
  gate = "github",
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
  /** The gate id owning this approval (`github`, `aws`, `cloudflare`, etc.). */
  readonly gate?: string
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
  const [asking, setAsking] = useState<"buttons" | "note" | "hour" | null>(null)

  const selectedWidth = pick._tag === "ForAWhile" ? options?.forAWhile?.widths.find((w) => w.key === pick.key) : undefined
  const activePrefix =
    pick._tag === "ForAWhile" && selectedWidth?.prefixDefault !== undefined
      ? (pick.prefix ?? selectedWidth.prefixDefault)
      : undefined
  const invalidPrefix = prefixErrorOf(selectedWidth, activePrefix) !== null

  const size = pick._tag === "Once" ? large : {}
  const held = busy || opening
  const deny = (choice: DenyChoice) => {
    setAsking(null)
    onDeny(choice)
  }
  const cancel = (buttonSize: { readonly size?: "sm" | "lg" }) => (
    <Button {...buttonSize} disabled={held} onClick={() => setAsking(null)}>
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
          <PatternAQuestion
            gate={gate}
            options={options}
            pick={pick}
            agentId={agentId}
            instanceId={instanceId}
            noGrant={noGrant}
            busy={held}
            onPick={onPick}
          />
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
        {options === null && noGrant !== null && (
          <p className="approval-no-grant-row">
            <span>Once only</span>
            <Hint label="Why no timed grant is offered">{noGrant}.</Hint>
          </p>
        )}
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
                      maxLength={500}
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
