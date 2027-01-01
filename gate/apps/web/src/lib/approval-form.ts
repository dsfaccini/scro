/**
 * The approval sentence as a form (C-sentence-approval-form): which words of
 * it the person can change, and the pick each choice leads to. Pure over the
 * options the gate offers: every choice is one of them, so the page needs no
 * code of a gate's own.
 */
import { reachSentence, revealInvisible, type Sentence, type SentencePart, titleSentence } from "@scro/core"
import type { GrantLimit } from "@scro/core"
import type { ApprovalPick } from "../ui-flows/approval"
import type { ApprovalDetail, ApprovalOptions, ForAWhileWidth, StopAskingReach } from "./approval-api"
import { formatCapLimit, formatCapReason, formatCount } from "./cap-reason"
import { endsAbout, hasCustomDuration, spanWords, timeRowPresets } from "./duration"

export { formatCapLimit, formatCapReason, formatCount }

/** What the form reads of an approval. */
export type FormDetail = Pick<ApprovalDetail, "agentId" | "instanceId" | "options" | "parts" | "summary" | "view">

/** The widths that let more requests like this one through: a teardown grant lets only a delete through, and the time picker offers it by name. */
const reachWidths = (options: ApprovalOptions | null): ReadonlyArray<ForAWhileWidth> => (options?.forAWhile?.widths ?? []).filter((w) => w.teardown !== true)

type ForAWhile = NonNullable<ApprovalOptions["forAWhile"]>

/** A choice in one of the sentence's pickers: `pick` is what it leads to, `null` for one that is shown and not offered. */
export interface FormChoice {
  readonly text: string
  readonly pick: ApprovalPick | null
  readonly selected: boolean
}

/** One part of the sentence; with more than one choice it is a word the person can change. */
export interface FormPart extends SentencePart {
  readonly choices: ReadonlyArray<FormChoice>
}

/** The active width's effective cap (`minutes` + `uses`). */
export const widthCapOf = (forAWhile: ForAWhile, width: ForAWhileWidth | undefined): GrantLimit =>
  width?.cap ?? { minutes: Math.max(0, ...(width?.durations ?? forAWhile.durations)), uses: width?.uses ?? forAWhile.uses }

/**
 * The effective `capReason` for the active width (or the narrowest offered width when none is picked yet),
 * computed from the active width's effective cap (including policy `grantCaps`).
 */
export const effectiveCapReason = (
  forAWhile: ForAWhile | null | undefined,
  width: ForAWhileWidth | undefined,
): string | null => {
  if (forAWhile == null) return null
  const active = width ?? forAWhile.widths[0]
  if (active?.capReason !== undefined) return active.capReason
  const raw = forAWhile.capReason ?? null
  if (raw === null) return null
  return formatCapReason(raw, widthCapOf(forAWhile, active))
}

/** The request in its gate's words, or its title when the gate writes none. */
export const requestParts = (detail: Pick<FormDetail, "parts" | "summary" | "view">): Sentence => detail.parts ?? titleSentence(detail.view[0]?.title ?? detail.summary)

/** A grant width in its gate's words, with the server name prefix the person typed, if any. */
const widthParts = (width: ForAWhileWidth, prefix?: string): Sentence => {
  const parts = width.parts ?? reachSentence(width.reach)
  const { prefixDefault } = width
  return prefixDefault === undefined || prefix === undefined
    ? parts
    : parts.map((part) => ({ ...part, text: part.text.replace(`${prefixDefault}*`, () => `${revealInvisible(prefix)}*`) }))
}

const reachParts = (reach: StopAskingReach): Sentence => reach.parts ?? reachSentence("do what this policy change allows")

/** The width a timed pick names. */
export const pickedWidth = (options: ApprovalOptions | null, pick: ApprovalPick): ForAWhileWidth | undefined =>
  pick._tag === "ForAWhile" ? options?.forAWhile?.widths.find((w) => w.key === pick.key) : undefined

/** The reach a "from now on" pick names. */
export const pickedReach = (options: ApprovalOptions | null, pick: ApprovalPick): StopAskingReach | undefined =>
  pick._tag === "StopAsking" ? options?.stopAsking?.reaches.find((r) => r.reach === pick.reach) : undefined

/** The sentence after the machine's name, as the pick has it. */
export const pickParts = (detail: FormDetail, pick: ApprovalPick): Sentence => {
  const width = pickedWidth(detail.options, pick)
  if (width !== undefined) return widthParts(width, pick._tag === "ForAWhile" ? pick.prefix : undefined)
  const reach = pickedReach(detail.options, pick)
  return reach === undefined ? requestParts(detail) : reachParts(reach)
}

const axisText = (parts: Sentence, axis: string): string | undefined => parts.find((p) => p.axis === axis)?.text

/** How many of the sentence's changeable words `parts` keeps. */
const kept = (parts: Sentence, current: Sentence): number => current.filter((p) => p.axis !== undefined && axisText(parts, p.axis) === p.text).length

/** The candidate that keeps the most of the current words, the narrowest of equals: options come narrowest first. */
const closest = <T,>(candidates: ReadonlyArray<T>, partsOf: (candidate: T) => Sentence, current: Sentence): T | undefined => {
  let best: T | undefined
  let score = -1
  for (const candidate of candidates) {
    const now = kept(partsOf(candidate), current)
    if (now > score) {
      best = candidate
      score = now
    }
  }
  return best
}

const withoutPolicyRule = /^(?:exact|anyWorkflow|wholeRepo)$/
const isRerun = (widths: ReadonlyArray<ForAWhileWidth>): boolean => widths.some((w) => w.key === "anyRef" || w.key === "anyWorkflow")

/** Why no rule can say what the pick says, in a few words; `null` when one can. */
export const policyLocked = (options: ApprovalOptions, width: ForAWhileWidth | undefined): string | null => {
  if (width === undefined || options.forAWhile === null) return null
  if (isRerun(options.forAWhile.widths) && withoutPolicyRule.test(width.key)) {
    return width.key === "wholeRepo" || width.key === "anyWorkflow" ? "a rule names its workflow" : "a rule covers any branch"
  }
  return width.key === "thread" ? "a rule cannot name one thread" : null
}

const groupOf = (options: ApprovalOptions) => (options.forAWhile?.group === undefined ? {} : { audience: "group" as const })

/** The values picked beside the request's own (C-observed-values). */
export const selectedOf = (pick: ApprovalPick): ReadonlyArray<string> => (pick._tag === "Once" ? [] : (pick.selected ?? []))

/** What was picked beside the request's own, where the next pick takes several values too. */
const carried = (from: ApprovalPick, takesSeveral: boolean): { readonly selected?: ReadonlyArray<string> } => {
  const selected = selectedOf(from)
  return takesSeveral && selected.length > 0 ? { selected } : {}
}

/** What the width that takes several values lets the agent do, in the sentence's words up to the target: `deploy and manage`. */
export const severalAction = (options: ApprovalOptions): string | undefined => {
  const parts = options.forAWhile?.widths.find((w) => w.key === options.selection?.width)?.parts ?? []
  const target = parts.findIndex((p) => p.axis === "target")
  return target < 1
    ? undefined
    : parts
        .slice(0, target)
        .map((p) => p.text.trim())
        .filter((t) => t !== "")
        .join(" ")
}

/** The scope detail behind `severalAction`, when the width shortens its sentence chip. */
export const severalActionDetail = (options: ApprovalOptions): string | undefined =>
  options.forAWhile?.widths.find((w) => w.key === options.selection?.width)?.scopeDetail

/** Whether the pick is at the width or the reach that takes several values. */
export const holdsSeveral = (options: ApprovalOptions, pick: ApprovalPick): boolean =>
  pick._tag === "StopAsking" ? pick.reach === options.selection?.reach : pick._tag === "ForAWhile" && pick.key === options.selection?.width

/**
 * The pick with `selected` beside the request's own value: at the width or
 * the reach that takes several. A yes for once becomes one for a while, as a
 * wider word does; with nothing selected the pick stays where it is.
 */
export const pickSelected = (options: ApprovalOptions, pick: ApprovalPick, selected: ReadonlyArray<string>): ApprovalPick => {
  if (pick._tag !== "Once") {
    const { selected: _before, ...rest } = pick
    if (selected.length === 0) return rest
    if (holdsSeveral(options, pick)) return { ...rest, selected }
  }
  if (selected.length === 0) return pick
  const width = options.forAWhile?.widths.find((w) => w.key === options.selection?.width)
  const wider = width === undefined ? pick : pickWidth(options, width, pick)
  return wider._tag === "ForAWhile" ? { ...wider, selected } : pick
}

/**
 * Whether `part` is the word that several values may stand for: what the yes
 * acts on, unless the pick is a policy change that already reaches all of them.
 */
export const takesSeveral = (options: ApprovalOptions, pick: ApprovalPick, part: SentencePart): boolean =>
  options.selection !== undefined && part.axis === "target" && (pick._tag !== "StopAsking" || pick.reach === options.selection.reach)

/** What a screen reader hears of the values picked beside the request's own. */
export const spokenSelection = (options: ApprovalOptions | null, pick: ApprovalPick): string => {
  const selected = selectedOf(pick)
  const labels = (options?.selection?.values ?? []).flatMap(({ value, label }) => (selected.includes(value) ? [revealInvisible(label)] : []))
  return labels.length === 0 ? "" : `, and ${labels.join(", ")}`
}

/** The pick of `width`, which keeps the time, count and audience of `from` where the width's cap allows them. */
export const pickWidth = (options: ApprovalOptions, width: ForAWhileWidth, from: ApprovalPick, minutes?: number): ApprovalPick => {
  const { forAWhile } = options
  if (forAWhile === null) return { _tag: "Once" }
  const cap = widthCapOf(forAWhile, width)
  const timed = from._tag === "ForAWhile" ? from : undefined
  const wanted = minutes ?? timed?.minutes ?? (width.durations ?? forAWhile.durations)[0] ?? cap.minutes
  const prefix = timed?.key === width.key ? (timed.prefix ?? width.prefixDefault) : width.prefixDefault
  return {
    _tag: "ForAWhile",
    key: width.key,
    minutes: Math.min(Math.max(1, wanted), cap.minutes),
    ...(timed?.uses === undefined ? {} : { uses: Math.min(timed.uses, cap.uses) }),
    ...(timed?.audience === undefined ? groupOf(options) : { audience: timed.audience }),
    ...(prefix === undefined ? {} : { prefix }),
    ...carried(from, width.key === options.selection?.width),
  }
}

/** The pick of `reach` from now on, for this machine unless the person already picked every machine. */
export const pickReach = (reach: StopAskingReach, from: ApprovalPick, options: ApprovalOptions): ApprovalPick => {
  const wanted = from._tag === "StopAsking" ? from.machine : undefined
  const machine = reach.machines?.find((m) => m.reach === wanted) ?? reach.machines?.find((m) => m.reach === "thisMachine") ?? reach.machines?.[0]
  return { _tag: "StopAsking", reach: reach.reach, ...(machine === undefined ? {} : { machine: machine.reach }), ...carried(from, reach.reach === options.selection?.reach) }
}

/** The width a time or a wider word leads to: the one closest to what the sentence says now. */
const widthFor = (detail: FormDetail, pick: ApprovalPick): ForAWhileWidth | undefined =>
  pickedWidth(detail.options, pick) ?? closest(reachWidths(detail.options), widthParts, pickParts(detail, pick))

/** Choices along an axis that the gate shows and does not offer, each with its reason. */
const lockedChoices = (options: ApprovalOptions, axis: string, offered: ReadonlyArray<string>): ReadonlyArray<{ readonly text: string; readonly reason: string }> =>
  (options.scopeAxes?.find((a) => a.id === axis)?.options ?? []).flatMap((option) =>
    option.lockedReason === undefined || offered.some((text) => text.toLowerCase() === option.label.toLowerCase())
      ? []
      : [{ text: option.label, reason: option.lockedReason }],
  )

/** What the gate shows and does not offer for this request, for the request details. */
export const notOffered = (detail: FormDetail): ReadonlyArray<{ readonly text: string; readonly reason: string }> => {
  const { options } = detail
  return options === null ? [] : (options.scopeAxes ?? []).flatMap((axis) => lockedChoices(options, axis.id, []))
}

/**
 * The sentence with the choices of each word. A wider word picked while the
 * yes is for once also picks a time, since a yes for once covers this request
 * only; the request's own word, where no grant has it, goes back to once.
 */
export const formParts = (detail: FormDetail, pick: ApprovalPick): ReadonlyArray<FormPart> => {
  const { options } = detail
  const current = pickParts(detail, pick)
  // A teardown width's own words are the request's, then the delete.
  const request = pickedWidth(options, pick)?.teardown === true ? current : requestParts(detail)
  const widths = reachWidths(options)
  const reaches = options?.stopAsking?.reaches ?? []
  return current.map((part): FormPart => {
    const { axis } = part
    if (axis === undefined || options === null) return { ...part, choices: [] }
    const wanted = (text: string): Sentence => current.map((p) => (p.axis === axis ? { ...p, text } : p))
    const inMode: ReadonlyArray<Sentence> =
      pick._tag === "StopAsking" ? reaches.map(reachParts) : [request, ...widths.map((w) => (w.key === (pick._tag === "ForAWhile" ? pick.key : "") ? current : widthParts(w)))]
    const texts = [...new Set(inMode.flatMap((parts) => axisText(parts, axis) ?? []))]
    if (texts.length < 2 && lockedChoices(options, axis, texts).length === 0) return { ...part, choices: [] }
    const pickOf = (text: string): ApprovalPick | null => {
      if (text === part.text) return pick
      if (pick._tag === "StopAsking") {
        const reach = closest(reaches.filter((r) => axisText(reachParts(r), axis) === text), reachParts, wanted(text))
        return reach === undefined ? null : pickReach(reach, pick, options)
      }
      if (pick._tag === "Once" && axisText(request, axis) === text) return pick
      const width = closest(widths.filter((w) => axisText(widthParts(w), axis) === text), widthParts, wanted(text))
      if (width !== undefined) return pickWidth(options, width, pick)
      return axisText(request, axis) === text ? { _tag: "Once" } : null
    }
    return {
      ...part,
      choices: [
        ...texts.map((text) => ({ text, pick: pickOf(text), selected: text === part.text })),
        ...lockedChoices(options, axis, texts).map(({ text }) => ({ text: `${text} (not offered)`, pick: null, selected: false })),
      ],
    }
  })
}

/** The words for how long the yes lasts, and the other times to pick; `custom` says a time can be typed. */
export const timeChoices = (
  detail: FormDetail,
  pick: ApprovalPick,
  now: number = Date.now(),
): { readonly text: string; readonly choices: ReadonlyArray<FormChoice>; readonly custom: boolean } => {
  const { options } = detail
  const text = pick._tag === "Once" ? "just once" : pick._tag === "ForAWhile" ? `until ${endsAbout(pick.minutes, now)}` : "from now on"
  if (options === null) return { text, choices: [], custom: false }
  const { forAWhile, stopAsking } = options
  const width = widthFor(detail, pick)
  const cap = forAWhile === null || width === undefined ? 0 : widthCapOf(forAWhile, width).minutes
  const usePersonalShortcuts = forAWhile?.grantDurations === undefined && forAWhile?.principalGrantDurations !== undefined
  const filteredPersonal = usePersonalShortcuts
    ? [...new Set((forAWhile.principalGrantDurations ?? []).filter((m) => m >= 1 && m <= cap))].sort((a, b) => a - b)
    : []
  const presets =
    cap === 0
      ? []
      : usePersonalShortcuts
        ? filteredPersonal.length > 0
          ? filteredPersonal
          : [cap]
        : timeRowPresets(cap, forAWhile?.grantDurations)
  const minutes = pick._tag === "ForAWhile" ? pick.minutes : null
  const teardown = width?.teardown === true
  const teardownChoices =
    teardown || forAWhile === null
      ? []
      : forAWhile.widths
          .filter((w) => w.teardown === true)
          .map((w): FormChoice => {
            const { minutes } = widthCapOf(forAWhile, w)
            return { text: `just once, and delete it within ${spanWords(minutes)}`, pick: pickWidth(options, w, { _tag: "Once" }, minutes), selected: false }
          })
  const times =
    minutes === null || presets.includes(minutes) || (usePersonalShortcuts && minutes > cap)
      ? presets
      : [...presets, minutes].sort((a, b) => a - b)
  const locked = pick._tag === "ForAWhile" ? policyLocked(options, width) : null
  const reach = closest(stopAsking?.reaches ?? [], reachParts, pickParts(detail, pick))
  const offeredTimeChoices: ReadonlyArray<FormChoice> =
    width === undefined
      ? []
      : times
          .filter((m) => m <= cap)
          .map((m): FormChoice => ({ text: `${teardown ? "delete it within" : "for"} ${spanWords(m)}, until ${endsAbout(m, now)}`, pick: pickWidth(options, width, pick, m), selected: m === minutes }))
  const overCapTimes = width === undefined ? times : times.filter((m) => m > cap)
  const widerHint = (wider: ForAWhileWidth | undefined): string => {
    if (wider === undefined || forAWhile === null) return ""
    const widerLabel = wider.prefixDefault !== undefined ? `${wider.prefixDefault}*` : wider.chip
    const widerCap = widthCapOf(forAWhile, wider).minutes
    return `; pick ${widerLabel} for up to ${spanWords(widerCap)}`
  }
  const widerFor = (m: number): ForAWhileWidth | undefined =>
    reachWidths(options).find((w) => forAWhile !== null && w.key !== width?.key && widthCapOf(forAWhile, w).minutes >= m)
  const widestOverCap =
    forAWhile === null
      ? undefined
      : reachWidths(options)
          .filter((w) => w.key !== width?.key && widthCapOf(forAWhile, w).minutes > cap)
          .sort((a, b) => widthCapOf(forAWhile, b).minutes - widthCapOf(forAWhile, a).minutes)[0]
  const lockedTimeChoices: ReadonlyArray<FormChoice> =
    overCapTimes.length === 0 || teardown
      ? []
      : cap > 0 && cap <= 15
        ? [{ text: `longer times (the limit is ${spanWords(cap)}${widerHint(widestOverCap)})`, pick: null, selected: false }]
        : overCapTimes.map((m): FormChoice => ({ text: `for ${spanWords(m)} (the limit is ${spanWords(cap)}${widerHint(widerFor(m))})`, pick: null, selected: false }))
  return {
    text,
    // A policy's own list or saved shortcuts may hold nothing covering the cap, so a typed time stays reachable.
    custom: forAWhile?.grantDurations === undefined && !usePersonalShortcuts ? cap > 0 && hasCustomDuration(cap) : cap > 1,
    choices: [
      { text: "just once", pick: { _tag: "Once" }, selected: pick._tag === "Once" },
      ...teardownChoices,
      ...offeredTimeChoices,
      ...lockedTimeChoices,
      ...(reach === undefined
        ? []
        : [
            locked === null || pick._tag === "StopAsking"
              ? { text: "from now on (changes your policy)", pick: pick._tag === "StopAsking" ? pick : pickReach(reach, pick, options), selected: pick._tag === "StopAsking" }
              : { text: `from now on (${locked})`, pick: null, selected: false },
          ]),
    ],
  }
}

/** The grant pick opened when the person chooses "another time…" from a non-timed pick; skips teardown when a reach width exists. */
export const customTimePick = (options: ApprovalOptions | null, pick: ApprovalPick, choices: ReadonlyArray<FormChoice>): ApprovalPick | null => {
  if (pick._tag === "ForAWhile") return null
  return (
    choices.find((c) => c.pick?._tag === "ForAWhile" && pickedWidth(options, c.pick)?.teardown !== true)?.pick ??
    choices.find((c) => c.pick?._tag === "ForAWhile")?.pick ??
    null
  )
}

const countSteps: ReadonlyArray<number> = [1, 5, 10, 20, 50, 100, 200, 500, 1000, 5000, 10000]

/** How many uses the grant has, and the other counts under its cap; no choices for a yes without a time. */
export const countChoices = (options: ApprovalOptions | null, pick: ApprovalPick): { readonly count: number; readonly choices: ReadonlyArray<FormChoice> } => {
  const width = pickedWidth(options, pick)
  if (options === null || options.forAWhile === null || width === undefined || width.teardown === true || pick._tag !== "ForAWhile") return { count: 1, choices: [] }
  const cap = widthCapOf(options.forAWhile, width).uses
  const count = pick.uses ?? cap
  const counts = [...new Set([...countSteps.filter((n) => n < cap), cap, count])].sort((a, b) => a - b)
  return { count, choices: counts.map((n) => ({ text: formatCount(n), pick: { ...pick, uses: n }, selected: n === count })) }
}

/**
 * Who the yes covers: the machine; for a grant to one session of it, that
 * session or all of the machine; for a policy change, this machine or every one.
 */
export const whoChoices = (detail: FormDetail, pick: ApprovalPick): { readonly text: string; readonly choices: ReadonlyArray<FormChoice> } => {
  const agent = revealInvisible(detail.agentId)
  const group = detail.options?.forAWhile?.group
  if (pick._tag === "ForAWhile") {
    if (group === undefined) return { text: detail.instanceId == null ? agent : `all of ${agent}`, choices: [] }
    const machine = pick.audience === "machine"
    const session = `${agent} (${group.label})`
    // Only the session that sent the create may delete what it made.
    if (pickedWidth(detail.options, pick)?.teardown === true) return { text: machine ? `all of ${agent}` : session, choices: [] }
    return {
      text: machine ? `all of ${agent}` : session,
      choices: [
        { text: session, pick: { ...pick, audience: "group" }, selected: !machine },
        { text: `all of ${agent}`, pick: { ...pick, audience: "machine" }, selected: machine },
      ],
    }
  }
  const reach = pickedReach(detail.options, pick)
  if (reach === undefined || pick._tag !== "StopAsking") return { text: agent, choices: [] }
  const machine = reach.machines?.find((m) => m.reach === pick.machine) ?? reach.machines?.at(-1)
  const words = (m: NonNullable<StopAskingReach["machines"]>[number]) => (m.reach === "thisMachine" ? agent : "every machine")
  return {
    text: machine === undefined ? "every machine" : words(machine),
    choices:
      (reach.machines?.length ?? 0) < 2
        ? []
        : (reach.machines ?? []).map((m) => ({ text: words(m), pick: { ...pick, machine: m.reach }, selected: m.reach === machine?.reach })),
  }
}

/** What the pick still asks for, one phrase each. */
export const stillAsksOf = (options: ApprovalOptions | null, pick: ApprovalPick): ReadonlyArray<string> =>
  pickedWidth(options, pick)?.stillAsks ?? pickedReach(options, pick)?.stillAsks ?? []

const ciStillAsks = "PRs that change CI, build or dependency files"
const forkStillAsks = "PRs from forks"

/**
 * Whether the notice on a pull request that changes CI, build or dependency
 * files says all the pick still asks for: others like it, and those from
 * forks when `forks`. Then no other line does.
 */
export const stillAsksInNotice = (options: ApprovalOptions | null, pick: ApprovalPick): { readonly forks: boolean } | null => {
  const still = stillAsksOf(options, pick)
  return still.includes(ciStillAsks) && still.every((text) => text === ciStillAsks || text === forkStillAsks)
    ? { forks: still.includes(forkStillAsks) }
    : null
}

/** What still asks, as one sentence. */
export const stillAsksLine = (still: ReadonlyArray<string>): string => {
  const [forks, ci] = [still.includes(forkStillAsks), still.includes(ciStillAsks)]
  if (still.length !== Number(forks) + Number(ci)) return `Still asks: ${still.join(", ")}.`
  if (!ci) return "Pull requests from forks still ask."
  return forks ? "Pull requests that change CI, build or dependency files, or come from forks, still ask." : "Pull requests that change CI, build or dependency files still ask."
}

/** Whether a grant width also deletes what it created: Hetzner's name prefix. */
export const isPairedDeleteWidth = (width: ForAWhileWidth | undefined): boolean => width?.prefixDefault !== undefined

const axisNames: ReadonlyMap<string, string> = new Map([
  ["attachments", "Attachments"],
  ["branch", "Which branches"],
  ["does", "What it does"],
  ["event", "Which events"],
  ["file", "Which files"],
  ["key", "Which output keys"],
  ["message", "Which mail"],
  ["model", "Which models"],
  ["operation", "Which operations"],
  ["place", "Where"],
  ["pr", "Which ones"],
  ["recipient", "To whom"],
  ["ref", "On which branches"],
  ["region", "Where it runs"],
  ["repo", "Which repos"],
  ["role", "Which roles"],
  ["server", "Which servers"],
  ["target", "On what"],
  ["workflow", "Which workflows"],
])

/** What a picker of the sentence chooses, for a screen reader. */
export const axisName = (axis: string): string => axisNames.get(axis) ?? "What it covers"
