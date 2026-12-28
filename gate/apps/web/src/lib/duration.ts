import { defaultGrantDurations } from "@scro/core"
import { clockTime } from "./time"

/** Quick duration presets shared across Gate and Vault approval pickers, in minutes. */
export const APPROVAL_DURATION_PRESETS: ReadonlyArray<number> = [15, 60, 240]

/** All standard preset chips that may appear on an approval Time row (including locked over-cap chips). */
export const APPROVAL_DISPLAY_PRESETS: ReadonlyArray<number> = defaultGrantDurations

/** Unit multipliers for human duration strings, in minutes. */
const DURATION_UNITS: ReadonlyMap<string, number> = new Map([
  ["d", 1440],
  ["day", 1440],
  ["days", 1440],
  ["h", 60],
  ["hr", 60],
  ["hrs", 60],
  ["hour", 60],
  ["hours", 60],
  ["m", 1],
  ["min", 1],
  ["mins", 1],
  ["minute", 1],
  ["minutes", 1],
])

/** Format minutes as a short chip label: `15 min`, `1 h`, `4 h`, `24 h`, `90 min`. */
export const chipWords = (minutes: number): string => (minutes % 60 === 0 ? `${minutes / 60} h` : `${minutes} min`)

/** Format minutes compactly for sentences and limits: `15 min`, `1 h`, `2 h 30 min`, `24 h`. */
export const spanWords = (minutes: number): string => {
  if (minutes < 60) return `${minutes} min`
  const hours = Math.floor(minutes / 60)
  const rem = minutes % 60
  return rem === 0 ? `${hours} h` : `${hours} h ${rem} min`
}

/** About when a grant of `minutes` from `now` ends: `18:40`, with the day when it is not today. */
export const endsAbout = (minutes: number, now: number = Date.now()): string => clockTime(now + minutes * 60_000, now)

/** The unit a bare custom duration uses: minutes under a cap of 1 h or less, hours above. */
export const otherUnit = (cap: number): { readonly minutes: number; readonly word: "min" | "h"; readonly name: "minutes" | "hours" } =>
  cap <= 60 ? { minutes: 1, word: "min", name: "minutes" } : { minutes: 60, word: "h", name: "hours" }

/**
 * Shared cap-visibility rule across Gate and Vault:
 * offer custom input only when `cap` reaches past the largest quick preset at or below `cap`.
 * When `cap` equals a quick preset (e.g. `15 min` or `1 h` for approvals, `1 h` for windows),
 * drop the custom input.
 */
export const hasCustomDuration = (cap: number, presets: ReadonlyArray<number> = APPROVAL_DURATION_PRESETS): boolean => {
  const largestPreset = Math.max(0, ...presets.filter((p) => p <= cap))
  return cap > largestPreset
}

/**
 * Build the ordered list of preset chips for an approval Time row, from the
 * grant durations the policy sets, or the standard ones when it sets none.
 * Includes chips above `cap` so over-cap options stay visible as dashed/locked chips.
 * Always includes `cap` itself when it is not already in the list (e.g. `90 min`).
 */
export const timeRowPresets = (cap: number, grantDurations: ReadonlyArray<number> = APPROVAL_DISPLAY_PRESETS): ReadonlyArray<number> => {
  const set = new Set<number>(grantDurations)
  if (cap >= 1) set.add(cap)
  return [...set].sort((a, b) => a - b)
}

export type ParsedDuration =
  | { readonly _tag: "Minutes"; readonly minutes: number; readonly kind: "duration" | "clock" }
  | { readonly _tag: "Empty" }
  | { readonly _tag: "Refused"; readonly error: string }

/** Whole minutes from `now` until the next occurrence of local wall-clock `hh:mm`. */
export const minutesUntilClock = (hh: number, mm: number, now: number = Date.now()): number => {
  const start = new Date(now)
  const target = new Date(now)
  target.setHours(hh, mm, 0, 0)
  if (target.getTime() <= start.getTime()) {
    target.setDate(target.getDate() + 1)
  }
  return Math.max(1, Math.round((target.getTime() - start.getTime()) / 60_000))
}

/** Parse unit durations like `90m`, `2h30m`, `1d 4h`, `2 h 30 min`. Returns `null` if invalid. */
export const parseUnitDuration = (text: string): number | null => {
  const trimmed = text.trim().toLowerCase()
  if (trimmed === "") return null
  const part = /(\d{1,7})\s*([a-z]+)\s*/y
  let total = 0
  while (part.lastIndex < trimmed.length) {
    const match = part.exec(trimmed)
    if (match === null) return null
    const valueText = match[1]
    const unitText = match[2]
    if (valueText === undefined || unitText === undefined) return null
    const mult = DURATION_UNITS.get(unitText)
    if (mult === undefined) return null
    total += Number(valueText) * mult
  }
  return total >= 1 ? total : null
}

/**
 * Parse a custom duration or clock end time against `cap` (minutes).
 * Accepts:
 * - unit strings (`90m`, `2h30m`, `1d 4h`, `2 h 30 min`),
 * - 24-hour clock end times (`18:40`) when `allowClock` is true,
 * - bare decimal numbers in `otherUnit(cap)` (e.g. `37` under `60 min`, `1.5` or `1,5` under `24 h`).
 */
export const parseDurationInput = (
  text: string,
  cap: number,
  options: { readonly allowClock?: boolean; readonly now?: number } = {},
): ParsedDuration => {
  const { allowClock = true, now = Date.now() } = options
  const unit = otherUnit(cap)
  const trimmed = text.trim()
  if (trimmed === "") return { _tag: "Empty" }

  if (allowClock) {
    const clock = /^(\d{1,2}):(\d{2})$/.exec(trimmed)
    if (clock !== null) {
      const hh = Number(clock[1])
      const mm = Number(clock[2])
      if (hh < 0 || hh > 23 || mm < 0 || mm > 59) {
        return { _tag: "Refused", error: `Enter a valid clock time (HH:MM), at most ${chipWords(cap)} from now.` }
      }
      const mins = minutesUntilClock(hh, mm, now)
      if (mins > cap) {
        return { _tag: "Refused", error: `Until ${trimmed} is ${spanWords(mins)} away — at most ${chipWords(cap)}.` }
      }
      return { _tag: "Minutes", minutes: mins, kind: "clock" }
    }
  }

  if (/[a-z]/i.test(trimmed)) {
    const mins = parseUnitDuration(trimmed)
    if (mins === null) {
      return {
        _tag: "Refused",
        error: allowClock
          ? `Write a duration like 90m or 2h30m, or a clock time like 18:40 (at most ${chipWords(cap)}).`
          : `Write whole numbers with d, h or m, such as 90m, 2h30m or 1d 4h (at most ${chipWords(cap)}).`,
      }
    }
    return mins > cap ? { _tag: "Refused", error: `At most ${chipWords(cap)}.` } : { _tag: "Minutes", minutes: mins, kind: "duration" }
  }

  const normalized = trimmed.replace(",", ".")
  const exact = Number(normalized) * unit.minutes
  const minutes = Math.round(exact)
  if (!/^\d*\.?\d*$/.test(normalized) || Number.isNaN(minutes) || minutes < 1) {
    return { _tag: "Refused", error: `Type a number of ${unit.name}, at most ${chipWords(cap)}.` }
  }
  // Hold the unrounded value to `cap` so e.g. `24.001` is rejected under a 24 h cap.
  return exact > cap ? { _tag: "Refused", error: `At most ${chipWords(cap)}.` } : { _tag: "Minutes", minutes, kind: "duration" }
}
