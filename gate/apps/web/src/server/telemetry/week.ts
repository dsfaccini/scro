/** ISO weeks in UTC: Monday 00:00 to Monday 00:00 (`docs/design/telemetry.md` §4.2). */
export const dayMillis = 24 * 60 * 60 * 1000
export const weekMillis = 7 * dayMillis

/** 1970-01-05, the first Monday after the epoch. */
const firstMonday = 4 * dayMillis

export interface Week {
  /** `YYYY-Www`. */
  readonly name: string
  readonly start: number
  readonly end: number
}

export const weekOf = (at: number): Week => {
  const start = Math.floor((at - firstMonday) / weekMillis) * weekMillis + firstMonday
  // A week belongs to the year its Thursday is in.
  const year = new Date(start + 3 * dayMillis).getUTCFullYear()
  const jan4 = Date.UTC(year, 0, 4)
  const first = Math.floor((jan4 - firstMonday) / weekMillis) * weekMillis + firstMonday
  const number = Math.round((start - first) / weekMillis) + 1
  return { name: `${year}-W${String(number).padStart(2, "0")}`, start, end: start + weekMillis }
}

export const weekBefore = (week: Week): Week => weekOf(week.start - 1)
