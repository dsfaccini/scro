/**
 * Words scro uses in what it tells an agent, shared by the deny messages,
 * the dry run and the agent API, so one situation reads the same everywhere.
 */

/** The person's reason for a deny, as the agent reads it: one quoted line (persona-03 §7). */
export const personSaid = (reason: string): string => `The person said: “${reason.replace(/\s+/g, " ").trim()}”`

const pad = (n: number) => String(n).padStart(2, "0")

/** How far `at` is from `now`, in whole minutes or hours: `in 59 min`, `2 h ago`, `just now`. */
const distance = (at: number, now: number): string => {
  const minutes = Math.round((at - now) / 60_000)
  if (minutes === 0) return "just now"
  const size = Math.abs(minutes)
  const words = size < 120 ? `${size} min` : `${Math.round(size / 60)} h`
  return minutes > 0 ? `in ${words}` : `${words} ago`
}

/**
 * A time as an agent reads it (persona-03 §7): UTC to the minute, the date
 * only when it is not `now`'s, and how far it is from now:
 * `16:36 UTC (in 59 min)`, `2026-10-24 09:00 UTC (in 17 h)`. An end time
 * (`until`) rounds up, so the agent never retries before it.
 */
export const agentTime = (at: number, now: number, round: "up" | "down" = "down"): string => {
  const minute = 60_000
  const shown = new Date(round === "up" ? Math.ceil(at / minute) * minute : Math.floor(at / minute) * minute)
  const day = shown.toISOString().slice(0, 10)
  const clock = `${pad(shown.getUTCHours())}:${pad(shown.getUTCMinutes())} UTC`
  const when = day === new Date(now).toISOString().slice(0, 10) ? clock : `${day} ${clock}`
  return `${when} (${distance(at, now)})`
}
