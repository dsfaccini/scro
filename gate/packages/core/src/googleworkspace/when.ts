/** An event's `start` or `end`, as Calendar and a request's body carry it, in words a person reads. */
import { isJsonObject, type JsonValue } from "../github/classify/json"

const known: ReadonlySet<string> = new Set(["date", "dateTime", "timeZone"])

/**
 * `{"dateTime":"2026-12-23T09:00:00Z"}` as `2026-12-23 09:00 UTC`, and a day
 * without a time as the day. Google leaves the end day of such an event out,
 * so `end` says that. A value of any other form shows as its JSON, so nothing
 * it holds goes unseen; `undefined` when there is none.
 */
export const workspaceWhen = (value: JsonValue | undefined, side: "start" | "end"): string | undefined => {
  if (value === undefined || value === null) return undefined
  const raw = typeof value === "string" ? value : JSON.stringify(value)
  if (!isJsonObject(value)) return raw
  const parts = new Map<string, string>()
  for (const [name, part] of Object.entries(value)) {
    if (part === null) continue
    if (!known.has(name) || typeof part !== "string") return raw
    parts.set(name, part)
  }
  const date = parts.get("date")
  const dateTime = parts.get("dateTime")
  const zone = parts.get("timeZone")
  const inZone = zone === undefined ? "" : ` (${zone})`
  if (date !== undefined && dateTime === undefined && /^\d{4}-\d{2}-\d{2}$/.test(date)) return `${date}${side === "end" ? ", not included" : ", all day"}${inZone}`
  const time = date === undefined && dateTime !== undefined ? /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(?::00(?:\.0+)?)?(Z|[+-]\d{2}:\d{2})?$/i.exec(dateTime) : null
  if (time === null) return raw
  const [, day, clock, offset] = time
  return `${day} ${clock}${offset === undefined ? "" : /^z$/i.test(offset) ? " UTC" : ` UTC${offset}`}${inZone}`
}
