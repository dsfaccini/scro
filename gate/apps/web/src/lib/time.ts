// Times as the pages show them. Every time comes from the API as epoch
// milliseconds and renders only in the browser, after the fetch.

/** The full local date and time, e.g. "23 Oct 2026, 08:47". */
export const formatTime = (millis: number): string =>
  new Date(millis).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })

/** How long ago, in the largest whole unit: "just now", "4 min ago", "2 h ago", "3 days ago". */
export const timeAgo = (millis: number, now: number = Date.now()): string => {
  const seconds = Math.max(0, Math.round((now - millis) / 1000))
  if (seconds < 45) return "just now"
  const minutes = Math.round(seconds / 60)
  if (minutes < 60) return `${minutes} min ago`
  const hours = Math.round(minutes / 60)
  if (hours < 24) return `${hours} h ago`
  const days = Math.round(hours / 24)
  return days === 1 ? "1 day ago" : `${days} days ago`
}

/** A clock time as the person's locale writes it, "18:40" or "6:40 PM", with the day when it is not today: "27 Nov, 18:40". */
export const clockTime = (millis: number, now: number = Date.now()): string => {
  const date = new Date(millis)
  return date.toDateString() === new Date(now).toDateString()
    ? date.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" })
    : date.toLocaleString(undefined, { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" })
}
