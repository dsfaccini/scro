/**
 * An approval the person decided on the vault page stays one step behind
 * `/approvals/<id>/next` in the browser's history. This tab marks it finished
 * there, so Back or a swipe passes over it (C-sentence-approval-form).
 */
const key = (id: string) => `scro.approval-finished.${id}`

export const markFinished = (id: string): void => {
  try {
    sessionStorage.setItem(key(id), "1")
  } catch {
    // Storage off: Back shows the decided approval.
  }
}

const isFinished = (id: string): boolean => {
  try {
    return sessionStorage.getItem(key(id)) !== null
  } catch {
    return false
  }
}

/** Whether this document loaded approval `id`'s own page through Back or Forward, after the person decided it. */
export const cameBackToFinished = (id: string): boolean => {
  if (typeof performance === "undefined" || !isFinished(id)) return false
  const [entry] = performance.getEntriesByType("navigation")
  return entry instanceof PerformanceNavigationTiming && entry.type === "back_forward" && new URL(entry.name).pathname === `/approvals/${id}`
}

/** Goes one step further back; `otherwise` runs when this page is still here, since nothing was behind it. */
export const stepBack = (otherwise: () => void): (() => void) => {
  window.history.back()
  const waiting = setTimeout(otherwise, 400)
  return () => clearTimeout(waiting)
}

/** Runs `leave` each time the browser brings this page back from its cache after approval `id` was decided. */
export const onReturnToFinished = (id: string, leave: () => void): (() => void) => {
  const shown = (event: PageTransitionEvent) => {
    if (event.persisted && isFinished(id) && window.location.pathname === `/approvals/${id}`) leave()
  }
  window.addEventListener("pageshow", shown)
  return () => window.removeEventListener("pageshow", shown)
}
