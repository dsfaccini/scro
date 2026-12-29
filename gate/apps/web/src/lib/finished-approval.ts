/**
 * An approval the person decided on the vault page stays one step behind
 * `/approvals/<id>/next` in the browser's history. This tab marks it finished
 * there, so Back or a swipe passes over it (C-sentence-approval-form).
 */
const key = (id: string) => `scro.approval-finished.${id}`

const POP_FRESH_MS = 1_000
let lastPopped: { readonly pathname: string; readonly at: number } | null = null
let listeningPop = false

const recordPop = () => {
  if (typeof window === "undefined") return
  lastPopped = { pathname: window.location.pathname, at: Date.now() }
}

/** Start tracking browser `popstate` events so SPA Back/Forward onto a finished approval is skipped with zero flash. */
export const ensurePopTracking = (): void => {
  if (listeningPop || typeof window === "undefined") return
  listeningPop = true
  window.addEventListener("popstate", recordPop)
}

/** Reset internal `popstate` tracking state (unit tests only). */
export const resetPopTracking = (): void => {
  lastPopped = null
  if (listeningPop && typeof window !== "undefined") {
    window.removeEventListener("popstate", recordPop)
    listeningPop = false
  }
}

export const markFinished = (id: string): void => {
  try {
    sessionStorage.setItem(key(id), "1")
  } catch {
    // Storage off: Back shows the decided approval.
  }
}

export const isFinished = (id: string): boolean => {
  try {
    return sessionStorage.getItem(key(id)) !== null
  } catch {
    return false
  }
}

/** Whether the latest `popstate` landed on approval `id`'s own page. */
export const wasPoppedTo = (id: string, now = Date.now()): boolean => {
  if (lastPopped === null) return false
  if (lastPopped.pathname !== `/approvals/${id}`) return false
  if (now - lastPopped.at > POP_FRESH_MS) return false
  lastPopped = null
  return true
}

/** Whether Back or Forward landed on approval `id`'s own page (SPA `popstate` or full `back_forward` load) after it was decided. */
export const cameBackToFinished = (id: string, options?: { readonly popped?: boolean }): boolean => {
  if (!isFinished(id)) return false
  if (options?.popped === true) return true
  if (wasPoppedTo(id)) return true
  if (typeof performance === "undefined" || typeof PerformanceNavigationTiming === "undefined") return false
  const [entry] = performance.getEntriesByType("navigation")
  return entry instanceof PerformanceNavigationTiming && entry.type === "back_forward" && new URL(entry.name).pathname === `/approvals/${id}`
}

/** Runs `leave` each time Back/Forward (BFCache `pageshow` or SPA `popstate`) returns to finished approval `id`. */
export const onReturnToFinished = (id: string, leave: () => void): (() => void) => {
  const shown = (event: PageTransitionEvent) => {
    if (event.persisted && isFinished(id) && window.location.pathname === `/approvals/${id}`) leave()
  }
  const popped = () => {
    if (isFinished(id) && window.location.pathname === `/approvals/${id}`) {
      lastPopped = null
      leave()
    }
  }
  window.addEventListener("pageshow", shown)
  window.addEventListener("popstate", popped)
  return () => {
    window.removeEventListener("pageshow", shown)
    window.removeEventListener("popstate", popped)
  }
}
