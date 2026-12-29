/**
 * Touch gesture helpers for `/approvals` (`Now`) left-edge sidebar swipe and
 * native WebKit back-swipe suppression. Pure geometry helpers live apart from
 * DOM listeners so unit tests cover every direction-lock and threshold edge.
 */

export const LEFT_EDGE_ZONE_PX = 28
export const DIRECTION_LOCK_PX = 8
export const OPEN_SWIPE_MIN_DX_PX = 36
export const OPEN_SWIPE_AXIS_RATIO = 1.4
export const OPEN_FLICK_VELOCITY = 0.35
export const OPEN_FLICK_MIN_DX_PX = 18
export const CLOSE_SWIPE_MIN_DX_PX = 48
export const CLOSE_SWIPE_AXIS_RATIO = 1.2
export const CLOSE_FLICK_VELOCITY = 0.35
export const CLOSE_FLICK_MIN_DX_PX = 24

const INTERACTIVE_SELECTOR = 'button, a, input, select, textarea, summary, [role="button"]'
const FORM_CONTROL_SELECTOR = "input, select, textarea, button, summary"

export type OpenSwipePhase = "tracking" | "locked-horizontal" | "aborted"

export interface OpenSwipeState {
  readonly phase: OpenSwipePhase
  readonly startX: number
  readonly startY: number
  readonly startTime: number
}

export const createOpenSwipe = (startX: number, startY: number, startTime: number): OpenSwipeState => ({
  phase: "tracking",
  startX,
  startY,
  startTime,
})

export interface OpenSwipeUpdate {
  readonly state: OpenSwipeState
  readonly shouldOpen: boolean
}

/** Advance the open-swipe tracker; aborts immediately on vertical scroll intent. */
export const updateOpenSwipe = (
  state: OpenSwipeState,
  clientX: number,
  clientY: number,
  timestamp: number,
): OpenSwipeUpdate => {
  if (state.phase === "aborted") return { state, shouldOpen: false }
  const dx = clientX - state.startX
  const dy = clientY - state.startY
  const absX = Math.abs(dx)
  const absY = Math.abs(dy)
  let phase = state.phase
  if (phase === "tracking") {
    if (absX < DIRECTION_LOCK_PX && absY < DIRECTION_LOCK_PX) {
      return { state, shouldOpen: false }
    }
    if (absY > absX) {
      return { state: { ...state, phase: "aborted" }, shouldOpen: false }
    }
    phase = "locked-horizontal"
  }
  if (dx <= 0) {
    return { state: { ...state, phase }, shouldOpen: false }
  }
  const elapsed = timestamp - state.startTime
  const velocity = elapsed > 0 ? dx / elapsed : 0
  const dragOpen = dx >= OPEN_SWIPE_MIN_DX_PX && dx > absY * OPEN_SWIPE_AXIS_RATIO
  const flickOpen = velocity >= OPEN_FLICK_VELOCITY && dx >= OPEN_FLICK_MIN_DX_PX && dx > absY
  return { state: { ...state, phase }, shouldOpen: dragOpen || flickOpen }
}

/** Whether a leftward swipe inside the open menu drawer should close it. */
export const shouldCloseSwipe = (dx: number, dy: number, elapsedMs: number): boolean => {
  if (dx >= 0) return false
  const absX = Math.abs(dx)
  const absY = Math.abs(dy)
  const velocity = elapsedMs > 0 ? absX / elapsedMs : 0
  const dragClose = absX >= CLOSE_SWIPE_MIN_DX_PX && absX > absY * CLOSE_SWIPE_AXIS_RATIO
  const flickClose = velocity >= CLOSE_FLICK_VELOCITY && absX >= CLOSE_FLICK_MIN_DX_PX && absX > absY
  return dragClose || flickClose
}

export const isInteractiveTarget = (target: EventTarget | null): boolean =>
  typeof Element !== "undefined" && target instanceof Element && target.closest(INTERACTIVE_SELECTOR) !== null

export const isFormControlTarget = (target: EventTarget | null): boolean =>
  typeof Element !== "undefined" && target instanceof Element && target.closest(FORM_CONTROL_SELECTOR) !== null

export const hasHorizontalScrollAncestor = (target: EventTarget | null): boolean => {
  if (typeof Element === "undefined" || typeof HTMLElement === "undefined") return false
  let node: Element | null = target instanceof Element ? target : null
  while (node !== null) {
    if (node instanceof HTMLElement && node.scrollWidth > node.clientWidth + 1) {
      if (node.scrollLeft > 0) return true
      const overflowX = typeof getComputedStyle === "function" ? getComputedStyle(node).overflowX : ""
      if (overflowX === "auto" || overflowX === "scroll") return true
    }
    node = node.parentElement
  }
  return false
}

/** Whether a `touchstart` should call `preventDefault()` to suppress WebKit's native left-edge back-swipe. */
export const shouldGuardLeftEdge = (
  clientX: number,
  target: EventTarget | null,
  touchCount: number,
): boolean =>
  touchCount === 1 &&
  clientX >= 0 &&
  clientX <= LEFT_EDGE_ZONE_PX &&
  !isInteractiveTarget(target) &&
  !hasHorizontalScrollAncestor(target)

export const isTouchCapable = (): boolean => {
  if (typeof window === "undefined") return false
  if (typeof window.matchMedia === "function" && window.matchMedia("(pointer: coarse)").matches) return true
  return "ontouchstart" in window
}
