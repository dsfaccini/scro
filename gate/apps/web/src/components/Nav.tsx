import { useQuery } from "@tanstack/react-query"
import { Link, useRouterState } from "@tanstack/react-router"
import { useEffect, useRef, useState } from "react"
import { httpVaultUrl } from "../lib/client"
import { badgeHere } from "../lib/push"
import { reads } from "../lib/reads"
import {
  createOpenSwipe,
  hasHorizontalScrollAncestor,
  isFormControlTarget,
  isTouchCapable,
  type OpenSwipeState,
  shouldCloseSwipe,
  shouldGuardLeftEdge,
  updateOpenSwipe,
} from "../lib/sidebar-swipe"
import { onReturn, useReads } from "../ui-flows/flow"
import { Icon, type IconName } from "./icons"
import { Modal } from "./ui"

/** How often the header reads the waiting list while the page is in view; a push makes it read at once too. */
export const waitingReadEveryMillis = 30_000

/**
 * One primary view as its icon and its name. `count`, when above 0, shows
 * after the name, `9+` above 9, and joins the link's name, which keeps the
 * text it shows: "Now 4 waiting".
 */
function ViewLink({
  to,
  icon,
  name,
  count = 0,
}: {
  readonly to: "/approvals" | "/policy" | "/proposals"
  readonly icon: IconName
  readonly name: string
  readonly count?: number
}) {
  return (
    <Link to={to} replace>
      <Icon name={icon} />
      {name}
      {count > 0 && (
        <>
          {" "}
          <span className="nav-count">{count > 9 ? "9+" : count}</span>
          <span className="visually-hidden"> waiting</span>
        </>
      )}
    </Link>
  )
}

/**
 * The primary views as tabs, each its icon and its name (C228, C506): Now,
 * Policy and Proposals. The router
 * marks the current one with `aria-current="page"`. Now's tab carries the
 * waiting list's count after its name (C262, C506), which the page also
 * puts on the app's icon.
 */
export function Nav() {
  const waiting = useQuery({ ...reads.waiting, refetchInterval: waitingReadEveryMillis })
  const count = waiting.data?.count
  useReads(onReturn, () => waiting.refetch())
  useEffect(() => {
    if (count !== undefined) badgeHere(count)
  }, [count])
  return (
    <nav className="nav" aria-label="Main">
      <ViewLink to="/approvals" icon="inbox" name="Now" count={count ?? 0} />
      <ViewLink to="/policy" icon="policy" name="Policy" />
      <ViewLink to="/proposals" icon="proposal" name="Proposals" />
    </nav>
  )
}

/**
 * The burger and the menu it opens, a panel at the left (C228): the views
 * the person opens now and then, History, Passkeys and Settings (C506), and
 * the vault page once the session read names its address. Escape, a tap beside it or Close
 * closes it, and focus goes back to the burger.
 */
export function Menu() {
  const [open, setOpen] = useState(false)
  const navigated = useRef(false)
  const pathname = useRouterState({ select: (state) => state.location.pathname })
  const onNow = pathname === "/approvals" || pathname === "/approvals/"
  const rawVaultUrl = useQuery(reads.session).data?.vaultUrl ?? null
  const vaultLink = httpVaultUrl(rawVaultUrl) === null ? null : rawVaultUrl

  // On /approvals while no modal is open: block WebKit's native left-edge back-swipe
  // and open the Menu drawer smoothly on a right horizontal swipe.
  useEffect(() => {
    if (!onNow || open || !isTouchCapable()) return
    let tracker: OpenSwipeState | null = null
    const onStart = (event: TouchEvent) => {
      if (document.querySelector("dialog[open]") !== null) {
        tracker = null
        return
      }
      if (event.touches.length !== 1) {
        tracker = null
        return
      }
      const touch = event.touches[0]
      if (touch === undefined) return
      if (shouldGuardLeftEdge(touch.clientX, event.target, event.touches.length)) {
        event.preventDefault()
      }
      if (isFormControlTarget(event.target) || hasHorizontalScrollAncestor(event.target)) {
        tracker = null
        return
      }
      tracker = createOpenSwipe(touch.clientX, touch.clientY, event.timeStamp)
    }
    const onMove = (event: TouchEvent) => {
      if (tracker === null || event.touches.length !== 1) return
      const touch = event.touches[0]
      if (touch === undefined) return
      const next = updateOpenSwipe(tracker, touch.clientX, touch.clientY, event.timeStamp)
      tracker = next.state
      if (next.shouldOpen) {
        tracker = null
        setOpen(true)
      }
    }
    const onEnd = (event: TouchEvent) => {
      if (tracker === null) return
      const touch = event.changedTouches[0]
      if (touch !== undefined) {
        const next = updateOpenSwipe(tracker, touch.clientX, touch.clientY, event.timeStamp)
        if (next.shouldOpen) setOpen(true)
      }
      tracker = null
    }
    const onCancel = () => {
      tracker = null
    }
    document.addEventListener("touchstart", onStart, { passive: false })
    document.addEventListener("touchmove", onMove, { passive: true })
    document.addEventListener("touchend", onEnd, { passive: true })
    document.addEventListener("touchcancel", onCancel, { passive: true })
    document.documentElement.dataset["menuSwipeReady"] = "true"
    return () => {
      delete document.documentElement.dataset["menuSwipeReady"]
      document.removeEventListener("touchstart", onStart)
      document.removeEventListener("touchmove", onMove)
      document.removeEventListener("touchend", onEnd)
      document.removeEventListener("touchcancel", onCancel)
    }
  }, [onNow, open])

  // While Menu is open, swipe left closes it symmetrically through the same setOpen(false) path.
  useEffect(() => {
    if (!open || !isTouchCapable()) return
    let start: { readonly x: number; readonly y: number; readonly at: number } | null = null
    const onStart = (event: TouchEvent) => {
      if (event.touches.length !== 1) {
        start = null
        return
      }
      const touch = event.touches[0]
      if (touch !== undefined) start = { x: touch.clientX, y: touch.clientY, at: event.timeStamp }
    }
    const onMove = (event: TouchEvent) => {
      if (start === null || event.touches.length !== 1) return
      const touch = event.touches[0]
      if (touch === undefined) return
      if (shouldCloseSwipe(touch.clientX - start.x, touch.clientY - start.y, event.timeStamp - start.at)) {
        start = null
        setOpen(false)
      }
    }
    const onEnd = (event: TouchEvent) => {
      if (start === null) return
      const touch = event.changedTouches[0]
      if (touch !== undefined && shouldCloseSwipe(touch.clientX - start.x, touch.clientY - start.y, event.timeStamp - start.at)) {
        setOpen(false)
      }
      start = null
    }
    const onCancel = () => {
      start = null
    }
    document.addEventListener("touchstart", onStart, { passive: true })
    document.addEventListener("touchmove", onMove, { passive: true })
    document.addEventListener("touchend", onEnd, { passive: true })
    document.addEventListener("touchcancel", onCancel, { passive: true })
    return () => {
      document.removeEventListener("touchstart", onStart)
      document.removeEventListener("touchmove", onMove)
      document.removeEventListener("touchend", onEnd)
      document.removeEventListener("touchcancel", onCancel)
    }
  }, [open])

  const pick = () => {
    navigated.current = true
    setOpen(false)
  }
  const close = () => {
    setOpen(false)
    if (navigated.current) {
      navigated.current = false
      requestAnimationFrame(() => document.getElementById("main")?.focus({ preventScroll: true }))
    }
  }
  return (
    <>
      <button type="button" className="burger" aria-label="Menu" aria-haspopup="dialog" title="Menu" onClick={() => setOpen(true)}>
        <Icon name="menu" />
      </button>
      <Modal open={open} title="Menu" side onClose={close}>
        <div className="stack">
          <nav aria-label="More">
            <ul className="side-nav">
              <li>
                <Link to="/approvals" replace onClick={pick}>
                  <Icon name="inbox" />
                  Now
                </Link>
              </li>
              <li>
                <Link to="/policy" replace onClick={pick}>
                  <Icon name="policy" />
                  Policy
                </Link>
              </li>
              <li>
                <Link to="/proposals" replace onClick={pick}>
                  <Icon name="proposal" />
                  Proposals
                </Link>
              </li>
              <li className="side-nav-group">
                <Link to="/bundles" onClick={pick}>
                  <Icon name="policy" />
                  Bundles
                </Link>
              </li>
              <li>
                <Link to="/history" onClick={pick}>
                  <Icon name="history" />
                  History
                </Link>
              </li>
              <li>
                <Link to="/passkeys" onClick={pick}>
                  <Icon name="key" />
                  Passkeys
                </Link>
              </li>
              <li>
                <Link to="/settings" onClick={pick}>
                  <Icon name="settings" />
                  Settings
                </Link>
              </li>
              {vaultLink !== null && (
                <li className="side-nav-group">
                  <a href={vaultLink}>
                    <Icon name="lock" />
                    <span>Vault page</span>
                    <span className="side-nav-trailing">
                      <Icon name="external" />
                    </span>
                  </a>
                </li>
              )}
            </ul>
          </nav>
        </div>
      </Modal>
    </>
  )
}
