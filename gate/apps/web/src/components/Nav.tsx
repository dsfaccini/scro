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
import { scroVersion } from "../lib/version"
import { useWaitingEvents } from "../lib/waiting-events"
import { onReturn, useReads } from "../ui-flows/flow"
import { Icon, type IconName } from "./icons"
import { Modal } from "./ui"

/** The scro SVG logo mark. When `open` is true, its brackets slide outward (scro-loader Assemble geometry). */
export function ScroLogoMark({ open = false, size = 30 }: { readonly open?: boolean; readonly size?: number }) {
  return (
    <svg
      className={open ? "scro-mark-svg is-open" : "scro-mark-svg"}
      width={size}
      height={size}
      viewBox="0 0 512 512"
      aria-hidden="true"
      focusable="false"
    >
      <rect className="scro-mark-tile" width="512" height="512" rx="128" />
      <g transform="translate(256 256) scale(1.22)">
        <g transform="rotate(45)">
          <polygon className="scro-b1" points="-112,-60 -82,-60 -82,60 38,60 38,90 -112,90" />
          <polygon className="scro-b2" points="112,60 82,60 82,-60 -38,-60 -38,-90 112,-90" />
        </g>
        <circle className="scro-dot" r="24" />
      </g>
    </svg>
  )
}

/** How often the header reads the waiting list while the page is in view; a push makes it read at once too. */
export const waitingReadEveryMillis = 30_000

/** Whether the router shows the Now page, whose address may end in a slash. */
export const isNowPath = (pathname: string): boolean => pathname === "/approvals" || pathname === "/approvals/"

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
  const pathname = useRouterState({ select: (state) => state.location.pathname })
  const waiting = useQuery({ ...reads.waiting, refetchInterval: waitingReadEveryMillis })
  const count = waiting.data?.count
  useReads(onReturn, () => waiting.refetch())
  useEffect(() => {
    if (count !== undefined) badgeHere(count)
  }, [count])
  useWaitingEvents(() => {
    void waiting.refetch()
  }, isNowPath(pathname))
  return (
    <nav className="nav" aria-label="Main">
      <ViewLink to="/approvals" icon="inbox" name="Now" count={count ?? 0} />
      <ViewLink to="/policy" icon="policy" name="Policy" />
      <ViewLink to="/proposals" icon="proposal" name="Proposals" />
    </nav>
  )
}

/**
 * The scro logo trigger and the navigation drawer it opens at the left: the
 * primary views (with Now's waiting count), the secondary views, the vault
 * page link when the session read names its HTTP(S) address, and the version
 * footer. Escape, a tap beside it, Close, or a left swipe closes it, and focus
 * goes back to the logo trigger.
 */
export function Menu() {
  const [open, setOpen] = useState(false)
  const [host, setHost] = useState("")
  const navigated = useRef(false)
  const pathname = useRouterState({ select: (state) => state.location.pathname })
  const onNow = isNowPath(pathname)
  const waiting = useQuery({ ...reads.waiting, refetchInterval: waitingReadEveryMillis })
  const waitingCount = waiting.data?.count ?? 0
  useReads(onReturn, () => waiting.refetch())
  useEffect(() => {
    if (waiting.data?.count !== undefined) badgeHere(waiting.data.count)
  }, [waiting.data?.count])
  useEffect(() => {
    setHost(window.location.host)
  }, [])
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
      <button
        type="button"
        className="logo-menu-btn"
        aria-label={open ? "Close menu, scro.dev" : "Open menu, scro.dev"}
        aria-haspopup="dialog"
        aria-expanded={open}
        title={open ? "Close menu" : "Open menu"}
        onClick={() => setOpen((current) => !current)}
      >
        <ScroLogoMark open={open} />
        <span className="brand-domain" translate="no">
          scro.dev
        </span>
      </button>
      <Modal
        open={open}
        title="Navigation menu"
        ariaLabel="Navigation menu"
        side
        onClose={close}
        header={
          <button
            type="button"
            className="drawer-brand-btn"
            aria-label={host !== "" ? `Close menu, scro.dev ${host}` : "Close menu, scro.dev"}
            title="Close menu"
            onClick={close}
          >
            <ScroLogoMark open={open} />
            <span className="drawer-brand-text">
              <span className="drawer-domain" translate="no">
                scro.dev
              </span>
              {host !== "" && (
                <span className="drawer-host" translate="no">
                  {host}
                </span>
              )}
            </span>
          </button>
        }
        footer={
          <>
            <span translate="no">scro {scroVersion}</span>
            <span>© 2026 David Sanchez</span>
          </>
        }
      >
        <nav aria-label="Sidebar navigation">
          <ul className="side-nav">
            <li>
              <Link to="/approvals" replace onClick={pick}>
                <Icon name="inbox" />
                <span>Now</span>
                {waitingCount > 0 && (
                  <span className="side-nav-trailing">
                    <span className="nav-count">{waitingCount > 9 ? "9+" : waitingCount}</span>
                    <span className="visually-hidden"> waiting</span>
                  </span>
                )}
              </Link>
            </li>
            <li>
              <Link to="/policy" replace onClick={pick}>
                <Icon name="policy" />
                <span>Policy</span>
              </Link>
            </li>
            <li>
              <Link to="/proposals" replace onClick={pick}>
                <Icon name="proposal" />
                <span>Proposals</span>
              </Link>
            </li>
            <li className="side-nav-group">
              <Link to="/bundles" onClick={pick}>
                <Icon name="bundles" />
                <span>Bundles</span>
              </Link>
            </li>
            <li>
              <Link to="/history" onClick={pick}>
                <Icon name="history" />
                <span>History</span>
              </Link>
            </li>
            <li>
              <Link to="/passkeys" onClick={pick}>
                <Icon name="key" />
                <span>Passkeys</span>
              </Link>
            </li>
            <li>
              <Link to="/settings" onClick={pick}>
                <Icon name="settings" />
                <span>Settings</span>
              </Link>
            </li>
            {vaultLink !== null && (
              <li className="side-nav-group">
                <a href={vaultLink} rel="noreferrer" className="side-nav-cross">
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
      </Modal>
    </>
  )
}
