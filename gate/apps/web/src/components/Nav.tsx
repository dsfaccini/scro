import { useQuery } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"
import { useEffect, useRef, useState } from "react"
import { httpVaultUrl } from "../lib/client"
import { badgeHere } from "../lib/push"
import { reads } from "../lib/reads"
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
  const rawVaultUrl = useQuery(reads.session).data?.vaultUrl ?? null
  const vaultLink = httpVaultUrl(rawVaultUrl) === null ? null : rawVaultUrl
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
