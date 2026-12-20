import { useLocation } from "@tanstack/react-router"
import { useEffect, useRef } from "react"

/** One sub-tab: its id in the URL's `?section=` and its name on screen. */
export interface SubTab<T extends string> {
  readonly id: T
  readonly name: string
  /** How many items it holds, such as a search's matches; a tab with none is dimmed and goes nowhere. */
  readonly count?: number
  /** The draft changes its part: a dot beside its name. */
  readonly changed?: boolean
}

/**
 * A view's sub-tabs (C239): a row of links that scrolls sideways when it
 * does not fit, the open one marked `aria-current="page"` and scrolled into
 * the row. A tap picks one in place; a modified click opens it as a link.
 * While a search shows every tab's matches, each tab says how many it holds
 * and a tap goes to them (C241).
 */
export function SubTabs<T extends string>({
  label,
  tabs,
  current,
  onPick,
}: {
  readonly label: string
  readonly tabs: ReadonlyArray<SubTab<T>>
  /** The open tab; `null` while every tab's matches show at once. */
  readonly current: T | null
  readonly onPick: (id: T) => void
}) {
  const row = useRef<HTMLUListElement>(null)
  const searchStr = useLocation({ select: (loc) => loc.searchStr })
  const tabHref = (id: T) => {
    const params = new URLSearchParams(searchStr)
    params.set("section", id)
    return `?${params.toString()}`
  }
  useEffect(() => {
    const list = row.current
    const open = list?.querySelector<HTMLElement>('[aria-current="page"]')
    if (list === null || open === null || open === undefined) return
    // Sideways only: the page itself does not move.
    if (open.offsetLeft + open.offsetWidth > list.scrollLeft + list.clientWidth || open.offsetLeft < list.scrollLeft) {
      list.scrollLeft = open.offsetLeft - (list.clientWidth - open.offsetWidth) / 2
    }
  }, [current])
  return (
    <nav aria-label={label} className="subtabs">
      <ul ref={row}>
        {tabs.map((tab) => (
          <li key={tab.id}>
            <a
              href={tabHref(tab.id)}
              aria-current={tab.id === current ? "page" : undefined}
              aria-disabled={tab.count === 0 || undefined}
              onClick={(event) => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return
                event.preventDefault()
                if (tab.count !== 0) onPick(tab.id)
              }}
            >
              {tab.name}
              {tab.count !== undefined && <span className="subtab-count">{tab.count}</span>}
              {tab.changed === true && (
                <span className="subtab-dot">
                  <span className="visually-hidden">, changed</span>
                </span>
              )}
            </a>
          </li>
        ))}
      </ul>
    </nav>
  )
}

/** `?section=<id>` among `ids`; anything else is left out, so the view opens on its first tab. */
export const sectionSearch =
  <T extends string>(ids: ReadonlyArray<T>) =>
  (search: Record<string, unknown>): { readonly section?: T } => {
    const section = search["section"]
    const found = ids.find((id) => id === section)
    return found === undefined ? {} : { section: found }
  }
