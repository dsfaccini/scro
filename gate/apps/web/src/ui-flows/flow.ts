import { useCallback, useEffect, useRef, useState } from "react"

// A UI flow (docs/design/ui-states.md §3, §5.1): the states of one screen,
// the events that move it, every legal move as a table, and a pure `next`.
// The server lifecycle owns what happened; the flow owns what the screen
// shows; the URL owns the address. A flow's root element carries
// `data-flow` and `data-state`, and each move sets `data-event`, so a browser
// run, or an agent driving a browser, reads the state with one query.

export interface Tagged {
  readonly _tag: string
}

/** One legal move: from a state, on an event, to a state. */
export type Transition<S extends Tagged, E extends Tagged> = readonly [S["_tag"], E["_tag"], S["_tag"]]

export interface UiFlow<S extends Tagged, E extends Tagged> {
  readonly name: string
  readonly initial: S["_tag"]
  /** Every legal move. The tests and the browser runs' coverage log read it. */
  readonly transitions: ReadonlyArray<Transition<S, E>>
  /** The next state, or `undefined` for a move the table does not hold. Pure. */
  readonly next: (state: S, event: E) => S | undefined
}

/**
 * A flow whose `next` can only make the moves of `transitions`: a move its
 * step function makes that the table lacks is rejected too, so the table is
 * the whole truth about the flow.
 */
export const uiFlow = <S extends Tagged, E extends Tagged>(
  name: string,
  initial: S["_tag"],
  transitions: ReadonlyArray<Transition<S, E>>,
  step: (state: S, event: E) => S | undefined,
): UiFlow<S, E> => ({
  name,
  initial,
  transitions,
  next: (state, event) => {
    const to = step(state, event)
    return to !== undefined && transitions.some(([f, e, t]) => f === state._tag && e === event._tag && t === to._tag) ? to : undefined
  },
})

/** What a rejected move logs. The browser runs fail on it (R2). */
export const illegalMove = (flow: string, state: string, event: string): string =>
  `ui flow ${flow}: no ${event} from ${state}`

/**
 * The shortest event path from the initial state to `from`, then `event`:
 * the test that would drive the move. `undefined` when `from` is unreachable.
 */
export const pathTo = <S extends Tagged, E extends Tagged>(
  flow: Pick<UiFlow<S, E>, "initial" | "transitions">,
  from: S["_tag"],
): ReadonlyArray<E["_tag"]> | undefined => {
  const paths = new Map<string, ReadonlyArray<E["_tag"]>>([[flow.initial, []]])
  const queue: Array<string> = [flow.initial]
  for (let at = queue.shift(); at !== undefined; at = queue.shift()) {
    const path = paths.get(at) ?? []
    for (const [f, e, t] of flow.transitions) {
      if (f === at && !paths.has(t)) {
        paths.set(t, [...path, e])
        queue.push(t)
      }
    }
  }
  return paths.get(from)
}

/** The flow's root element's attributes. */
export interface FlowRoot {
  readonly ref: (element: HTMLElement | null) => void
  readonly "data-flow": string
}

/**
 * Holds a flow's state. `send` moves it by `next`; a move the table lacks
 * keeps the state and logs `illegalMove`. Each move also writes
 * `data-state` and `data-event` on the root at once, not at the next render,
 * so a browser run sees every move, fast ones included.
 */
export function useUiFlow<S extends Tagged, E extends Tagged>(
  flow: UiFlow<S, E>,
  initial: S,
): {
  readonly state: S
  /** Moves the flow by `next`; returns `true` when the move was legal and scheduled a render. */
  readonly send: (event: E) => boolean
  /** The state now, for a read that resolves after a render: `state` is the one this render shows. */
  readonly peek: () => S
  readonly root: FlowRoot
} {
  const [state, setState] = useState(initial)
  const current = useRef(initial)
  const element = useRef<HTMLElement | null>(null)
  const send = useCallback(
    (event: E): boolean => {
      const to = flow.next(current.current, event)
      if (to === undefined) {
        console.error(illegalMove(flow.name, current.current._tag, event._tag))
        return false
      }
      current.current = to
      if (element.current !== null) {
        element.current.dataset["event"] = event._tag
        element.current.dataset["state"] = to._tag
      }
      setState(to)
      return true
    },
    [flow],
  )
  const ref = useCallback((node: HTMLElement | null) => {
    element.current = node
    if (node !== null) node.dataset["state"] = current.current._tag
  }, [])
  const peek = useCallback(() => current.current, [])
  return { state, send, peek, root: { ref, "data-flow": flow.name } }
}

/** How long a hand-off's watch reads, and how often. */
export const watchMillis = 10 * 60_000
export const watchEveryMillis = 3_000

/**
 * The reads a state keeps running (R3, R4): none; on return, when the page
 * comes back into view (`visibilitychange` to visible, `pageshow`); or the
 * watch, on return and every 3 s while the page is visible, for 10 min from
 * `since`, then `onEnd`. An iPhone fires `visibilitychange` but not `focus`
 * when a sheet over the home-screen app closes (WebKit bug 329593), so no
 * read counts on `focus`. A read already running is not started again.
 */
export type Reads = { readonly _tag: "None" } | { readonly _tag: "OnReturn" } | { readonly _tag: "Watch"; readonly since: number }

export const noReads: Reads = { _tag: "None" }
export const onReturn: Reads = { _tag: "OnReturn" }
export const watchSince = (since: number): Reads => ({ _tag: "Watch", since })

export function useReads(reads: Reads, read: () => Promise<unknown>, onEnd: () => void = () => undefined): void {
  const latest = useRef({ read, onEnd })
  useEffect(() => {
    latest.current = { read, onEnd }
  })
  const mode = reads._tag
  const since = reads._tag === "Watch" ? reads.since : 0
  useEffect(() => {
    if (mode === "None") return
    let reading = false
    const readNow = () => {
      if (reading || document.visibilityState !== "visible") return
      reading = true
      latest.current
        .read()
        .catch(() => undefined)
        .finally(() => {
          reading = false
        })
    }
    document.addEventListener("visibilitychange", readNow)
    window.addEventListener("pageshow", readNow)
    const timer =
      mode === "Watch"
        ? window.setInterval(() => {
            if (Date.now() >= since + watchMillis) latest.current.onEnd()
            else readNow()
          }, watchEveryMillis)
        : undefined
    return () => {
      window.clearInterval(timer)
      document.removeEventListener("visibilitychange", readNow)
      window.removeEventListener("pageshow", readNow)
    }
  }, [mode, since])
}

/** Approval reads queue a return during an active read and defer it while Loading. */
export function useApprovalReads<T>(
  reads: Reads,
  read: () => Promise<T>,
  onEnd: () => void = () => undefined,
  { deferReturns = false }: { readonly deferReturns?: boolean } = {},
) {
  const [failed, setFailed] = useState(false)
  const pending = useRef<Promise<T> | null>(null)
  const poll = useRef<(() => void) | null>(null)
  const resumeReturns = useRef<(() => void) | null>(null)
  const mode = reads._tag
  const since = reads._tag === "Watch" ? reads.since : 0
  const latest = useRef({ mode, read, onEnd, deferReturns })
  useEffect(() => {
    const wasDeferred = latest.current.deferReturns
    latest.current = { mode, read, onEnd, deferReturns }
    if (wasDeferred && !deferReturns) resumeReturns.current?.()
  })
  const refresh = useCallback(() => {
    if (pending.current !== null) return pending.current
    const result = Promise.resolve().then(() => latest.current.read())
    pending.current = result
    const settled = (failed: boolean) => {
      pending.current = null
      setFailed(failed)
    }
    void result.then(() => settled(false), () => settled(true))
    return result
  }, [])
  const refreshAfterPending = useCallback(() => {
    const previous = pending.current
    return previous === null ? refresh() : previous.then(() => refresh(), () => refresh())
  }, [refresh])

  useEffect(() => {
    let active = true
    let waiting = false
    let queued = false
    const readQueued = () => {
      if (!active || !queued || waiting || latest.current.deferReturns) return
      if (latest.current.mode === "None") {
        queued = false
        return
      }
      if (document.visibilityState !== "visible") return
      const current = pending.current
      if (current === null) queued = false
      waiting = true
      const settled = () => {
        waiting = false
        readQueued()
      }
      void (current ?? refresh()).then(settled, settled)
    }
    const onReturn = () => {
      queued = true
      readQueued()
    }
    resumeReturns.current = readQueued
    poll.current = () => { if (pending.current === null) onReturn() }
    document.addEventListener("visibilitychange", onReturn)
    window.addEventListener("pageshow", onReturn)
    return () => {
      active = false
      resumeReturns.current = null
      poll.current = null
      document.removeEventListener("visibilitychange", onReturn)
      window.removeEventListener("pageshow", onReturn)
    }
  }, [refresh])
  useEffect(() => {
    if (mode !== "Watch") return
    const timer = window.setInterval(() => {
      if (Date.now() >= since + watchMillis) latest.current.onEnd()
      else poll.current?.()
    }, watchEveryMillis)
    return () => window.clearInterval(timer)
  }, [mode, since])
  return { failed, refresh, refreshAfterPending }
}

/**
 * Reads back an approval after a committed mutation (such as `POST /api/approvals/deny`)
 * until a non-pending outcome arrives, retrying a stale pre-mutation read or transient
 * readback error before reporting failure.
 */
export async function readCommittedDecision<T extends { readonly status: string }>(options: {
  readonly readInitial: () => Promise<T | undefined>
  readonly readRetry: () => Promise<T | undefined>
  readonly onExhausted: (cause: unknown) => void
  readonly shouldContinue?: () => boolean
  readonly maxAttempts?: number
  readonly delay?: (attempt: number) => Promise<void>
}): Promise<T | undefined> {
  const maxAttempts = options.maxAttempts ?? 3
  const shouldContinue = options.shouldContinue ?? (() => true)
  const delay = options.delay ?? ((attempt: number) => new Promise<void>((resolve) => window.setTimeout(resolve, 100 * (attempt + 1))))
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    if (!shouldContinue()) return undefined
    try {
      const detail = await (attempt === 0 ? options.readInitial() : options.readRetry())
      if (!shouldContinue()) return undefined
      if (detail === undefined || detail.status !== "pending") return detail
      if (attempt === maxAttempts - 1) {
        options.onExhausted(new Error("approval still pending"))
        return undefined
      }
    } catch (cause) {
      if (!shouldContinue()) return undefined
      if (attempt === maxAttempts - 1) {
        options.onExhausted(cause)
        return undefined
      }
    }
    if (attempt < maxAttempts - 1) {
      await delay(attempt)
      if (!shouldContinue()) return undefined
    }
  }
  return undefined
}
