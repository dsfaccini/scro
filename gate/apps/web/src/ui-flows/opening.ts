import { useCallback, useEffect, useRef, useState } from "react"
import { errorMessage, prefetchVaultUrl } from "../lib/client"
import type { Tagged, UiFlow } from "./flow"

// A hand-off's tap (docs/design/ui-states.md R3): from the tap until the
// page comes back into view, the screen stays as it was. The pressed button
// keeps its place and its words, every control is disabled, and the page
// shows its HandedOff view only once it is back: on an iPhone home-screen app
// the vault page opens in a sheet over a page that would otherwise change
// under the person's finger and invite a second tap (C218).

/** How long a tap waits in view for the page to leave before it shows the hand-off anyway: a browser that did not open the vault page. */
export const openingMillis = 5_000

export type Opening =
  | { readonly _tag: "Idle" }
  /** Tapped at `at`: what the tap needs runs, then the page leaves for the vault page. */
  | { readonly _tag: "Opening"; readonly at: number }
  /** The page left, hidden under the vault page's sheet or replaced by it. */
  | { readonly _tag: "Away"; readonly at: number }

export type OpeningEvent =
  | { readonly _tag: "Tap"; readonly at: number }
  /** The page hid (`visibilitychange` to hidden, `pagehide`). */
  | { readonly _tag: "Left" }
  /** The page is in view again (`visibilitychange` to visible, `pageshow`). */
  | { readonly _tag: "Back" }
  /** Still in view `openingMillis` after it set off. */
  | { readonly _tag: "StillHere" }
  /** The tap failed, or led somewhere on this page instead, such as a review. */
  | { readonly _tag: "Ended" }

export const idle: Opening = { _tag: "Idle" }

/** The next state, or `undefined` for a move the lifecycle does not have. Pure. */
export const nextOpening = (state: Opening, event: OpeningEvent): Opening | undefined => {
  switch (state._tag) {
    case "Idle":
      return event._tag === "Tap" ? { _tag: "Opening", at: event.at } : undefined
    case "Opening":
      if (event._tag === "Left") return { _tag: "Away", at: state.at }
      return event._tag === "StillHere" || event._tag === "Ended" ? idle : undefined
    case "Away":
      return event._tag === "Back" ? idle : undefined
  }
}

/**
 * Holds one page's hand-off taps. `open(go, back, failed)` runs `go`, which
 * resolves `true` once it set off for the vault page and `false` when the
 * tap stays on this page; `back(at)`, with the tap's time, runs once the page
 * is in view again, or still in view `openingMillis` after it set off, and
 * shows the hand-off. `opening` is true from the tap until then. It reads the
 * vault page's address ahead of the tap, so a hand-off leaves at once.
 */
export function useOpening(): {
  readonly opening: boolean
  readonly open: (go: () => Promise<boolean>, back: (at: number) => void, failed: (cause: unknown) => void) => void
} {
  const state = useRef<Opening>(idle)
  const [opening, setOpening] = useState(false)
  const back = useRef<(at: number) => void>(() => undefined)
  const timer = useRef<number | undefined>(undefined)

  const move = useCallback((event: OpeningEvent) => {
    const before = state.current
    const to = nextOpening(before, event)
    if (to === undefined) return
    state.current = to
    if (to._tag === "Idle") {
      window.clearTimeout(timer.current)
      setOpening(false)
      if (before._tag !== "Idle" && (event._tag === "Back" || event._tag === "StillHere")) back.current(before.at)
    }
  }, [])

  useEffect(() => {
    prefetchVaultUrl()
    const seen = () => move({ _tag: document.visibilityState === "visible" ? "Back" : "Left" })
    const left = () => move({ _tag: "Left" })
    const shown = () => move({ _tag: "Back" })
    document.addEventListener("visibilitychange", seen)
    window.addEventListener("pagehide", left)
    window.addEventListener("pageshow", shown)
    return () => {
      window.clearTimeout(timer.current)
      document.removeEventListener("visibilitychange", seen)
      window.removeEventListener("pagehide", left)
      window.removeEventListener("pageshow", shown)
    }
  }, [move])

  const open = useCallback(
    (go: () => Promise<boolean>, onBack: (at: number) => void, failed: (cause: unknown) => void) => {
      if (state.current._tag !== "Idle") return
      back.current = onBack
      move({ _tag: "Tap", at: Date.now() })
      setOpening(true)
      go().then(
        (left) => {
          if (!left) return move({ _tag: "Ended" })
          timer.current = window.setTimeout(() => {
            if (document.visibilityState === "visible") move({ _tag: "StillHere" })
          }, openingMillis)
        },
        (cause: unknown) => {
          move({ _tag: "Ended" })
          failed(cause)
        },
      )
    },
    [move],
  )

  return { opening, open }
}

/** The events a flow's hand-off sends. */
export type HandOffEvent = { readonly _tag: "HandOff"; readonly at: number } | { readonly _tag: "HandOffFailed"; readonly message: string }

/**
 * A flow's hand-off tap through `useOpening`: `handOff(go)` runs `go`; once
 * the page is back in view, the flow gets `HandOff` with the tap's time and
 * `read` runs at once, since the watch starts only then. A failed `go`
 * sends `HandOffFailed`. Each is sent only while the flow's table holds it
 * from the state the flow is in, so a read that moved the page on meanwhile
 * wins.
 */
export function useHandOff(
  flow: Pick<UiFlow<Tagged, Tagged>, "transitions">,
  peek: () => Tagged,
  send: (event: HandOffEvent) => void,
  read: () => Promise<unknown>,
): { readonly opening: boolean; readonly handOff: (go: () => Promise<boolean>) => void } {
  const { opening, open } = useOpening()
  const holds = (event: HandOffEvent["_tag"]) => flow.transitions.some(([from, e]) => from === peek()._tag && e === event)
  const handOff = (go: () => Promise<boolean>) =>
    open(
      go,
      (at) => {
        if (!holds("HandOff")) return
        send({ _tag: "HandOff", at })
        read().catch(() => undefined)
      },
      (cause) => {
        if (holds("HandOffFailed")) send({ _tag: "HandOffFailed", message: errorMessage(cause) })
      },
    )
  return { opening, handOff }
}
