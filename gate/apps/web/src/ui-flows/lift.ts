import { noReads, type Reads, type Transition, uiFlow, watchSince } from "./flow"

// A lift of an agent block, a frozen branch or a vault lock the person made
// (C253), from the approval page or the Now page (docs/design/ui-states.md §4.6). The lift takes
// a passkey tap on the vault page, so the page hands it off and learns the
// outcome only from its own reads of the block or the freeze (R3).

/** What a lift lifts. */
export type LiftTarget =
  | { readonly _tag: "Block"; readonly agentId: string; readonly instanceId?: string }
  | { readonly _tag: "Freeze"; readonly prRepo: string; readonly pr: number; readonly frozenAt: number; readonly branch: string }
  /** The vault lock made at `since`, which the unlock ends. */
  | { readonly _tag: "Lock"; readonly since: number }

export type LiftPage =
  /** No lift handed off; `error` is a hand-off that failed. */
  | { readonly _tag: "Blocked"; readonly error: string | null }
  | { readonly _tag: "HandedOff"; readonly target: LiftTarget; readonly at: number }
  | { readonly _tag: "Lifted"; readonly target: LiftTarget }

export type LiftEvent =
  /** Lift on the vault page, tapped at `at`: sent once the page is back in view (C218). */
  | { readonly _tag: "HandOff"; readonly target: LiftTarget; readonly at: number }
  | { readonly _tag: "HandOffFailed"; readonly message: string }
  /** A read of the page's blocks and freezes: `lifted`, the handed-off one is gone. */
  | { readonly _tag: "Read"; readonly lifted: boolean }
  | { readonly _tag: "WatchEnded" }

export const liftTransitions: ReadonlyArray<Transition<LiftPage, LiftEvent>> = [
  ["Blocked", "HandOff", "HandedOff"],
  ["Blocked", "HandOffFailed", "Blocked"],
  ["HandedOff", "HandOff", "HandedOff"],
  ["HandedOff", "HandOffFailed", "Blocked"],
  ["HandedOff", "Read", "HandedOff"],
  ["HandedOff", "Read", "Lifted"],
  ["HandedOff", "WatchEnded", "Blocked"],
  ["Lifted", "HandOff", "HandedOff"],
  ["Lifted", "HandOffFailed", "Blocked"],
]

const step = (page: LiftPage, event: LiftEvent): LiftPage | undefined => {
  switch (event._tag) {
    case "HandOff":
      return { _tag: "HandedOff", target: event.target, at: event.at }
    // The tap fails before the page leaves, or after it came back.
    case "HandOffFailed":
      return { _tag: "Blocked", error: event.message }
    case "Read":
      if (page._tag !== "HandedOff") return undefined
      return event.lifted ? { _tag: "Lifted", target: page.target } : page
    case "WatchEnded":
      return page._tag === "HandedOff" ? { _tag: "Blocked", error: null } : undefined
  }
}

export const liftFlow = uiFlow<LiftPage, LiftEvent>("lift", "Blocked", liftTransitions, step)

export const liftStart: LiftPage = { _tag: "Blocked", error: null }

/** Only a handed-off lift reads: the watch. The page's own reads go on as they do. */
export const liftReads = (page: LiftPage): Reads => (page._tag === "HandedOff" ? watchSince(page.at) : noReads)

/** Whether two targets name the same block or freeze. */
export const sameTarget = (a: LiftTarget, b: LiftTarget): boolean => {
  switch (a._tag) {
    case "Block":
      return b._tag === "Block" && a.agentId === b.agentId && a.instanceId === b.instanceId
    case "Freeze":
      return b._tag === "Freeze" && a.prRepo === b.prRepo && a.pr === b.pr && a.frozenAt === b.frozenAt
    case "Lock":
      return b._tag === "Lock" && a.since === b.since
  }
}
