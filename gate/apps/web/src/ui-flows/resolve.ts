import type { WaitingItem } from "../lib/waiting-api"
import { noReads, type Reads, type Transition, uiFlow, watchSince } from "./flow"

// A waiting item the Now page hands off to the vault page to resolve: store a
// credential offer, answer a credential request, add an offered passkey,
// renew a token, unlock the vault or extend its window (C253). The tap runs on the vault page, so the
// page learns the outcome only from its own reads of the waiting list, as a
// lift does (`lift.ts`, docs/design/ui-states.md R3).

/** An item the vault page resolves. */
export type ResolveTarget = Extract<
  WaitingItem,
  { readonly kind: "offer" | "request" | "passkey_offer" | "machine_offer" | "token" | "locked" | "window" | "bundle_template" | "bundle_activate" | "bundle_remove" }
>

export type ResolvePage =
  /** Nothing handed off; `error` is a hand-off that failed. */
  | { readonly _tag: "Waiting"; readonly error: string | null }
  | { readonly _tag: "HandedOff"; readonly target: ResolveTarget; readonly at: number }
  | { readonly _tag: "Resolved"; readonly target: ResolveTarget }

export type ResolveEvent =
  /** The item's button, tapped at `at`: sent once the page is back in view (C218). */
  | { readonly _tag: "HandOff"; readonly target: ResolveTarget; readonly at: number }
  | { readonly _tag: "HandOffFailed"; readonly message: string }
  /** A read of the waiting list: `resolved`, the handed-off item is gone. */
  | { readonly _tag: "Read"; readonly resolved: boolean }
  | { readonly _tag: "WatchEnded" }

export const resolveTransitions: ReadonlyArray<Transition<ResolvePage, ResolveEvent>> = [
  ["Waiting", "HandOff", "HandedOff"],
  ["Waiting", "HandOffFailed", "Waiting"],
  ["HandedOff", "HandOff", "HandedOff"],
  ["HandedOff", "HandOffFailed", "Waiting"],
  ["HandedOff", "Read", "HandedOff"],
  ["HandedOff", "Read", "Resolved"],
  ["HandedOff", "WatchEnded", "Waiting"],
  ["Resolved", "HandOff", "HandedOff"],
  ["Resolved", "HandOffFailed", "Waiting"],
]

const step = (page: ResolvePage, event: ResolveEvent): ResolvePage | undefined => {
  switch (event._tag) {
    case "HandOff":
      return { _tag: "HandedOff", target: event.target, at: event.at }
    case "HandOffFailed":
      return { _tag: "Waiting", error: event.message }
    case "Read":
      if (page._tag !== "HandedOff") return undefined
      return event.resolved ? { _tag: "Resolved", target: page.target } : page
    case "WatchEnded":
      return page._tag === "HandedOff" ? { _tag: "Waiting", error: null } : undefined
  }
}

export const resolveFlow = uiFlow<ResolvePage, ResolveEvent>("resolve", "Waiting", resolveTransitions, step)

export const resolveStart: ResolvePage = { _tag: "Waiting", error: null }

/** Only a handed-off item reads: the watch. The page's own reads go on as they do. */
export const resolveReads = (page: ResolvePage): Reads => (page._tag === "HandedOff" ? watchSince(page.at) : noReads)

/** The vault page's fragment that resolves `target`: its store screen, its Passkeys view, its Renew, the unlock, the Extend form. */
export const resolveFragment = (target: ResolveTarget): string => {
  switch (target.kind) {
    case "offer":
      return `offer=${target.offerId}`
    case "request":
      return `request=${target.requestId}`
    case "passkey_offer":
      return "passkeys"
    case "machine_offer":
      return `machine-offer=${target.offerId}`
    case "token":
      return `renew=${target.tokenId}`
    case "locked":
      return "unlock=/approvals"
    case "window":
      return "vault"
    case "bundle_template":
      return `bundle-template=${target.proposalId}&return=/approvals`
    case "bundle_activate":
      return `bundle-activate=${target.activationId}&return=/approvals`
    case "bundle_remove":
      return `bundle-remove=${target.removalId}&return=/approvals`
  }
}
