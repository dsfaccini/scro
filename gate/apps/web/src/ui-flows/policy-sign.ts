import { noReads, type Reads, type Transition, uiFlow, watchSince } from "./flow"

// Signing a policy version (docs/design/ui-states.md §4.5): the policy page,
// onboarding, a proposal, the AWS panel and the JSON panels, and the store
// choice's page. Each starts where its page does.
// `Signed` is read, never assumed: the page reads the policy, or the
// proposal, until a version past the draft's base is in force, so a version
// signed from another device reads the same, which is right.
//
// `E` is what an edited draft holds, `R` what its review holds, both the
// page's own.

export type PolicySign<E, R> =
  | { readonly _tag: "Viewing" }
  | { readonly _tag: "Editing"; readonly draft: E }
  /** The draft's review and the sign button; `error` is a hand-off that failed. */
  | { readonly _tag: "Reviewing"; readonly review: R; readonly error: string | null }
  | { readonly _tag: "HandedOff"; readonly review: R; readonly at: number }
  | { readonly _tag: "Signed"; readonly version: number }

export type PolicySignEvent<E, R> =
  /** Start or change a draft. */
  | { readonly _tag: "Edit"; readonly draft: E }
  | { readonly _tag: "Discard" }
  /** Review a draft, or show a review again with what the person changed in it, such as an AWS region. */
  | { readonly _tag: "Review"; readonly review: R }
  | { readonly _tag: "BackToDraft"; readonly draft: E }
  /** Close a review that changes nothing in effect, with no tap (F13). */
  | { readonly _tag: "Close" }
  /** Sign on the vault page, tapped at `at`: sent once the page is back in view (C218). */
  | { readonly _tag: "HandOff"; readonly at: number }
  | { readonly _tag: "HandOffFailed"; readonly message: string }
  /** A read after the hand-off: the version now in force past the draft's base, `null` for none yet. */
  | { readonly _tag: "Read"; readonly signed: number | null }
  | { readonly _tag: "WatchEnded" }

type Tag<E, R> = PolicySign<E, R>["_tag"]
type EventTag<E, R> = PolicySignEvent<E, R>["_tag"]

/** Every legal move of a page that signs a policy version; the same for each page. */
const moves: ReadonlyArray<readonly [Tag<never, never>, EventTag<never, never>, Tag<never, never>]> = [
  ["Viewing", "Edit", "Editing"],
  ["Viewing", "Review", "Reviewing"],
  ["Editing", "Edit", "Editing"],
  ["Editing", "Discard", "Viewing"],
  ["Editing", "Review", "Reviewing"],
  ["Reviewing", "Review", "Reviewing"],
  ["Reviewing", "BackToDraft", "Editing"],
  ["Reviewing", "Close", "Viewing"],
  ["Reviewing", "HandOff", "HandedOff"],
  ["Reviewing", "HandOffFailed", "Reviewing"],
  ["HandedOff", "HandOff", "HandedOff"],
  ["HandedOff", "HandOffFailed", "Reviewing"],
  ["HandedOff", "Read", "HandedOff"],
  ["HandedOff", "Read", "Signed"],
  ["HandedOff", "WatchEnded", "Reviewing"],
  ["Signed", "Edit", "Editing"],
]

const step = <E, R>(page: PolicySign<E, R>, event: PolicySignEvent<E, R>): PolicySign<E, R> | undefined => {
  switch (event._tag) {
    case "Edit":
      return { _tag: "Editing", draft: event.draft }
    case "Discard":
    case "Close":
      return { _tag: "Viewing" }
    case "Review":
      return { _tag: "Reviewing", review: event.review, error: null }
    case "BackToDraft":
      return { _tag: "Editing", draft: event.draft }
    case "HandOff":
      return page._tag === "Reviewing" || page._tag === "HandedOff" ? { _tag: "HandedOff", review: page.review, at: event.at } : undefined
    // The tap fails before the page leaves, or after it came back to "Open the vault page again".
    case "HandOffFailed":
      return page._tag === "HandedOff" || page._tag === "Reviewing" ? { _tag: "Reviewing", review: page.review, error: event.message } : undefined
    case "Read":
      if (page._tag !== "HandedOff") return undefined
      return event.signed === null ? page : { _tag: "Signed", version: event.signed }
    case "WatchEnded":
      return page._tag === "HandedOff" ? { _tag: "Reviewing", review: page.review, error: null } : undefined
  }
}

/** The flow of one page that signs a policy version, named `name` (its `data-flow`). */
export const policySignFlow = <E, R>(name: string) =>
  uiFlow<PolicySign<E, R>, PolicySignEvent<E, R>>(name, "Viewing", moves, step)

/** Every legal move, for the browser runs' coverage log. */
export const policySignTransitions: ReadonlyArray<Transition<PolicySign<never, never>, PolicySignEvent<never, never>>> = moves

/** Only a hand-off reads: the watch, until a version past the base is in force. */
export const policySignReads = <E, R>(page: PolicySign<E, R>): Reads => (page._tag === "HandedOff" ? watchSince(page.at) : noReads)

/** The version a read shows signed after a hand-off from `base`: the one in force when it is past the base, else `null`. */
export const signedPast = (base: number | null, version: number | null): number | null =>
  version !== null && (base === null || version > base) ? version : null
