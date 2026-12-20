import { type Transition, uiFlow } from "./flow"

// Ending one row of the Now page (docs/design/in-force-now.md §3.1, C226):
// End on something allowed for now, Ask me again on a deny that stands for
// an hour. Each narrows access, so it is a session call with no hand-off and
// no confirm; once ended, the row says so in place until the page is left.

export type EndRow =
  | { readonly _tag: "Shown" }
  | { readonly _tag: "Ending" }
  | { readonly _tag: "Ended" }
  /** The call failed: what failed; the button is on offer again. */
  | { readonly _tag: "Failed"; readonly message: string }

export type EndEvent =
  /** End or Ask me again tapped. */
  | { readonly _tag: "End" }
  | { readonly _tag: "Done" }
  | { readonly _tag: "Failed"; readonly message: string }

export const endTransitions: ReadonlyArray<Transition<EndRow, EndEvent>> = [
  ["Shown", "End", "Ending"],
  ["Ending", "Done", "Ended"],
  ["Ending", "Failed", "Failed"],
  ["Failed", "End", "Ending"],
]

const step = (_row: EndRow, event: EndEvent): EndRow | undefined => {
  switch (event._tag) {
    case "End":
      return { _tag: "Ending" }
    case "Done":
      return { _tag: "Ended" }
    case "Failed":
      return { _tag: "Failed", message: event.message }
  }
}

export const endFlow = uiFlow<EndRow, EndEvent>("end", "Shown", endTransitions, step)

export const endStart: EndRow = { _tag: "Shown" }
