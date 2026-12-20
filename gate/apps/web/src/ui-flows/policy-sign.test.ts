import { assert, describe, it } from "@effect/vitest"
import { pathTo } from "./flow"
import { type PolicySign, type PolicySignEvent, policySignFlow, policySignReads, signedPast } from "./policy-sign"

// docs/design/ui-states.md §4.5 and §5.3: every state against every event.

const flow = policySignFlow<string, string>("policy-sign")
const states: { readonly [K in PolicySign<string, string>["_tag"]]: Extract<PolicySign<string, string>, { readonly _tag: K }> } = {
  Viewing: { _tag: "Viewing" },
  Editing: { _tag: "Editing", draft: "draft" },
  Reviewing: { _tag: "Reviewing", review: "review", error: null },
  HandedOff: { _tag: "HandedOff", review: "review", at: 1 },
  Signed: { _tag: "Signed", version: 8 },
}
const events = {
  Edit: { _tag: "Edit", draft: "draft 2" },
  Discard: { _tag: "Discard" },
  Review: { _tag: "Review", review: "review 2" },
  BackToDraft: { _tag: "BackToDraft", draft: "draft" },
  Close: { _tag: "Close" },
  HandOff: { _tag: "HandOff", at: 2 },
  HandOffFailed: { _tag: "HandOffFailed", message: "no vault page address" },
  "Read not yet": { _tag: "Read", signed: null },
  "Read signed": { _tag: "Read", signed: 8 },
  WatchEnded: { _tag: "WatchEnded" },
} satisfies Record<string, PolicySignEvent<string, string>>
type EventName = keyof typeof events
type Tag = PolicySign<string, string>["_tag"]
const expected: { readonly [K in Tag]: Partial<Record<EventName, Tag>> } = {
  Viewing: { Edit: "Editing", Review: "Reviewing" },
  Editing: { Edit: "Editing", Discard: "Viewing", Review: "Reviewing" },
  Reviewing: { Review: "Reviewing", BackToDraft: "Editing", Close: "Viewing", HandOff: "HandedOff", HandOffFailed: "Reviewing" },
  HandedOff: { HandOff: "HandedOff", HandOffFailed: "Reviewing", "Read not yet": "HandedOff", "Read signed": "Signed", WatchEnded: "Reviewing" },
  Signed: { Edit: "Editing" },
}
const tags = Object.keys(states).filter((t): t is Tag => t in states)
const names = Object.keys(events).filter((n): n is EventName => n in events)

describe("signing a policy version (ui-states §4.5)", () => {
  for (const from of tags) {
    for (const name of names) {
      const to = expected[from][name]
      it(`${from} --${name}--> ${to ?? "rejected"}`, () => {
        assert.strictEqual(flow.next(states[from], events[name])?._tag, to)
      })
    }
  }

  it("holds every move of its table in the expectations, and reaches every state from Viewing", () => {
    const driven = new Set(tags.flatMap((from) => names.flatMap((n) => (expected[from][n] === undefined ? [] : [`${from} ${events[n]._tag} ${expected[from][n]}`]))))
    assert.deepStrictEqual([...driven].toSorted(), flow.transitions.map((t) => t.join(" ")).toSorted())
    for (const tag of tags) assert.isDefined(pathTo(flow, tag), tag)
  })

  it("keeps the review through the hand-off, and back on a failure or the watch's end", () => {
    assert.deepStrictEqual(flow.next(states.HandedOff, events.HandOffFailed), { _tag: "Reviewing", review: "review", error: "no vault page address" })
    // C218: a tap that fails before the page leaves stays on the review, with why.
    assert.deepStrictEqual(flow.next(states.Reviewing, events.HandOffFailed), { _tag: "Reviewing", review: "review", error: "no vault page address" })
    assert.deepStrictEqual(flow.next(states.HandedOff, events.WatchEnded), { _tag: "Reviewing", review: "review", error: null })
    assert.deepStrictEqual(flow.next(states.HandedOff, events["Read signed"]), { _tag: "Signed", version: 8 })
    assert.deepStrictEqual(policySignReads(states.HandedOff), { _tag: "Watch", since: 1 })
    assert.deepStrictEqual(policySignReads(states.Reviewing), { _tag: "None" })
  })

  it("reads a version as signed only past the draft's base", () => {
    assert.strictEqual(signedPast(7, 7), null)
    assert.strictEqual(signedPast(7, 8), 8)
    assert.strictEqual(signedPast(null, 1), 1)
    assert.strictEqual(signedPast(null, null), null)
  })
})
