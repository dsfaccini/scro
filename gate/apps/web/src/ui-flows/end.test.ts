import { assert, describe, it } from "@effect/vitest"
import { type EndEvent, type EndRow, endFlow } from "./end"
import { pathTo } from "./flow"

// in-force-now §3.1: every state against every event.

const states: { readonly [K in EndRow["_tag"]]: Extract<EndRow, { readonly _tag: K }> } = {
  Shown: { _tag: "Shown" },
  Ending: { _tag: "Ending" },
  Ended: { _tag: "Ended" },
  Failed: { _tag: "Failed", message: "This grant already ended or was revoked. Reload the page." },
}
const events = {
  End: { _tag: "End" },
  Done: { _tag: "Done" },
  Failed: { _tag: "Failed", message: "offline" },
} satisfies Record<string, EndEvent>
type EventName = keyof typeof events
const expected: { readonly [K in EndRow["_tag"]]: Partial<Record<EventName, EndRow["_tag"]>> } = {
  Shown: { End: "Ending" },
  Ending: { Done: "Ended", Failed: "Failed" },
  Ended: {},
  Failed: { End: "Ending" },
}
const tags = Object.keys(states).filter((t): t is EndRow["_tag"] => t in states)
const names = Object.keys(events).filter((n): n is EventName => n in events)

describe("ending a Now row (in-force-now §3.1)", () => {
  for (const from of tags) {
    for (const name of names) {
      const to = expected[from][name]
      it(`${from} --${name}--> ${to ?? "rejected"}`, () => {
        assert.strictEqual(endFlow.next(states[from], events[name])?._tag, to)
      })
    }
  }

  it("holds every move of its table in the expectations, reaches every state, and says what failed", () => {
    const driven = new Set(tags.flatMap((from) => names.flatMap((n) => (expected[from][n] === undefined ? [] : [`${from} ${events[n]._tag} ${expected[from][n]}`]))))
    assert.deepStrictEqual([...driven].toSorted(), endFlow.transitions.map((t) => t.join(" ")).toSorted())
    for (const tag of tags) assert.isDefined(pathTo(endFlow, tag), tag)
    assert.deepStrictEqual(endFlow.next(states.Ending, events.Failed), { _tag: "Failed", message: "offline" })
  })
})
