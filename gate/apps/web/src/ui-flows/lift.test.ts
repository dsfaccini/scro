import { assert, describe, it } from "@effect/vitest"
import { pathTo } from "./flow"
import { type LiftEvent, type LiftPage, type LiftTarget, liftFlow, liftReads, sameTarget } from "./lift"

// docs/design/ui-states.md §4.6 and §5.3: every state against every event.

const block: LiftTarget = { _tag: "Block", agentId: "laptop" }
const freeze: LiftTarget = { _tag: "Freeze", prRepo: "octo/hello", pr: 12, frozenAt: 1, branch: "fix" }

const states: { readonly [K in LiftPage["_tag"]]: Extract<LiftPage, { readonly _tag: K }> } = {
  Blocked: { _tag: "Blocked", error: null },
  HandedOff: { _tag: "HandedOff", target: block, at: 1 },
  Lifted: { _tag: "Lifted", target: block },
}
const events = {
  HandOff: { _tag: "HandOff", target: freeze, at: 2 },
  HandOffFailed: { _tag: "HandOffFailed", message: "no vault page address" },
  "Read still there": { _tag: "Read", lifted: false },
  "Read lifted": { _tag: "Read", lifted: true },
  WatchEnded: { _tag: "WatchEnded" },
} satisfies Record<string, LiftEvent>
type EventName = keyof typeof events
const expected: { readonly [K in LiftPage["_tag"]]: Partial<Record<EventName, LiftPage["_tag"]>> } = {
  Blocked: { HandOff: "HandedOff", HandOffFailed: "Blocked" },
  HandedOff: { HandOff: "HandedOff", HandOffFailed: "Blocked", "Read still there": "HandedOff", "Read lifted": "Lifted", WatchEnded: "Blocked" },
  Lifted: { HandOff: "HandedOff", HandOffFailed: "Blocked" },
}
const tags = Object.keys(states).filter((t): t is LiftPage["_tag"] => t in states)
const names = Object.keys(events).filter((n): n is EventName => n in events)

describe("a lift's flow (ui-states §4.6)", () => {
  for (const from of tags) {
    for (const name of names) {
      const to = expected[from][name]
      it(`${from} --${name}--> ${to ?? "rejected"}`, () => {
        assert.strictEqual(liftFlow.next(states[from], events[name])?._tag, to)
      })
    }
  }

  it("holds every move of its table in the expectations, reaches every state, and leaves each", () => {
    const driven = new Set(tags.flatMap((from) => names.flatMap((n) => (expected[from][n] === undefined ? [] : [`${from} ${events[n]._tag} ${expected[from][n]}`]))))
    assert.deepStrictEqual([...driven].toSorted(), liftFlow.transitions.map((t) => t.join(" ")).toSorted())
    for (const tag of tags) assert.isDefined(pathTo(liftFlow, tag), tag)
  })

  it("keeps the target and says the failed hand-off; only a hand-off reads", () => {
    assert.deepStrictEqual(liftFlow.next(states.HandedOff, events["Read lifted"]), { _tag: "Lifted", target: block })
    assert.deepStrictEqual(liftFlow.next(states.HandedOff, events.HandOffFailed), { _tag: "Blocked", error: "no vault page address" })
    assert.deepStrictEqual(liftReads(states.HandedOff), { _tag: "Watch", since: 1 })
    assert.deepStrictEqual(liftReads(states.Lifted), { _tag: "None" })
    assert.isTrue(sameTarget(freeze, { ...freeze }))
    assert.isFalse(sameTarget(freeze, { ...freeze, frozenAt: 2 }))
    assert.isFalse(sameTarget(block, freeze))
  })
})
