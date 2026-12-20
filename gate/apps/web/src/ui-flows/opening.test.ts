import { assert, describe, it } from "@effect/vitest"
import { idle, nextOpening, type Opening, type OpeningEvent } from "./opening"

// C218: a hand-off's tap, every state against every event.

const states: { readonly [K in Opening["_tag"]]: Extract<Opening, { readonly _tag: K }> } = {
  Idle: { _tag: "Idle" },
  Opening: { _tag: "Opening", at: 1 },
  Away: { _tag: "Away", at: 1 },
}
const events = {
  Tap: { _tag: "Tap", at: 2 },
  Left: { _tag: "Left" },
  Back: { _tag: "Back" },
  StillHere: { _tag: "StillHere" },
  Ended: { _tag: "Ended" },
} satisfies Record<string, OpeningEvent>
type EventName = keyof typeof events
const expected: { readonly [K in Opening["_tag"]]: Partial<Record<EventName, Opening>> } = {
  Idle: { Tap: { _tag: "Opening", at: 2 } },
  // A second tap is no move: the first one's page is on its way.
  Opening: { Left: { _tag: "Away", at: 1 }, StillHere: idle, Ended: idle },
  Away: { Back: idle },
}
const tags = Object.keys(states).filter((t): t is Opening["_tag"] => t in states)
const names = Object.keys(events).filter((n): n is EventName => n in events)

describe("a hand-off's tap (C218)", () => {
  for (const from of tags) {
    for (const name of names) {
      const to = expected[from][name]
      it(`${from} --${name}--> ${to?._tag ?? "rejected"}`, () => {
        assert.deepStrictEqual(nextOpening(states[from], events[name]), to)
      })
    }
  }
})
