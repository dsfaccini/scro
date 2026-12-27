import { assert, describe, it } from "@effect/vitest"
import { pathTo } from "./flow"
import { type ResolveEvent, type ResolvePage, type ResolveTarget, resolveFlow, resolveFragment, resolveReads } from "./resolve"

// A waiting item handed off to the vault page (C253): every state against every event.

const offer: ResolveTarget = {
  kind: "offer",
  id: "offer:O1",
  agentId: "laptop",
  at: 1,
  offerId: "O1",
  batch: false,
  title: "DeepSeek",
  sender: "Mac",
  code: "4821 9930",
  expiresAt: 2,
}
const windowItem: ResolveTarget = { kind: "window", id: "vault:window@x", agentId: null, at: 1, endsAt: 2 }

const states: { readonly [K in ResolvePage["_tag"]]: Extract<ResolvePage, { readonly _tag: K }> } = {
  Waiting: { _tag: "Waiting", error: null },
  HandedOff: { _tag: "HandedOff", target: offer, at: 1 },
  Resolved: { _tag: "Resolved", target: offer },
}
const events = {
  HandOff: { _tag: "HandOff", target: windowItem, at: 2 },
  HandOffFailed: { _tag: "HandOffFailed", message: "no vault page address" },
  "Read still there": { _tag: "Read", resolved: false },
  "Read resolved": { _tag: "Read", resolved: true },
  WatchEnded: { _tag: "WatchEnded" },
} satisfies Record<string, ResolveEvent>
type EventName = keyof typeof events
const expected: { readonly [K in ResolvePage["_tag"]]: Partial<Record<EventName, ResolvePage["_tag"]>> } = {
  Waiting: { HandOff: "HandedOff", HandOffFailed: "Waiting" },
  HandedOff: { HandOff: "HandedOff", HandOffFailed: "Waiting", "Read still there": "HandedOff", "Read resolved": "Resolved", WatchEnded: "Waiting" },
  Resolved: { HandOff: "HandedOff", HandOffFailed: "Waiting" },
}
const tags = Object.keys(states).filter((t): t is ResolvePage["_tag"] => t in states)
const names = Object.keys(events).filter((n): n is EventName => n in events)

describe("a waiting item's hand-off flow", () => {
  for (const from of tags) {
    for (const name of names) {
      const to = expected[from][name]
      it(`${from} --${name}--> ${to ?? "rejected"}`, () => {
        assert.strictEqual(resolveFlow.next(states[from], events[name])?._tag, to)
      })
    }
  }

  it("holds every move of its table in the expectations, reaches every state, and leaves each", () => {
    const driven = new Set(tags.flatMap((from) => names.flatMap((n) => (expected[from][n] === undefined ? [] : [`${from} ${events[n]._tag} ${expected[from][n]}`]))))
    assert.deepStrictEqual([...driven].toSorted(), resolveFlow.transitions.map((t) => t.join(" ")).toSorted())
    for (const tag of tags) assert.isDefined(pathTo(resolveFlow, tag), tag)
  })

  it("keeps the target, says the failed hand-off, reads only while handed off, and opens each item's place on the vault page", () => {
    assert.deepStrictEqual(resolveFlow.next(states.HandedOff, events["Read resolved"]), { _tag: "Resolved", target: offer })
    assert.deepStrictEqual(resolveFlow.next(states.HandedOff, events.HandOffFailed), { _tag: "Waiting", error: "no vault page address" })
    assert.deepStrictEqual(resolveReads(states.HandedOff), { _tag: "Watch", since: 1 })
    assert.deepStrictEqual(resolveReads(states.Resolved), { _tag: "None" })
    assert.deepStrictEqual(
      [
        resolveFragment(offer),
        resolveFragment({ kind: "request", id: "request:R1", agentId: "laptop", at: 1, requestId: "R1", title: "DeepSeek", names: false, expiresAt: 2 }),
        resolveFragment({ kind: "passkey_offer", id: "passkey-offer:P1", agentId: null, at: 1, offerId: "P1", code: "0584 9215", expiresAt: 2 }),
        resolveFragment({ kind: "token", id: "token:T@x:3600", agentId: "laptop", at: 1, tokenId: "T", label: "", expiresAt: 2 }),
        resolveFragment({ kind: "locked", id: "vault:locked@x", agentId: null, at: 1, lockedBy: "start", since: 1 }),
        resolveFragment(windowItem),
      ],
      ["offer=O1", "request=R1", "passkeys", "renew=T", "unlock=/approvals", "vault"],
    )
  })
})
