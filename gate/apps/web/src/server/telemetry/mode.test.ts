import { assert, describe, it } from "@effect/vitest"
import { vaultErrorCodes } from "../vault/http"
import { ceremonyRefusals } from "@scro/core/telemetry"
import { type Consent, modeOf, placedBy, wantsPlace } from "./mode"
import { weekBefore, weekOf } from "./week"
import { releaseOf, topVersions } from "./assemble"

const none: Consent = { place: null, answer: null }
const said = (value: "send" | "dont_send", under: string, place: Consent["place"] = null): Consent => ({ place, answer: { value, under } })
const sends = { _tag: "On", send: true } as const

describe("telemetry's mode", () => {
  it("off wins over every answer and place", () => {
    for (const consent of [none, said("send", "ask"), said("send", "on", "eu"), { place: "outside", answer: null } satisfies Consent]) {
      assert.deepStrictEqual(modeOf("off", consent), { _tag: "Off" })
      assert.isFalse(wantsPlace("off", consent))
    }
  })

  it("local counts, never sends and never asks", () => {
    for (const consent of [none, said("send", "on"), said("dont_send", "ask")]) {
      assert.deepStrictEqual(modeOf("local", consent), { _tag: "On", send: false })
      assert.isFalse(wantsPlace("local", consent))
    }
  })

  it("ask waits for an answer given under ask", () => {
    assert.deepStrictEqual(modeOf("ask", none), { _tag: "Asking" })
    assert.deepStrictEqual(modeOf("ask", said("send", "on")), { _tag: "Asking" })
    assert.deepStrictEqual(modeOf("ask", said("send", "ask")), sends)
    assert.deepStrictEqual(modeOf("ask", said("dont_send", "ask")), { _tag: "Off" })
  })

  it("on sends outside the EU only, and in the EU after a yes", () => {
    assert.deepStrictEqual(modeOf("on", none), { _tag: "Unplaced" })
    assert.deepStrictEqual(modeOf("on", { place: "outside", answer: null }), sends)
    assert.deepStrictEqual(modeOf("on", { place: "eu", answer: null }), { _tag: "Asking" })
    assert.deepStrictEqual(modeOf("on", said("send", "on", "eu")), sends)
    assert.deepStrictEqual(modeOf("on", said("dont_send", "ask", "outside")), { _tag: "Off" })
  })

  it("places an install in the EU for good", () => {
    assert.strictEqual(placedBy(null, "outside"), "outside")
    assert.strictEqual(placedBy("outside", "eu"), "eu")
    assert.strictEqual(placedBy("outside", "unplaced"), "eu")
    assert.strictEqual(placedBy("eu", "outside"), "eu")
    assert.isTrue(wantsPlace("on", { place: "outside", answer: null }))
    assert.isFalse(wantsPlace("on", { place: "eu", answer: null }))
  })
})

describe("telemetry's small parts", () => {
  it("names ISO weeks from Monday to Monday in UTC", () => {
    assert.strictEqual(weekOf(Date.UTC(2026, 10, 29, 23, 59)).name, "2026-W48")
    assert.strictEqual(weekOf(Date.UTC(2026, 10, 30)).name, "2026-W49")
    assert.strictEqual(weekOf(Date.UTC(2027, 0, 1)).name, "2026-W53")
    assert.strictEqual(weekOf(Date.UTC(2025, 11, 29)).name, "2026-W01")
    assert.strictEqual(weekBefore(weekOf(Date.UTC(2027, 0, 5))).name, "2026-W53")
  })

  it("keeps a release and drops the commit", () => {
    assert.deepStrictEqual(releaseOf("v0.3.1"), { version: "v0.3.1", ahead: false })
    assert.deepStrictEqual(releaseOf("v0.3.1-4-gabcdef0"), { version: "v0.3.1", ahead: true })
    assert.deepStrictEqual(releaseOf("gabcdef0"), { version: "dev", ahead: false })
  })

  it("keeps eight CLI versions", () => {
    const top = topVersions(Object.fromEntries([...Array.from({ length: 10 }, (_, i) => [`v0.0.${i}`, i + 1] as const), ["other", 5]]))
    assert.strictEqual(Object.keys(top).length, 9)
    assert.strictEqual(top["other"], 5 + 1 + 2)
  })

  it("lists every ceremony refusal", () => {
    assert.deepStrictEqual([...ceremonyRefusals].sort(), Object.keys(vaultErrorCodes).sort())
  })
})
