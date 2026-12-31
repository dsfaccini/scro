import { assert, describe, it } from "vitest"
import { endsAbout, hasCustomDuration, parseDurationInput, timeRowPresets } from "./duration"

describe("duration helpers", () => {
  it("applies the unified cap-visibility rule (drop custom input when cap equals largest quick preset)", () => {
    assert.isFalse(hasCustomDuration(15))
    assert.isFalse(hasCustomDuration(60))
    assert.isTrue(hasCustomDuration(90))
    assert.isTrue(hasCustomDuration(1440))
    assert.deepStrictEqual(timeRowPresets(60), [15, 60, 240, 480, 1440])
    assert.deepStrictEqual(timeRowPresets(90), [15, 60, 90, 240, 480, 1440])
    assert.deepStrictEqual(timeRowPresets(90, [30, 120]), [30, 90, 120])
  })

  it("parses unit strings, clock end times, and refuses over-cap inputs", () => {
    const now = new Date(2026, 11, 20, 17, 0).getTime()
    assert.deepStrictEqual(parseDurationInput("90m", 1440, { now }), { _tag: "Minutes", minutes: 90, kind: "duration" })
    assert.deepStrictEqual(parseDurationInput("2h30m", 1440, { now }), { _tag: "Minutes", minutes: 150, kind: "duration" })
    assert.deepStrictEqual(parseDurationInput("18:40", 1440, { now }), { _tag: "Minutes", minutes: 100, kind: "clock" })
    const overClock = parseDurationInput("16:00", 120, { now })
    assert.strictEqual(overClock._tag, "Refused")
    if (overClock._tag === "Refused") assert.include(overClock.error, "at most 2 h")
    assert.deepStrictEqual(parseDurationInput("2h", 60, { now }), { _tag: "Refused", error: "At most 1 h." })
    assert.deepStrictEqual(parseDurationInput("18:40", 1440, { now, allowClock: false })._tag, "Refused")
  })

  it("reads a bare number in the cap's unit, and refuses one over the cap by naming the cap", () => {
    const minutes = (text: string, cap: number) => {
      const parsed = parseDurationInput(text, cap)
      return parsed._tag === "Minutes" ? parsed.minutes : parsed._tag === "Refused" ? parsed.error : ""
    }
    assert.strictEqual(minutes("37", 60), 37)
    assert.strictEqual(minutes(" 1,5 ", 1440), 90)
    assert.strictEqual(minutes("24", 1440), 1440)
    assert.strictEqual(minutes("24.001", 1440), "At most 24 h.")
    assert.strictEqual(minutes("", 60), "")
    assert.strictEqual(minutes("61", 60), "At most 1 h.")
    assert.strictEqual(minutes("25", 1440), "At most 24 h.")
    assert.strictEqual(minutes("0", 60), "Type a number of minutes, at most 1 h.")
    assert.strictEqual(minutes("-3", 1440), "Type a number of hours, at most 24 h.")
  })

  it("names the day of an end that is not today", () => {
    const evening = new Date(2026, 11, 12, 22, 30).getTime()
    assert.notMatch(endsAbout(60, evening), /Dec/)
    assert.match(endsAbout(240, evening), /13 Dec|Dec 13/)
  })
})
