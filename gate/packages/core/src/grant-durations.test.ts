import { assert, describe, it } from "@effect/vitest"
import { Result, Schema } from "effect"
import { defaultGrantDurations, GrantDurations, grantDurationsChange, grantDurationsOf } from "./grant-durations"

const accepts = (value: unknown) => Result.isSuccess(Schema.decodeUnknownResult(GrantDurations)(value))

describe("GrantDurations (C-policy-grant-durations)", () => {
  it("takes 1 to 8 ascending whole minutes from 1 to 24 h", () => {
    assert.isTrue(accepts([1]))
    assert.isTrue(accepts([5, 30, 1440]))
    assert.isTrue(accepts([1, 2, 3, 4, 5, 6, 7, 8]))
    assert.isTrue(accepts(defaultGrantDurations))
  })

  it("refuses an empty or long list, a repeat, a descending list and a duration that is not whole minutes up to 24 h", () => {
    for (const bad of [[], [1, 2, 3, 4, 5, 6, 7, 8, 9], [15, 15], [60, 15], [0], [-5], [1441], [1.5], ["15"], 15, null]) assert.isFalse(accepts(bad), JSON.stringify(bad))
  })

  it("names a change of what is offered, and none when the defaults are written out", () => {
    assert.deepStrictEqual(grantDurationsOf({}), [15, 60, 240, 480, 1440])
    assert.isUndefined(grantDurationsChange({}, { grantDurations: defaultGrantDurations }))
    assert.deepStrictEqual(grantDurationsChange({ grantDurations: [30] }, {}), { before: [30], after: [15, 60, 240, 480, 1440] })
  })
})
