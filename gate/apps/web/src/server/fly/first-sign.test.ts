// A never-signed gate's first policy version (`base: null`): the vault
// ceremony outlives a careful first read. Regression: the 5-minute ceremony
// TTL expired between `policy.begin` and the passkey tap, so the first sign
// refused `ceremony_gone` and nothing installed.
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { TestClock } from "effect/testing"
import { begin, decode, setUpPhone, tap, TestWorld, vaultCall, worldLayer } from "../../../test/harness"
import { withFlyGate } from "../../../test/fly-gate"
import { sha256Base64Url } from "../crypto"
import { createPolicyDraft, getPolicy } from "../policy/handlers"

const firstPolicy = {
  rules: [
    { action: "read", mode: "allow" },
    { action: "app.write", app: "myapp-gate", when: { agent: "release-agent" }, mode: "allow" },
  ],
  grantCaps: [],
}

describe("a never-signed gate's first sign", () => {
  it.effect("finishes after a read longer than the old 5-minute ceremony life", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* setUpPhone
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "fly", base: null, policy: firstPolicy })
      assert.strictEqual(draft.status, 200, JSON.stringify(draft.body))
      const { draftId } = yield* decode(Schema.Struct({ draftId: Schema.String }))(draft)
      const begun = Result.getOrThrow(yield* begin("policy.begin", { draft_id: draftId }))
      // The person reads the first version's warnings and edits, then taps:
      // slower than the 5-minute ceremony life, inside the policy ceremony's.
      yield* TestClock.adjust(6 * 60 * 1000)
      const assertion = yield* tap(phone, sha256Base64Url(begun.model.signed.change))
      const finished = yield* vaultCall("policy.finish", { ceremony_id: begun.ceremony_id, confirm_loosening: true, assertion })
      assert.strictEqual(finished.status, 200, JSON.stringify(finished.body))
      const after = yield* browser.get(getPolicy, "/api/policy?gate=fly")
      const body = yield* decode(Schema.Struct({ version: Schema.NullOr(Schema.Int) }))(after)
      assert.strictEqual(body.version, 1)
    }).pipe(Effect.provide(worldLayer(new TestWorld(), undefined, withFlyGate))),
  )
})
