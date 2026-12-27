import { assert, describe, it } from "@effect/vitest"
import {
  cloudflareDefaultPolicy,
  cloudflareStoreChoiceActions,
  type CloudflarePolicy,
  withCloudflareStoreChoice,
} from "@scro/core/cloudflare"
import { Effect, Schema } from "effect"
import { withCloudflareGate } from "../../../test/cloudflare-gate"
import { brokerSecret, newAuthenticator, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { createPolicyDraft } from "../policy/handlers"
import { cloudflareStoreChoiceState } from "./store-choice"

const accountA = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
const accountB = "9a7806061c88ada191ed06f989cc3dac"

const StoreChoiceAnswer = Schema.Struct({
  account: Schema.String,
  allows: Schema.Boolean,
  policy_version: Schema.NullOr(Schema.Int),
})

const layer = () => worldLayer(new TestWorld(), undefined, withCloudflareGate)

const callEndpoint = (query: string, auth: string | null = `Bearer ${brokerSecret}`) =>
  cloudflareStoreChoiceState(
    new Request(`http://localhost:3000/v1/internal/cloudflare/store-choice${query}`, {
      method: "GET",
      headers: auth === null ? {} : { authorization: auth },
    }),
  )

describe("GET /v1/internal/cloudflare/store-choice", () => {
  it.effect("enforces seam bearer auth and validates account id", () =>
    Effect.gen(function* () {
      const noAuth = yield* callEndpoint(`?account=${accountA}`, null)
      assert.strictEqual(noAuth.status, 401)
      const badAuth = yield* callEndpoint(`?account=${accountA}`, "Bearer wrong")
      assert.strictEqual(badAuth.status, 401)
      const missingAccount = yield* callEndpoint("")
      assert.strictEqual(missingAccount.status, 400)
      const badAccount = yield* callEndpoint("?account=not-hex")
      assert.strictEqual(badAccount.status, 400)
      const dupAccount = yield* callEndpoint(`?account=${accountA}&account=${accountB}`)
      assert.strictEqual(dupAccount.status, 400)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("reports default policy asks, then active policy allows after signing store-choice rules", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)

      // Before any Cloudflare policy is signed, defaults ask and policy_version is null.
      const before = yield* callEndpoint(`?account=${accountA}`)
      assert.strictEqual(before.status, 200)
      assert.strictEqual(before.headers.get("cache-control"), "no-store")
      const beforeBody = Schema.decodeUnknownSync(StoreChoiceAnswer)(yield* Effect.promise(() => before.json()))
      assert.deepStrictEqual(beforeBody, { account: accountA, allows: false, policy_version: null })

      // Sign a narrower machine-scoped policy: still does not allow for every machine.
      const machineOnly: CloudflarePolicy = {
        ...cloudflareDefaultPolicy,
        rules: [
          ...cloudflareDefaultPolicy.rules,
          ...cloudflareStoreChoiceActions.map((action) => ({ action, account: accountA, when: { agent: "buildbox" }, mode: "allow" }) satisfies CloudflarePolicy["rules"][number]),
        ],
      }
      const d1 = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "cloudflare", base: null, policy: machineOnly })
      assert.strictEqual((yield* signDraft(phone, d1, true)).status, 200)

      const narrow = yield* callEndpoint(`?account=${accountA}`)
      assert.strictEqual(narrow.status, 200)
      const narrowBody = Schema.decodeUnknownSync(StoreChoiceAnswer)(yield* Effect.promise(() => narrow.json()))
      assert.deepStrictEqual(narrowBody, { account: accountA, allows: false, policy_version: 1 })

      // Sign the store choice on accountA: now allows on accountA (v2), still asks on accountB.
      const allowedPolicy = withCloudflareStoreChoice(machineOnly, accountA)
      const d2 = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "cloudflare", base: 1, policy: allowedPolicy })
      assert.strictEqual((yield* signDraft(phone, d2, true)).status, 200)

      const afterA = yield* callEndpoint(`?account=${accountA}`)
      assert.strictEqual(afterA.status, 200)
      const afterABody = Schema.decodeUnknownSync(StoreChoiceAnswer)(yield* Effect.promise(() => afterA.json()))
      assert.deepStrictEqual(afterABody, { account: accountA, allows: true, policy_version: 2 })

      const afterB = yield* callEndpoint(`?account=${accountB}`)
      assert.strictEqual(afterB.status, 200)
      const afterBBody = Schema.decodeUnknownSync(StoreChoiceAnswer)(yield* Effect.promise(() => afterB.json()))
      assert.deepStrictEqual(afterBBody, { account: accountB, allows: false, policy_version: 2 })

      // Narrower zone ask override alongside store-choice rules must report allows: false.
      const withZoneAsk: CloudflarePolicy = {
        ...allowedPolicy,
        rules: [...allowedPolicy.rules, { action: "dns.record_write", account: accountA, zone: "prod.example.com", mode: "ask" }],
      }
      const d3 = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "cloudflare", base: 2, policy: withZoneAsk })
      assert.strictEqual((yield* signDraft(phone, d3, true)).status, 200)

      const restrictedA = yield* callEndpoint(`?account=${accountA}`)
      assert.strictEqual(restrictedA.status, 200)
      const restrictedABody = Schema.decodeUnknownSync(StoreChoiceAnswer)(yield* Effect.promise(() => restrictedA.json()))
      assert.deepStrictEqual(restrictedABody, { account: accountA, allows: false, policy_version: 3 })

      // Same-scope deny override on accountA must also report allows: false.
      const withSameScopeDeny: CloudflarePolicy = {
        ...allowedPolicy,
        rules: [...allowedPolicy.rules, { action: "worker.deploy", account: accountA, mode: "deny" }],
      }
      const d4 = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "cloudflare", base: 3, policy: withSameScopeDeny })
      assert.strictEqual((yield* signDraft(phone, d4, true)).status, 200)

      const deniedA = yield* callEndpoint(`?account=${accountA}`)
      assert.strictEqual(deniedA.status, 200)
      const deniedABody = Schema.decodeUnknownSync(StoreChoiceAnswer)(yield* Effect.promise(() => deniedA.json()))
      assert.deepStrictEqual(deniedABody, { account: accountA, allows: false, policy_version: 4 })
    }).pipe(Effect.provide(layer())),
  )
})
