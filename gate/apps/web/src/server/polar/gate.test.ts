// The Polar gate through the authorize flow: the default modes, the answers
// Polar's SDKs read, a held refund approved once, what the re-check stops,
// what a refund grant covers, and a "from now on" rule.
import { type AuthorizeRequest, type AuthorizeResponse, sentenceText } from "@scro/core"
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { Duration, Effect, Fiber, Redacted, Schema } from "effect"
import { TestClock } from "effect/testing"
import { afterEach, vi } from "vitest"
import { approvalDetail, approve, begin, newAuthenticator, pendingApprovals, runOutHold, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { polarCall, polarCredential, polarIds, testPolar, testPolarGate, withPolarGate } from "../../../test/polar-gate"
import { chooseRoute, stopAskingRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"
import { getPolicy } from "../policy/handlers"
import { brokerPolarResolver } from "./read-through"

const flow = handlerFor(testPolarGate)
const layer = () => worldLayer(new TestWorld(), undefined, withPolarGate)

const decide = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, new AbortController().signal)
    return yield* flow.answer(call, outcome)
  })

const PolarError = Schema.fromJsonString(Schema.Struct({ error: Schema.Literals(["ScroDenied", "ScroApprovalPending"]), detail: Schema.String }))

const refusal = (answer: AuthorizeResponse) => {
  if (answer.decision !== "deny") return assert.fail("the call was allowed")
  const { error, detail } = Schema.decodeUnknownSync(PolarError)(answer.body)
  assert.strictEqual(error === "ScroApprovalPending", answer.pending_approval)
  return { status: answer.status, error, detail }
}

const denied = (call: AuthorizeRequest) => Effect.map(decide(call), refusal)

/** The refusal of a `call` that asks, held to its end. */
const refused = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(decide(call))
    yield* runOutHold()
    return refusal(yield* Fiber.join(held))
  })

const refund = (amount = 1250, path = "/v1/refunds/") => polarCall("POST", path, { order_id: polarIds.order, reason: "customer_request", amount })
const cancel = polarCall("PATCH", `/v1/subscriptions/${polarIds.subscription}`, { cancel_at_period_end: true })

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

beforeEach(() => testPolar.reset())

describe("the Polar gate", () => {
  it.effect("lets reads and usage through, and answers a refusal as Polar answers an error", () =>
    Effect.gen(function* () {
      for (const call of [polarCall("GET", "/v1/orders/?limit=5"), polarCall("POST", "/v1/events/ingest", { events: [] }), polarCall("GET", "/v1/webhooks/endpoints", undefined, { "polar-version": "2027-01" })]) {
        assert.strictEqual((yield* decide(call)).decision, "allow", call.url)
      }
      const refusals: ReadonlyArray<readonly [AuthorizeRequest, string]> = [
        [polarCall("GET", "/v1/webhooks/endpoints"), "scro: before version 2027-01, Polar answers a webhook endpoint with its signing secret. Send the header Polar-Version: 2027-01, which leaves it out"],
        [polarCall("POST", "/v1/webhooks/endpoints", {}), "scro: changing webhook endpoints is not allowed through scro: Polar answers with a signing secret. Ask the person to do it in the Polar dashboard, or use the sandbox."],
        [polarCall("POST", "/v1/payouts/", {}), "scro: payouts are not allowed through scro. Ask the person to do it in the Polar dashboard."],
        [refund(5001), `scro: order ${polarIds.order} has 50.00 USD left to refund, less than 50.01 USD. Send amount 5000 or less`],
      ]
      for (const [call, detail] of refusals) assert.deepStrictEqual(yield* denied(call), { status: 403, error: "ScroDenied", detail })
    }).pipe(Effect.provide(layer())),
  )

  it.effect("holds a refund with one read, opens with this request only, and lets it through once", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const answer = yield* refused(refund())
      assert.strictEqual(testPolar.reads, 1)
      const [id = ""] = yield* pendingApprovals(browser)
      assert.deepStrictEqual([answer.status, answer.error], [403, "ScroApprovalPending"])
      assert.include(answer.detail, `scro: refund 12.50 USD on order ${polarIds.order} is waiting for approval`)
      assert.include(answer.detail, `(approval ${id})`)
      assert.notInclude(answer.detail, "Ada")
      assert.lengthOf(world.notices, 1)
      assert.include(world.notices[0], "Refund an order: ")
      assert.include(world.notices[0], polarIds.order)
      assert.notInclude(world.notices[0], "Ada")

      const detail = yield* approvalDetail(browser, id)
      assert.strictEqual(sentenceText(detail.parts ?? []), "refund 12.50 USD to Ada Example")
      assert.isNull(detail.options?.forAWhile?.preselected)
      assert.isNull(detail.options?.stopAsking)
      assert.deepStrictEqual(detail.options?.forAWhile?.widths.map((w) => [w.key, w.chip, w.cap, w.reach]), [
        ["customer", "Ada Example", { minutes: 60, uses: 10 }, "refund up to 12.50 USD each to Ada Example, at most 125.00 USD in total"],
        ["anyCustomer", "Any customer", { minutes: 60, uses: 10 }, "refund up to 12.50 USD each to any customer, at most 125.00 USD in total"],
      ])
      const begun = yield* begin("approval.begin", { approval_id: id })
      assert.strictEqual(begun._tag, "Success")

      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      assert.strictEqual((yield* decide(refund())).decision, "allow")
      assert.strictEqual((yield* refused(refund())).error, "ScroApprovalPending")
    }).pipe(Effect.provide(worldLayer(world, undefined, withPolarGate)))
  })

  it.effect("spends no approval once the order was refunded another way", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* refused(refund())
      const [id = ""] = yield* pendingApprovals(browser)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      testPolar.order = { ...testPolar.order, refunded_amount: 1250, refundable_amount: 3750 }
      const answer = yield* denied(refund())
      assert.strictEqual(answer.error, "ScroDenied")
      assert.include(answer.detail, "its refunded amount was 0 and is now 1250")
      assert.strictEqual((yield* refused(refund())).error, "ScroApprovalPending")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("covers later refunds of the customer up to the approved amount with a grant", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* refused(refund())
      const [id = ""] = yield* pendingApprovals(browser)
      const chosen = { width: "customer", minutes: 60, uses: 10 }
      assert.strictEqual((yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen })).status, 200)
      assert.strictEqual((yield* approve(browser, phone, id, chosen)).status, 200)
      assert.strictEqual((yield* decide(refund())).decision, "allow")
      assert.strictEqual((yield* decide(refund(900))).decision, "allow")
      assert.strictEqual((yield* refused(refund(1251))).error, "ScroApprovalPending")
      testPolar.order = { ...testPolar.order, customer_id: "00000000-0000-4000-8000-000000000099" }
      assert.strictEqual((yield* refused(refund(900))).error, "ScroApprovalPending")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("signs a rule from now on for one product, which leaves out a resume", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* refused(cancel)
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(detail.options?.stopAsking?.reaches.map((r) => [r.reach, r.chip]), [["customer", "Ada Example"], ["product", "Pro plan"]])
      const draft = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId: id, reach: "product", machine: "everyMachine" })
      assert.strictEqual(draft.status, 200, JSON.stringify(draft.body))
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
      assert.strictEqual((yield* decide(cancel)).decision, "allow")
      assert.strictEqual((yield* refused(polarCall("PATCH", `/v1/subscriptions/${polarIds.subscription}`, { resume: true }))).error, "ScroApprovalPending")
      assert.strictEqual((yield* browser.get(getPolicy, "/api/policy?gate=polar")).status, 200)
    }).pipe(Effect.provide(layer())),
  )
})

describe("the Polar lookups", () => {
  afterEach(() => vi.unstubAllGlobals())

  it.effect("passes on when a spent rate limit frees up", () =>
    Effect.gen(function* () {
      vi.stubGlobal("fetch", async () => Response.json({ status: 429, headers: { "retry-after": "30" }, body_b64: "", credential_stamp: "5b".repeat(16) }))
      yield* TestClock.adjust("1 second")
      const resolver = brokerPolarResolver({ target: { _tag: "Tcp", url: new URL("http://127.0.0.1:1/v1/fetch") }, secret: Redacted.make("s"), timeout: Duration.seconds(1) })
      const answer = yield* resolver.fetch(polarCredential, `https://api.polar.sh/v1/orders/${polarIds.order}`)
      assert.deepStrictEqual([answer.status, answer.retryAt], [429, 31_000])
    }),
  )
})
