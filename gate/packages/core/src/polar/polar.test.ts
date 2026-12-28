/**
 * The Polar gate module over a fake of Polar's single-item reads: how each
 * route and body is classified and refused, what the lookups show, what a
 * rule and a grant match, and what the re-check compares.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import type { JsonObject } from "../render-model"
import {
  applyPolarEdits,
  buildPolarIntent,
  checkedPolarGrant,
  classifyPolar,
  coveringPolarGrants,
  evaluatePolar,
  gatherPolarIntent,
  isPolarHighImpact,
  polarActionNames,
  type PolarActionName,
  polarActions,
  polarAgentProposalIssue,
  polarAgentSummary,
  polarApprovalContext,
  type PolarCallAction,
  polarDefaultPolicy,
  type PolarGrant,
  polarGrantContains,
  polarGrantCovers,
  polarGrantOffer,
  polarGrantReach,
  type PolarGrantScope,
  polarGrantScopeOf,
  polarGrantWidthsFor,
  type PolarIntent,
  polarNoGrantReason,
  PolarPolicy,
  polarPolicyChangePresentation,
  polarPolicyDiff,
  polarPresenter,
  polarRecheckDifference,
  PolarResolver,
  polarRoutes,
  PolarRule,
  polarRuleText,
  polarStandingDenyKey,
  polarStopAskingDrafts,
} from "./index"

const credential = "polar-k3n9x2ab"
const id = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`
const orderId = id(1)
const subOrderId = id(2)
const draftId = id(3)
const subscriptionId = id(4)
const customerId = id(5)
const productId = id(6)
const newProductId = id(7)
const benefitId = id(8)
const discountId = id(9)
const yenOrderId = id(10)
const itemId = id(11)

const customer = { id: customerId, name: "Ada Example", email: "ada@example.com" }
const order = (more: JsonObject): JsonObject => ({
  id: orderId, status: "paid", total_amount: 6000, due_amount: 0, refunded_amount: 0, refundable_amount: 5000, currency: "usd", created_at: "2026-12-01T10:00:00Z",
  customer_id: customerId, product_id: productId, subscription_id: null, description: "Pro", customer, product: { name: "Pro" }, ...more,
})
const items: Readonly<Record<string, JsonObject>> = {
  [`orders/${orderId}`]: order({}),
  [`orders/${subOrderId}`]: order({ id: subOrderId, status: "partially_refunded", subscription_id: subscriptionId, refunded_amount: 1000, refundable_amount: 4000 }),
  [`orders/${draftId}`]: order({ id: draftId, status: "draft", due_amount: 6000, refundable_amount: 0 }),
  [`orders/${yenOrderId}`]: order({ id: yenOrderId, currency: "jpy" }),
  [`subscriptions/${subscriptionId}`]: {
    id: subscriptionId, status: "active", customer_id: customerId, product_id: productId, amount: 1900, currency: "usd", recurring_interval: "month",
    current_period_end: "2027-01-15T00:00:00Z", cancel_at_period_end: false, seats: 5, customer, product: { name: "Pro" },
  },
  [`disputes/${itemId}`]: { id: itemId, status: "needs_response", amount: 5000, tax_amount: 1000, currency: "usd", reason: "fraudulent", order_id: orderId, customer },
  [`customers/${customerId}`]: customer,
  "customers/external/user_7": customer,
  [`customers/${customerId}/state`]: { active_subscriptions: [{ amount: 1900, currency: "usd", recurring_interval: "month" }] },
  [`products/${productId}`]: { id: productId, name: "Pro" },
  [`products/${newProductId}`]: { id: newProductId, name: "Team", prices: [{ amount_type: "fixed", price_amount: 9900, price_currency: "usd" }] },
  [`benefits/${benefitId}`]: { id: benefitId, description: "Private repo", type: "github_repository" },
  [`discounts/${discountId}`]: { id: discountId, name: "Launch", code: "LAUNCH" },
  [`meters/${itemId}`]: { id: itemId, name: "Tokens" },
  [`custom-fields/${itemId}`]: { id: itemId, name: "Company" },
  [`checkout-links/${itemId}`]: { id: itemId, label: null, products: [{ name: "Pro" }] },
  [`license-keys/${itemId}`]: { id: itemId, status: "granted", benefit_id: benefitId, customer_id: customerId, customer, key: "SECRET-KEY" },
}

interface Sent {
  readonly method: string
  readonly path: string
  readonly body?: JsonObject | string
  readonly headers?: Readonly<Record<string, string>>
  readonly truncated?: boolean
}

const callOf = ({ method, path, body = "", headers = {}, truncated = false }: Sent): AuthorizeRequest => ({
  request_id: "req_1",
  gate: "polar",
  agent_id: "zeppelin-claude",
  agent_addr: "198.51.100.7",
  credential_ids: [credential],
  credential_stamps: { [credential]: "a".repeat(32) },
  method,
  url: `https://api.polar.sh${path}`,
  headers: { "content-type": "application/json", ...headers },
  body_b64: Base64Url.encode(utf8(typeof body === "string" ? body : JSON.stringify(body))).replaceAll("=", ""),
  body_truncated: truncated,
  body_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  signing: null,
})

const run = (sent: Sent, overrides: Readonly<Record<string, JsonObject>> = {}, answer: { readonly status: number; readonly retryAt?: number } = { status: 200 }) => {
  const reads: Array<string> = []
  const all = { ...items, ...overrides }
  const resolver = PolarResolver.of({
    fetch: (_credential, url) =>
      Effect.sync(() => {
        const path = url.replace("https://api.polar.sh/v1/", "")
        reads.push(path)
        const found = all[path]
        return { ...answer, status: found === undefined ? 404 : answer.status, body: utf8(JSON.stringify(found ?? {})) }
      }),
  })
  const result = Effect.runSync(Effect.result(classifyPolar(callOf(sent))).pipe(Effect.provideService(PolarResolver, resolver)))
  return { result, reads }
}

const classified = (sent: Sent, overrides?: Readonly<Record<string, JsonObject>>): ReadonlyArray<PolarCallAction> => {
  const { result } = run(sent, overrides)
  if (Result.isFailure(result)) throw new Error(result.failure.message)
  return result.success.actions
}
const one = (sent: Sent, overrides?: Readonly<Record<string, JsonObject>>): PolarCallAction => {
  const [only, second] = classified(sent, overrides)
  if (only === undefined || second !== undefined) throw new Error("expected one action")
  return only
}
const refusal = (sent: Sent, overrides?: Readonly<Record<string, JsonObject>>, answer?: { readonly status: number; readonly retryAt?: number }): string => {
  const { result } = run(sent, overrides, answer)
  if (Result.isSuccess(result)) throw new Error(`classified as ${result.success.actions.map((a) => a.action).join()}`)
  return result.failure.message
}

const refundOf = (more: JsonObject = {}, path = "/v1/refunds/"): Sent => ({ method: "POST", path, body: { order_id: orderId, reason: "customer_request", amount: 1250, ...more } })
const patch = (body: JsonObject): Sent => ({ method: "PATCH", path: `/v1/subscriptions/${subscriptionId}`, body })
const post = (path: string, body: JsonObject = {}): Sent => ({ method: "POST", path, body })

const intentOf = (sent: Sent, policy: PolarPolicy = polarDefaultPolicy, overrides?: Readonly<Record<string, JsonObject>>): PolarIntent => {
  const call = callOf(sent)
  const decision = evaluatePolar(policy, { agentId: call.agent_id, actions: classified(sent, overrides) })
  const gathered = Effect.runSync(gatherPolarIntent(call, decision))
  return buildPolarIntent({ call, url: call.url, decision, gathered, credential: { id: credential }, bodyHmac: "b".repeat(64) })
}
const factsOf = (intent: PolarIntent): Readonly<Record<string, string>> => Object.fromEntries(intent.facts.map((f) => [f.label, f.value]))

const policyWith = (...rules: ReadonlyArray<PolarRule>): PolarPolicy => ({ ...polarDefaultPolicy, rules: [...polarDefaultPolicy.rules, ...rules] })
const modeOf = (policy: PolarPolicy, sent: Sent) => evaluatePolar(policy, { agentId: "zeppelin-claude", actions: classified(sent) }).mode

/** One real request for each action. */
const samples: Readonly<Record<PolarActionName, Sent>> = {
  read: { method: "GET", path: "/v1/orders/?page=2" },
  "catalog.create": post("/v1/products/", { name: "Pro" }),
  "checkout.write": post("/v1/checkouts/", { products: [productId] }),
  "order.draft": post("/v1/orders/", { customer_id: customerId, product_id: productId }),
  "usage.ingest": post("/v1/events/ingest", { events: [] }),
  "customer.create": post("/v1/customers/", { email: "new@example.com" }),
  "refund.create": refundOf(),
  "order.charge": post(`/v1/orders/${draftId}/finalize`),
  "dispute.accept": post(`/v1/disputes/${itemId}/accept`),
  "subscription.cancel": patch({ cancel_at_period_end: true }),
  "subscription.pause": patch({ pause_at_period_end: true }),
  "subscription.revoke": { method: "DELETE", path: `/v1/subscriptions/${subscriptionId}` },
  "subscription.change": patch({ product_id: newProductId, proration_behavior: "invoice" }),
  "subscription.annotate": patch({ metadata: { team: "a" } }),
  "customer.update": { method: "PATCH", path: `/v1/customers/${customerId}`, body: { name: "Ada" } },
  "customer.delete": { method: "DELETE", path: `/v1/customers/${customerId}` },
  "entitlement.grant": post("/v1/benefit-grants/", { customer_id: customerId, benefit_id: benefitId }),
  "entitlement.revoke": { method: "DELETE", path: `/v1/customer-seats/${itemId}` },
  "catalog.change": { method: "PATCH", path: `/v1/products/${productId}`, body: { name: "Pro 2" } },
  "catalog.publish": post("/v1/catalogs/main/publish"),
  "discount.write": post("/v1/discounts/", { name: "Launch", type: "percentage", basis_points: 1000 }),
  "organization.write": { method: "PATCH", path: `/v1/organizations/${itemId}`, body: { name: "Acme" } },
  "webhook.read": { method: "GET", path: "/v1/webhooks/endpoints", headers: { "polar-version": "2027-01" } },
  "webhook.write": post("/v1/webhooks/endpoints", { url: "https://example.com" }),
  "customer_session.create": post("/v1/customer-sessions/", { customer_id: customerId }),
  "token.mint": { method: "GET", path: "/v1/organization-access-tokens/" },
  "payout.write": post("/v1/payouts/"),
}

describe("classifyPolar", () => {
  it("classifies a real request for every action, at its default mode, with at most two reads", () => {
    const allowed = ["read", "catalog.create", "checkout.write", "order.draft", "usage.ingest", "customer.create", "subscription.annotate", "webhook.read"]
    const locked = ["webhook.write", "customer_session.create", "token.mint", "payout.write"]
    for (const action of polarActionNames) {
      const { reads } = run(samples[action])
      assert.strictEqual(one(samples[action]).action, action)
      assert.isAtMost(reads.length, 2, action)
      assert.strictEqual(modeOf(polarDefaultPolicy, samples[action]), allowed.includes(action) ? "allow" : locked.includes(action) ? "deny" : "ask", action)
      assert.strictEqual(polarActions[action].locked, locked.includes(action), action)
    }
  })

  it("reads at most two single items for every write route", () => {
    for (const route of polarRoutes) {
      const path = `/v1/${route.pattern.replace("external/*", "external/user_7").replace("subscriptions/*", `subscriptions/${subscriptionId}`).replace("customers/*", `customers/${customerId}`).replace("products/*", `products/${productId}`).replace("benefits/*", `benefits/${benefitId}`).replace("discounts/*", `discounts/${discountId}`).replace("orders/*/finalize", `orders/${draftId}/finalize`).replaceAll("**", "stripe/start").replaceAll("*", itemId)}`
      const bodies: Readonly<Record<string, JsonObject>> = {
        "POST refunds": { order_id: orderId, reason: "other", amount: 1 },
        "PATCH subscriptions/*": { product_id: newProductId, discount_id: discountId, seats: 3 },
        "POST subscriptions": { external_customer_id: "user_7", product_id: productId },
        "POST benefit-grants": { customer_id: customerId, benefit_id: benefitId },
        "POST customer-meters/credits": { customer_id: customerId, meter_id: itemId, units: 5 },
      }
      const { result, reads } = run({ method: route.method, path, body: bodies[`${route.method} ${route.pattern}`] ?? {} })
      assert.isTrue(Result.isSuccess(result), `${route.method} ${path}: ${Result.isFailure(result) ? result.failure.message : ""}`)
      assert.isAtMost(reads.length, 2, path)
      for (const read of reads) assert.match(read, /^[a-z-]+\/(?:external\/)?[\w-]+(?:\/state)?$/)
    }
  })

  it("refuses a write no row names, another host, and a path in another case", () => {
    assert.include(refusal(post("/v1/something-new")), "does not know the Polar route POST /v1/something-new")
    assert.include(refusal({ method: "DELETE", path: `/v1/orders/${orderId}` }), "does not know")
    assert.include(refusal(post("/v1/Refunds/", { order_id: orderId })), "does not know")
    assert.include(refusal({ method: "GET", path: "/v2/orders" }), "only /v1/ routes")
    const elsewhere = { ...callOf(samples.read), url: "https://sandbox-api.polar.sh/v1/orders" }
    const result = Effect.runSync(Effect.result(classifyPolar(elsewhere)).pipe(Effect.provideService(PolarResolver, PolarResolver.of({ fetch: () => Effect.die("no read") }))))
    assert.isTrue(Result.isFailure(result))
  })

  it("reads a collection with and without its trailing slash the same way", () => {
    assert.deepStrictEqual(one(refundOf()).targets, one(refundOf({}, "/v1/refunds")).targets)
  })

  it("locks every route below a locked one, in any case", () => {
    assert.strictEqual(one({ method: "PATCH", path: `/v1/webhooks/endpoints/${itemId}/secret` }).action, "webhook.write")
    assert.strictEqual(one(post("/v1/platforms/webhooks/endpoints")).action, "webhook.write")
    assert.strictEqual(one(post(`/v1/organizations/${itemId}/customer-session`)).action, "customer_session.create")
    assert.strictEqual(one(post("/v1/OAuth2/token")).action, "token.mint")
    assert.strictEqual(one({ method: "PATCH", path: `/v1/payout-accounts/${itemId}` }).action, "payout.write")
    assert.strictEqual(one({ method: "GET", path: "/v1/payouts/" }).action, "read")
  })

  it("reads a webhook endpoint only in a version that leaves its secret out", () => {
    const read = (version?: string): Sent => ({ method: "GET", path: `/v1/webhooks/endpoints/${itemId}`, headers: version === undefined ? {} : { "polar-version": version } })
    assert.strictEqual(one(read("2027-01")).action, "webhook.read")
    assert.strictEqual(one(read("2027-06")).action, "webhook.read")
    for (const version of [undefined, "", "2026-10", "2027", "latest", "2027-13", "2027-01 ", "9999"]) assert.include(refusal(read(version)), "Polar-Version: 2027-01")
    assert.include(refusal({ method: "GET", path: "/v1/Webhooks/Endpoints" }), "Polar-Version: 2027-01")
  })

  it("fails closed on a body it cannot read whole", () => {
    const sent = (body: string, truncated = false): Sent => ({ method: "POST", path: "/v1/refunds/", body, truncated })
    assert.include(refusal(sent("{")), "one JSON object")
    assert.include(refusal(sent("[]")), "one JSON object")
    assert.include(refusal(sent(`{"order_id":"${orderId}","amount":1,"amount":5000,"reason":"other"}`)), "a key twice")
    assert.include(refusal(sent(`{"order_id":"${orderId}","am\\u006funt":1,"amount":5000,"reason":"other"}`)), "a key twice")
    assert.include(refusal(sent("{}", true)), "too large")
    assert.include(refusal({ ...samples["subscription.cancel"], body: "{}" }), "nothing to change")
    const deepArray50 = `${"[".repeat(50)}0${"]".repeat(50)}`
    const deepArray4000 = `${"[".repeat(4000)}0${"]".repeat(4000)}`
    const deepObj50 = `${'{"a":'.repeat(50)}0${"}".repeat(50)}`
    const deepObj4000 = `${'{"a":'.repeat(4000)}0${"}".repeat(4000)}`
    assert.include(refusal(sent(deepArray50)), "one JSON object")
    assert.include(refusal(sent(deepArray4000)), "one JSON object")
    assert.include(refusal(sent(deepObj50)), "a key twice")
    assert.include(refusal(sent(deepObj4000)), "a key twice")
  })

  it("refuses an unknown key on a refund, a charge and a subscription change", () => {
    assert.include(refusal(refundOf({ amount_total: 1 })), "\"amount_total\"")
    assert.include(refusal(post(`/v1/orders/${draftId}/finalize`, { amount: 1 })), "\"amount\"")
    assert.include(refusal(patch({ cancel_at_period_end: true, plan: "x" })), "\"plan\"")
    assert.include(refusal(patch({ __proto__x: 1 })), "scro does not know")
  })

  it("refuses a query it does not know on a write", () => {
    assert.include(refusal({ ...refundOf(), path: "/v1/refunds/?force=1" }), "?force=")
    assert.include(refusal({ method: "DELETE", path: `/v1/customers/${customerId}?anonymize=maybe` }), "anonymize must be")
  })

  it("resolves both forms of a customer to one target", () => {
    const byId = one(samples["customer.update"])
    const external = one({ method: "PATCH", path: "/v1/customers/external/user_7", body: { name: "Ada" } })
    assert.strictEqual(byId.targets.customer, customerId)
    assert.strictEqual(external.targets.customer, customerId)
    const rule: PolarRule = { action: "customer.update", customer: customerId, mode: "allow" }
    assert.strictEqual(modeOf(policyWith(rule), { method: "PATCH", path: "/v1/customers/external/user_7", body: { name: "Ada" } }), "allow")
  })

  it("refuses malformed external ids and external-id confusion on subscription and credit writes", () => {
    for (const bad of ["", ".", "..", "a/b", "a\\b", "a?b=1", "a#frag", "a%2fb", "a\nb"]) {
      assert.include(refusal(post("/v1/subscriptions", { external_customer_id: bad, product_id: productId })), "external_customer_id")
    }
    assert.include(refusal(post("/v1/subscriptions", { external_customer_id: 123, product_id: productId })), "external_customer_id must be text")
    assert.include(refusal(post("/v1/subscriptions", { customer_id: customerId, product_id: productId, external_product_id: "pro" })), "external_product_id")
    assert.include(refusal(post("/v1/customer-meters/credits", { customer_id: customerId, external_customer_id: "user_7", meter_id: itemId, units: 5 })), "external ids")
  })

  it("marks an unread events/ingest body as not shown when usage.ingest asks", () => {
    const askUsage = policyWith({ action: "usage.ingest", mode: "ask" })
    const shown = factsOf(intentOf(post("/v1/events/ingest", { events: [{ name: "tok" }] }), askUsage))
    assert.strictEqual(shown["Not shown here"], "body")
  })
})

describe("subscription bodies", () => {
  it("gives each kind of key one action", () => {
    const actions = (body: JsonObject) => classified(patch(body)).map((a) => a.action)
    assert.deepStrictEqual(actions({ seats: 7, metadata: {} }), ["subscription.change", "subscription.annotate"])
    assert.deepStrictEqual(actions({ revoke: true, customer_cancellation_reason: "unused" }), ["subscription.revoke"])
    assert.deepStrictEqual(actions({ seats: 7, cancel_at_period_end: true, pause_at_period_end: false }), ["subscription.change", "subscription.cancel", "subscription.pause"])
    assert.deepStrictEqual(actions({ pending_update: null }), ["subscription.change"])
  })

  it("lets the strictest action decide", () => {
    assert.strictEqual(modeOf(polarDefaultPolicy, patch({ metadata: {}, seats: 1 })), "ask")
    assert.strictEqual(modeOf(policyWith({ action: "subscription.cancel", product: productId, mode: "deny" }), patch({ seats: 1, cancel_at_period_end: true })), "deny")
  })

  it("refuses values Polar's union would read another way", () => {
    for (const body of [{ revoke: false }, { resume: false }, { cancel_at_period_end: "yes" }, { proration_behavior: "later" }, { seats: "5" }, { trial_end: "soon" }, { pending_update: {} }]) refusal(patch(body))
    assert.include(refusal(patch({ external_product_id: "team" })), "product_id")
  })

  it("shows the plan, the seats and when it charges", () => {
    const shown = factsOf(intentOf(patch({ product_id: newProductId, seats: 9, proration_behavior: "invoice" })))
    assert.strictEqual(shown["New plan"], "Team")
    assert.strictEqual(shown["New price"], "99.00 USD")
    assert.strictEqual(shown["Seats"], "5 → 9")
    assert.strictEqual(shown["Charges"], "Now. scro cannot read the amount")
    assert.strictEqual(shown["Price now"], "19.00 USD every month")
    assert.include(factsOf(intentOf(patch({ seats: 9 })))["Charges"] ?? "", "organization's setting")
  })
})

describe("refunds and charges", () => {
  it("shows the amount, what is left, and that the subscription goes on", () => {
    const full = factsOf(intentOf(refundOf({ amount: 5000 })))
    assert.strictEqual(full["Refund"], "50.00 USD plus tax")
    assert.strictEqual(full["Of the order"], "Full refund")
    assert.strictEqual(full["Benefits"], "Kept")
    const part = factsOf(intentOf(refundOf({ order_id: subOrderId, comment: "Sorry" })))
    assert.strictEqual(part["Of the order"], "Partial: 40.00 USD can be refunded")
    assert.strictEqual(part["Already refunded"], "10.00 USD")
    assert.strictEqual(part["Subscription"], "Goes on: the refund does not end it")
    assert.strictEqual(part["Comment"], "Sorry")
    assert.strictEqual(part["Payment fees"], "Polar does not return them")
    assert.strictEqual(factsOf(intentOf(refundOf({ order_id: yenOrderId })))["Refund"], "1250 JPY plus tax")
  })

  it("names the metadata and a comment it cannot show whole", () => {
    assert.strictEqual(factsOf(intentOf(refundOf({ metadata: { a: 1 }, comment: "a\u202eb" })))["Not shown here"], "comment, metadata")
  })

  it("refuses what Polar would refuse, with the reason and the maximum", () => {
    assert.strictEqual(refusal(refundOf({ amount: 5001 })), `order ${orderId} has 50.00 USD left to refund, less than 50.01 USD. Send amount 5000 or less`)
    assert.include(refusal(refundOf({ order_id: draftId })), "nothing left to refund")
    assert.include(refusal(refundOf({ order_id: subOrderId, revoke_benefits: true })), "does not work on a subscription's order")
    assert.include(refusal(post(`/v1/orders/${orderId}/finalize`)), "is paid, and Polar charges only a draft")
    for (const amount of [0, -5, 1.5, "1250"]) assert.include(refusal(refundOf({ amount })), "whole number")
    assert.include(refusal(refundOf({ revoke_benefits: "yes" })), "true or false")
  })

  it("never shows a member that can hold a credential", () => {
    const shown = intentOf(post("/v1/merchant-migrations/stripe/start", { api_key: "sk_live_x", name: "Acme" }))
    assert.notInclude(JSON.stringify(shown), "sk_live_x")
    assert.strictEqual(factsOf(shown)["Not shown here"], "api_key")
  })

  it("names the payment method when the body does", () => {
    assert.strictEqual(factsOf(intentOf(samples["order.charge"]))["Payment method"], "The customer's default")
    assert.strictEqual(factsOf(intentOf(post(`/v1/orders/${draftId}/finalize`, { payment_method_id: itemId })))["Payment method"], itemId)
  })

  it("keeps the customer's name and email out of the targets and the agent's summary", () => {
    const intent = intentOf(refundOf())
    assert.notInclude(JSON.stringify(intent.actions), "ada@example.com")
    assert.notInclude(polarAgentSummary(intent), "Ada")
    assert.include(polarPresenter.approval(intent)[0]?.title ?? "", "Refund 12.50 USD to Ada Example")
  })
})

describe("lookups", () => {
  it("fails closed and says what to do", () => {
    assert.include(refusal(refundOf(), {}, { status: 429, retryAt: Date.UTC(2027, 0, 2, 3, 4, 5) }), "after 2027-01-02 03:04:05 UTC")
    assert.include(refusal(refundOf(), {}, { status: 403 }), "needs the scope orders:read")
    assert.include(refusal(refundOf(), {}, { status: 401 }), "refused the vaulted token")
    assert.include(refusal(refundOf(), {}, { status: 500 }), "Polar answered 500")
    assert.include(refusal(refundOf({ order_id: id(99) })), "no such order")
    assert.include(refusal(refundOf(), { [`orders/${orderId}`]: { id: orderId } }), "unexpected shape")
    assert.include(refusal(refundOf(), { [`orders/${orderId}`]: order({ refundable_amount: 12.5 }) }), "unexpected shape")
    assert.include(refusal(samples["dispute.accept"], { [`disputes/${itemId}`]: { id: itemId, status: "needs_response", amount: 50.5, currency: "usd", order_id: orderId, customer } }), "unexpected shape")
  })

  it("never shows a license key", () => {
    assert.notInclude(JSON.stringify(intentOf(post(`/v1/license-keys/${itemId}/rotate`))), "SECRET-KEY")
  })

  it("tolerates fields it does not know", () => {
    assert.strictEqual(one(refundOf(), { [`orders/${orderId}`]: order({ brand_new: { a: 1 }, product: null, customer: null }) }).action, "refund.create")
  })
})

describe("re-check and standing deny", () => {
  it("asks again when the refunded amount or the status moved", () => {
    const signed = intentOf(refundOf()).actions
    assert.isUndefined(polarRecheckDifference(signed, classified(refundOf())))
    const refunded = classified(refundOf(), { [`orders/${orderId}`]: order({ refunded_amount: 1250, refundable_amount: 3750 }) })
    assert.include(polarRecheckDifference(signed, refunded) ?? "", "its refunded amount was 0 and is now 1250")
    const status = classified(refundOf(), { [`orders/${orderId}`]: order({ status: "partially_refunded" }) })
    assert.include(polarRecheckDifference(signed, status) ?? "", "its status was paid and is now partially_refunded")
  })

  it("keeps a standing deny when only the order's state moved", () => {
    const moved = classified(refundOf(), { [`orders/${orderId}`]: order({ status: "partially_refunded", refunded_amount: 100 }) })
    assert.strictEqual(polarStandingDenyKey("a", classified(refundOf())), polarStandingDenyKey("a", moved))
    assert.notStrictEqual(polarStandingDenyKey("a", classified(refundOf())), polarStandingDenyKey("a", classified(refundOf({ amount: 1 }))))
  })
})

describe("policy", () => {
  it("keeps locked actions and unread targets closed", () => {
    assert.isFalse(Schema.is(PolarRule)({ action: "webhook.write", mode: "allow" }))
    assert.isFalse(Schema.is(PolarRule)({ action: "refund.create", customer: "ada@example.com", mode: "allow" }))
    assert.isFalse(Schema.is(PolarRule)({ action: "read", customer: customerId, mode: "allow" }))
    const allows = policyWith({ action: "entitlement.revoke", customer: customerId, mode: "allow" })
    assert.strictEqual(modeOf(allows, samples["entitlement.revoke"]), "ask")
    assert.strictEqual(modeOf(policyWith({ action: "entitlement.revoke", customer: customerId, mode: "deny" }), samples["entitlement.revoke"]), "deny")
  })

  it("never lets a rule allow a resume, which charges", () => {
    const policy = policyWith({ action: "subscription.pause", product: productId, mode: "allow" })
    assert.strictEqual(modeOf(policy, samples["subscription.pause"]), "allow")
    assert.strictEqual(modeOf(policy, patch({ resume: true })), "ask")
    assert.include(polarRuleText({ action: "subscription.pause", mode: "allow" }), "except resuming")
  })

  it("caps a refund grant at 60 minutes and 10 uses, whatever the policy says", () => {
    const withCap = (action: PolarActionName, minutes: number, uses: number) => Schema.is(PolarPolicy)({ rules: [], grantCaps: [{ action, cap: { minutes, uses } }] })
    for (const action of ["refund.create", "order.charge"] as const) {
      assert.isTrue(withCap(action, 15, 5))
      assert.isFalse(withCap(action, 61, 10))
      assert.isFalse(withCap(action, 60, 11))
    }
    assert.isTrue(withCap("subscription.change", 240, 100))
  })

  it("shows a loosening with its warning and keeps high-impact changes to the person", () => {
    const after = policyWith({ action: "refund.create", customer: customerId, mode: "allow" })
    assert.deepStrictEqual(polarPolicyDiff(polarDefaultPolicy, after).modes.map((m) => [m.action, m.where, m.before, m.after]), [["refund.create", `customer ${customerId}`, "ask", "allow"]])
    assert.strictEqual(polarPolicyChangePresentation(polarDefaultPolicy, after).loopholes.length, 1)
    assert.strictEqual(polarAgentProposalIssue(polarDefaultPolicy, after)?._tag, "HighImpact")
    assert.isUndefined(polarAgentProposalIssue(polarDefaultPolicy, policyWith({ action: "subscription.cancel", product: productId, mode: "allow" })))
    assert.deepStrictEqual(polarActionNames.filter((a) => isPolarHighImpact(a) && !polarActions[a].locked), ["refund.create", "order.charge", "dispute.accept", "subscription.revoke", "subscription.change", "customer.delete", "catalog.publish", "organization.write"])
  })

  it("applies edits and refuses one that does not fit", () => {
    const rule: PolarRule = { action: "catalog.change", product: productId, mode: "allow" }
    const added = Result.getOrThrow(applyPolarEdits(polarDefaultPolicy, [{ _tag: "AddRule", rule }]))
    assert.deepStrictEqual(Result.getOrThrow(applyPolarEdits(added, [{ _tag: "RemoveRule", rule }])), polarDefaultPolicy)
    assert.isTrue(Result.isFailure(applyPolarEdits(polarDefaultPolicy, [{ _tag: "RemoveRule", rule }])))
  })
})

describe("grants", () => {
  const limit = { minutes: 60, uses: 10 }
  const scopeOf = (sent: Sent, width: PolarGrantScope["width"]): PolarGrantScope => {
    const scope = polarGrantScopeOf({ agentId: "zeppelin-claude", action: one(sent), width, limit })
    if (scope === undefined) throw new Error(`no ${width} grant`)
    return scope
  }
  const now = 1_800_000_000_000
  const grantOf = (scope: PolarGrantScope): PolarGrant => ({ id: "grant_1", scope, createdAt: now - 1000, used: 0 })
  const covers = (scope: PolarGrantScope, actions: ReadonlyArray<PolarCallAction>): boolean =>
    coveringPolarGrants(polarDefaultPolicy, evaluatePolar(polarDefaultPolicy, { agentId: "zeppelin-claude", actions }), [grantOf(scope)], { agentId: "zeppelin-claude", now }) !== undefined

  it("bounds a refund by customer, currency and amount, and states the total", () => {
    const customerOnly = scopeOf(refundOf(), "customer")
    const anyone = scopeOf(refundOf(), "anyCustomer")
    const other = order({ customer_id: id(50), customer: { name: "Bo" } })
    assert.isTrue(covers(customerOnly, classified(refundOf({ amount: 1250 }))))
    assert.isTrue(covers(customerOnly, classified(refundOf({ amount: 1 }))))
    assert.isFalse(covers(customerOnly, classified(refundOf({ amount: 1251 }))))
    assert.isFalse(covers(customerOnly, classified(refundOf(), { [`orders/${orderId}`]: other })))
    assert.isTrue(covers(anyone, classified(refundOf(), { [`orders/${orderId}`]: other })))
    assert.isFalse(covers(anyone, classified(refundOf({ order_id: yenOrderId }))))
    assert.isFalse(covers(anyone, classified(samples["order.charge"])))
    assert.isFalse(covers({ ...anyone, credential: "polar-another1" }, classified(refundOf())))
    assert.strictEqual(polarGrantReach(anyone), "refund up to 12.50 USD each to any customer, at most 125.00 USD in total")
    assert.isTrue(polarGrantContains(anyone, customerOnly))
    assert.isFalse(polarGrantContains(customerOnly, anyone))
    assert.isFalse(polarGrantContains(customerOnly, { ...customerOnly, maxAmount: 1251 }))
    const { maxAmount: _max, ...noMax } = anyone
    assert.isFalse(polarGrantContains(noMax, customerOnly))
    const changeScope = scopeOf(samples["subscription.change"], "product")
    const { change: _change, ...noChange } = changeScope
    assert.isFalse(polarGrantContains(noChange, changeScope))
  })

  it("covers only the same subscription change on the same product", () => {
    const scope = scopeOf(samples["subscription.change"], "product")
    assert.isTrue(covers(scope, classified(samples["subscription.change"])))
    assert.isFalse(covers(scope, classified(patch({ seats: 900 }))))
    assert.isFalse(covers(scope, classified(patch({ product_id: newProductId, proration_behavior: "prorate" }))))
  })

  it("offers no grant to an action that ends or gives up something for good, nor to a resume", () => {
    for (const action of ["dispute.accept", "subscription.revoke", "customer.delete", "organization.write", "catalog.publish"] as const) {
      const intent = intentOf(samples[action])
      assert.isNull(polarGrantOffer(polarDefaultPolicy, intent))
      assert.include(polarNoGrantReason(polarDefaultPolicy, intent) ?? "", "gets no grant")
    }
    const resume = intentOf(patch({ resume: true }))
    assert.isNull(polarGrantOffer(polarDefaultPolicy, resume))
    assert.deepStrictEqual(polarGrantWidthsFor(one(patch({ resume: true }))), [])
    assert.isTrue(polarApprovalContext(polarDefaultPolicy, resume, null).some((line) => line.text === "Resuming charges the customer."))
  })

  it("binds revoke_benefits on refund.create grants", () => {
    const keepAction = one(refundOf({ revoke_benefits: false }))
    const revokeAction = one(refundOf({ revoke_benefits: true }))
    const omittedAction = one(refundOf())
    const keepScope = scopeOf(refundOf({ revoke_benefits: false }), "customer")
    const revokeScope = scopeOf(refundOf({ revoke_benefits: true }), "customer")
    const { revokeBenefits: _drop, ...legacyScope } = keepScope

    assert.strictEqual(keepAction.targets.revokeBenefits, false)
    assert.strictEqual(omittedAction.targets.revokeBenefits, false)
    assert.strictEqual(revokeAction.targets.revokeBenefits, true)
    assert.strictEqual(keepScope.revokeBenefits, false)
    assert.strictEqual(revokeScope.revokeBenefits, true)

    assert.isTrue(polarGrantCovers(polarDefaultPolicy, grantOf(keepScope), { agentId: "zeppelin-claude", action: keepAction, now }))
    assert.isTrue(polarGrantCovers(polarDefaultPolicy, grantOf(keepScope), { agentId: "zeppelin-claude", action: omittedAction, now }))
    assert.isFalse(polarGrantCovers(polarDefaultPolicy, grantOf(keepScope), { agentId: "zeppelin-claude", action: revokeAction, now }))
    assert.isTrue(polarGrantCovers(polarDefaultPolicy, grantOf(revokeScope), { agentId: "zeppelin-claude", action: revokeAction, now }))
    assert.isFalse(polarGrantCovers(polarDefaultPolicy, grantOf(revokeScope), { agentId: "zeppelin-claude", action: keepAction, now }))
    assert.isFalse(polarGrantCovers(polarDefaultPolicy, grantOf(legacyScope), { agentId: "zeppelin-claude", action: keepAction, now }))
    assert.isFalse(polarGrantCovers(polarDefaultPolicy, grantOf(legacyScope), { agentId: "zeppelin-claude", action: revokeAction, now }))

    assert.isTrue(polarGrantContains(keepScope, keepScope))
    assert.isTrue(polarGrantContains(revokeScope, revokeScope))
    assert.isFalse(polarGrantContains(keepScope, revokeScope))
    assert.isFalse(polarGrantContains(revokeScope, keepScope))
    assert.isFalse(polarGrantContains(legacyScope, keepScope))
    assert.isFalse(polarGrantContains(legacyScope, revokeScope))

    const canonical = (s: PolarGrantScope) => JSON.stringify(Object.fromEntries(Object.entries(s).toSorted(([a], [b]) => (a < b ? -1 : 1))))
    assert.isTrue(Result.isSuccess(checkedPolarGrant(polarDefaultPolicy, { agentId: "zeppelin-claude", action: keepAction }, keepScope, canonical(keepScope))))
    assert.isTrue(Result.isFailure(checkedPolarGrant(polarDefaultPolicy, { agentId: "zeppelin-claude", action: revokeAction }, keepScope, canonical(keepScope))))
    assert.isTrue(Result.isFailure(checkedPolarGrant(polarDefaultPolicy, { agentId: "zeppelin-claude", action: keepAction }, revokeScope, canonical(revokeScope))))
    assert.isTrue(Result.isFailure(checkedPolarGrant(polarDefaultPolicy, { agentId: "zeppelin-claude", action: keepAction }, legacyScope, canonical(legacyScope))))
    const { revokeBenefits: _noRevokeTarget, ...targetsWithoutRevoke } = keepAction.targets
    assert.isUndefined(polarGrantScopeOf({ agentId: "zeppelin-claude", action: { ...keepAction, targets: targetsWithoutRevoke }, width: "customer", limit }))
  })

  it("binds payment_method_id on order.charge grants", () => {
    const otherMethodId = id(42)
    const defaultAction = one(samples["order.charge"])
    const explicitAction = one(post(`/v1/orders/${draftId}/finalize`, { payment_method_id: itemId }))
    const otherAction = one(post(`/v1/orders/${draftId}/finalize`, { payment_method_id: otherMethodId }))
    const defaultScope = scopeOf(samples["order.charge"], "customer")
    const explicitScope = scopeOf(post(`/v1/orders/${draftId}/finalize`, { payment_method_id: itemId }), "customer")
    const otherScope = scopeOf(post(`/v1/orders/${draftId}/finalize`, { payment_method_id: otherMethodId }), "customer")

    assert.isUndefined(defaultAction.targets.paymentMethodId)
    assert.strictEqual(explicitAction.targets.paymentMethodId, itemId)
    assert.isUndefined(defaultScope.paymentMethodId)
    assert.strictEqual(explicitScope.paymentMethodId, itemId)

    assert.isTrue(polarGrantCovers(polarDefaultPolicy, grantOf(defaultScope), { agentId: "zeppelin-claude", action: defaultAction, now }))
    assert.isFalse(polarGrantCovers(polarDefaultPolicy, grantOf(defaultScope), { agentId: "zeppelin-claude", action: explicitAction, now }))
    assert.isTrue(polarGrantCovers(polarDefaultPolicy, grantOf(explicitScope), { agentId: "zeppelin-claude", action: explicitAction, now }))
    assert.isFalse(polarGrantCovers(polarDefaultPolicy, grantOf(explicitScope), { agentId: "zeppelin-claude", action: defaultAction, now }))
    assert.isFalse(polarGrantCovers(polarDefaultPolicy, grantOf(explicitScope), { agentId: "zeppelin-claude", action: otherAction, now }))

    assert.isTrue(polarGrantContains(defaultScope, defaultScope))
    assert.isTrue(polarGrantContains(explicitScope, explicitScope))
    assert.isFalse(polarGrantContains(defaultScope, explicitScope))
    assert.isFalse(polarGrantContains(explicitScope, defaultScope))
    assert.isFalse(polarGrantContains(explicitScope, otherScope))

    const canonical = (s: PolarGrantScope) => JSON.stringify(Object.fromEntries(Object.entries(s).toSorted(([a], [b]) => (a < b ? -1 : 1))))
    assert.isTrue(Result.isSuccess(checkedPolarGrant(polarDefaultPolicy, { agentId: "zeppelin-claude", action: defaultAction }, defaultScope, canonical(defaultScope))))
    assert.isTrue(Result.isSuccess(checkedPolarGrant(polarDefaultPolicy, { agentId: "zeppelin-claude", action: explicitAction }, explicitScope, canonical(explicitScope))))
    assert.isTrue(Result.isFailure(checkedPolarGrant(polarDefaultPolicy, { agentId: "zeppelin-claude", action: explicitAction }, defaultScope, canonical(defaultScope))))
    assert.isTrue(Result.isFailure(checkedPolarGrant(polarDefaultPolicy, { agentId: "zeppelin-claude", action: defaultAction }, explicitScope, canonical(explicitScope))))
    assert.isTrue(Result.isFailure(checkedPolarGrant(polarDefaultPolicy, { agentId: "zeppelin-claude", action: otherAction }, explicitScope, canonical(explicitScope))))
  })

  it("shows revokeBenefits and paymentMethodId in polarPresenter.grant view items", () => {
    const refundIntent = intentOf(refundOf({ revoke_benefits: true }))
    const refundScope = scopeOf(refundOf({ revoke_benefits: true }), "customer")
    const refundView = polarPresenter.grant(refundIntent, "customer", refundScope)
    assert.isTrue(refundView.items.some((i) => i.ref === "/revokeBenefits"))

    const chargeIntent = intentOf(post(`/v1/orders/${draftId}/finalize`, { payment_method_id: itemId }))
    const chargeScope = scopeOf(post(`/v1/orders/${draftId}/finalize`, { payment_method_id: itemId }), "customer")
    const chargeView = polarPresenter.grant(chargeIntent, "customer", chargeScope)
    assert.isTrue(chargeView.items.some((i) => i.ref === "/paymentMethodId"))
  })

  it("signs only the scope the policy offers", () => {
    const action = one(refundOf())
    const scope = scopeOf(refundOf(), "customer")
    const check = (s: PolarGrantScope) => checkedPolarGrant(polarDefaultPolicy, { agentId: "zeppelin-claude", action }, s, JSON.stringify(Object.fromEntries(Object.entries(s).toSorted(([a], [b]) => (a < b ? -1 : 1)))))
    assert.isTrue(Result.isSuccess(check(scope)))
    assert.isTrue(Result.isFailure(check({ ...scope, maxAmount: 999_999 })))
    assert.isTrue(Result.isFailure(check({ ...scope, limit: { minutes: 61, uses: 10 } })))
  })

  it("offers From now on for a product, never for money", () => {
    const reaches = (sent: Sent) => polarStopAskingDrafts(polarDefaultPolicy, intentOf(sent)).map((draft) => draft.reach)
    assert.deepStrictEqual(reaches(samples["subscription.cancel"]), ["customer", "product"])
    for (const sent of [refundOf(), samples["order.charge"], samples["subscription.change"], patch({ resume: true }), samples["dispute.accept"], samples["discount.write"]]) assert.deepStrictEqual(reaches(sent), [])
  })
})
