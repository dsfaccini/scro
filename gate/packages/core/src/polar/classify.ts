/**
 * The Polar classifier: a route table, a strict reader of each write's JSON
 * body, and the lookups that name who and what a write reaches.
 *
 * - A write no row names is refused, never allowed as something else.
 * - A body that is not one JSON object, that repeats a key or that the proxy
 *   process cut short is refused. A refund, a charge and a subscription change
 *   also refuse a key this file does not know.
 * - A lookup that fails refuses the request: scro never asks about, or allows,
 *   an item it could not read.
 * - What Polar would refuse anyway, such as a refund over what is left, is
 *   refused here with the reason, so no person is asked about it.
 *
 * Upkeep: diff https://api.polar.sh/openapi.json against `routes` and the key
 * lists below. A route Polar adds is refused until it has a row.
 */
import { Effect, Result, Schema } from "effect"
import { type AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import { parseCallUrl, parseQuery, plainPath, readPath } from "../aws/read/url"
import type { ClassifiedCall, Unclassified } from "../gate-module"
import { decodeUtf8 } from "../github/classify/json"
import { hasDuplicateJsonKeys } from "../action-v1"
import { canonicalJson } from "../intent"
import type { IntentFact } from "../intent-schema"
import type { Json, JsonObject } from "../render-model"
import { oneLine, polarAmount, polarHost } from "../route/polar"
import type { PolarActionName } from "./actions"
import {
  customerLabel,
  PolarBenefit,
  PolarCheckoutLink,
  PolarCustomer,
  PolarCustomerState,
  PolarDiscount,
  PolarDispute,
  PolarLicenseKey,
  PolarNamed,
  PolarOrder,
  PolarProduct,
  type PolarResolver,
  PolarSubscription,
  priceText,
  readPolar,
  recurringText,
} from "./items"

export const polarGateId = "polar"
export const polarHosts: ReadonlyArray<string> = [polarHost]
/** The request header that picks the API version (`proxy/docs/testdata/polar_headers.json`). */
export const polarVersionHeader = "polar-version"
/** The first version whose webhook endpoint reads leave the signing secret out. */
export const secretlessWebhookVersion = "2027-01"

export const polarTargetKinds = ["credential", "route", "item", "customer", "product", "benefit", "order", "currency", "amount", "change", "resumes", "revokeBenefits", "paymentMethodId", "status", "refunded"] as const
export type PolarTargetKind = (typeof polarTargetKinds)[number]

/** What an action acts on. Ids are Polar's; no name or email address is one. */
export interface PolarTargets {
  /** Which organization: each stored token reaches one. */
  readonly credential: string
  /** The method and the route, `POST /v1/refunds`. */
  readonly route: string
  /** The id of the changed item, where the path names one. */
  readonly item?: string
  readonly customer?: string
  readonly product?: string
  readonly benefit?: string
  readonly order?: string
  readonly currency?: string
  /** In the currency's smallest unit. */
  readonly amount?: number
  /** What a subscription write changes, as canonical JSON. */
  readonly change?: string
  /** It resumes a paused subscription, which charges the customer. */
  readonly resumes?: true
  /** Whether a refund revokes the customer's benefits (default false). */
  readonly revokeBenefits?: boolean
  /** The explicit payment method id charged, when the request names one. */
  readonly paymentMethodId?: string
  /** The item's status, and what an order has refunded, when scro read them. */
  readonly status?: string
  readonly refunded?: number
}

/** What the approval shows of an action, read from the body and the lookups. */
export interface PolarView {
  /** At most 80 characters: the approval's heading. */
  readonly title: string
  /** One line that names what it acts on, as the agent may read it. */
  readonly summary: string
  readonly facts: ReadonlyArray<IntentFact>
  /** The body members the facts leave out. */
  readonly unshown: ReadonlyArray<string>
}

export interface PolarCallAction {
  readonly action: PolarActionName
  readonly targets: PolarTargets
  readonly unresolved: ReadonlyArray<PolarTargetKind>
  readonly view?: PolarView
}

// ---------------------------------------------------------------- facts

const plain = (key: string, label: string, value: string, code = false): IntentFact => ({ key: `polar:${key}`, label, value, code })
/** Text a customer, the organization or the agent wrote. */
const supplied = (key: string, label: string, value: string | null | undefined): ReadonlyArray<IntentFact> => {
  const line = value === null || value === undefined ? "" : oneLine(value)
  return line === "" ? [] : [plain(`text:${key}`, label, line)]
}
const detail = (key: string, label: string, value: string | null | undefined): ReadonlyArray<IntentFact> =>
  value === null || value === undefined || value === "" ? [] : [plain(`detail:${key}`, label, value, true)]

const customerFacts = (c: { readonly name?: string | null; readonly email?: string | null } | null | undefined): ReadonlyArray<IntentFact> => [
  ...supplied("customer", "Customer", c?.name),
  ...supplied("email", "Customer email", c?.email),
]

const day = (time: string | null | undefined): string | undefined => {
  const at = time === null || time === undefined ? Number.NaN : Date.parse(time)
  return Number.isNaN(at) ? undefined : new Date(at).toISOString().slice(0, 10)
}
const dayFact = (key: string, label: string, time: string | null | undefined): ReadonlyArray<IntentFact> => {
  const value = day(time)
  return value === undefined ? [] : [plain(key, label, value)]
}

const words = (key: string): string => {
  const spaced = key.replaceAll("_", " ")
  return `${spaced.charAt(0).toUpperCase()}${spaced.slice(1)}`
}

const scalarText = (value: Json): string | undefined =>
  value === null ? "none" : typeof value === "string" ? value : typeof value === "number" || typeof value === "boolean" ? String(value) : undefined

const isObject = (value: Json | undefined): value is JsonObject => typeof value === "object" && value !== null && !Array.isArray(value)

/** A member that can hold a credential is named, never shown: an approval is stored and read on other devices. */
const holdsSecret = /secret|token|password|key/i

/** Longer than this, a member is named as not shown. */
const shownLength = 200
const listLimit = 10

/** Each plain member of a body as one fact, and the names of the rest. */
const bodyFacts = (body: JsonObject): Pick<PolarView, "facts" | "unshown"> => {
  const facts: Array<IntentFact> = []
  const unshown: Array<string> = []
  for (const [key, value] of Object.entries(body)) {
    const list = Array.isArray(value) && value.length <= listLimit ? value.map((item: Json) => (typeof item === "string" ? item : undefined)) : undefined
    const currency = body["currency"]
    const shown =
      key === "amount" && typeof value === "number" && typeof currency === "string"
        ? polarAmount(value, currency)
        : list !== undefined && list.every((item) => item !== undefined)
          ? list.length === 0 ? "none" : list.join(", ")
          : scalarText(value)
    // A value cut short or with hidden characters is not one the person read.
    if (shown === undefined || holdsSecret.test(key) || shown.length > shownLength || oneLine(shown) !== shown || !/^\w{1,60}$/.test(key)) unshown.push(key)
    else facts.push(plain(`text:body.${key}`, words(key), shown))
  }
  return { facts, unshown: unshown.sort() }
}

// ---------------------------------------------------------------- reading the request

type Read<A> = Effect.Effect<A, Unclassified, PolarResolver>

const refuse = (code: string, message: string) => Effect.fail<Unclassified>({ code, message })

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
export const isPolarId = (value: string): boolean => uuid.test(value)

const readBody = (call: AuthorizeRequest): Effect.Effect<JsonObject, Unclassified> => {
  if (call.body_truncated || call.body_streamed === true) return refuse("bad_body", "the body is too large for scro to read. Send a smaller one")
  const bytes = authorizeRequestBody(call)
  if (bytes.length === 0) return Effect.succeed({})
  const raw = decodeUtf8(bytes)
  if (raw === undefined) return refuse("bad_body", "the body must be one JSON object")
  if (hasDuplicateJsonKeys(raw)) return refuse("bad_body", "the body names a key twice, nests too deep, or is not one JSON object. Send one JSON object with each key once")
  const decoded = Result.getOrUndefined(Schema.decodeUnknownResult(Schema.fromJsonString(Schema.Json))(raw))
  if (!isObject(decoded)) return refuse("bad_body", "the body must be one JSON object")
  return Effect.succeed(decoded)
}

interface Context {
  readonly credentialId: string
  readonly route: string
  readonly ids: ReadonlyArray<string>
  readonly body: JsonObject
  readonly bodyUnread?: true
  readonly query: ReadonlyMap<string, string>
}

const lookup = <A>(ctx: Context, noun: string, scope: string, segments: ReadonlyArray<string>, schema: Schema.Decoder<A>): Read<A> =>
  readPolar(ctx.credentialId, noun, scope, ["v1", ...segments], schema).pipe(Effect.mapError((message): Unclassified => ({ code: "lookup_failed", message })))

const idOf = (ctx: Context, noun: string, value = ctx.ids[0]): Effect.Effect<string, Unclassified> => {
  const id = (value ?? "").toLowerCase()
  return isPolarId(id) ? Effect.succeed(id) : refuse("bad_id", `cannot tell which ${noun} the request names. Name it by its Polar id, a UUID`)
}

const bodyId = (ctx: Context, key: string, noun: string): Effect.Effect<string, Unclassified> => {
  const value = ctx.body[key]
  return typeof value === "string" ? idOf(ctx, noun, value) : refuse("bad_body", `the body must name the ${noun} in ${key}`)
}

const onlyKeys = (ctx: Context, known: ReadonlyArray<string>): Effect.Effect<void, Unclassified> => {
  const unknown = Object.keys(ctx.body).filter((key) => !known.includes(key))
  return unknown.length === 0
    ? Effect.void
    : refuse("unknown_key", `scro does not know what ${unknown.map((key) => JSON.stringify(key.slice(0, 60))).join(", ")} does on ${ctx.route}. Send the request without it`)
}

const title = (value: string): string => (value.length > 80 ? `${value.slice(0, 79)}…` : value)

const act = (ctx: Context, action: PolarActionName, targets: Omit<PolarTargets, "credential" | "route">, view: PolarView): PolarCallAction => ({
  action,
  targets: { credential: ctx.credentialId, route: ctx.route, ...targets },
  unresolved: [],
  view: { ...view, title: title(view.title) },
})

type Handler = (ctx: Context) => Read<ReadonlyArray<PolarCallAction>>

// ---------------------------------------------------------------- money

const orderFacts = (o: PolarOrder): ReadonlyArray<IntentFact> => [
  ...customerFacts(o.customer),
  ...supplied("product", "Product", o.product?.name),
  ...supplied("description", "Description", o.description),
  ...dayFact("date", "Order date", o.created_at),
]

const orderDetails = (o: PolarOrder): ReadonlyArray<IntentFact> => [...detail("order", "Order ID", o.id), ...detail("customer", "Customer ID", o.customer_id)]

const orderTargets = (o: PolarOrder) => ({
  order: o.id,
  customer: o.customer_id,
  ...(o.product_id === null || o.product_id === undefined ? {} : { product: o.product_id }),
  currency: o.currency.toLowerCase(),
  status: o.status,
  refunded: o.refunded_amount ?? 0,
})

const readOrder = (ctx: Context, id: string) => lookup(ctx, "order", "orders:read", ["orders", id], PolarOrder)

const refundReasons = ["duplicate", "fraudulent", "customer_request", "service_disruption", "satisfaction_guarantee", "other"]

const refund: Handler = (ctx) =>
  Effect.gen(function* () {
    yield* onlyKeys(ctx, ["order_id", "reason", "amount", "comment", "revoke_benefits", "metadata"])
    const { amount, reason, comment, revoke_benefits: revokes = false } = ctx.body
    const orderId = yield* bodyId(ctx, "order_id", "order")
    if (typeof amount !== "number" || !Number.isSafeInteger(amount) || amount < 1) return yield* refuse("bad_body", "amount must be a whole number of the currency's smallest unit, 1 or more")
    if (typeof reason !== "string" || !refundReasons.includes(reason)) return yield* refuse("bad_body", `reason must be one of ${refundReasons.join(", ")}`)
    if (typeof revokes !== "boolean") return yield* refuse("bad_body", "revoke_benefits must be true or false")
    if (comment !== undefined && comment !== null && typeof comment !== "string") return yield* refuse("bad_body", "comment must be text")
    const o = yield* readOrder(ctx, orderId)
    const left = o.refundable_amount
    if (left === null || left === undefined) return yield* refuse("lookup_failed", `could not read order ${orderId} on Polar: its answer does not say how much is left to refund. Tell the person`)
    if (left <= 0) return yield* refuse("over_refund", `order ${orderId} has nothing left to refund (status ${oneLine(o.status)})`)
    if (amount > left) return yield* refuse("over_refund", `order ${orderId} has ${polarAmount(left, o.currency)} left to refund, less than ${polarAmount(amount, o.currency)}. Send amount ${left} or less`)
    const onSubscription = o.subscription_id !== null && o.subscription_id !== undefined
    if (revokes && onSubscription) {
      return yield* refuse("revoke_on_subscription", "revoke_benefits does not work on a subscription's order: the benefits follow the subscription. Refund without it, and cancel the subscription on its own")
    }
    const shown = polarAmount(amount, o.currency)
    const already = o.refunded_amount ?? 0
    return [
      act(ctx, "refund.create", { ...orderTargets(o), amount, revokeBenefits: revokes }, {
        title: `Refund ${shown} to ${customerLabel(o.customer)}`,
        summary: `refund ${shown} on order ${orderId}`,
        facts: [
          plain("amount", "Refund", `${shown} plus tax`),
          plain("share", "Of the order", amount === left ? (already === 0 ? "Full refund" : "All that is left") : `Partial: ${polarAmount(left, o.currency)} can be refunded`),
          ...(already === 0 ? [] : [plain("already", "Already refunded", polarAmount(already, o.currency))]),
          ...orderFacts(o),
          plain("reason", "Reason", words(reason)),
          ...(onSubscription ? [plain("subscription", "Subscription", "Goes on: the refund does not end it")] : [plain("benefits", "Benefits", revokes ? "Taken away" : "Kept")]),
          ...(typeof comment === "string" && oneLine(comment) === comment.trim() ? supplied("comment", "Comment", comment) : []),
          plain("detail:fees", "Payment fees", "Polar does not return them"),
          ...orderDetails(o),
        ],
        unshown: [...(typeof comment === "string" && oneLine(comment) !== comment.trim() ? ["comment"] : []), ...("metadata" in ctx.body ? ["metadata"] : [])],
      }),
    ]
  })

const charge: Handler = (ctx) =>
  Effect.gen(function* () {
    yield* onlyKeys(ctx, ["payment_method_id"])
    const orderId = yield* idOf(ctx, "order")
    const method = ctx.body["payment_method_id"]
    if (method !== undefined && method !== null && typeof method !== "string") return yield* refuse("bad_body", "payment_method_id must be a payment method's id")
    const methodId = typeof method === "string" ? yield* idOf(ctx, "payment method", method) : undefined
    const o = yield* readOrder(ctx, orderId)
    if (o.status !== "draft") return yield* refuse("not_draft", `order ${orderId} is ${oneLine(o.status)}, and Polar charges only a draft. Create a new draft order`)
    const amount = o.due_amount ?? o.total_amount
    const shown = polarAmount(amount, o.currency)
    return [
      act(ctx, "order.charge", { ...orderTargets(o), amount, ...(methodId === undefined ? {} : { paymentMethodId: methodId }) }, {
        title: `Charge ${customerLabel(o.customer)} ${shown}`,
        summary: `charge ${shown} for order ${orderId}`,
        facts: [
          plain("amount", "Charge now", shown),
          ...(o.total_amount === amount ? [] : [plain("total", "Order total", polarAmount(o.total_amount, o.currency))]),
          ...orderFacts(o),
          plain("method", "Payment method", methodId ?? "The customer's default", methodId !== undefined),
          ...orderDetails(o),
        ],
        unshown: [],
      }),
    ]
  })

const dispute: Handler = (ctx) =>
  Effect.gen(function* () {
    yield* onlyKeys(ctx, [])
    const id = yield* idOf(ctx, "dispute")
    const d = yield* lookup(ctx, "dispute", "disputes:read", ["disputes", id], PolarDispute)
    const tax = d.tax_amount ?? 0
    const shown = polarAmount(d.amount + tax, d.currency)
    return [
      act(ctx, "dispute.accept", { item: id, customer: d.customer.id, order: d.order_id, currency: d.currency.toLowerCase(), amount: d.amount + tax, status: d.status }, {
        title: `Accept a dispute of ${shown} from ${customerLabel(d.customer)}`,
        summary: `accept dispute ${id} of ${shown}`,
        facts: [
          plain("amount", "Money given up", tax === 0 ? shown : `${shown}, ${polarAmount(tax, d.currency)} of it tax`),
          plain("undo", "Undo", "Not possible"),
          ...customerFacts(d.customer),
          ...supplied("dispute_reason", "Dispute reason", d.reason),
          ...dayFact("evidence", "Evidence due", d.evidence_due_by),
          ...detail("dispute", "Dispute ID", id),
          ...detail("order", "Order ID", d.order_id),
          ...detail("customer", "Customer ID", d.customer.id),
        ],
        unshown: [],
      }),
    ]
  })

// ---------------------------------------------------------------- subscriptions

const changeKeys = ["product_id", "external_product_id", "discount_id", "trial_end", "seats", "units", "current_billing_period_end", "proration_behavior", "pending_update", "scope"]
const cancelKeys = ["cancel_at_period_end", "customer_cancellation_reason", "customer_cancellation_comment"]
const pauseKeys = ["pause_at_period_end", "resumes_at", "resume"]

const readSubscription = (ctx: Context, id: string) => lookup(ctx, "subscription", "subscriptions:read", ["subscriptions", id], PolarSubscription)

const subscriptionTargets = (s: PolarSubscription) => ({ item: s.id, customer: s.customer_id, product: s.product_id, status: s.status })

const subscriptionFacts = (s: PolarSubscription): ReadonlyArray<IntentFact> => {
  const price = recurringText(s)
  return [
    ...customerFacts(s.customer),
    ...supplied("product", "Product", s.product?.name),
    ...(price === undefined ? [] : [plain("price", "Price now", price)]),
    ...dayFact("period_end", "Current period ends", s.current_period_end),
  ]
}

const subscriptionDetails = (s: PolarSubscription): ReadonlyArray<IntentFact> => [
  ...detail("subscription", "Subscription ID", s.id),
  ...detail("customer", "Customer ID", s.customer_id),
  ...detail("product", "Product ID", s.product_id),
  ...detail("status", "Status", oneLine(s.status)),
]

const revokeSubscription = (ctx: Context, s: PolarSubscription, why: ReadonlyArray<IntentFact> = []): PolarCallAction =>
  act(ctx, "subscription.revoke", subscriptionTargets(s), {
    title: `End ${customerLabel(s.customer)}'s subscription now`,
    summary: `end subscription ${s.id} now`,
    facts: [plain("effect", "Effect", "Ends now, and the customer loses access"), ...subscriptionFacts(s), ...why, ...subscriptionDetails(s)],
    unshown: [],
  })

const deleteSubscription: Handler = (ctx) =>
  Effect.gen(function* () {
    yield* onlyKeys(ctx, [])
    return [revokeSubscription(ctx, yield* readSubscription(ctx, yield* idOf(ctx, "subscription")))]
  })

/** When Polar bills a change, by `proration_behavior`; scro cannot read the amount. */
const prorationWords: Readonly<Record<string, string>> = {
  invoice: "Now. scro cannot read the amount",
  prorate: "The difference, on the next invoice",
  next_period: "Nothing until the next period, when the change starts",
  reset: "Now, and a new period starts. scro cannot read the amount",
  auto: "Polar decides, and may charge now. scro cannot read the amount",
}
const unknownProration = "The organization's setting decides, and may charge now. scro cannot read the amount"

const beforeAfter = (before: string | number | null | undefined, after: Json | undefined): string => `${before ?? "none"} → ${after === null || after === undefined ? "none" : String(after)}`

const changeOf = (ctx: Context, keys: ReadonlyArray<string>): string =>
  Result.getOrElse(canonicalJson(Object.fromEntries(Object.entries(ctx.body).filter(([key]) => keys.includes(key)))), () => "")

const changeSubscription = (ctx: Context, s: PolarSubscription): Read<PolarCallAction> =>
  Effect.gen(function* () {
    const { product_id: product, discount_id: discount, trial_end: trial, seats, units, current_billing_period_end: billing, proration_behavior: proration, pending_update: pending, scope } = ctx.body
    for (const [key, value] of Object.entries({ seats, units })) {
      if (value !== undefined && value !== null && (typeof value !== "number" || !Number.isFinite(value) || value < 0)) return yield* refuse("bad_body", `${key} must be a number`)
    }
    for (const [key, value] of Object.entries({ trial_end: trial, current_billing_period_end: billing })) {
      if (value !== undefined && value !== null && (typeof value !== "string" || (value !== "now" && Number.isNaN(Date.parse(value))))) return yield* refuse("bad_body", `${key} must be a date`)
    }
    if (pending !== undefined && pending !== null) return yield* refuse("bad_body", "pending_update takes only null, which drops the waiting change")
    if (proration !== undefined && proration !== null && (typeof proration !== "string" || prorationWords[proration] === undefined)) {
      return yield* refuse("bad_body", `proration_behavior must be one of ${Object.keys(prorationWords).join(", ")}`)
    }
    const productId = product === undefined ? undefined : yield* bodyId(ctx, "product_id", "product")
    const discountId = discount === undefined || discount === null ? undefined : yield* bodyId(ctx, "discount_id", "discount")
    const newPlan = productId === undefined || productId === s.product_id ? undefined : yield* lookup(ctx, "product", "products:read", ["products", productId], PolarProduct)
    // Two lookups at most: with a new plan too, the discount shows by its id.
    const newDiscount = discountId === undefined || newPlan !== undefined ? undefined : yield* lookup(ctx, "discount", "discounts:read", ["discounts", discountId], PolarDiscount)
    const planPrice = priceText(newPlan?.prices)
    const bills = [product, seats, units, discount, billing].some((value) => value !== undefined) || trial === "now"
    const facts = [
      ...(productId === undefined ? [] : newPlan === undefined ? [plain("new_plan", "New plan", "The same product")] : [...supplied("new_plan", "New plan", newPlan.name), ...(planPrice === undefined ? [] : [plain("new_price", "New price", planPrice)])]),
      ...(seats === undefined ? [] : [plain("seats", "Seats", beforeAfter(s.seats, seats))]),
      ...(units === undefined ? [] : [plain("units", "Units", beforeAfter(s.units, units))]),
      ...(discount === undefined
        ? []
        : discountId === undefined
          ? [plain("discount", "Discount", "Removed")]
          : newDiscount === undefined
            ? [plain("discount", "New discount", discountId, true)]
            : supplied("discount", "New discount", newDiscount.name)),
      ...(trial === undefined ? [] : [plain("trial", "Trial ends", trial === "now" ? "Now, which charges the customer" : trial === null ? "No trial" : (day(String(trial)) ?? String(trial)))]),
      ...(billing === undefined ? [] : [plain("billing", "Next billing date", billing === null ? "none" : (day(String(billing)) ?? String(billing)))]),
      ...(pending === undefined ? [] : [plain("pending", "Waiting change", "Dropped")]),
      ...(!bills && proration === undefined ? [] : [plain("proration", "Charges", typeof proration === "string" ? (prorationWords[proration] ?? unknownProration) : unknownProration)]),
      ...subscriptionFacts(s),
      ...subscriptionDetails(s),
      ...(productId === undefined ? [] : detail("new_product", "New product ID", productId)),
    ]
    const who = customerLabel(s.customer)
    return act(ctx, "subscription.change", { ...subscriptionTargets(s), change: changeOf(ctx, changeKeys) }, {
      title: newPlan === undefined ? `Change ${who}'s subscription` : `Move ${who} to ${oneLine(newPlan.name)}`,
      summary: `change subscription ${s.id}`,
      facts,
      unshown: scope === undefined ? [] : ["scope"],
    })
  })

const cancelSubscription = (ctx: Context, s: PolarSubscription): Effect.Effect<PolarCallAction, Unclassified> => {
  const { cancel_at_period_end: cancels, customer_cancellation_reason: reason, customer_cancellation_comment: comment } = ctx.body
  if (cancels !== undefined && typeof cancels !== "boolean") return refuse("bad_body", "cancel_at_period_end must be true or false")
  const who = customerLabel(s.customer)
  const [heading, summary, effect] =
    cancels === undefined
      ? [`Note why ${who} canceled`, `note why subscription ${s.id} was canceled`, "Records the reason only"]
      : cancels
        ? [`Cancel ${who}'s subscription`, `cancel subscription ${s.id} at the end of its period`, "Ends when the current period ends"]
        : [`Keep ${who}'s subscription`, `undo the cancellation of subscription ${s.id}`, "Goes on and renews"]
  const noted = { ...(reason === undefined ? {} : { customer_cancellation_reason: reason }), ...(comment === undefined ? {} : { customer_cancellation_comment: comment }) }
  const { facts, unshown } = bodyFacts(noted)
  return Effect.succeed(
    act(ctx, "subscription.cancel", { ...subscriptionTargets(s), change: changeOf(ctx, ["cancel_at_period_end"]) }, {
      title: heading,
      summary,
      facts: [plain("effect", "Effect", effect), ...subscriptionFacts(s), ...facts, ...subscriptionDetails(s)],
      unshown,
    }),
  )
}

const pauseSubscription = (ctx: Context, s: PolarSubscription): Effect.Effect<PolarCallAction, Unclassified> => {
  const { pause_at_period_end: pauses, resumes_at: resumesAt, resume } = ctx.body
  if (resume !== undefined && resume !== true) return refuse("bad_body", "resume must be true")
  if (pauses !== undefined && typeof pauses !== "boolean") return refuse("bad_body", "pause_at_period_end must be true or false")
  if (resumesAt !== undefined && resumesAt !== null && (typeof resumesAt !== "string" || Number.isNaN(Date.parse(resumesAt)))) return refuse("bad_body", "resumes_at must be a date")
  if (resume === true && (pauses !== undefined || resumesAt !== undefined)) return refuse("bad_body", "send resume on its own, without pause_at_period_end or resumes_at")
  const who = customerLabel(s.customer)
  const [heading, summary, effect] = resume === true
    ? [`Resume ${who}'s subscription`, `resume subscription ${s.id}`, "Starts a new period and charges the customer now"]
    : pauses === false
      ? [`Keep ${who}'s subscription running`, `undo the pause of subscription ${s.id}`, "Goes on and renews"]
      : [`Pause ${who}'s subscription`, `pause subscription ${s.id} at the end of its period`, "Pauses when the current period ends"]
  return Effect.succeed(
    act(ctx, "subscription.pause", { ...subscriptionTargets(s), change: changeOf(ctx, pauseKeys), ...(resume === true ? { resumes: true as const } : {}) }, {
      title: heading,
      summary,
      facts: [
        plain("effect", "Effect", effect),
        ...(resumesAt === undefined ? [] : [plain("resumes_at", "Resumes", typeof resumesAt === "string" ? (day(resumesAt) ?? resumesAt) : "Only when someone resumes it")]),
        ...subscriptionFacts(s),
        ...subscriptionDetails(s),
      ],
      unshown: [],
    }),
  )
}

/** `PATCH /v1/subscriptions/{id}`: a union Polar tells apart by its keys. Each kind of key is one action, and the strictest decides. */
const patchSubscription: Handler = (ctx) =>
  Effect.gen(function* () {
    const keys = Object.keys(ctx.body)
    yield* onlyKeys(ctx, ["metadata", "revoke", ...changeKeys, ...cancelKeys, ...pauseKeys])
    if (keys.length === 0) return yield* refuse("bad_body", "the body names nothing to change")
    if (ctx.body["external_product_id"] !== undefined) return yield* refuse("bad_body", "scro cannot look up external_product_id. Send the product's Polar id in product_id")
    const has = (list: ReadonlyArray<string>) => keys.some((key) => list.includes(key))
    const revokes = ctx.body["revoke"]
    if (revokes !== undefined && revokes !== true) return yield* refuse("bad_body", "revoke must be true")
    const s = yield* readSubscription(ctx, yield* idOf(ctx, "subscription"))
    const reasons = bodyFacts(Object.fromEntries(Object.entries(ctx.body).filter(([key]) => key.startsWith("customer_cancellation_"))))
    const annotated = "metadata" in ctx.body
    const revoked = revokes === true ? revokeSubscription(ctx, s, reasons.facts) : undefined
    const actions = [
      ...(revoked === undefined ? [] : [{ ...revoked, ...(revoked.view === undefined ? {} : { view: { ...revoked.view, unshown: reasons.unshown } }) }]),
      ...(has(changeKeys) ? [yield* changeSubscription(ctx, s)] : []),
      ...(has(revokes === true ? ["cancel_at_period_end"] : cancelKeys) ? [yield* cancelSubscription(ctx, s)] : []),
      ...(has(pauseKeys) ? [yield* pauseSubscription(ctx, s)] : []),
      ...(annotated
        ? [
            act(ctx, "subscription.annotate", subscriptionTargets(s), {
              title: `Change the metadata of ${customerLabel(s.customer)}'s subscription`,
              summary: `change the metadata of subscription ${s.id}`,
              facts: [...subscriptionFacts(s), ...subscriptionDetails(s)],
              unshown: ["metadata"],
            }),
          ]
        : []),
    ]
    return actions
  })

// ---------------------------------------------------------------- customers and entitlements

const isExternalId = (value: string): boolean => value.length > 0 && value.length <= 200 && value !== "." && value !== ".." && !/[/\\?#%\p{Cc}]/u.test(value)

/** The customer a path names, by Polar's id or by the app's own; either way the target is Polar's id. */
const readCustomer = (ctx: Context, external: boolean, id = ctx.ids[0] ?? ""): Read<PolarCustomer> =>
  Effect.gen(function* () {
    if (external && !isExternalId(id)) {
      return yield* refuse("bad_body", "external_customer_id must be text without /, \\, ?, #, % or control characters")
    }
    const segments = external ? ["customers", "external", id] : ["customers", yield* idOf(ctx, "customer", id)]
    return yield* lookup(ctx, "customer", "customers:read", segments, PolarCustomer)
  })

const changeCustomer = (external: boolean, verb: string, members = false): Handler => (ctx) =>
  Effect.gen(function* () {
    const c = yield* readCustomer(ctx, external)
    const { facts, unshown } = bodyFacts(ctx.body)
    const who = customerLabel(c)
    const member = members ? ctx.ids[1] : undefined
    const newEmail = !members && typeof ctx.body["email"] === "string" && ctx.body["email"] !== c.email
    return [
      act(ctx, "customer.update", { customer: c.id, ...(member === undefined ? {} : { item: member }) }, {
        title: `${verb} ${who}`,
        summary: `${verb.toLowerCase()} customer ${c.id}`,
        facts: [
          ...(newEmail ? [plain("portal", "Customer portal", "Whoever reads the new email address can sign in as this customer")] : []),
          ...customerFacts(c).map((f) => ({ ...f, label: members ? f.label : `${f.label} now` })),
          ...facts.map((f) => (members ? f : { ...f, label: `New ${f.label.toLowerCase()}` })),
          ...detail("customer", "Customer ID", c.id),
          ...detail("member", "Member ID", member === undefined ? undefined : oneLine(member)),
        ],
        unshown,
      }),
    ]
  })

const deleteCustomer = (external: boolean): Handler => (ctx) =>
  Effect.gen(function* () {
    yield* onlyKeys(ctx, [])
    const anonymize = ctx.query.get("anonymize")
    if (anonymize !== undefined && anonymize !== "true" && anonymize !== "false") return yield* refuse("bad_query", "anonymize must be true or false")
    const c = yield* readCustomer(ctx, external)
    const state = yield* lookup(ctx, "customer", "customers:read", ["customers", c.id, "state"], PolarCustomerState)
    const active = state.active_subscriptions.slice(0, listLimit).map((s) => recurringText(s) ?? "unknown price")
    const more = state.active_subscriptions.length - active.length
    return [
      act(ctx, "customer.delete", { customer: c.id }, {
        title: `Delete ${customerLabel(c)}`,
        summary: `delete customer ${c.id}`,
        facts: [
          plain("effect", "Effect", "Ends every active subscription and takes away all benefits"),
          plain("undo", "Undo", "Not possible"),
          ...customerFacts(c),
          plain("subscriptions", "Active subscriptions", active.length === 0 ? "none" : `${active.join(", ")}${more === 0 ? "" : ` and ${more} more`}`),
          ...(anonymize === "true" ? [plain("anonymize", "Personal data", "Erased")] : []),
          ...detail("customer", "Customer ID", c.id),
        ],
        unshown: [],
      }),
    ]
  })

const readBenefit = (ctx: Context, id: string) => lookup(ctx, "benefit", "benefits:read", ["benefits", id], PolarBenefit)

const grantBenefit: Handler = (ctx) =>
  Effect.gen(function* () {
    if (Object.keys(ctx.body).some((key) => key.startsWith("external_"))) return yield* refuse("bad_body", "scro cannot look up external ids here. Send Polar's ids in customer_id and benefit_id")
    const customerId = yield* bodyId(ctx, "customer_id", "customer")
    const benefitId = yield* bodyId(ctx, "benefit_id", "benefit")
    const c = yield* readCustomer(ctx, false, customerId)
    const b = yield* readBenefit(ctx, benefitId)
    const { customer_id: _customer, benefit_id: _benefit, ...rest } = ctx.body
    const { facts, unshown } = bodyFacts(rest)
    return [
      act(ctx, "entitlement.grant", { customer: c.id, benefit: b.id }, {
        title: `Give ${customerLabel(c)} a benefit`,
        summary: `grant benefit ${b.id} to customer ${c.id}`,
        facts: [...supplied("benefit", "Benefit", b.description), plain("free", "Price", "Free"), ...customerFacts(c), ...facts, ...detail("customer", "Customer ID", c.id), ...detail("benefit", "Benefit ID", b.id)],
        unshown,
      }),
    ]
  })

const createSubscription: Handler = (ctx) =>
  Effect.gen(function* () {
    if (ctx.body["external_product_id"] !== undefined) return yield* refuse("bad_body", "scro cannot look up external_product_id. Send the product's Polar id in product_id")
    const external = ctx.body["external_customer_id"]
    if (ctx.body["product_id"] === undefined) return yield* refuse("bad_body", "name the product by its Polar id in product_id")
    const productId = yield* bodyId(ctx, "product_id", "product")
    if (external !== undefined && ctx.body["customer_id"] !== undefined) return yield* refuse("bad_body", "name the customer once: by customer_id or by external_customer_id")
    if (external !== undefined && typeof external !== "string") return yield* refuse("bad_body", "external_customer_id must be text")
    const c = external !== undefined ? yield* readCustomer(ctx, true, external) : yield* readCustomer(ctx, false, yield* bodyId(ctx, "customer_id", "customer"))
    const p = yield* lookup(ctx, "product", "products:read", ["products", productId], PolarProduct)
    const { customer_id: _customer, external_customer_id: _external, product_id: _product, ...rest } = ctx.body
    const { facts, unshown } = bodyFacts(rest)
    return [
      act(ctx, "entitlement.grant", { customer: c.id, product: p.id }, {
        title: `Give ${customerLabel(c)} a free subscription`,
        summary: `subscribe customer ${c.id} to product ${p.id} for free`,
        facts: [...supplied("product", "Product", p.name), plain("free", "Price", "Free"), ...customerFacts(c), ...facts, ...detail("customer", "Customer ID", c.id), ...detail("product", "Product ID", p.id)],
        unshown,
      }),
    ]
  })

const addCredits: Handler = (ctx) =>
  Effect.gen(function* () {
    if (Object.keys(ctx.body).some((key) => key.startsWith("external_"))) return yield* refuse("bad_body", "scro cannot look up external ids here. Send Polar's ids in customer_id and meter_id")
    if (ctx.body["customer_id"] === undefined || ctx.body["meter_id"] === undefined) return yield* refuse("bad_body", "name the customer and the meter by their Polar ids in customer_id and meter_id")
    const customerId = yield* bodyId(ctx, "customer_id", "customer")
    const meterId = yield* bodyId(ctx, "meter_id", "meter")
    const c = yield* readCustomer(ctx, false, customerId)
    const m = yield* lookup(ctx, "meter", "meters:read", ["meters", meterId], PolarNamed)
    const { customer_id: _customer, meter_id: _meter, ...rest } = ctx.body
    const { facts, unshown } = bodyFacts(rest)
    return [
      act(ctx, "entitlement.grant", { customer: c.id }, {
        title: `Give ${customerLabel(c)} credits`,
        summary: `add credits to customer ${c.id}`,
        facts: [...supplied("meter", "Meter", m.name), ...facts, ...customerFacts(c), ...detail("customer", "Customer ID", c.id), ...detail("meter", "Meter ID", m.id)],
        unshown,
      }),
    ]
  })

/** An entitlement Polar has no single-item read for: the approval says so and shows its id. */
const blindEntitlement = (action: "entitlement.grant" | "entitlement.revoke", heading: string, noun: string): Handler => (ctx) =>
  Effect.gen(function* () {
    const id = yield* idOf(ctx, noun)
    const undoes = action === "entitlement.revoke" && ctx.body["manually_revoked_at"] === null
    const { facts, unshown } = bodyFacts(ctx.body)
    return [
      act(ctx, undoes ? "entitlement.grant" : action, { item: id }, {
        title: undoes ? "Give a benefit back" : heading,
        summary: `${undoes ? "give back" : heading.split(" ")[0]?.toLowerCase()} ${noun} ${id}`,
        facts: [plain("item", `${words(noun)} ID`, id, true), plain("unread", "Customer", "Polar has no way to read whose it is"), ...facts],
        unshown,
      }),
    ]
  })

const licenseKey = (rotates: boolean): Handler => (ctx) =>
  Effect.gen(function* () {
    const id = yield* idOf(ctx, "license key")
    const k = yield* lookup(ctx, "license key", "license_keys:read", ["license-keys", id], PolarLicenseKey)
    const state = ctx.body["status"]
    const stops = !rotates && state !== undefined && state !== "granted"
    const { facts, unshown } = bodyFacts(ctx.body)
    const who = customerLabel(k.customer)
    return [
      act(ctx, rotates || stops ? "entitlement.revoke" : "entitlement.grant", { item: id, customer: k.customer_id, benefit: k.benefit_id }, {
        title: rotates ? `Replace ${who}'s license key` : `Change ${who}'s license key`,
        summary: `${rotates ? "replace" : "change"} license key ${id}`,
        facts: [
          ...(rotates ? [plain("effect", "Effect", "The key they use now stops working")] : []),
          ...customerFacts(k.customer),
          ...facts,
          ...detail("license", "License key ID", id),
          ...detail("customer", "Customer ID", k.customer_id),
          ...detail("benefit", "Benefit ID", k.benefit_id),
        ],
        unshown,
      }),
    ]
  })

// ---------------------------------------------------------------- catalog

interface ReadItem {
  readonly noun: string
  readonly read: (ctx: Context, id: string) => Read<{ readonly id: string; readonly name: string }>
}

const item = <A extends { readonly id: string }>(noun: string, path: string, scope: string, schema: Schema.Decoder<A>, name: (value: A) => string): ReadItem => ({
  noun,
  read: (ctx, id) =>
    Effect.map(lookup(ctx, noun, scope, [path, id], schema), (value) => ({ id: value.id, name: oneLine(name(value)) || "with no name" })),
})

const product = item("product", "products", "products:read", PolarProduct, (p) => p.name)
const benefit = item("benefit", "benefits", "benefits:read", PolarBenefit, (b) => b.description)
const meter = item("meter", "meters", "meters:read", PolarNamed, (m) => m.name)
const customField = item("custom field", "custom-fields", "custom_fields:read", PolarNamed, (f) => f.name)
const discountItem = item("discount", "discounts", "discounts:read", PolarDiscount, (d) => d.name)
const checkoutLink = item("checkout link", "checkout-links", "checkout_links:read", PolarCheckoutLink, (l) => l.label || (l.products ?? []).map((p) => p.name ?? "").join(", "))

const changeItem = (action: "catalog.change" | "discount.write", of: ReadItem, verb: "Change" | "Delete" | "Replace the benefits of", reach?: string): Handler => (ctx) =>
  Effect.gen(function* () {
    const found = yield* of.read(ctx, yield* idOf(ctx, of.noun))
    const { facts, unshown } = bodyFacts(ctx.body)
    const target = of.noun === "product" ? { product: found.id } : of.noun === "benefit" ? { benefit: found.id } : {}
    return [
      act(ctx, action, { item: found.id, ...target }, {
        title: `${verb} the ${of.noun} ${found.name}`,
        summary: `${verb.toLowerCase()} ${of.noun} ${found.id}`,
        facts: [
          ...supplied("item", words(of.noun), found.name),
          ...(reach === undefined ? [] : [plain("reach", "Reaches", reach)]),
          ...facts.map((f) => ({ ...f, label: `New ${f.label.toLowerCase()}` })),
          ...detail("item", `${words(of.noun)} ID`, found.id),
        ],
        unshown,
      }),
    ]
  })

/** A write whose route says what it does and that names no item scro reads: the approval shows its body. */
const simple = (action: PolarActionName, heading: string): Handler => (ctx) => {
  const { facts, unshown } = bodyFacts(ctx.body)
  const [first] = ctx.ids
  const query = [...ctx.query].map(([key, value]) => plain(`text:query.${key}`, words(key), oneLine(value)))
  return Effect.succeed([
    act(ctx, action, first === undefined ? {} : { item: ctx.ids.join("/") }, {
      title: heading,
      summary: heading.charAt(0).toLowerCase() + heading.slice(1),
      facts: [...(first === undefined ? [] : [plain("item", "On", oneLine(ctx.ids.join(" / ")), true)]), ...facts, ...query],
      unshown: ctx.bodyUnread === true ? [...new Set(["body", ...unshown])].sort() : unshown,
    }),
  ])
}

// ---------------------------------------------------------------- routes

interface Route {
  readonly method: string
  /** Segments below `/v1`; `*` takes one segment, and a last `**` every one left. */
  readonly pattern: string
  readonly handle: Handler
  /** The query keys it takes. */
  readonly query?: ReadonlyArray<string>
  /** Its body is not read: apps send usage constantly, in any size. */
  readonly bodyUnread?: true
}

const on = (method: string, pattern: string, handle: Handler, extra: Pick<Route, "query" | "bodyUnread"> = {}): Route => ({ method, pattern, handle, ...extra })

const everyHolder = "Every customer who has it"

export const polarRoutes: ReadonlyArray<Route> = [
  on("POST", "products", simple("catalog.create", "Create a product")),
  on("POST", "benefits", simple("catalog.create", "Create a benefit")),
  on("POST", "meters", simple("catalog.create", "Create a meter")),
  on("POST", "custom-fields", simple("catalog.create", "Create a custom field")),
  on("PATCH", "custom-fields/*", simple("catalog.create", "Edit a custom field")),
  on("PATCH", "event-types/*", simple("catalog.create", "Edit an event type's label")),
  on("POST", "files", simple("catalog.create", "Create a file")),
  on("POST", "files/*/uploaded", simple("catalog.create", "Finish a file upload")),
  on("PATCH", "files/*", simple("catalog.create", "Edit a file's name or version")),
  on("POST", "config/validate", simple("catalog.create", "Check a Pricing as Code config")),
  on("POST", "config/draft", simple("catalog.create", "Draft a Pricing as Code config")),
  on("POST", "config/prune", simple("catalog.create", "Report what a Pricing as Code config leaves out")),
  on("POST", "checkouts", simple("checkout.write", "Create a checkout")),
  on("PATCH", "checkouts/*", simple("checkout.write", "Edit a checkout")),
  on("POST", "checkout-links", simple("checkout.write", "Create a checkout link")),
  on("POST", "orders", simple("order.draft", "Draft an order")),
  on("PATCH", "orders/*", simple("order.draft", "Edit an order's invoice details")),
  on("POST", "orders/*/invoice", simple("order.draft", "Make an order's invoice")),
  on("POST", "events/ingest", simple("usage.ingest", "Send usage events"), { bodyUnread: true }),
  on("POST", "license-keys/validate", simple("usage.ingest", "Check a license key")),
  on("POST", "license-keys/activate", simple("usage.ingest", "Activate a license key")),
  on("POST", "license-keys/deactivate", simple("usage.ingest", "Deactivate a license key")),
  on("POST", "webhooks/events/*/redeliver", simple("usage.ingest", "Send a webhook event again")),
  on("POST", "customers", simple("customer.create", "Create a customer")),
  on("POST", "customer-seats", simple("customer.create", "Assign a seat")),
  on("POST", "customer-seats/*/resend", simple("customer.create", "Send a seat invitation again")),
  on("POST", "refunds", refund),
  on("POST", "orders/*/finalize", charge),
  on("POST", "disputes/*/accept", dispute),
  on("POST", "subscriptions", createSubscription),
  on("PATCH", "subscriptions/*", patchSubscription),
  on("DELETE", "subscriptions/*", deleteSubscription),
  on("PATCH", "customers/*", changeCustomer(false, "Change")),
  on("PATCH", "customers/external/*", changeCustomer(true, "Change")),
  on("DELETE", "customers/*", deleteCustomer(false), { query: ["anonymize"] }),
  on("DELETE", "customers/external/*", deleteCustomer(true), { query: ["anonymize"] }),
  on("POST", "customers/*/members", changeCustomer(false, "Add a member to", true)),
  on("PATCH", "customers/*/members/*", changeCustomer(false, "Change a member of", true)),
  on("DELETE", "customers/*/members/*", changeCustomer(false, "Remove a member of", true)),
  on("POST", "customers/external/*/members", changeCustomer(true, "Add a member to", true)),
  on("PATCH", "customers/external/*/members/*", changeCustomer(true, "Change a member of", true)),
  on("DELETE", "customers/external/*/members/*", changeCustomer(true, "Remove a member of", true)),
  on("POST", "benefit-grants", grantBenefit),
  on("PATCH", "benefit-grants/*", blindEntitlement("entitlement.revoke", "Revoke a benefit", "benefit grant")),
  on("DELETE", "benefit-grants/*", blindEntitlement("entitlement.revoke", "Revoke a benefit", "benefit grant")),
  on("DELETE", "customer-seats/*", blindEntitlement("entitlement.revoke", "Revoke a seat", "seat")),
  on("POST", "customer-meters/credits", addCredits),
  on("POST", "customer-meters/credits/*/reverse", blindEntitlement("entitlement.revoke", "Reverse credits", "credit")),
  on("PATCH", "license-keys/*", licenseKey(false)),
  on("POST", "license-keys/*/rotate", licenseKey(true)),
  on("PATCH", "products/*", changeItem("catalog.change", product, "Change")),
  on("DELETE", "products/*", changeItem("catalog.change", product, "Delete")),
  on("POST", "products/*/benefits", changeItem("catalog.change", product, "Replace the benefits of", "Customers who have it lose each benefit the list leaves out")),
  on("PATCH", "benefits/*", changeItem("catalog.change", benefit, "Change", everyHolder)),
  on("DELETE", "benefits/*", changeItem("catalog.change", benefit, "Delete", everyHolder)),
  on("PATCH", "meters/*", changeItem("catalog.change", meter, "Change")),
  on("DELETE", "meters/*", changeItem("catalog.change", meter, "Delete")),
  on("DELETE", "custom-fields/*", changeItem("catalog.change", customField, "Delete")),
  on("PATCH", "checkout-links/*", changeItem("catalog.change", checkoutLink, "Change")),
  on("DELETE", "checkout-links/*", changeItem("catalog.change", checkoutLink, "Delete")),
  on("DELETE", "files/*", simple("catalog.change", "Delete a file")),
  on("POST", "discounts", simple("discount.write", "Create a discount")),
  on("PATCH", "discounts/*", changeItem("discount.write", discountItem, "Change")),
  on("DELETE", "discounts/*", changeItem("discount.write", discountItem, "Delete")),
  on("POST", "config/init", simple("catalog.publish", "Start Pricing as Code")),
  on("POST", "config/disable", simple("catalog.publish", "Turn off Pricing as Code")),
  on("POST", "catalogs/*/publish", simple("catalog.publish", "Publish a catalog")),
  on("POST", "catalogs/migrations", simple("catalog.publish", "Move subscriptions to a new catalog")),
  on("PATCH", "organizations/*", simple("organization.write", "Change the organization")),
  on("PATCH", "organizations/external/*", simple("organization.write", "Change the organization")),
  on("POST", "organizations/*/domains", simple("organization.write", "Add a domain")),
  on("POST", "organizations/*/domains/*/verify", simple("organization.write", "Verify a domain")),
  on("DELETE", "organizations/*/domains/*", simple("organization.write", "Remove a domain")),
  on("POST", "organizations/*/embed-hosts", simple("organization.write", "Let a site embed checkouts")),
  on("DELETE", "organizations/*/embed-hosts", simple("organization.write", "Stop a site embedding checkouts"), { query: ["host"] }),
  ...["POST", "PUT", "PATCH", "DELETE"].map((method) => on(method, "merchant-migrations/**", simple("organization.write", "Change a move from another billing service"))),
]

const startsWith = (segments: ReadonlyArray<string>, prefix: string): boolean => prefix.split("/").every((part, i) => segments[i] === part)

/** The ids a pattern's `*` take, or `undefined` when `segments` do not match it. */
const idsIn = (pattern: string, segments: ReadonlyArray<string>): ReadonlyArray<string> | undefined => {
  if (pattern.endsWith("/**")) return startsWith(segments, pattern.slice(0, -"/**".length)) ? segments.slice(pattern.split("/").length - 1) : undefined
  const parts = pattern.split("/")
  return parts.length === segments.length && parts.every((part, i) => part === "*" || part === segments[i]) ? segments.filter((_, i) => parts[i] === "*") : undefined
}

/** What no policy allows, whatever the route below it: a route Polar adds there is locked too. */
const lockedAction = (reads: boolean, segments: ReadonlyArray<string>): PolarActionName | undefined => {
  const below = (prefix: string) => startsWith(segments, prefix)
  if (below("organization-access-tokens") || below("personal_access_tokens") || below("oauth2") || below("cli/identity-token")) return "token.mint"
  if (reads) return undefined
  if (below("webhooks/endpoints") || below("platforms/webhooks/endpoints")) return "webhook.write"
  if (below("customer-sessions") || (segments[0] === "organizations" && segments[2] === "customer-session")) return "customer_session.create"
  if (below("payouts") || below("payout-accounts")) return "payout.write"
  return undefined
}

const callUrl = (call: AuthorizeRequest): Result.Result<{ readonly segments: ReadonlyArray<string>; readonly url: string; readonly query: string | undefined }, Unclassified> => {
  const parts = Result.try({ try: () => parseCallUrl(call.url), catch: () => undefined })
  if (Result.isFailure(parts)) return Result.fail({ code: "bad_url", message: "the request URL is not one scro can read" })
  if (parts.success.host !== polarHost) return Result.fail({ code: "wrong_host", message: `the Polar gate serves only https://${polarHost}` })
  return Result.flatMap(readPath(parts.success.path, false), ([version, ...segments]) =>
    version === "v1" && segments.length > 0
      ? Result.succeed({ segments, url: `https://${polarHost}${plainPath(["v1", ...segments])}`, query: parts.success.query })
      : Result.fail({ code: "bad_path", message: `the Polar gate serves only /v1/ routes on ${polarHost}` }),
  )
}

const readQuery = (query: string | undefined, known: ReadonlyArray<string>): Result.Result<ReadonlyMap<string, string>, Unclassified> => {
  const pairs = Result.try({ try: () => parseQuery(query === "" ? undefined : query), catch: () => undefined })
  if (Result.isFailure(pairs)) return Result.fail({ code: "bad_query", message: "scro cannot read the request's query" })
  const unknown = pairs.success.find(({ name }) => !known.includes(name))
  return unknown === undefined
    ? Result.succeed(new Map(pairs.success.map(({ name, value }) => [name, value])))
    : Result.fail({ code: "bad_query", message: `scro does not know what ?${unknown.name.slice(0, 60)}= does on this write. Send the request without it` })
}

const showsNoWebhookSecret = (call: AuthorizeRequest): boolean => {
  const version = call.headers[polarVersionHeader]
  return version !== undefined && /^\d{4}-(?:0[1-9]|1[0-2])$/.test(version) && version >= secretlessWebhookVersion
}

/** Classifies one Polar call, with at most two lookups. */
export const classifyPolar = (call: AuthorizeRequest): Effect.Effect<ClassifiedCall<PolarCallAction>, Unclassified, PolarResolver> =>
  Effect.gen(function* () {
    const { segments, url, query } = yield* Effect.fromResult(callUrl(call))
    const [credentialId, second] = call.credential_ids
    if (second !== undefined) {
      return yield* refuse("several_credentials", `several Polar credentials fit this call (${call.credential_ids.join(", ")}). Send one credential's placeholder as the token`)
    }
    const method = call.method.toUpperCase()
    const reads = method === "GET" || method === "HEAD"
    // Polar's paths are lower case. In another case a route answers 404 at best, so it never passes as a plain read.
    const folded = segments.map((segment) => segment.toLowerCase())
    const bare = (action: PolarActionName): ClassifiedCall<PolarCallAction> => ({ url, actions: [{ action, targets: { credential: credentialId, route: `${method} ${plainPath(["v1", ...segments])}` }, unresolved: [] }] })
    const lockedAs = lockedAction(reads, folded)
    if (lockedAs !== undefined) return bare(lockedAs)
    if (reads) {
      if (!startsWith(folded, "webhooks/endpoints") && !startsWith(folded, "platforms/webhooks/endpoints")) return bare("read")
      if (!showsNoWebhookSecret(call)) {
        return yield* refuse("webhook_secret", `before version ${secretlessWebhookVersion}, Polar answers a webhook endpoint with its signing secret. Send the header Polar-Version: ${secretlessWebhookVersion}, which leaves it out`)
      }
      return bare("webhook.read")
    }
    for (const route of polarRoutes) {
      const ids = route.method === method ? idsIn(route.pattern, segments) : undefined
      if (ids === undefined) continue
      const unread = route.bodyUnread === true && (call.body_truncated || call.body_streamed === true || call.body_b64 !== "")
      const ctx: Context = {
        credentialId,
        route: `${method} /v1/${route.pattern}`,
        ids,
        body: route.bodyUnread === true ? {} : yield* readBody(call),
        ...(unread ? { bodyUnread: true as const } : {}),
        query: yield* Effect.fromResult(readQuery(query, route.query ?? [])),
      }
      return { url: query === undefined || query === "" ? url : `${url}?${query}`, actions: yield* route.handle(ctx) }
    }
    return yield* refuse("unknown_route", `scro does not know the Polar route ${method} ${plainPath(["v1", ...segments])}. Ask the person to do it in the Polar dashboard`)
  })
