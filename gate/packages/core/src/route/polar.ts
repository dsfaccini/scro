/**
 * The items the ask rules of a Polar credential name when it was stored before
 * the preset `polar` carried the gate `polar`: a Polar id is a UUID, so
 * each asked route with a `GET` on the same item path is looked up, and the
 * approval shows what the item is. Response fields are read from Polar's
 * OpenAPI document, https://api.polar.sh/openapi.json; a lookup sends no
 * `Polar-Version`, so every field but the ones shown is ignored.
 */
import { Effect, Result, Schema } from "effect"
import { plainPath } from "../aws/read/url"
import { type IntentFact, stripInvisible } from "../intent-schema"
import { resourceIn } from "./match"

const text = Schema.optionalKey(Schema.NullOr(Schema.String))
const count = Schema.optionalKey(Schema.NullOr(Schema.Number))

const Customer = Schema.Struct({ name: text, email: text })
type Customer = typeof Customer.Type

const Recurring = Schema.Struct({ amount: count, currency: text, recurring_interval: text, recurring_interval_count: count })
type Recurring = typeof Recurring.Type

export const Price = Schema.Struct({ amount_type: text, price_amount: count, price_currency: text })

const Order = Schema.Struct({
  total_amount: Schema.Number,
  due_amount: count,
  currency: Schema.String,
  status: text,
  description: text,
  customer: Schema.optionalKey(Schema.NullOr(Customer)),
})

const Subscription = Schema.Struct({
  ...Recurring.fields,
  status: text,
  current_period_end: text,
  customer: Schema.optionalKey(Schema.NullOr(Customer)),
  product: Schema.optionalKey(Schema.NullOr(Schema.Struct({ name: text }))),
})

const Dispute = Schema.Struct({
  amount: Schema.Number,
  tax_amount: count,
  currency: Schema.String,
  reason: text,
  evidence_due_by: text,
  customer: Schema.optionalKey(Schema.NullOr(Customer)),
})

const CustomerState = Schema.Struct({ active_subscriptions: Schema.Array(Recurring) })

const Product = Schema.Struct({ name: Schema.String, prices: Schema.optionalKey(Schema.Array(Price)) })
const Benefit = Schema.Struct({ description: Schema.String, type: text })
const Discount = Schema.Struct({ name: Schema.String, code: text, amount: count, currency: text, basis_points: count })
const Meter = Schema.Struct({ name: Schema.String })
const CheckoutLink = Schema.Struct({ label: text, products: Schema.optionalKey(Schema.Array(Product)) })

/** Polar's zero-decimal currencies; it counts every other one in hundredths. */
const zeroDecimal: ReadonlySet<string> = new Set("BIF CLP DJF GNF JPY KMF KRW MGA PYG RWF VND VUV XAF XOF XPF".split(" "))

/** An amount in Polar's smallest unit, as `12.50 USD`. */
export const polarAmount = (amount: number, currency: string): string => {
  const code = currency.toUpperCase()
  if (!/^[A-Z]{3}$/.test(code)) return `${amount} ${code} (smallest unit)`
  const digits = zeroDecimal.has(code) ? 0 : 2
  return `${(amount / 10 ** digits).toFixed(digits)} ${code}`
}

export const recurring = (r: Recurring): string | undefined => {
  if (r.amount === undefined || r.amount === null || !r.currency) return undefined
  const times = r.recurring_interval_count ?? 1
  const every = r.recurring_interval ? ` every ${times > 1 ? `${times} ${r.recurring_interval}s` : r.recurring_interval}` : ""
  return `${polarAmount(r.amount, r.currency)}${every}`
}

const price = (p: typeof Price.Type): string =>
  p.price_amount !== undefined && p.price_amount !== null && p.price_currency
    ? polarAmount(p.price_amount, p.price_currency)
    : (p.amount_type ?? "unknown")

export const prices = (list: ReadonlyArray<typeof Price.Type> | undefined): string | undefined =>
  list === undefined || list.length === 0 ? undefined : list.map(price).join(", ")

/** One shown field; an absent value is left out. */
type Field = readonly [key: string, label: string, value: string | null | undefined]

interface Shown {
  /** What names the item in the summary. */
  readonly name: string
  readonly fields: ReadonlyArray<Field>
}

const customerName = (c: Customer | null | undefined): string => c?.name || c?.email || "unknown customer"

const customerFields = (c: Customer | null | undefined): ReadonlyArray<Field> => [
  ["customer_name", "Customer", c?.name],
  ["customer_email", "Customer email", c?.email],
]

interface Item {
  readonly noun: string
  /** What the approval shows of the item's JSON; none when its shape is wrong. */
  readonly read: (body: string) => Shown | undefined
}

const item = <A>(noun: string, schema: Schema.Decoder<A>, show: (value: A) => Shown): Item => ({
  noun,
  read: (body) => {
    const decoded = Schema.decodeUnknownResult(Schema.fromJsonString(schema))(body)
    return Result.isFailure(decoded) ? undefined : show(decoded.success)
  },
})

const order = item("order", Order, (o) => {
  const total = polarAmount(o.total_amount, o.currency)
  const due = o.due_amount === undefined || o.due_amount === null ? undefined : polarAmount(o.due_amount, o.currency)
  return {
    name: `of ${total} for ${customerName(o.customer)}`,
    fields: [
      ["total", "Total", total],
      ["due", "Amount due", due === total ? undefined : due],
      ...customerFields(o.customer),
      ["description", "Description", o.description],
      ["status", "Status", o.status],
    ],
  }
})

const subscription = item("subscription", Subscription, (s) => ({
  name: `of ${customerName(s.customer)}`,
  fields: [
    ...customerFields(s.customer),
    ["product", "Product", s.product?.name],
    ["price", "Price", recurring(s)],
    ["period_end", "Current period ends", s.current_period_end],
    ["status", "Status", s.status],
  ],
}))

const dispute = item("dispute", Dispute, (d) => {
  const tax = d.tax_amount ?? 0
  const amount = polarAmount(d.amount + tax, d.currency)
  return {
    name: `of ${amount} from ${customerName(d.customer)}`,
    fields: [
      ["amount", "Amount", amount],
      ["tax", "Tax included", tax === 0 ? undefined : polarAmount(tax, d.currency)],
      ["reason", "Reason", d.reason],
      ["evidence_due", "Evidence due", d.evidence_due_by],
      ...customerFields(d.customer),
    ],
  }
})

const customer = item("customer", Customer, (c) => ({ name: customerName(c), fields: customerFields(c) }))

const activeSubscriptions = item("customer's subscriptions", CustomerState, (s) => ({
  name: "",
  fields: [
    [
      "subscriptions",
      "Active subscriptions",
      s.active_subscriptions.length === 0 ? "none" : s.active_subscriptions
          .map((a) => (typeof a.amount === "number" && a.currency ? polarAmount(a.amount, a.currency) : "unknown price"))
          .join(", "),
    ],
  ],
}))

const product = item("product", Product, (p) => ({
  name: p.name,
  fields: [
    ["name", "Product", p.name],
    ["price", "Price", prices(p.prices)],
  ],
}))

const benefit = item("benefit", Benefit, (b) => ({
  name: b.description,
  fields: [
    ["name", "Benefit", b.description],
    ["type", "Type", b.type],
  ],
}))

const discount = item("discount", Discount, (d) => {
  const amount = d.amount !== undefined && d.amount !== null && d.currency ? polarAmount(d.amount, d.currency) : undefined
  const off = d.basis_points !== undefined && d.basis_points !== null ? `${d.basis_points / 100}%` : amount
  return {
    name: d.name,
    fields: [
      ["name", "Discount", d.name],
      ["code", "Code", d.code],
      ["off", "Off", off],
    ],
  }
})

const meter = item("meter", Meter, (m) => ({ name: m.name, fields: [["name", "Meter", m.name]] }))

const checkoutLink = item("checkout link", CheckoutLink, (l) => {
  const products = l.products ?? []
  const names = products.map((p) => p.name).join(", ")
  return {
    name: l.label || names || "with no label",
    fields: [
      ["label", "Label", l.label],
      ["products", "Products", names],
      ["price", "Price", prices(products.flatMap((p) => p.prices ?? []))],
    ],
  }
})

interface Route {
  readonly method: string
  /** As the ask rule's path, without its leading slash; `*` is the item's id. */
  readonly pattern: string
  readonly title: string
  /** The verb of the summary, before the item's noun. */
  readonly verb: string
  readonly reads: Item
  /** The item's path, `*` its id, when it is not the pattern. */
  readonly itemPath?: string
  /** A second lookup, on a sub-path of the item's. */
  readonly also?: { readonly path: string; readonly reads: Item }
}

const changeAndDelete = (collection: string, noun: string, reads: Item): ReadonlyArray<Route> => [
  { method: "PATCH", pattern: `${collection}/*`, title: `Change a Polar ${noun}`, verb: "change", reads },
  { method: "DELETE", pattern: `${collection}/*`, title: `Delete a Polar ${noun}`, verb: "delete", reads },
]

const customerRoutes = (collection: string): ReadonlyArray<Route> => [
  { method: "PATCH", pattern: `${collection}/*`, title: "Change a Polar customer", verb: "change", reads: customer },
  {
    method: "DELETE",
    pattern: `${collection}/*`,
    title: "Delete a Polar customer",
    verb: "delete",
    reads: customer,
    also: { path: "state", reads: activeSubscriptions },
  },
]

const routes: ReadonlyArray<Route> = [
  { method: "POST", pattern: "v1/orders/*/finalize", itemPath: "v1/orders/*", title: "Charge a Polar order", verb: "charge", reads: order },
  { method: "DELETE", pattern: "v1/subscriptions/*", title: "Revoke a Polar subscription", verb: "revoke", reads: subscription },
  { method: "POST", pattern: "v1/disputes/*/accept", itemPath: "v1/disputes/*", title: "Accept a Polar dispute", verb: "accept", reads: dispute },
  ...customerRoutes("v1/customers"),
  ...customerRoutes("v1/customers/external"),
  ...changeAndDelete("v1/products", "product", product),
  {
    method: "POST",
    pattern: "v1/products/*/benefits",
    itemPath: "v1/products/*",
    title: "Replace a Polar product's benefits",
    verb: "replace the benefits of",
    reads: product,
  },
  ...changeAndDelete("v1/benefits", "benefit", benefit),
  ...changeAndDelete("v1/discounts", "discount", discount),
  ...changeAndDelete("v1/meters", "meter", meter),
  ...changeAndDelete("v1/checkout-links", "checkout link", checkoutLink),
]

/** An asked call on an item Polar can be read for. */
export interface PolarCall {
  readonly route: Route
  readonly id: string
  /** The path as the classifier reads it, in canonical case. */
  readonly segments: ReadonlyArray<string>
}

export const polarHost = "api.polar.sh"

const withId = (path: string, id: string): ReadonlyArray<string> => path.split("/").map((p) => (p === "*" ? id : p))

export const polarCall = (method: string, segments: ReadonlyArray<string>): PolarCall | undefined => {
  for (const route of routes) {
    if (route.method !== method) continue
    const id = resourceIn(route.pattern, segments)
    if (id !== undefined) return { route, id, segments: withId(route.pattern, id) }
  }
  return undefined
}

/** A provider's string on one line, without characters that hide or reorder text. */
export const oneLine = (value: string): string => {
  const line = stripInvisible(value.replace(/\s+/g, " ")).trim()
  return line.length > 200 ? `${line.slice(0, 200)}…` : line
}

/**
 * The summary and facts of `call`, looked up with `get`, which answers the
 * body of a `GET` or says why it could not. A failed read fails the whole
 * call, so the gate denies the request rather than asking blind.
 */
export const gatherPolar = <R>(
  call: PolarCall,
  get: (url: string) => Effect.Effect<string, string, R>,
): Effect.Effect<{ readonly summary: string; readonly facts: ReadonlyArray<IntentFact> }, string, R> =>
  Effect.gen(function* () {
    const { route, id } = call
    const path = withId(route.itemPath ?? route.pattern, id)
    const lookup = (segments: ReadonlyArray<string>, reads: Item) =>
      Effect.gen(function* () {
        const failed = `cannot look up Polar ${reads.noun} ${id}`
        const body = yield* get(`https://${polarHost}${plainPath(segments)}`).pipe(Effect.mapError((why) => `${failed}: ${why}`))
        const shown = reads.read(body)
        if (shown === undefined) return yield* Effect.fail(`${failed}: unexpected response shape`)
        return shown
      })
    const first = yield* lookup(path, route.reads)
    const second = route.also === undefined ? undefined : yield* lookup([...path, route.also.path], route.also.reads)
    const facts = [...first.fields, ...(second?.fields ?? [])].flatMap(([key, label, value]) => {
      const shown = value === undefined || value === null ? "" : oneLine(value)
      return shown === "" ? [] : [{ key: `polar:${key}`, label, value: shown, code: false }]
    })
    const noun = route.reads.noun
    return {
      summary: oneLine(`${route.verb} Polar ${noun} ${first.name}`),
      facts: [...facts, { key: "polar:id", label: `${noun.charAt(0).toUpperCase()}${noun.slice(1)} id`, value: id, code: true }],
    }
  })
