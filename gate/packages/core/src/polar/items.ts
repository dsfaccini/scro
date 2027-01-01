/**
 * The single items the Polar gate reads before it decides: at most two for
 * one request, never a list. A lookup sends no `Polar-Version`, so Polar
 * answers in its default version; every field but the ones named here is
 * ignored, and a missing one that the approval does not need is left out.
 * https://api.polar.sh/openapi.json
 */
import { Context, Effect, Result, Schema } from "effect"
import { plainPath } from "../aws/read/url"
import { decodeUtf8 } from "../github/classify/json"
import { oneLine, polarHost, prices, Price, recurring } from "../route/polar"

export interface PolarFetched {
  readonly status: number
  readonly body: Uint8Array
  /** When Polar takes requests again, in Unix milliseconds, on a `429`. */
  readonly retryAt?: number
}

export class PolarLookupFailed extends Schema.TaggedError<PolarLookupFailed>()("PolarLookupFailed", {
  detail: Schema.String,
  /** When a spent limit frees up, in Unix milliseconds. */
  retryAt: Schema.optionalKey(Schema.Number),
}) {}

export class PolarResolver extends Context.Service<
  PolarResolver,
  { readonly fetch: (credentialId: string, url: string) => Effect.Effect<PolarFetched, PolarLookupFailed> }
>()("@scro/core/polar/PolarResolver") {}

export const unavailablePolarResolver: PolarResolver["Service"] = PolarResolver.of({
  fetch: () => Effect.fail(new PolarLookupFailed({ detail: "read-through fetch is not configured" })),
})

const text = Schema.optionalKey(Schema.NullOr(Schema.String))
const count = Schema.optionalKey(Schema.NullOr(Schema.Number))
const int = Schema.optionalKey(Schema.NullOr(Schema.Int))
const nullable = <A>(schema: Schema.Decoder<A>) => Schema.optionalKey(Schema.NullOr(schema))

const CustomerPart = Schema.Struct({ name: text, email: text })
const ProductPart = Schema.Struct({ name: text })

export const PolarOrder = Schema.Struct({
  id: Schema.String,
  status: Schema.String,
  total_amount: Schema.Int,
  due_amount: int,
  refunded_amount: int,
  refundable_amount: int,
  currency: Schema.String,
  created_at: text,
  customer_id: Schema.String,
  product_id: text,
  subscription_id: text,
  description: text,
  customer: nullable(CustomerPart),
  product: nullable(ProductPart),
})
export type PolarOrder = typeof PolarOrder.Type

export const PolarSubscription = Schema.Struct({
  id: Schema.String,
  status: Schema.String,
  customer_id: Schema.String,
  product_id: Schema.String,
  amount: count,
  currency: text,
  recurring_interval: text,
  recurring_interval_count: count,
  current_period_end: text,
  cancel_at_period_end: Schema.optionalKey(Schema.NullOr(Schema.Boolean)),
  seats: count,
  units: count,
  discount_id: text,
  customer: nullable(CustomerPart),
  product: nullable(ProductPart),
})
export type PolarSubscription = typeof PolarSubscription.Type

export const PolarDispute = Schema.Struct({
  id: Schema.String,
  status: Schema.String,
  amount: Schema.Int,
  tax_amount: int,
  currency: Schema.String,
  reason: text,
  evidence_due_by: text,
  order_id: Schema.String,
  customer: Schema.Struct({ id: Schema.String, name: text, email: text }),
})

export const PolarCustomer = Schema.Struct({ id: Schema.String, name: text, email: text })
export type PolarCustomer = typeof PolarCustomer.Type

const ActiveSubscription = Schema.Struct({ amount: count, currency: text, recurring_interval: text, recurring_interval_count: count })
export const PolarCustomerState = Schema.Struct({ active_subscriptions: Schema.Array(ActiveSubscription) })

export const PolarProduct = Schema.Struct({ id: Schema.String, name: Schema.String, prices: Schema.optionalKey(Schema.Array(Price)) })
export const PolarBenefit = Schema.Struct({ id: Schema.String, description: Schema.String, type: text })
export const PolarDiscount = Schema.Struct({ id: Schema.String, name: Schema.String, code: text })
export const PolarNamed = Schema.Struct({ id: Schema.String, name: Schema.String })
export const PolarCheckoutLink = Schema.Struct({ id: Schema.String, label: text, products: Schema.optionalKey(Schema.Array(ProductPart)) })
/** A license key read also answers the key itself, which nothing here names. */
export const PolarLicenseKey = Schema.Struct({ id: Schema.String, status: text, benefit_id: Schema.String, customer_id: Schema.String, customer: nullable(CustomerPart) })

/** A customer as a person knows them: the name, else the email address. */
export const customerLabel = (c: { readonly name?: string | null; readonly email?: string | null } | null | undefined): string =>
  oneLine(c?.name || c?.email || "a customer with no name")

export const priceText = prices
export const recurringText = recurring

const utcTime = (millis: number): string => `${new Date(millis).toISOString().slice(0, 19).replace("T", " ")} UTC`

const waitText = (retryAt: number | undefined): string => (retryAt === undefined ? "Send the same request again once, after a minute" : `Send the same request again once, after ${utcTime(retryAt)}`)

/** One `GET` of `segments`, read as `schema`; the failure says what the agent does next. */
export const readPolar = <A>(credentialId: string, noun: string, scope: string, segments: ReadonlyArray<string>, schema: Schema.Decoder<A>): Effect.Effect<A, string, PolarResolver> =>
  Effect.gen(function* () {
    const resolver = yield* PolarResolver
    const id = segments.filter((s) => s !== "state").at(-1) ?? ""
    const failed = `could not read ${noun} ${id} on Polar`
    const { status, body, retryAt } = yield* resolver.fetch(credentialId, `https://${polarHost}${plainPath(segments)}`).pipe(
      Effect.mapError((error) => `${failed}: ${error.detail}${error.retryAt === undefined ? "" : `. ${waitText(error.retryAt)}`}`),
    )
    if (status === 429) return yield* Effect.fail(`${failed}: Polar's rate limit is spent. ${waitText(retryAt)}`)
    if (status === 401) return yield* Effect.fail(`${failed}: Polar refused the vaulted token. Tell the person`)
    if (status === 403) return yield* Effect.fail(`${failed}: the vaulted token needs the scope ${scope}. Tell the person`)
    if (status === 404) return yield* Effect.fail(`${failed}: Polar has no such ${noun}. Check the id`)
    if (status !== 200) return yield* Effect.fail(`${failed}: Polar answered ${status}. Send the same request again once, after a minute`)
    const decoded = Schema.decodeUnknownResult(Schema.fromJsonString(schema))(decodeUtf8(body) ?? "")
    return Result.isSuccess(decoded) ? decoded.success : yield* Effect.fail(`${failed}: Polar's answer has an unexpected shape. Tell the person`)
  })
