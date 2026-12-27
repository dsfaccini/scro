/**
 * The test Polar gate: `src/server/polar/gate.ts` whose lookups go to
 * `testPolar`, fake items a test changes. `withPolarGate` serves it to the
 * pages, the vault page and the agent API.
 */
import { type AuthorizeRequest, AuthorizeRequest as AuthorizeRequestSchema } from "@scro/core"
import { polarGateId, type PolarGateTypes, PolarResolver } from "@scro/core/polar"
import { Effect, Layer, Schema } from "effect"
import { utf8 } from "../../../packages/core/src/digest"
import type { ServedGate } from "../src/server/authorize/served-gate"
import { anyGate, Gates, type GateServices } from "../src/server/gate-registry"
import { servedGates } from "../src/server/gates"
import { polarGate } from "../src/server/polar/gate"
import { callFor } from "./harness"

export const polarCredential = "polar-k3n9x2ab"
const stamp = "5b".repeat(16)

export const polarIds = {
  order: "00000000-0000-4000-8000-000000000001",
  subscription: "00000000-0000-4000-8000-000000000004",
  customer: "00000000-0000-4000-8000-000000000005",
  product: "00000000-0000-4000-8000-000000000006",
}

const customer = { id: polarIds.customer, name: "Ada Example", email: "ada@example.com" }

const order = {
  id: polarIds.order,
  status: "paid",
  total_amount: 6000,
  refunded_amount: 0,
  refundable_amount: 5000,
  currency: "usd",
  created_at: "2026-12-01T10:00:00Z",
  customer_id: polarIds.customer,
  product_id: polarIds.product,
  customer,
  product: { name: "Pro plan" },
}

const subscription = {
  id: polarIds.subscription,
  status: "active",
  customer_id: polarIds.customer,
  product_id: polarIds.product,
  amount: 1900,
  currency: "usd",
  recurring_interval: "month",
  customer,
  product: { name: "Pro plan" },
}

export const testPolar = {
  order,
  reads: 0,
  reset(): void {
    this.order = order
    this.reads = 0
  },
}

const answerOf = (url: string): object | undefined => (url.endsWith(`/orders/${polarIds.order}`) ? testPolar.order : url.endsWith(`/subscriptions/${polarIds.subscription}`) ? subscription : undefined)

const resolver = PolarResolver.of({
  fetch: (_credential, url) =>
    Effect.sync(() => {
      testPolar.reads++
      const found = answerOf(url)
      return { status: found === undefined ? 404 : 200, body: utf8(JSON.stringify(found ?? {})) }
    }),
})

export const testPolarGate: ServedGate<PolarGateTypes, GateServices> = {
  ...polarGate,
  withLookups: (effect) => Effect.provideService(effect, PolarResolver, resolver),
}

export const withPolarGate = Layer.succeed(
  Gates,
  servedGates.map((gate) => (gate.id === polarGate.module.id ? anyGate(testPolarGate) : gate)),
)

export const polarCall = (method: string, path: string, body?: object, headers: Readonly<Record<string, string>> = {}): AuthorizeRequest =>
  Schema.decodeUnknownSync(AuthorizeRequestSchema)({
    ...callFor({
      method,
      url: `https://api.polar.sh${path}`,
      body: body === undefined ? "" : JSON.stringify(body),
      candidates: [polarCredential],
      agentId: "zeppelin-claude",
      headers: { "content-type": "application/json", ...headers },
    }),
    gate: polarGateId,
    credential_stamps: { [polarCredential]: stamp },
  })
