/**
 * The test Railway gate: the Railway gate of `src/server/railway/gate.ts`
 * whose lookups (§8.3) go to `testRailway`, a fake Railway a test sets the
 * world of. `withRailwayGate` serves it in place of the Railway gate to the
 * pages, the vault page and the agent API.
 */
import { type AuthorizeRequest, AuthorizeRequest as AuthorizeRequestSchema } from "@scro/core"
import { makeRailwayLookupCache, type RailwayGateTypes, RailwayResolver } from "@scro/core/railway"
import { Effect, Layer, Schema } from "effect"
import { defaultWorld, fakeRailway, stamp } from "../../../packages/core/src/railway/lookup.fixture"
import type { Sent } from "../../../packages/core/src/railway/requests.fixture"
import type { ServedGate } from "../src/server/authorize/served-gate"
import { anyGate, Gates, type GateServices } from "../src/server/gate-registry"
import { servedGates } from "../src/server/gates"
import { railwayGate } from "../src/server/railway/gate"
import { railwayGateId } from "../src/server/railway/pages"
import { callFor } from "./harness"

/**
 * The fake Railway behind the test gate's lookups: `world` answers each
 * query, `undefined` failing it as a proxy process refusal would, and `seen`
 * lists every query sent. `reset` answers the default world again with a
 * fresh cache.
 */
export const testRailway = {
  world: defaultWorld,
  seen: new Array<string>(),
  cache: makeRailwayLookupCache(),
  reset(): void {
    this.world = defaultWorld
    this.seen.length = 0
    this.cache = makeRailwayLookupCache()
  },
}

const testResolver = () =>
  RailwayResolver.of({
    cache: testRailway.cache,
    fetch: (credentialId, body) => fakeRailway((query, id) => testRailway.world(query, id), testRailway.seen).resolver.fetch(credentialId, body),
  })

/** The Railway gate with its lookups on `testRailway`. */
export const testRailwayGate: ServedGate<RailwayGateTypes, GateServices> = {
  ...railwayGate,
  withLookups: (effect) => Effect.suspend(() => Effect.provideService(effect, RailwayResolver, testResolver())),
}

/** The served gates with the test Railway gate in place of the Railway gate. */
export const withRailwayGate = Layer.succeed(
  Gates,
  servedGates.map((gate) => (gate.id === railwayGate.module.id ? anyGate(testRailwayGate) : gate)),
)

/** The proxy process's authorize call for `sent`, from `agentId` with `railway-main`, or with `candidates`. */
export const railwayCall = (sent: Sent, options: { readonly agentId?: string; readonly candidates?: ReadonlyArray<string> } = {}): AuthorizeRequest => {
  const text = sent.body === undefined ? "" : typeof sent.body === "string" ? sent.body : JSON.stringify(sent.body)
  const candidates = options.candidates ?? ["railway-main"]
  return Schema.decodeUnknownSync(AuthorizeRequestSchema)({
    ...callFor({
      method: sent.method ?? "POST",
      url: sent.url ?? "https://backboard.railway.com/graphql/v2",
      headers: { "user-agent": "railwayapp 5.76.2", ...(sent.headers ?? { "content-type": "application/json" }) },
      body: text,
      candidates,
      ...(options.agentId === undefined ? {} : { agentId: options.agentId }),
    }),
    gate: railwayGateId,
    credential_stamps: Object.fromEntries(candidates.map((c) => [c, stamp])),
  })
}

