/**
 * The served gates as the pages, the vault page and the agent API reach
 * them (C74): each gate's stores and page hooks, whatever its module's
 * types. `gates.ts` provides the gates this process runs; a test provides
 * others. This module names no gate, so a store's code can read the
 * registry without importing a gate's wiring.
 */
import type { GateTypes } from "@scro/core"
import { Context, Effect, Option } from "effect"
import type { AgentBlocks } from "./approvals/agent-blocks"
import type { ServedGate } from "./authorize/served-gate"
import type { GithubGateServices } from "./github/gate"
import type { ProxyCredentials } from "./proxy-credentials"

/** What every served gate's edge may need. A gate whose wiring needs another service adds it here. */
export type GateServices = GithubGateServices | AgentBlocks | ProxyCredentials

/**
 * One served gate behind its module's types: `use` runs code written once
 * for any gate's types on this gate, so the queue holds every gate's
 * approvals and each is read with its own schemas.
 */
export interface AnyGate {
  readonly id: string
  readonly hasPolicy: boolean
  readonly use: <A>(f: <T extends GateTypes>(gate: ServedGate<T, GateServices>) => A) => A
}

export const anyGate = <T extends GateTypes>(gate: ServedGate<T, GateServices>): AnyGate => ({
  id: gate.module.id,
  hasPolicy: gate.hasPolicy !== false,
  use: (f) => f(gate),
})

/** The gates this process serves, in the order the pages list them. */
export class Gates extends Context.Service<Gates, ReadonlyArray<AnyGate>>()("@scro/web/server/gate-registry/Gates") {}

/** The served gate with this id, or none. */
export const servedGate = (id: string) =>
  Effect.gen(function* () {
    return Option.fromUndefinedOr((yield* Gates).find((g) => g.id === id))
  })

/** Runs `f` on every served gate, in order, and returns each result. */
export const everyGate = <A, E, R>(f: <T extends GateTypes>(gate: ServedGate<T, GateServices>) => Effect.Effect<A, E, R>) =>
  Effect.gen(function* () {
    return yield* Effect.forEach(yield* Gates, (gate) => gate.use(f))
  })
