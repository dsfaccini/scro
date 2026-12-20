import type { Policy } from "@scro/core/github"
import { Context, Effect, Layer } from "effect"
import { PolicyStore } from "./store"

/**
 * The policy the authorizer evaluates: the latest signed policy version, or
 * core's default policy with no listed owners before the first one. Read it
 * per request; a new version applies to the next request.
 *
 * `current` dies when the stored policy does not decode. Callers must answer
 * `deny` on a defect, never `allow`.
 */
export class PolicySource extends Context.Service<
  PolicySource,
  {
    readonly current: Effect.Effect<Policy>
    /** Whether a policy version is signed; before the first one `current` is the default policy. */
    readonly signed: Effect.Effect<boolean>
  }
>()(
  "@scro/web/server/policy/source/PolicySource",
) {
  /** Reads the policy in force from `PolicyStore`. */
  static readonly layer = Layer.effect(
    PolicySource,
    Effect.gen(function* () {
      const store = yield* PolicyStore
      return PolicySource.of({
        current: Effect.map(store.current, (inForce) => inForce.policy),
        signed: Effect.map(store.current, (inForce) => inForce.version !== null),
      })
    }),
  )

  /** A fixed policy, for tests that exercise the authorizer rather than policy signing. */
  static readonly layerFixed = (policy: Policy) =>
    Layer.succeed(PolicySource, PolicySource.of({ current: Effect.succeed(policy), signed: Effect.succeed(true) }))
}
