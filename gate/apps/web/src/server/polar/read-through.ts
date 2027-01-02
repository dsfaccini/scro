/**
 * The Polar gate's live resolver: one `GET` of a single item through the proxy
 * process's fetch listener, with the calling credential. Nothing is kept, so a
 * re-check reads the item again.
 */
import { PolarLookupFailed, PolarResolver, unavailablePolarResolver } from "@scro/core/polar"
import { Effect, Option } from "effect"
import { WebConfig } from "../config"
import { fetchListenerTarget } from "../fetch-listener"
import { brokerFetchBytes, type FetchListener } from "../github/read-through/broker-fetch"
import { defaultFetchTimeout } from "../github/read-through/config"

export const brokerPolarResolver = (listener: FetchListener): PolarResolver["Service"] =>
  PolarResolver.of({
    fetch: (credentialId, url) =>
      brokerFetchBytes(listener, credentialId, { method: "GET", url }).pipe(
        Effect.map(({ status, body, retryAt }) => ({ status, body, ...(retryAt === undefined ? {} : { retryAt }) })),
        Effect.mapError((failed) => new PolarLookupFailed({ detail: failed.detail, ...(failed.retryAt === undefined ? {} : { retryAt: failed.retryAt }) })),
      ),
  })

const resolverFromConfig = Effect.gen(function* () {
  const { brokerFetch, seamSecret } = yield* WebConfig
  if (brokerFetch === undefined || seamSecret === undefined) return unavailablePolarResolver
  const target = yield* Effect.option(fetchListenerTarget(brokerFetch, "/v1/fetch"))
  return Option.isNone(target) ? unavailablePolarResolver : brokerPolarResolver({ target: target.value, secret: seamSecret, timeout: defaultFetchTimeout })
})

export const withPolarLookups = <A, E, R>(effect: Effect.Effect<A, E, R>) => Effect.provideServiceEffect(effect, PolarResolver, resolverFromConfig)
