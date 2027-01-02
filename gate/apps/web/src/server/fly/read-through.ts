/**
 * The Fly gate's live resolver (`docs/design/fly.md` §6.3): each lookup is
 * one read-through fetch `GET` (`proxy/docs/seam.md` §2) on the proxy
 * process's fetch listener, which attaches the vaulted token. The proxy
 * process relays the Machines API's status and body inside its `200`
 * envelope; every refusal of its own and every transport failure fails the
 * lookup, never retried.
 *
 * Without `SCRO_GATE_PROXY_FETCH_URL` and the seam secret, every lookup
 * fails, so an app's org stays in doubt and an ask that needs it is denied. */
import { FlyLookupFailed, FlyResolver, makeFlyAppCache, unavailableFlyResolver } from "@scro/core/fly"
import { Effect, Option } from "effect"
import { WebConfig } from "../config"
import { fetchListenerTarget } from "../fetch-listener"
import { brokerFetchBytes, type FetchListener } from "../github/read-through/broker-fetch"
import { defaultFetchTimeout } from "../github/read-through/config"

/** The apps this process has read, each for five minutes. */
const apps = makeFlyAppCache()

/** The resolver over one fetch listener. */
export const brokerFlyResolver = (listener: FetchListener): FlyResolver["Service"] =>
  FlyResolver.of({
    apps,
    now: () => Date.now(),
    fetch: (credentialId, url) =>
      brokerFetchBytes(listener, credentialId, { method: "GET", url }).pipe(
        Effect.mapError((failed) => new FlyLookupFailed({ detail: `${URL.parse(url)?.pathname ?? url}: ${failed.detail}` })),
      ),
  })

/** The live resolver, from the gate process's settings; one that fails every lookup when no proxy process is configured. */
export const flyResolverFromConfig = Effect.gen(function* () {
  const { brokerFetch, seamSecret } = yield* WebConfig
  if (brokerFetch === undefined || seamSecret === undefined) return unavailableFlyResolver
  const target = yield* Effect.option(fetchListenerTarget(brokerFetch, "/v1/fetch"))
  return Option.match(target, {
    onNone: () => unavailableFlyResolver,
    onSome: (t) => brokerFlyResolver({ target: t, secret: seamSecret, timeout: defaultFetchTimeout }),
  })
})

/** Runs `effect` with the live resolver: the Fly gate's `withLookups`. */
export const withFlyLookups = <A, E, R>(effect: Effect.Effect<A, E, R>) => Effect.provideServiceEffect(effect, FlyResolver, flyResolverFromConfig)
