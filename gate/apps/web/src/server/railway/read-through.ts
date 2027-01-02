/**
 * The Railway gate's live resolver (`docs/design/railway.md` §8.3): each
 * lookup is one read-through fetch `POST` of a persisted query to
 * `/graphql/v2` (`proxy/docs/seam.md` §2) on the proxy process's fetch
 * listener, which attaches the vaulted token, charges the gate's fetch
 * budget and pauses under Railway's rate limit floor (C392). The proxy
 * process relays Railway's status and body inside its `200` envelope;
 * every refusal of its own and every transport failure fails the lookup,
 * never retried.
 *
 * The answers that never change stay for the process's lifetime: an
 * environment's project, a service's project, a deployment's place.
 *
 * Without `SCRO_GATE_PROXY_FETCH_URL` and the seam secret, every lookup
 * fails, so an ask that needs one is denied.
 */
import { makeRailwayLookupCache, RailwayLookupFailed, RailwayResolver, railwayGraphqlPath, railwayHost, unavailableRailwayResolver } from "@scro/core/railway"
import { Effect, Option } from "effect"
import { WebConfig } from "../config"
import { fetchListenerTarget } from "../fetch-listener"
import { brokerFetchBytes, type FetchListener } from "../github/read-through/broker-fetch"
import { defaultFetchTimeout } from "../github/read-through/config"

/** The answers this process has read. */
const cache = makeRailwayLookupCache()

const graphqlUrl = `https://${railwayHost}${railwayGraphqlPath}`

/** The resolver over one fetch listener. */
export const brokerRailwayResolver = (listener: FetchListener): RailwayResolver["Service"] =>
  RailwayResolver.of({
    cache,
    fetch: (credentialId, body) =>
      brokerFetchBytes(listener, credentialId, { method: "POST", url: graphqlUrl, body }).pipe(
        Effect.mapError((failed) => new RailwayLookupFailed({ detail: failed.detail })),
      ),
  })

/** The live resolver, from the gate process's settings; one that fails every lookup when no proxy process is configured. */
export const railwayResolverFromConfig = Effect.gen(function* () {
  const { brokerFetch, seamSecret } = yield* WebConfig
  if (brokerFetch === undefined || seamSecret === undefined) return unavailableRailwayResolver
  const target = yield* Effect.option(fetchListenerTarget(brokerFetch, "/v1/fetch"))
  return Option.match(target, {
    onNone: () => unavailableRailwayResolver,
    onSome: (t) => brokerRailwayResolver({ target: t, secret: seamSecret, timeout: defaultFetchTimeout }),
  })
})

/** Runs `effect` with the live resolver: the Railway gate's `withLookups`. */
export const withRailwayLookups = <A, E, R>(effect: Effect.Effect<A, E, R>) => Effect.provideServiceEffect(effect, RailwayResolver, railwayResolverFromConfig)
