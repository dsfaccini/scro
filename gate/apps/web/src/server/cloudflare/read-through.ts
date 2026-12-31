/**
 * The Cloudflare gate's live resolver (`docs/design/cloudflare.md` §8.4):
 * each lookup is one read-through fetch `GET` (`proxy/docs/seam.md` §2) on
 * the proxy process's fetch listener, which attaches the vaulted token. The
 * proxy process relays Cloudflare's status and body inside its `200`
 * envelope; every refusal of its own and every transport failure fails the
 * lookup, never retried.
 *
 * The zones read stay for the process's lifetime: a zone id names one zone
 * for life.
 *
 * Without `SCRO_GATE_PROXY_FETCH_URL` and the seam secret, every lookup
 * fails, so a zone route matches its rules in doubt and an ask that needs a
 * lookup is denied.
 */
import { CloudflareLookupFailed, CloudflareResolver, makeCloudflareD1NameCache, makeCloudflareZoneCache, unavailableCloudflareResolver } from "@scro/core/cloudflare"
import { Effect, Option } from "effect"
import { WebConfig } from "../config"
import { fetchListenerTarget } from "../fetch-listener"
import { brokerFetchBytes, type FetchListener } from "../github/read-through/broker-fetch"
import { defaultFetchTimeout } from "../github/read-through/config"

/** The zones and advisory D1 database names this process has read. */
const zones = makeCloudflareZoneCache()
const d1Names = makeCloudflareD1NameCache()

/** The resolver over one fetch listener. */
export const brokerCloudflareResolver = (listener: FetchListener): CloudflareResolver["Service"] =>
  CloudflareResolver.of({
    zones,
    d1Names,
    fetch: (credentialId, url) =>
      brokerFetchBytes(listener, credentialId, { method: "GET", url }).pipe(
        Effect.mapError((failed) => new CloudflareLookupFailed({ detail: `${URL.parse(url)?.pathname ?? url}: ${failed.detail}` })),
      ),
  })

/** The live resolver, from the gate process's settings; one that fails every lookup when no proxy process is configured. */
export const cloudflareResolverFromConfig = Effect.gen(function* () {
  const { brokerFetch, seamSecret } = yield* WebConfig
  if (brokerFetch === undefined || seamSecret === undefined) return unavailableCloudflareResolver
  const target = yield* Effect.option(fetchListenerTarget(brokerFetch, "/v1/fetch"))
  return Option.match(target, {
    onNone: () => unavailableCloudflareResolver,
    onSome: (t) => brokerCloudflareResolver({ target: t, secret: seamSecret, timeout: defaultFetchTimeout }),
  })
})

/** Runs `effect` with the live resolver: the Cloudflare gate's `withLookups`. */
export const withCloudflareLookups = <A, E, R>(effect: Effect.Effect<A, E, R>) => Effect.provideServiceEffect(effect, CloudflareResolver, cloudflareResolverFromConfig)
