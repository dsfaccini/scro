/**
 * The Azure gate's live resolver: each lookup is one read-through fetch
 * `GET` (`proxy/docs/seam.md` §2) on the proxy process's fetch listener,
 * which attaches the vaulted credential's token and charges the gate's
 * fetch budget. Every refusal of the proxy's own and every transport failure
 * fails the lookup, never retried.
 *
 * Without `SCRO_GATE_PROXY_FETCH_URL` and the seam secret, every lookup
 * fails, so a role assignment is denied.
 */
import { AzureLookupFailed, AzureResolver, unavailableAzureResolver } from "@scro/core/azure"
import { Effect, Option } from "effect"
import { WebConfig } from "../config"
import { fetchListenerUrl } from "../fetch-listener"
import { brokerFetchBytes, type FetchListener } from "../github/read-through/broker-fetch"
import { defaultFetchTimeout } from "../github/read-through/config"

/** The resolver over one fetch listener. */
export const brokerAzureResolver = (listener: FetchListener): AzureResolver["Service"] =>
  AzureResolver.of({
    fetch: (credentialId, url) =>
      brokerFetchBytes(listener, credentialId, { method: "GET", url }).pipe(Effect.mapError((failed) => new AzureLookupFailed({ detail: failed.detail }))),
  })

/** The live resolver, from the gate process's settings; one that fails every lookup when no proxy process is configured. */
export const azureResolverFromConfig = Effect.gen(function* () {
  const { brokerFetchUrl, seamSecret } = yield* WebConfig
  if (brokerFetchUrl === undefined || seamSecret === undefined) return unavailableAzureResolver
  const url = yield* Effect.option(fetchListenerUrl(brokerFetchUrl, "/v1/fetch"))
  return Option.match(url, {
    onNone: () => unavailableAzureResolver,
    onSome: (u) => brokerAzureResolver({ url: u, secret: seamSecret, timeout: defaultFetchTimeout }),
  })
})

/** Runs `effect` with the live resolver: the Azure gate's `withLookups`. */
export const withAzureLookups = <A, E, R>(effect: Effect.Effect<A, E, R>) => Effect.provideServiceEffect(effect, AzureResolver, azureResolverFromConfig)
