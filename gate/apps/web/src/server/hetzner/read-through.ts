/**
 * The Hetzner Cloud gate's live resolver:
 * reads `GET /v1/servers/{id}` through the proxy process's fetch listener with
 * the calling credential, and gathers the host's non-loopback / resolved
 * addresses so deleting or renaming the scro VM itself flags a `danger` line.
 */
import { lookup } from "node:dns/promises"
import { networkInterfaces } from "node:os"
import { bodyHmac, sha256 } from "@scro/core"
import { HetznerLookupFailed, HetznerResolver, unavailableHetznerResolver } from "@scro/core/hetzner"
import { Effect, Option, Redacted } from "effect"
import { Hex } from "effect/encoding"
import { WebConfig } from "../config"
import { bodyKey } from "../crypto"
import { fetchListenerTarget } from "../fetch-listener"
import { brokerFetchBytes, type FetchListener } from "../github/read-through/broker-fetch"
import { defaultFetchTimeout } from "../github/read-through/config"

const encoder = new TextEncoder()

export const makeHetznerBodyNoNameHmac = (secret: Redacted.Redacted<string>) => {
  const key = bodyKey(Redacted.value(secret))
  return (canonicalWithoutName: string): Effect.Effect<string> =>
    sha256(encoder.encode(canonicalWithoutName)).pipe(
      Effect.flatMap((digest) => bodyHmac(key, Hex.encode(digest))),
    )
}

const interfaceAddresses = (): ReadonlyArray<string> => {
  const out: Array<string> = []
  for (const entries of Object.values(networkInterfaces())) {
    for (const entry of entries ?? []) {
      if (!entry.internal && entry.address !== "") out.push(entry.address)
    }
  }
  return out
}

const resolveHost = (rawUrl: string | undefined): Effect.Effect<ReadonlyArray<string>> => {
  if (rawUrl === undefined || rawUrl === "") return Effect.succeed([])
  const parsed = URL.parse(rawUrl)
  if (parsed === null || parsed.hostname === "") return Effect.succeed([])
  const host = parsed.hostname
  return Effect.tryPromise({
    try: async () => (await lookup(host, { all: true })).map((r) => r.address),
    catch: () => [],
  }).pipe(Effect.orElseSucceed(() => []))
}

export const brokerHetznerResolver = (
  listener: FetchListener,
  extraHosts: ReadonlyArray<string | undefined> = [],
  hmacBodyWithoutName?: (canonicalWithoutName: string) => Effect.Effect<string>,
): HetznerResolver["Service"] =>
  HetznerResolver.of({
    fetch: (credentialId, url) =>
      brokerFetchBytes(listener, credentialId, { method: "GET", url }).pipe(
        Effect.mapError((failed) => new HetznerLookupFailed({ detail: `${URL.parse(url)?.pathname ?? url}: ${failed.detail}` })),
      ),
    selfAddresses: Effect.gen(function* () {
      const resolved = yield* Effect.forEach(extraHosts, resolveHost)
      return [...new Set([...interfaceAddresses(), ...resolved.flat()])]
    }),
    ...(hmacBodyWithoutName === undefined ? {} : { hmacBodyWithoutName }),
  })

export const hetznerResolverFromConfig = Effect.gen(function* () {
  const { brokerFetch, brokerFetchUrl, seamSecret, vault } = yield* WebConfig
  if (brokerFetch === undefined || seamSecret === undefined) return unavailableHetznerResolver
  const hmac = makeHetznerBodyNoNameHmac(seamSecret)
  const target = yield* Effect.option(fetchListenerTarget(brokerFetch, "/v1/fetch"))
  return Option.match(target, {
    onNone: () =>
      HetznerResolver.of({
        ...unavailableHetznerResolver,
        hmacBodyWithoutName: hmac,
      }),
    onSome: (t) =>
      brokerHetznerResolver({ target: t, secret: seamSecret, timeout: defaultFetchTimeout }, [brokerFetchUrl, vault?.origin], hmac),
  })
})

export const withHetznerLookups = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.provideServiceEffect(effect, HetznerResolver, hetznerResolverFromConfig)
