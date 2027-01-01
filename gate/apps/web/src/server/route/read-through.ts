/**
 * The generic `"route"` gate's live resolver (`docs/design/credential-prompts.md`
 * §6.2.4): each lookup is one read-through
 * `GET` on the proxy process's fetch listener, which attaches the credential.
 * `selfAddresses` gathers this host's non-loopback interface addresses and the
 * resolved IP(s) of the configured proxy/vault host, so a Tailscale device or
 * Hetzner server delete targeting the scro VM itself flags a `danger` line.
 */
import { lookup } from "node:dns/promises"
import { networkInterfaces } from "node:os"
import { RouteLookupFailed, RouteResolver, unavailableRouteResolver } from "@scro/core/route"
import { Effect, Option } from "effect"
import { WebConfig } from "../config"
import { fetchListenerTarget } from "../fetch-listener"
import { brokerFetchBytes, type FetchListener } from "../github/read-through/broker-fetch"
import { defaultFetchTimeout } from "../github/read-through/config"

const interfaceAddresses = (): ReadonlyArray<string> => {
  const out: Array<string> = []
  const ifaces = networkInterfaces()
  for (const entries of Object.values(ifaces)) {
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

export const brokerRouteResolver = (
  listener: FetchListener,
  extraHosts: ReadonlyArray<string | undefined> = [],
): RouteResolver["Service"] =>
  RouteResolver.of({
    fetch: (credentialId, url) =>
      brokerFetchBytes(listener, credentialId, { method: "GET", url }).pipe(
        Effect.mapError((failed) => new RouteLookupFailed({ detail: `${URL.parse(url)?.pathname ?? url}: ${failed.detail}` })),
      ),
    selfAddresses: Effect.gen(function* () {
      const resolved = yield* Effect.forEach(extraHosts, resolveHost)
      return [...new Set([...interfaceAddresses(), ...resolved.flat()])]
    }),
  })

export const routeResolverFromConfig = Effect.gen(function* () {
  const { brokerFetch, brokerFetchUrl, seamSecret, vault } = yield* WebConfig
  if (brokerFetch === undefined || seamSecret === undefined) return unavailableRouteResolver
  const target = yield* Effect.option(fetchListenerTarget(brokerFetch, "/v1/fetch"))
  return Option.match(target, {
    onNone: () => unavailableRouteResolver,
    onSome: (t) =>
      brokerRouteResolver({ target: t, secret: seamSecret, timeout: defaultFetchTimeout }, [brokerFetchUrl, vault?.origin]),
  })
})

export const withRouteLookups = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.provideServiceEffect(effect, RouteResolver, routeResolverFromConfig)
