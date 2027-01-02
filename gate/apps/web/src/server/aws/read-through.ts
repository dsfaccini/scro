/**
 * The AWS gate's live resolver (`gate/docs/design/aws-gate.md` §8; 5b step
 * 9): each lookup is one read-through fetch (`proxy/docs/seam.md` §2) on the
 * proxy process's fetch listener, which signs it `sigv4` with the vaulted
 * key pair. The proxy process relays AWS's status and body inside its `200`
 * envelope; every refusal of its own (`400`, `403`, `429`, `502`, `503`) and
 * every transport failure fails the lookup, never retried.
 *
 * Without `SCRO_GATE_PROXY_FETCH_URL` and the seam secret, every lookup
 * fails, so each `ask` that needs one is denied.
 */
import { AwsLookupFailed, AwsResolver, unavailableAwsResolver } from "@scro/core/aws"
import { Effect, Option } from "effect"
import { WebConfig } from "../config"
import { fetchListenerTarget } from "../fetch-listener"
import { brokerFetchBytes, type FetchListener } from "../github/read-through/broker-fetch"
import { defaultFetchTimeout } from "../github/read-through/config"

/** The resolver over one fetch listener. */
export const brokerAwsResolver = (listener: FetchListener): AwsResolver["Service"] =>
  AwsResolver.of({
    fetch: (credentialId, request) =>
      brokerFetchBytes(listener, credentialId, request).pipe(
        Effect.mapError((failed) => new AwsLookupFailed({ detail: `${request.operation}: ${failed.detail}` })),
      ),
  })

/** The live resolver, from the gate process's settings; one that fails every lookup when no proxy process is configured. */
export const awsResolverFromConfig = Effect.gen(function* () {
  const { brokerFetch, seamSecret } = yield* WebConfig
  if (brokerFetch === undefined || seamSecret === undefined) return unavailableAwsResolver
  const target = yield* Effect.option(fetchListenerTarget(brokerFetch, "/v1/fetch"))
  return Option.match(target, {
    onNone: () => unavailableAwsResolver,
    onSome: (t) => brokerAwsResolver({ target: t, secret: seamSecret, timeout: defaultFetchTimeout }),
  })
})

/** Runs `effect` with the live resolver: the AWS gate's `withLookups`. */
export const withAwsLookups = <A, E, R>(effect: Effect.Effect<A, E, R>) => Effect.provideServiceEffect(effect, AwsResolver, awsResolverFromConfig)
