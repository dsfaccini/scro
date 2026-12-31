/**
 * The Google Workspace gate's live resolver: each lookup is one read-through
 * fetch `GET` (`proxy/docs/seam.md` §2) on the proxy process's fetch
 * listener, which attaches the vaulted token. The proxy process relays
 * Google's status and body inside its `200` envelope, with the stamp of the
 * credential it used; every refusal of its own and every transport failure
 * fails the lookup, never retried.
 *
 * Without `SCRO_GATE_PROXY_FETCH_URL` and the seam secret, every lookup
 * fails, so a change to an event and a file share are denied.
 */
import { unavailableWorkspaceResolver, WorkspaceLookupFailed, WorkspaceResolver } from "@scro/core/googleworkspace"
import { Effect, Option } from "effect"
import { WebConfig } from "../config"
import { fetchListenerTarget } from "../fetch-listener"
import { brokerFetchBytes, type FetchListener } from "../github/read-through/broker-fetch"
import { defaultFetchTimeout } from "../github/read-through/config"

/** The resolver over one fetch listener. */
export const brokerWorkspaceResolver = (listener: FetchListener): WorkspaceResolver["Service"] =>
  WorkspaceResolver.of({
    fetch: (credentialId, url) =>
      brokerFetchBytes(listener, credentialId, { method: "GET", url }).pipe(
        Effect.mapError((failed) => new WorkspaceLookupFailed({ detail: failed.detail })),
      ),
  })

/** The live resolver, from the gate process's settings; one that fails every lookup when no proxy process is configured. */
export const workspaceResolverFromConfig = Effect.gen(function* () {
  const { brokerFetch, seamSecret } = yield* WebConfig
  if (brokerFetch === undefined || seamSecret === undefined) return unavailableWorkspaceResolver
  const target = yield* Effect.option(fetchListenerTarget(brokerFetch, "/v1/fetch"))
  return Option.match(target, {
    onNone: () => unavailableWorkspaceResolver,
    onSome: (t) => brokerWorkspaceResolver({ target: t, secret: seamSecret, timeout: defaultFetchTimeout }),
  })
})

/** Runs `effect` with the live resolver: the Google Workspace gate's `withLookups`. */
export const withWorkspaceLookups = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.provideServiceEffect(effect, WorkspaceResolver, workspaceResolverFromConfig)
