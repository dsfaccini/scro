import { Duration, Effect, type Redacted } from "effect"
import { type BrokerFetchTarget, InvalidWebConfig } from "../../config"
import { fetchListenerTarget, type ResolvedProxySeamTarget } from "../../fetch-listener"

/** How scro reaches the proxy process's read-through fetch (`proxy/docs/seam.md` section 2). */
export interface BrokerFetchConfig {
  /** `/v1/fetch` on the proxy process's fetch listener (TCP URL or Unix socket). */
  readonly target: ResolvedProxySeamTarget
  /** The seam secret, sent raw as the bearer token. */
  readonly secret: Redacted.Redacted<string>
  /**
   * `SCRO_GATE_PROXY_CREDENTIAL_ID`: the credential lookups read with while
   * the policy maps no credential (D185). Unset, they read with the one
   * GitHub credential the proxy process holds (C149, `fallback.ts`).
   */
  readonly credentialId?: string
  /** Bound on one fetch, from sending the request to the last byte of the answer. */
  readonly timeout: Duration.Duration
}

export const defaultFetchTimeout = Duration.seconds(10)

const invalid = (message: string) => Effect.fail(new InvalidWebConfig({ message }))

/**
 * Checks the settings and builds the config. Accepts either `target`
 * (`BrokerFetchTarget`) or a legacy TCP base `url` (`SCRO_GATE_PROXY_FETCH_URL`);
 * the secret's length is checked with the rest of `WebConfig`.
 */
export const makeBrokerFetchConfig = (settings: {
  readonly target?: BrokerFetchTarget
  readonly url?: string
  readonly secret: Redacted.Redacted<string>
  readonly credentialId?: string
  readonly timeout?: Duration.Duration
}) =>
  Effect.gen(function* () {
    const rawTarget: BrokerFetchTarget | undefined =
      settings.target ?? (settings.url === undefined ? undefined : { _tag: "Tcp", url: settings.url })
    if (rawTarget === undefined) {
      return yield* invalid("SCRO_GATE_PROXY_FETCH_URL or SCRO_GATE_PROXY_FETCH_SOCKET is required")
    }
    const target = yield* fetchListenerTarget(rawTarget, "/v1/fetch")
    if (settings.credentialId === "") return yield* invalid("SCRO_GATE_PROXY_CREDENTIAL_ID must not be empty")
    const config: BrokerFetchConfig = {
      target,
      secret: settings.secret,
      ...(settings.credentialId === undefined ? {} : { credentialId: settings.credentialId }),
      timeout: settings.timeout ?? defaultFetchTimeout,
    }
    return config
  })
