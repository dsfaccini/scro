/**
 * The token expiry read (`proxy/docs/seam.md` §9): the id, agent id, label,
 * expiry and expiry alerts of each capability token with an alert, read from
 * `GET /v1/token-expiries` on the proxy process's fetch listener with the
 * seam secret. The token alerts poll it (`notify/token-alerts.ts`). The proxy
 * process serves it only while the vault is unlocked.
 */
import { Context, Duration, Effect, Layer, Option, Redacted, Schema, type SchemaAST } from "effect"
import { WebConfig } from "./config"
import { fetchListenerTarget, fetchProxySeam } from "./fetch-listener"
import { UtcSeconds } from "./proxy-vault-state"
import { countUsage } from "./telemetry/usage"

/**
 * One token with its alerts, as the proxy process serves it: alerts in
 * seconds before `expires_at`, longest first, 1 to 4 of them. `label` is `""`
 * for none and at most 100 characters, so at most 200 UTF-16 code units.
 */
export const TokenExpiry = Schema.Struct({
  id: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{11}$/)),
  agent_id: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/)),
  label: Schema.String.check(Schema.isMaxLength(200)),
  expires_at: UtcSeconds,
  alerts_s: Schema.Array(Schema.Int.check(Schema.isGreaterThanOrEqualTo(300))).check(Schema.isMinLength(1), Schema.isMaxLength(4)),
})
export type TokenExpiry = typeof TokenExpiry.Type

const TokenExpiryList = Schema.fromJsonString(Schema.Struct({ tokens: Schema.Array(TokenExpiry) }))
const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }

/** The gate could not read the tokens. `detail` goes to the log only; it never holds the secret. */
export class TokenExpiriesUnavailable extends Schema.TaggedError<TokenExpiriesUnavailable>()("TokenExpiriesUnavailable", {
  detail: Schema.String,
}) {}

/** The detail of a read the proxy process refused because the vault is locked, the expected answer, which logs nothing. */
const lockedDetail = "the vault is locked"

/** Bound on one token expiry read, from sending the request to the last byte of the answer. */
export const tokenExpiryReadTimeout = Duration.seconds(5)

export class ProxyTokenExpiries extends Context.Service<
  ProxyTokenExpiries,
  {
    /** The tokens with an alert, in the proxy process's order, or why they could not be read. A locked vault fails the read. */
    readonly read: Effect.Effect<ReadonlyArray<TokenExpiry>, TokenExpiriesUnavailable>
  }
>()("@scro/web/server/proxy-token-expiries/ProxyTokenExpiries") {
  /** Reads `SCRO_GATE_PROXY_FETCH_URL` with `SCRO_GATE_SEAM_SECRET`; without both, every read fails. */
  static readonly layer = Layer.effect(
    ProxyTokenExpiries,
    Effect.gen(function* () {
      const config = yield* WebConfig
      if (config.brokerFetch === undefined || config.seamSecret === undefined) {
        return ProxyTokenExpiries.of({
          read: Effect.fail(
            new TokenExpiriesUnavailable({ detail: "SCRO_GATE_PROXY_FETCH_URL and SCRO_GATE_SEAM_SECRET are needed to read the tokens" }),
          ),
        })
      }
      const target = yield* fetchListenerTarget(config.brokerFetch, "/v1/token-expiries").pipe(Effect.orDie)
      const secret = config.seamSecret
      const read = Effect.tryPromise({
        try: async (signal) => {
          const response = await fetchProxySeam(target, {
            headers: { authorization: `Bearer ${Redacted.value(secret)}` },
            redirect: "manual",
            signal,
          })
          return { status: response.status, text: await response.text() }
        },
        catch: (cause) =>
          new TokenExpiriesUnavailable({ detail: `proxy process unreachable: ${cause instanceof Error ? cause.message : "unknown error"}` }),
      }).pipe(
        Effect.timeoutOrElse({
          duration: tokenExpiryReadTimeout,
          orElse: () => Effect.fail(new TokenExpiriesUnavailable({ detail: "no token list within 5 s" })),
        }),
        Effect.flatMap((reply) =>
          reply.status === 200
            ? Schema.decodeUnknownEffect(TokenExpiryList, strict)(reply.text).pipe(
                Effect.map((list) => list.tokens.map((t) => ({ ...t, agent_id: t.agent_id.toLowerCase() }))),
                Effect.mapError(() => new TokenExpiriesUnavailable({ detail: "the token list does not decode" })),
              )
            : Effect.fail(new TokenExpiriesUnavailable({ detail: reply.status === 503 ? lockedDetail : `the token expiry read answered ${reply.status}` })),
        ),
        Effect.tapError((error) => (error.detail === lockedDetail ? Effect.void : Effect.logWarning(`token expiry read failed: ${error.detail}`).pipe(Effect.andThen(countUsage("seam_failures", "token_expiries"))))),
      )
      return ProxyTokenExpiries.of({ read })
    }),
  )

  /** Tokens a test controls: `current()` returns them, or `None` for a read that fails. */
  static readonly layerFixed = (current: () => Option.Option<ReadonlyArray<TokenExpiry>>) =>
    Layer.succeed(
      ProxyTokenExpiries,
      ProxyTokenExpiries.of({
        read: Effect.suspend(() =>
          Option.match(current(), {
            onNone: () => Effect.fail(new TokenExpiriesUnavailable({ detail: "the test fails the token expiry read" })),
            onSome: Effect.succeed,
          }),
        ),
      }),
    )
}
