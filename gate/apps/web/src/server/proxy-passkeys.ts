/**
 * The passkey read (`proxy/docs/seam.md` §4): the proxy process's one passkey
 * list (C2), read from `GET /v1/passkeys` on its fetch listener with the seam
 * secret. The gate process reads it for every verification and fails closed
 * when the read fails (`passkeys_unavailable`).
 */
import { PrincipalId, PrincipalRole } from "@scro/core"
import { Context, Duration, Effect, Layer, Option, Redacted, Schedule, Schema, type SchemaAST } from "effect"
import { WebConfig } from "./config"
import { fetchListenerTarget, fetchProxySeam } from "./fetch-listener"
import { Sessions } from "./sessions"
import { countUsage } from "./telemetry/usage"

const Base64UrlText = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]+$/))

/** One passkey on the proxy process's list: its name, SPKI DER public key, COSE algorithm and passkey kind. */
export const ProxyPasskey = Schema.Struct({
  credential_id: Base64UrlText,
  /** The name the person gave the passkey on the vault page. */
  name: Schema.String,
  public_key: Base64UrlText,
  alg: Schema.Literals([-7, -8]),
  kind: Schema.Literals(["unlocks", "approves only"]),
  /** Whether it can sync: the BE flag of its registration, absent for a passkey stored before the proxy process read it. */
  backup_eligible: Schema.optionalKey(Schema.Boolean),
  /** Optional durable principal id owning this passkey (defaults to `"owner"` when omitted). */
  principal_id: Schema.optionalKey(PrincipalId),
  /** Optional enterprise roles bound to this passkey's principal (defaults to `["owner"]` when omitted). */
  roles: Schema.optionalKey(Schema.Array(PrincipalRole)),
  /** Whether the scro app on an iPhone holds it; absent for any other passkey. */
  app: Schema.optionalKey(Schema.Boolean),
  /** Whether it is paired with, or set up, an iPhone the proxy process knows; absent otherwise. */
  ios_device_enrolled: Schema.optionalKey(Schema.Boolean),
  created_at: Schema.String,
})
export type ProxyPasskey = typeof ProxyPasskey.Type

const PasskeyList = Schema.fromJsonString(Schema.Struct({ passkeys: Schema.Array(ProxyPasskey) }))
const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }

/** The gate could not read the list. `detail` goes to the log only; it never holds the secret. */
export class PasskeysUnavailable extends Schema.TaggedError<PasskeysUnavailable>()("PasskeysUnavailable", {
  detail: Schema.String,
}) {}

/** Bound on one passkey read, from sending the request to the last byte of the answer. */
export const passkeyReadTimeout = Duration.seconds(5)

export class ProxyPasskeys extends Context.Service<
  ProxyPasskeys,
  {
    /** The list as the proxy process last verified it, or why it could not be read. Never cached. */
    readonly list: Effect.Effect<ReadonlyArray<ProxyPasskey>, PasskeysUnavailable>
  }
>()("@scro/web/server/proxy-passkeys/ProxyPasskeys") {
  /** Reads `SCRO_GATE_PROXY_FETCH_URL` with `SCRO_GATE_SEAM_SECRET`; without both, every read fails. */
  static readonly layer = Layer.effect(
    ProxyPasskeys,
    Effect.gen(function* () {
      const config = yield* WebConfig
      if (config.brokerFetch === undefined || config.seamSecret === undefined) {
        return ProxyPasskeys.of({
          list: Effect.fail(
            new PasskeysUnavailable({ detail: "SCRO_GATE_PROXY_FETCH_URL and SCRO_GATE_SEAM_SECRET are needed to read the passkey list" }),
          ),
        })
      }
      const target = yield* fetchListenerTarget(config.brokerFetch, "/v1/passkeys").pipe(Effect.orDie)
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
          new PasskeysUnavailable({ detail: `proxy process unreachable: ${cause instanceof Error ? cause.message : "unknown error"}` }),
      }).pipe(
        Effect.timeoutOrElse({
          duration: passkeyReadTimeout,
          orElse: () => Effect.fail(new PasskeysUnavailable({ detail: "no passkey list within 5 s" })),
        }),
        Effect.flatMap((reply) =>
          reply.status === 200
            ? Schema.decodeUnknownEffect(PasskeyList, strict)(reply.text).pipe(
                Effect.map((body) => body.passkeys),
                Effect.mapError(() => new PasskeysUnavailable({ detail: "the passkey list does not decode" })),
              )
            : Effect.fail(new PasskeysUnavailable({ detail: `the passkey read answered ${reply.status}` })),
        ),
        Effect.tapError((error) => Effect.logWarning(`passkey read failed: ${error.detail}`).pipe(Effect.andThen(countUsage("seam_failures", "passkeys")))),
      )
      return ProxyPasskeys.of({ list: read })
    }),
  )

  /** A list a test controls: `current()` returns it, or `None` for a read that fails. */
  static readonly layerFixed = (current: () => Option.Option<ReadonlyArray<ProxyPasskey>>) =>
    Layer.succeed(
      ProxyPasskeys,
      ProxyPasskeys.of({
        list: Effect.suspend(() =>
          Option.match(current(), {
            onNone: () => Effect.fail(new PasskeysUnavailable({ detail: "the test fails the passkey read" })),
            onSome: Effect.succeed,
          }),
        ),
      }),
    )
}

/** How often the gate process reads the list to end what a removed passkey left behind. */
export const passkeySweepEvery = Duration.minutes(1)

/**
 * Production only: reads the list every minute and ends the sessions and push
 * subscriptions of passkeys that left it, between verifications, which do
 * the same. A failed read ends nothing: before the first unlock since the
 * proxy process started the list is unknown, not empty.
 */
export const passkeySweep = Layer.effectDiscard(
  Effect.gen(function* () {
    const passkeys = yield* ProxyPasskeys
    const sessions = yield* Sessions
    yield* Effect.forkScoped(
      passkeys.list.pipe(
        Effect.flatMap((list) => sessions.keepPasskeys(list.map((p) => p.credential_id))),
        Effect.ignore,
        Effect.repeat(Schedule.spaced(passkeySweepEvery)),
      ),
    )
  }),
)
