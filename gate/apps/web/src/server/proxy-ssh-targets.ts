/**
 * Reads the SSH targets from `GET /v1/ssh-targets` on the proxy process's
 * fetch listener with the seam secret. They hold no secret.
 */
import { SshApproverRequirement } from "@scro/core/ssh"
import { Context, Duration, Effect, Layer, Option, Redacted, Schema, type SchemaAST } from "effect"
import { WebConfig } from "./config"
import { fetchListenerTarget, fetchProxySeam } from "./fetch-listener"

export const ProxySshTarget = Schema.Struct({
  id: Schema.NonEmptyString,
  label: Schema.NonEmptyString,
  env: Schema.String,
  dial_host: Schema.String,
  port: Schema.Int,
  host_keys: Schema.Array(
    Schema.Struct({ algorithm: Schema.String, public_key_b64: Schema.String, fingerprint_sha256: Schema.NonEmptyString }),
  ),
  allowed_users: Schema.Array(Schema.String),
  allowed_credential_ids: Schema.Array(Schema.String),
  approver_requirement: SshApproverRequirement,
  revision: Schema.Int,
  contract_sha256: Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/)),
  updated_at: Schema.String,
})
export type ProxySshTarget = typeof ProxySshTarget.Type

const TargetList = Schema.fromJsonString(Schema.Struct({ targets: Schema.Array(ProxySshTarget) }))
const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }

/** The gate could not read the targets. `detail` goes to the log only; it never holds the secret. */
export class SshTargetsUnavailable extends Schema.TaggedError<SshTargetsUnavailable>()("SshTargetsUnavailable", {
  detail: Schema.String,
}) {}

export const sshTargetsReadTimeout = Duration.seconds(5)

export class ProxySshTargets extends Context.Service<
  ProxySshTargets,
  {
    /** The targets as the proxy process holds them now. Never cached. */
    readonly list: Effect.Effect<ReadonlyArray<ProxySshTarget>, SshTargetsUnavailable>
  }
>()("@scro/web/server/proxy-ssh-targets/ProxySshTargets") {
  static readonly layer = Layer.effect(
    ProxySshTargets,
    Effect.gen(function* () {
      const config = yield* WebConfig
      if (config.brokerFetch === undefined || config.seamSecret === undefined) {
        return ProxySshTargets.of({
          list: Effect.fail(new SshTargetsUnavailable({ detail: "SCRO_GATE_PROXY_FETCH_URL or SCRO_GATE_PROXY_FETCH_SOCKET, and SCRO_GATE_SEAM_SECRET, are needed" })),
        })
      }
      const target = yield* fetchListenerTarget(config.brokerFetch, "/v1/ssh-targets").pipe(Effect.orDie)
      const secret = config.seamSecret
      const list = Effect.tryPromise({
        try: async (signal) => {
          const response = await fetchProxySeam(target, {
            headers: { authorization: `Bearer ${Redacted.value(secret)}` },
            redirect: "manual",
            signal,
          })
          return { status: response.status, text: await response.text() }
        },
        catch: (cause) => new SshTargetsUnavailable({ detail: `proxy process unreachable: ${cause instanceof Error ? cause.message : "unknown error"}` }),
      }).pipe(
        Effect.timeoutOrElse({
          duration: sshTargetsReadTimeout,
          orElse: () => Effect.fail(new SshTargetsUnavailable({ detail: "no SSH target list within 5 s" })),
        }),
        Effect.flatMap((reply) =>
          reply.status === 200
            ? Schema.decodeUnknownEffect(TargetList, strict)(reply.text).pipe(
                Effect.map((body) => body.targets),
                Effect.mapError(() => new SshTargetsUnavailable({ detail: "the SSH target list does not decode" })),
              )
            : Effect.fail(new SshTargetsUnavailable({ detail: `the SSH target read answered ${reply.status}` })),
        ),
        Effect.tapError((error) => Effect.logWarning(`SSH target read failed: ${error.detail}`)),
      )
      return ProxySshTargets.of({ list })
    }),
  )

  /** A list a test controls: `current()` returns it, or `None` for a read that fails. */
  static readonly layerFixed = (current: () => Option.Option<ReadonlyArray<ProxySshTarget>>) =>
    Layer.succeed(
      ProxySshTargets,
      ProxySshTargets.of({
        list: Effect.suspend(() =>
          Option.match(current(), {
            onNone: () => Effect.fail(new SshTargetsUnavailable({ detail: "the test fails the SSH target read" })),
            onSome: Effect.succeed,
          }),
        ),
      }),
    )
}
