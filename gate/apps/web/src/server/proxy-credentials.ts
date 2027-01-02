/**
 * The credential read (`proxy/docs/seam.md` §8): the id, gate, credential
 * group, display label, and (for `aws` credentials) allowed regional
 * `sts_regions`, credential stamp and holding machines of each credential the proxy process holds that carries a
 * gate, read from `GET /v1/credentials` on its fetch listener with the seam
 * secret. The proxy process assigns credential ids (C149), so the gate process
 * reads them here instead of a person typing one. The proxy process serves the
 * list only while the vault is unlocked.
 *
 * A label is the person's note and decides nothing: the gate process may show
 * it beside the id, and never reads it for a decision, a policy or a lookup.
 */
import { CredentialId, CredentialStamp, GateId } from "@scro/core"
import { Context, Duration, Effect, Layer, Option, Redacted, Schema, type SchemaAST } from "effect"
import { WebConfig } from "./config"
import { fetchListenerTarget, fetchProxySeam } from "./fetch-listener"
import { countUsage } from "./telemetry/usage"

const AwsRegion = Schema.String.check(Schema.isPattern(/^(us|eu|ap|sa|ca|me|af|il|mx)-[a-z]+-[0-9]+$/))

/**
 * One credential with a gate, as the proxy process serves it. `group` and
 * `label` are `""` for none; a label is at most 100 characters, so at most 200
 * UTF-16 code units. `sts_regions` is present only on AWS credentials whose
 * allowlist permits `POST /` to one or more regional `sts.<region>.amazonaws.com`
 * endpoints. `stamp`, the credential stamp of the sealed key pair, and
 * `agents`, the machine names whose machine token or JWT trust holds the
 * credential, are present only on AWS credentials; without them no agent may
 * map the credential.
 */
export const ProxyCredential = Schema.Struct({
  id: CredentialId,
  gate: GateId,
  group: Schema.Union([Schema.Literal(""), CredentialId]),
  label: Schema.String.check(Schema.isMaxLength(200)),
  sts_regions: Schema.optionalKey(Schema.Array(AwsRegion).check(Schema.isMinLength(1))),
  stamp: Schema.optionalKey(CredentialStamp),
  agents: Schema.optionalKey(Schema.Array(Schema.NonEmptyString)),
}).check(
  Schema.makeFilter((c) => c.gate === "aws" || (c.sts_regions === undefined && c.stamp === undefined && c.agents === undefined), {
    title: "sts_regions, stamp and agents only on aws credentials",
  }),
)
export type ProxyCredential = typeof ProxyCredential.Type

const CredentialList = Schema.fromJsonString(Schema.Struct({ credentials: Schema.Array(ProxyCredential) }))
const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }

/** The gate could not read the list. `detail` goes to the log only; it never holds the secret. `locked`: a locked vault answers no list, which is no failure of the seam. */
export class CredentialsUnavailable extends Schema.TaggedError<CredentialsUnavailable>()("CredentialsUnavailable", {
  detail: Schema.String,
  locked: Schema.optionalKey(Schema.Boolean),
}) {}

/** Bound on one credential read, from sending the request to the last byte of the answer. */
export const credentialReadTimeout = Duration.seconds(5)

export class ProxyCredentials extends Context.Service<
  ProxyCredentials,
  {
    /** The credentials with a gate, in the proxy process's order, or why they could not be read. Never cached. */
    readonly list: Effect.Effect<ReadonlyArray<ProxyCredential>, CredentialsUnavailable>
  }
>()("@scro/web/server/proxy-credentials/ProxyCredentials") {
  /** Reads `SCRO_GATE_PROXY_FETCH_URL` with `SCRO_GATE_SEAM_SECRET`; without both, every read fails. */
  static readonly layer = Layer.effect(
    ProxyCredentials,
    Effect.gen(function* () {
      const config = yield* WebConfig
      if (config.brokerFetch === undefined || config.seamSecret === undefined) {
        return ProxyCredentials.of({
          list: Effect.fail(
            new CredentialsUnavailable({ detail: "SCRO_GATE_PROXY_FETCH_URL and SCRO_GATE_SEAM_SECRET are needed to read the credentials" }),
          ),
        })
      }
      const target = yield* fetchListenerTarget(config.brokerFetch, "/v1/credentials").pipe(Effect.orDie)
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
          new CredentialsUnavailable({ detail: `proxy process unreachable: ${cause instanceof Error ? cause.message : "unknown error"}` }),
      }).pipe(
        Effect.timeoutOrElse({
          duration: credentialReadTimeout,
          orElse: () => Effect.fail(new CredentialsUnavailable({ detail: "no credential list within 5 s" })),
        }),
        Effect.flatMap((reply) =>
          reply.status === 200
            ? Schema.decodeUnknownEffect(CredentialList, strict)(reply.text).pipe(
                Effect.map((body) => body.credentials),
                Effect.mapError(() => new CredentialsUnavailable({ detail: "the credential list does not decode" })),
              )
            : Effect.fail(new CredentialsUnavailable({ detail: `the credential read answered ${reply.status}`, locked: reply.status === 503 })),
        ),
        Effect.tapError((error) => Effect.logWarning(`credential read failed: ${error.detail}`)),
        Effect.tapError((error) => (error.locked === true ? Effect.void : countUsage("seam_failures", "credentials"))),
      )
      return ProxyCredentials.of({ list: read })
    }),
  )

  /** A list a test controls: `current()` returns it, or `None` for a read that fails. */
  static readonly layerFixed = (current: () => Option.Option<ReadonlyArray<ProxyCredential>>) =>
    Layer.succeed(
      ProxyCredentials,
      ProxyCredentials.of({
        list: Effect.suspend(() =>
          Option.match(current(), {
            onNone: () => Effect.fail(new CredentialsUnavailable({ detail: "the test fails the credential read" })),
            onSome: Effect.succeed,
          }),
        ),
      }),
    )
}
