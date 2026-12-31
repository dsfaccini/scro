/**
 * The request record read (`proxy/docs/seam.md` §11): whether the proxy
 * process still holds the request record of one authorize call, read from
 * `GET /v1/request-records/{request_id}` on its fetch listener with the seam
 * secret. The restart check reads it (`approvals/restart-check.ts`).
 */
import { Context, Duration, Effect, Layer, Option, Redacted, Schema, type SchemaAST } from "effect"
import { WebConfig } from "./config"
import { fetchListenerTarget, fetchProxySeam, withSeamSuffix } from "./fetch-listener"

const Kept = Schema.fromJsonString(Schema.Struct({ kept: Schema.Boolean }))
const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }

/** The gate could not read whether a record is kept. `detail` goes to the log only; it never holds the secret. */
export class RequestRecordUnavailable extends Schema.TaggedError<RequestRecordUnavailable>()("RequestRecordUnavailable", {
  detail: Schema.String,
}) {}

/** Bound on one request record read, from sending the request to the last byte of the answer. */
export const requestRecordReadTimeout = Duration.seconds(5)

export class ProxyRequestRecords extends Context.Service<
  ProxyRequestRecords,
  {
    /** Whether the proxy process holds the record of `requestId`, or why that could not be read. */
    readonly kept: (requestId: string) => Effect.Effect<boolean, RequestRecordUnavailable>
  }
>()("@scro/web/server/proxy-request-records/ProxyRequestRecords") {
  /** Reads `SCRO_GATE_PROXY_FETCH_URL` with `SCRO_GATE_SEAM_SECRET`; without both, every read fails. */
  static readonly layer = Layer.effect(
    ProxyRequestRecords,
    Effect.gen(function* () {
      const config = yield* WebConfig
      if (config.brokerFetch === undefined || config.seamSecret === undefined) {
        return ProxyRequestRecords.of({
          kept: () =>
            Effect.fail(
              new RequestRecordUnavailable({ detail: "SCRO_GATE_PROXY_FETCH_URL and SCRO_GATE_SEAM_SECRET are needed to read a request record" }),
            ),
        })
      }
      const base = yield* fetchListenerTarget(config.brokerFetch, "/v1/request-records/").pipe(Effect.orDie)
      const secret = config.seamSecret
      const kept = (requestId: string) =>
        Effect.tryPromise({
          try: async (signal) => {
            const response = await fetchProxySeam(withSeamSuffix(base, requestId), {
              headers: { authorization: `Bearer ${Redacted.value(secret)}` },
              redirect: "manual",
              signal,
            })
            return { status: response.status, text: await response.text() }
          },
          catch: (cause) =>
            new RequestRecordUnavailable({ detail: `proxy process unreachable: ${cause instanceof Error ? cause.message : "unknown error"}` }),
        }).pipe(
          Effect.timeoutOrElse({
            duration: requestRecordReadTimeout,
            orElse: () => Effect.fail(new RequestRecordUnavailable({ detail: "no answer within 5 s" })),
          }),
          Effect.flatMap((reply) =>
            reply.status === 200
              ? Schema.decodeUnknownEffect(Kept, strict)(reply.text).pipe(
                  Effect.map((body) => body.kept),
                  Effect.mapError(() => new RequestRecordUnavailable({ detail: "the answer does not decode" })),
                )
              : Effect.fail(new RequestRecordUnavailable({ detail: `the request record read answered ${reply.status}` })),
          ),
        )
      return ProxyRequestRecords.of({ kept })
    }),
  )

  /** Records a test controls: `kept(id)` answers for each id, `None` for a read that fails. */
  static readonly layerFixed = (kept: (requestId: string) => Option.Option<boolean>) =>
    Layer.succeed(
      ProxyRequestRecords,
      ProxyRequestRecords.of({
        kept: (requestId) =>
          Effect.suspend(() =>
            Option.match(kept(requestId), {
              onNone: () => Effect.fail(new RequestRecordUnavailable({ detail: "the test fails the request record read" })),
              onSome: Effect.succeed,
            }),
          ),
      }),
    )
}
