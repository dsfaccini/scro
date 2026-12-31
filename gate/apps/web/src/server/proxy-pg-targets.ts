/**
 * Reads verified non-secret `pg.target.v1` summaries from `GET /v1/pg-targets`
 * on the proxy process's fetch listener using the seam bearer secret.
 */
import { Context, Duration, Effect, Layer, Option, Redacted, Schema, type SchemaAST } from "effect"
import { WebConfig } from "./config"
import { fetchListenerTarget, fetchProxySeam } from "./fetch-listener"

const Sha256Hex = Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/))

export const ProxyPgOperationSummary = Schema.Struct({
  operation_id: Schema.String,
  mcp_tool_name: Schema.String,
  kind: Schema.Literals(["read", "mutation"]),
  sql_revision: Schema.String,
  expected_object_sha256: Sha256Hex,
  op_sha256: Sha256Hex,
  output_schema_sha256: Sha256Hex,
  max_rows: Schema.Int,
  max_bytes: Schema.Int,
  timeout_ms: Schema.Int,
})

export const ProxyPgTargetSummary = Schema.Struct({
  target_id: Schema.String,
  target_revision: Schema.Int,
  environment: Schema.String,
  endpoint: Schema.Struct({
    host: Schema.String,
    port: Schema.Int,
    database: Schema.String,
    allow_private_endpoint: Schema.Boolean,
  }),
  tls_ca_sha256: Sha256Hex,
  principals: Schema.Struct({
    read_credential_id: Schema.String,
    read_db_user: Schema.String,
    exec_credential_id: Schema.String,
    exec_db_user: Schema.String,
  }),
  tenant_by_agent: Schema.Record(
    Schema.String,
    Schema.Struct({
      tenant_id: Schema.String,
      display_name: Schema.String,
    }),
  ),
  contract_sha256: Sha256Hex,
  operations: Schema.Array(ProxyPgOperationSummary),
})
export type ProxyPgTargetSummary = typeof ProxyPgTargetSummary.Type

const TargetList = Schema.fromJsonString(Schema.Struct({ targets: Schema.Array(ProxyPgTargetSummary) }))
const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }

export class PgTargetsUnavailable extends Schema.TaggedError<PgTargetsUnavailable>()("PgTargetsUnavailable", {
  detail: Schema.String,
}) {}

export const pgTargetsReadTimeout = Duration.seconds(5)

export class ProxyPgTargets extends Context.Service<
  ProxyPgTargets,
  {
    readonly list: Effect.Effect<ReadonlyArray<ProxyPgTargetSummary>, PgTargetsUnavailable>
  }
>()("@scro/web/server/proxy-pg-targets/ProxyPgTargets") {
  static readonly layer = Layer.effect(
    ProxyPgTargets,
    Effect.gen(function* () {
      const config = yield* WebConfig
      if (config.brokerFetch === undefined || config.seamSecret === undefined) {
        return ProxyPgTargets.of({
          list: Effect.fail(
            new PgTargetsUnavailable({ detail: "SCRO_GATE_PROXY_FETCH_URL and SCRO_GATE_SEAM_SECRET are required" }),
          ),
        })
      }
      const target = yield* fetchListenerTarget(config.brokerFetch, "/v1/pg-targets").pipe(Effect.orDie)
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
          new PgTargetsUnavailable({ detail: `proxy unreachable: ${cause instanceof Error ? cause.message : "unknown"}` }),
      }).pipe(
        Effect.timeoutOrElse({
          duration: pgTargetsReadTimeout,
          orElse: () => Effect.fail(new PgTargetsUnavailable({ detail: "no pg targets list within 5 s" })),
        }),
        Effect.flatMap((reply) =>
          reply.status === 200
            ? Schema.decodeUnknownEffect(TargetList, strict)(reply.text).pipe(
                Effect.map((body) => body.targets),
                Effect.mapError(() => new PgTargetsUnavailable({ detail: "pg targets list failed decode" })),
              )
            : Effect.fail(new PgTargetsUnavailable({ detail: `pg targets read answered ${reply.status}` })),
        ),
      )
      return ProxyPgTargets.of({ list: read })
    }),
  )

  static readonly layerFixed = (current: () => Option.Option<ReadonlyArray<ProxyPgTargetSummary>>) =>
    Layer.succeed(
      ProxyPgTargets,
      ProxyPgTargets.of({
        list: Effect.suspend(() =>
          Option.match(current(), {
            onNone: () => Effect.fail(new PgTargetsUnavailable({ detail: "pg targets unavailable" })),
            onSome: Effect.succeed,
          }),
        ),
      }),
    )
}
