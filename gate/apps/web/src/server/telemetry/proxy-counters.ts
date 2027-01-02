/**
 * The counter read (`proxy/docs/seam.md`, "Counter read"): the proxy process's exact
 * counts for telemetry, under closed keys, from `GET /v1/counters` on its
 * fetch listener with the seam secret. Only telemetry reads it, and only
 * while telemetry is on.
 */
import { ProxyCounterRead } from "@scro/core/telemetry"
import { Context, Duration, Effect, Layer, Option, Redacted, Schema, type SchemaAST } from "effect"
import { WebConfig } from "../config"
import { fetchListenerTarget, fetchProxySeam, withSeamQuery } from "../fetch-listener"
import { countUsage } from "./usage"

const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }
const Answer = Schema.fromJsonString(ProxyCounterRead)
const timeout = Duration.seconds(5)

/** The gate could not read the counters. `detail` goes to the log only; it never holds the secret or the answer. */
export class CountersUnavailable extends Schema.TaggedError<CountersUnavailable>()("CountersUnavailable", { detail: Schema.String }) {}

const seconds = (at: number) => `${new Date(at).toISOString().slice(0, 19)}Z`

export class ProxyCounters extends Context.Service<
  ProxyCounters,
  {
    /** The counts, those of the vault audit log over `[since, until)`, both in unix milliseconds. */
    read(since: number, until: number): Effect.Effect<ProxyCounterRead, CountersUnavailable>
  }
>()("@scro/web/server/telemetry/proxy-counters/ProxyCounters") {
  static readonly layer = Layer.effect(
    ProxyCounters,
    Effect.gen(function* () {
      const { brokerFetch, seamSecret } = yield* WebConfig
      if (brokerFetch === undefined || seamSecret === undefined) {
        return ProxyCounters.of({
          read: () => Effect.fail(new CountersUnavailable({ detail: "SCRO_GATE_PROXY_FETCH_URL and SCRO_GATE_SEAM_SECRET are needed to read the counters" })),
        })
      }
      const base = yield* fetchListenerTarget(brokerFetch, "/v1/counters").pipe(Effect.orDie)
      return ProxyCounters.of({
        read: (since, until) =>
          Effect.tryPromise({
            try: async (signal) => {
              const target = withSeamQuery(base, new URLSearchParams({ since: seconds(since), until: seconds(until) }))
              const response = await fetchProxySeam(target, {
                headers: { authorization: `Bearer ${Redacted.value(seamSecret)}` },
                redirect: "manual",
                signal,
              })
              return { status: response.status, text: await response.text() }
            },
            catch: () => new CountersUnavailable({ detail: "proxy process unreachable" }),
          }).pipe(
            Effect.timeoutOrElse({ duration: timeout, orElse: () => Effect.fail(new CountersUnavailable({ detail: "no counters within 5 s" })) }),
            Effect.flatMap((reply) =>
              reply.status === 200
                ? Schema.decodeUnknownEffect(Answer, strict)(reply.text).pipe(
                    Effect.mapError(() => new CountersUnavailable({ detail: "the counters do not decode" })),
                  )
                : Effect.fail(new CountersUnavailable({ detail: `the counter read answered ${reply.status}` })),
            ),
            Effect.tapError((error) => Effect.logWarning(`counter read failed: ${error.detail}`).pipe(Effect.andThen(countUsage("seam_failures", "counters")))),
          ),
      })
    }),
  )

  /** Counters a test controls: `current` returns them, or `None` for a read that fails. */
  static readonly layerFixed = (current: (since: number, until: number) => Option.Option<ProxyCounterRead>) =>
    Layer.succeed(
      ProxyCounters,
      ProxyCounters.of({
        read: (since, until) =>
          Effect.suspend(() =>
            Option.match(current(since, until), {
              onNone: () => Effect.fail(new CountersUnavailable({ detail: "the test fails the counter read" })),
              onSome: Effect.succeed,
            }),
          ),
      }),
    )
}
