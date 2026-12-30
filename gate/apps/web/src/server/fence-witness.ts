import { Effect, Option } from "effect"
import { bearerMatches } from "./authorize/authorize"
import { WebConfig } from "./config"
import { GateFence } from "./fence"
import { readTextAtMost } from "./http"
import { isStrictEmptyJsonObject, wakeJson } from "./notify/security-events"

/**
 * `POST /v1/internal/fence-witness/refresh`: runs the fence poll's verified refresh of the
 * first-setup witness and answers once it ends. The request carries no witness and no authority.
 * A 200 means the refresh ran, not that the witness changed.
 */
export const refreshFenceWitness = (request: Request) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    if (config.seamSecret === undefined) {
      return wakeJson(503, { error: "seam_unconfigured" })
    }
    if (!bearerMatches(request.headers.get("authorization"), config.seamSecret)) {
      return wakeJson(401, { error: "unauthorized" })
    }
    const text = Option.flatMap(
      yield* Effect.tryPromise(() => readTextAtMost(request, 256)).pipe(Effect.option),
      Option.fromNullishOr,
    )
    if (Option.isNone(text) || !isStrictEmptyJsonObject(text.value)) {
      return wakeJson(400, { error: "bad_request" })
    }
    const fence = yield* GateFence
    return yield* fence.refreshInitialGenesisWitness().pipe(
      Effect.match({
        onFailure: (error) => wakeJson(error.status, { error: error.code }),
        onSuccess: () => wakeJson(200, { ok: true }),
      }),
    )
  })
