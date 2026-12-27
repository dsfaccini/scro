/**
 * `POST /v1/create-outcome` (`proxy/docs/seam.md` §1): the proxy process
 * reports what a create made, when the allow answer named `created_id_path`.
 */
import { Effect, Option, Schema } from "effect"
import { bearerMatches } from "../authorize/authorize"
import { WebConfig } from "../config"
import { readTextAtMost } from "../http"
import { CreateOutcome, recordCreateOutcome } from "./store"

const maxOutcomeBytes = 4096
const decodeOutcome = Schema.decodeUnknownOption(Schema.fromJsonString(CreateOutcome))

export const createOutcome = (request: Request) =>
  Effect.gen(function* () {
    const { seamSecret } = yield* WebConfig
    if (seamSecret === undefined) return Response.json({ error: "SCRO_GATE_SEAM_SECRET is not set" }, { status: 503 })
    if (!bearerMatches(request.headers.get("authorization"), seamSecret)) {
      return Response.json({ error: "Unauthorized" }, { status: 401, headers: { "www-authenticate": "Bearer" } })
    }
    const text = yield* Effect.tryPromise(() => readTextAtMost(request, maxOutcomeBytes)).pipe(Effect.option)
    const outcome = Option.flatMap(Option.flatMap(text, Option.fromNullishOr), decodeOutcome)
    if (Option.isNone(outcome)) return Response.json({ error: "Invalid outcome payload" }, { status: 400 })
    return Response.json({ state: yield* recordCreateOutcome(outcome.value) })
  })
