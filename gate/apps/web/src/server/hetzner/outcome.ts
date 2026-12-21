/**
 * `POST /v1/hetzner/create-outcome`: the proxy process reports the outcome of
 * an authorized `POST /v1/servers` call so the gate can validate and track the
 * newly created server ID under its `namePrefix` grant.
 */
import { Effect, Option, Schema } from "effect"
import { bearerMatches } from "../authorize/authorize"
import { WebConfig } from "../config"
import { readTextAtMost } from "../http"
import { withHetznerLookups } from "./read-through"
import { HetznerCreateOutcomeInput, recordHetznerCreateOutcome } from "./tracked-servers"

const maxOutcomeBytes = 4096

export const hetznerCreateOutcome = (request: Request) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    if (config.seamSecret === undefined) {
      return Response.json({ error: "SCRO_GATE_SEAM_SECRET is not set" }, { status: 503 })
    }
    if (!bearerMatches(request.headers.get("authorization"), config.seamSecret)) {
      return Response.json({ error: "Unauthorized" }, { status: 401, headers: { "www-authenticate": "Bearer" } })
    }
    const text = Option.flatMap(
      yield* Effect.tryPromise(() => readTextAtMost(request, maxOutcomeBytes)).pipe(Effect.option),
      Option.fromNullishOr,
    )
    if (Option.isNone(text)) {
      return Response.json({ error: "Body too large or unreadable" }, { status: 400 })
    }
    const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(HetznerCreateOutcomeInput))(text.value)
    if (Option.isNone(decoded)) {
      return Response.json({ error: "Invalid outcome payload" }, { status: 400 })
    }
    const result = yield* withHetznerLookups(recordHetznerCreateOutcome(decoded.value)).pipe(Effect.orDie)
    return Response.json({ ok: true, ...result })
  })
