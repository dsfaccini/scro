import { Effect } from "effect"
import { TelemetryRequest, type TelemetryView } from "../../lib/telemetry-api"
import { respond } from "../http"
import { readAuthenticatedJson } from "../sessions"
import { Telemetry } from "./service"

/** POST /api/telemetry: the browser's place, or a person's answer to the telemetry question. Only a session answers (§4.9). */
export const telemetryRoute = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(TelemetryRequest, request)
      const telemetry = yield* Telemetry
      yield* "place" in body ? telemetry.place(body.place) : telemetry.answer(body.answer)
      const view: TelemetryView = yield* telemetry.view
      return Response.json(view)
    }),
  )
