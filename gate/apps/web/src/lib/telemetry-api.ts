import { Schema } from "effect"

/**
 * What a signed-in page needs of telemetry (`docs/design/telemetry.md` §4.9):
 * whether it reports its place, and whether the overview shows the telemetry
 * question. The session read carries it, and `POST /api/telemetry` answers it.
 */
export const TelemetryView = Schema.Struct({ wantsPlace: Schema.Boolean, question: Schema.Boolean })
export type TelemetryView = typeof TelemetryView.Type

/** Where the browser's time zone puts it. The page sends this and never the zone. */
export const TelemetryPlace = Schema.Literals(["eu", "outside", "unplaced"])
export type TelemetryPlace = typeof TelemetryPlace.Type

export const TelemetryAnswer = Schema.Literals(["send", "dont_send"])
export type TelemetryAnswer = typeof TelemetryAnswer.Type

export const TelemetryRequest = Schema.Union([Schema.Struct({ place: TelemetryPlace }), Schema.Struct({ answer: TelemetryAnswer })])
