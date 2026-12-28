import { assert, describe, it } from "@effect/vitest"
import { renderToStaticMarkup } from "react-dom/server"
import { euZones, outsideZones, placeOf } from "../lib/telemetry-place"
import { TelemetryQuestionCard } from "./Telemetry"

describe("the telemetry question", () => {
  it("asks, with what it sends and the counter list in its hint, and offers both answers", () => {
    const html = renderToStaticMarkup(<TelemetryQuestionCard busy={false} error={null} onAnswer={() => undefined} />)
    assert.include(html, "Send weekly usage counts to scro?")
    assert.include(html, "never a secret, an address, or the name of a repo, an owner, a host or a person.")
    assert.include(html, "The counter list")
    assert.match(html, />Send<\/button>.*>Don&#x27;t send<\/button>/)
  })
})

describe("a browser's place", () => {
  it("is the EU for a member state's zone, outside for another, and none for the rest", () => {
    for (const zone of ["Europe/Ljubljana", "Europe/Busingen", "Atlantic/Canary", "Asia/Nicosia"]) assert.strictEqual(placeOf(zone), "eu", zone)
    for (const zone of ["Europe/London", "Europe/Zurich", "America/New_York", "America/Argentina/Buenos_Aires"]) assert.strictEqual(placeOf(zone), "outside", zone)
    for (const zone of ["UTC", "Etc/GMT+3", "+02:00", "Asia/Calcutta", "", undefined]) assert.strictEqual(placeOf(zone), "unplaced", zone)
    assert.isTrue([...euZones].every((zone) => !outsideZones.has(zone)))
  })
})
