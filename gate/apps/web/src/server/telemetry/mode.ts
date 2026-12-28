/**
 * Whether telemetry counts and sends, from `SCRO_GATE_TELEMETRY`, where a
 * browser placed the install and the person's answer
 * (`docs/design/telemetry.md` §4.6, §4.9). Pure.
 */
import type { TelemetrySetting } from "../config"

export type Place = "eu" | "outside"
export type Answer = "send" | "dont_send"

export interface Consent {
  readonly place: Place | null
  /** The person's answer, and the setting they gave it under. */
  readonly answer: { readonly value: Answer; readonly under: string } | null
}

export type Mode =
  | { readonly _tag: "Off" }
  /** `on`, and no signed-in browser has placed the install yet. */
  | { readonly _tag: "Unplaced" }
  /** The telemetry question waits for a person. */
  | { readonly _tag: "Asking" }
  /** Counts each week; `send` is false under `local`. */
  | { readonly _tag: "On"; readonly send: boolean }

const answered = (answer: Answer): Mode => (answer === "send" ? { _tag: "On", send: true } : { _tag: "Off" })

export const modeOf = (setting: TelemetrySetting, { place, answer }: Consent): Mode => {
  switch (setting) {
    case "off":
      return { _tag: "Off" }
    case "local":
      return { _tag: "On", send: false }
    case "ask":
      return answer !== null && answer.under === "ask" ? answered(answer.value) : { _tag: "Asking" }
    case "on":
      if (answer !== null) return answered(answer.value)
      if (place === null) return { _tag: "Unplaced" }
      return place === "eu" ? { _tag: "Asking" } : { _tag: "On", send: true }
  }
}

/** A browser's report moves the place one way: once in the EU, always there. A zone with no place counts as the EU. */
export const placedBy = (place: Place | null, report: Place | "unplaced"): Place => (place === "eu" || report !== "outside" ? "eu" : "outside")

/** Whether a browser's place can still change the mode. */
export const wantsPlace = (setting: TelemetrySetting, consent: Consent): boolean =>
  setting === "on" && consent.answer === null && consent.place !== "eu"
