import {
  clampAgentNoteMaxChars,
  clampReplyTimeoutSeconds,
  defaultAgentNoteMaxChars,
  defaultOrgMaxReplyTimeoutSeconds,
  defaultReplyTimeoutSeconds,
  hardMaxReplyTimeoutSeconds,
} from "@scro/core"
import { Context, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { AfterDecision, SettingsRequest, SettingsResponse } from "../lib/approval-api"
import { ApiError, respond } from "./http"
import { protectedRead, readAuthenticatedJson } from "./sessions"
import { vaultCall } from "./vault/http"

/**
 * The person's settings for the gate app (C217). The gate serves one person,
 * so a setting holds on every device and in every session. None widens
 * access, so a session changes them without a passkey.
 */
export class PersonSettings extends Context.Service<
  PersonSettings,
  {
    /** Where the gate app goes once the person decides a request: `next` until they pick another. */
    readonly afterDecision: Effect.Effect<AfterDecision>
    /** Whether approval passkey taps skip the vault confirmation screen and return straight to scro. */
    readonly skipApprovalDone: Effect.Effect<boolean>
    /** Max characters for creation-time agent notes (`0..2000`, default `500`). */
    readonly agentNoteMaxChars: Effect.Effect<number>
    /** Default `Ask agent` reply timeout in seconds (`0..900`, default `45`). */
    readonly defaultReplyTimeoutSeconds: Effect.Effect<number>
    /** Max `Ask agent` reply timeout ceiling in seconds (`0..900`, default `300`). */
    readonly orgMaxReplyTimeoutSeconds: Effect.Effect<number>
    setAfterDecision(value: AfterDecision): Effect.Effect<void>
    setSkipApprovalDone(value: boolean): Effect.Effect<void>
    setAgentNoteMaxChars(value: number): Effect.Effect<void>
    setDefaultReplyTimeoutSeconds(value: number): Effect.Effect<void>
    setOrgMaxReplyTimeoutSeconds(value: number): Effect.Effect<void>
  }
>()("@scro/web/server/person-settings/PersonSettings") {
  static readonly layer = Layer.effect(
    PersonSettings,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const find = SqlSchema.findOneOption({
        Request: Schema.Void,
        Result: Schema.Struct({
          after_decision: AfterDecision,
          skip_approval_done: Schema.Literals([0, 1]),
          agent_note_max_chars: Schema.Number,
          default_reply_timeout_seconds: Schema.Number,
          org_max_reply_timeout_seconds: Schema.Number,
        }),
        execute: () =>
          sql`SELECT after_decision, skip_approval_done, agent_note_max_chars, default_reply_timeout_seconds, org_max_reply_timeout_seconds
              FROM person_settings WHERE id = 1`,
      })
      const ensureRow = sql`
        INSERT INTO person_settings (id, after_decision, skip_approval_done, agent_note_max_chars, default_reply_timeout_seconds, org_max_reply_timeout_seconds)
        VALUES (1, 'next', 0, ${defaultAgentNoteMaxChars}, ${defaultReplyTimeoutSeconds}, ${defaultOrgMaxReplyTimeoutSeconds})
        ON CONFLICT (id) DO NOTHING
      `.pipe(Effect.asVoid, Effect.orDie)
      return PersonSettings.of({
        afterDecision: find().pipe(
          Effect.map(Option.match({ onNone: (): AfterDecision => "next", onSome: (row) => row.after_decision })),
          Effect.orDie,
        ),
        skipApprovalDone: find().pipe(
          Effect.map(Option.match({ onNone: () => false, onSome: (row) => row.skip_approval_done === 1 })),
          Effect.orDie,
        ),
        agentNoteMaxChars: find().pipe(
          Effect.map(
            Option.match({
              onNone: () => defaultAgentNoteMaxChars,
              onSome: (row) => row.agent_note_max_chars,
            }),
          ),
          Effect.orDie,
        ),
        defaultReplyTimeoutSeconds: find().pipe(
          Effect.map(
            Option.match({
              onNone: () => defaultReplyTimeoutSeconds,
              onSome: (row) => row.default_reply_timeout_seconds,
            }),
          ),
          Effect.orDie,
        ),
        orgMaxReplyTimeoutSeconds: find().pipe(
          Effect.map(
            Option.match({
              onNone: () => defaultOrgMaxReplyTimeoutSeconds,
              onSome: (row) => row.org_max_reply_timeout_seconds,
            }),
          ),
          Effect.orDie,
        ),
        setAfterDecision: (value) =>
          Effect.gen(function* () {
            yield* ensureRow
            yield* sql`UPDATE person_settings SET after_decision = ${value} WHERE id = 1`.pipe(Effect.asVoid, Effect.orDie)
          }),
        setSkipApprovalDone: (value) =>
          Effect.gen(function* () {
            yield* ensureRow
            yield* sql`UPDATE person_settings SET skip_approval_done = ${value ? 1 : 0} WHERE id = 1`.pipe(
              Effect.asVoid,
              Effect.orDie,
            )
          }),
        setAgentNoteMaxChars: (value) =>
          Effect.gen(function* () {
            const clamped = clampAgentNoteMaxChars(value)
            yield* ensureRow
            yield* sql`UPDATE person_settings SET agent_note_max_chars = ${clamped} WHERE id = 1`.pipe(
              Effect.asVoid,
              Effect.orDie,
            )
          }),
        setDefaultReplyTimeoutSeconds: (value) =>
          Effect.gen(function* () {
            const max = yield* find().pipe(
              Effect.map(
                Option.match({
                  onNone: () => defaultOrgMaxReplyTimeoutSeconds,
                  onSome: (row) => row.org_max_reply_timeout_seconds,
                }),
              ),
              Effect.orDie,
            )
            const clamped = clampReplyTimeoutSeconds(value, defaultReplyTimeoutSeconds, max)
            yield* ensureRow
            yield* sql`UPDATE person_settings SET default_reply_timeout_seconds = ${clamped} WHERE id = 1`.pipe(
              Effect.asVoid,
              Effect.orDie,
            )
          }),
        setOrgMaxReplyTimeoutSeconds: (value) =>
          Effect.gen(function* () {
            const clampedMax = Math.max(0, Math.min(hardMaxReplyTimeoutSeconds, Math.trunc(value)))
            yield* ensureRow
            yield* sql`UPDATE person_settings SET org_max_reply_timeout_seconds = ${clampedMax}, default_reply_timeout_seconds = min(default_reply_timeout_seconds, ${clampedMax}) WHERE id = 1`.pipe(
              Effect.asVoid,
              Effect.orDie,
            )
          }),
      })
    }),
  )
}

/** GET /api/settings: the person's settings, for the Settings page (protected read `gate.read` + `check-live`). */
export const getSettings = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const store = yield* PersonSettings
        const settings: SettingsResponse = {
          afterDecision: yield* store.afterDecision,
          skipApprovalDone: yield* store.skipApprovalDone,
          agentNoteMaxChars: yield* store.agentNoteMaxChars,
          defaultReplyTimeoutSeconds: yield* store.defaultReplyTimeoutSeconds,
          orgMaxReplyTimeoutSeconds: yield* store.orgMaxReplyTimeoutSeconds,
        }
        return Response.json(settings)
      }),
    ),
  )

/** POST /api/settings: changes the person's settings. */
export const settingsRoute = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(SettingsRequest, request)
      if (
        body.afterDecision === undefined &&
        body.skipApprovalDone === undefined &&
        body.agentNoteMaxChars === undefined &&
        body.defaultReplyTimeoutSeconds === undefined &&
        body.orgMaxReplyTimeoutSeconds === undefined
      ) {
        return yield* new ApiError({ status: 400, message: "No setting provided." })
      }
      const store = yield* PersonSettings
      if (body.afterDecision !== undefined) yield* store.setAfterDecision(body.afterDecision)
      if (body.skipApprovalDone !== undefined) yield* store.setSkipApprovalDone(body.skipApprovalDone)
      if (body.agentNoteMaxChars !== undefined) yield* store.setAgentNoteMaxChars(body.agentNoteMaxChars)
      if (body.orgMaxReplyTimeoutSeconds !== undefined) {
        yield* store.setOrgMaxReplyTimeoutSeconds(body.orgMaxReplyTimeoutSeconds)
      }
      if (body.defaultReplyTimeoutSeconds !== undefined) {
        yield* store.setDefaultReplyTimeoutSeconds(body.defaultReplyTimeoutSeconds)
      }
      return Response.json({ ok: true })
    }),
  )

/**
 * `POST /v1/vault/settings.skip_approval_done`: toggled from the vault page's
 * approval confirmation screen ("Skip this screen next time"). Proxy enforces
 * vault read auth (`allowPrivatePeer = false`) + R21 device proof in enforced mode.
 */
export const vaultSkipApprovalDone = vaultCall(
  Schema.Struct({ skip_approval_done: Schema.Boolean }),
  (body) =>
    Effect.gen(function* () {
      yield* (yield* PersonSettings).setSkipApprovalDone(body.skip_approval_done)
      return { ok: true as const, skip_approval_done: body.skip_approval_done }
    }),
)
