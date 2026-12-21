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
    setAfterDecision(value: AfterDecision): Effect.Effect<void>
    setSkipApprovalDone(value: boolean): Effect.Effect<void>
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
        }),
        execute: () => sql`SELECT after_decision, skip_approval_done FROM person_settings WHERE id = 1`,
      })
      return PersonSettings.of({
        afterDecision: find().pipe(
          Effect.map(Option.match({ onNone: (): AfterDecision => "next", onSome: (row) => row.after_decision })),
          Effect.orDie,
        ),
        skipApprovalDone: find().pipe(
          Effect.map(Option.match({ onNone: () => false, onSome: (row) => row.skip_approval_done === 1 })),
          Effect.orDie,
        ),
        setAfterDecision: (value) =>
          sql`INSERT INTO person_settings (id, after_decision, skip_approval_done)
              VALUES (1, ${value}, 0)
              ON CONFLICT (id) DO UPDATE SET after_decision = excluded.after_decision`.pipe(Effect.asVoid, Effect.orDie),
        setSkipApprovalDone: (value) =>
          sql`INSERT INTO person_settings (id, after_decision, skip_approval_done)
              VALUES (1, 'next', ${value ? 1 : 0})
              ON CONFLICT (id) DO UPDATE SET skip_approval_done = excluded.skip_approval_done`.pipe(
            Effect.asVoid,
            Effect.orDie,
          ),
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
      if (body.afterDecision === undefined && body.skipApprovalDone === undefined) {
        return yield* new ApiError({ status: 400, message: "No setting provided." })
      }
      const store = yield* PersonSettings
      if (body.afterDecision !== undefined) yield* store.setAfterDecision(body.afterDecision)
      if (body.skipApprovalDone !== undefined) yield* store.setSkipApprovalDone(body.skipApprovalDone)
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
