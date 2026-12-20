import { Context, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { AfterDecision, SettingsRequest } from "../lib/approval-api"
import { respond } from "./http"
import { protectedRead, readAuthenticatedJson } from "./sessions"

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
    setAfterDecision(value: AfterDecision): Effect.Effect<void>
  }
>()("@scro/web/server/person-settings/PersonSettings") {
  static readonly layer = Layer.effect(
    PersonSettings,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const find = SqlSchema.findOneOption({
        Request: Schema.Void,
        Result: Schema.Struct({ after_decision: AfterDecision }),
        execute: () => sql`SELECT after_decision FROM person_settings WHERE id = 1`,
      })
      return PersonSettings.of({
        afterDecision: find().pipe(
          Effect.map(Option.match({ onNone: (): AfterDecision => "next", onSome: (row) => row.after_decision })),
          Effect.orDie,
        ),
        setAfterDecision: (value) =>
          sql`INSERT INTO person_settings ${sql.insert({ id: 1, after_decision: value })}
              ON CONFLICT (id) DO UPDATE SET after_decision = excluded.after_decision`.pipe(Effect.asVoid, Effect.orDie),
      })
    }),
  )
}

/** GET /api/settings: the person's settings, for the menu's "After a decision" (protected read `gate.read` + `check-live`). */
export const getSettings = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const settings: typeof SettingsRequest.Type = { afterDecision: yield* (yield* PersonSettings).afterDecision }
        return Response.json(settings)
      }),
    ),
  )

/** POST /api/settings: changes the person's settings. */
export const settingsRoute = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(SettingsRequest, request)
      yield* (yield* PersonSettings).setAfterDecision(body.afterDecision)
      return Response.json({ ok: true })
    }),
  )
