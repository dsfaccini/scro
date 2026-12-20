import { Clock, Context, Effect, Layer, Option, Redacted, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { generateVAPIDKeys } from "web-push"

/** The VAPID key pair that signs Web Push requests. Generated and stored on first boot. */
export class VapidKeys extends Context.Service<
  VapidKeys,
  {
    /** base64url, what the browser passes as `applicationServerKey`. */
    readonly publicKey: string
    readonly privateKey: Redacted.Redacted<string>
  }
>()("@scro/web/server/notify/vapid/VapidKeys") {
  static readonly layer = Layer.effect(
    VapidKeys,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const stored = SqlSchema.findOneOption({
        Request: Schema.Void,
        Result: Schema.Struct({ public_key: Schema.String, private_key: Schema.String }),
        execute: () => sql`SELECT public_key, private_key FROM vapid_keys WHERE id = 1`,
      })
      const existing = yield* stored().pipe(Effect.orDie)
      if (Option.isSome(existing)) {
        return VapidKeys.of({
          publicKey: existing.value.public_key,
          privateKey: Redacted.make(existing.value.private_key),
        })
      }
      const keys = generateVAPIDKeys()
      yield* sql`INSERT INTO vapid_keys ${sql.insert({
        id: 1,
        public_key: keys.publicKey,
        private_key: keys.privateKey,
        created_at: yield* Clock.currentTimeMillis,
      })}`.pipe(Effect.orDie)
      return VapidKeys.of({ publicKey: keys.publicKey, privateKey: Redacted.make(keys.privateKey) })
    }),
  )
}
