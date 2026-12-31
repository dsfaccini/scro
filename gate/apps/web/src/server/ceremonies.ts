import { bundleTemplateCeremonyTtlMs } from "@scro/core"
import { Clock, Context, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { randomBase64Url } from "./crypto"

/** A pending ceremony lives this long (`proxy/docs/vault-relay.md` §1). */
export const ceremonyTtlMillis = 5 * 60 * 1000

/**
 * A policy ceremony lives this long: reading a version's diff and warnings
 * before the tap takes longer than an approval's, and an expired ceremony
 * refused the first sign of a never-signed gate after a careful read.
 */
export const policyCeremonyTtlMillis = 30 * 60 * 1000

const ttlForKind = (kind: CeremonyKind): number =>
  kind === "policy"
    ? policyCeremonyTtlMillis
    : kind === "bundle-template"
      ? bundleTemplateCeremonyTtlMs
      : ceremonyTtlMillis

/** The vault ceremonies, one per begin and finish pair of the relay. */
export type CeremonyKind =
  | "approval"
  | "approvals"
  | "policy"
  | "unfreeze"
  | "signin"
  | "notice-recovery"
  | "audit-export"
  | "bundle-template"
  | "bundle-activate"
  | "bundle-remove"

/**
 * Pending vault ceremonies. Each is bound to the object its begin named and
 * to its nonce, which `data` holds, never to a session: the relay carries
 * none. Each is taken at most once: `take` deletes it, so a failed finish
 * needs a new begin.
 */
export class Ceremonies extends Context.Service<
  Ceremonies,
  {
    /** Stores a ceremony and returns its id: caller-provided `id` or base64url of 16 random bytes. */
    begin<A>(input: {
      readonly id?: string
      readonly kind: CeremonyKind
      readonly schema: Schema.Codec<A, string>
      readonly data: A
    }): Effect.Effect<string>
    /**
     * The ceremony's data, deleting it; none when it is unknown, used, of
     * another kind, past its kind's life, or not of `schema`, as
     * one that another version of scro began.
     */
    take<A>(input: {
      readonly id: string
      readonly kind: CeremonyKind
      readonly schema: Schema.Codec<A, string>
    }): Effect.Effect<Option.Option<A>>
  }
>()("@scro/web/server/ceremonies/Ceremonies") {
  static readonly layer = Layer.effect(
    Ceremonies,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient

      const takeRow = SqlSchema.findOneOption({
        Request: Schema.Struct({ id: Schema.String, kind: Schema.String }),
        Result: Schema.Struct({ data: Schema.String, expires_at: Schema.Number }),
        execute: ({ id, kind }) => sql`DELETE FROM ceremonies WHERE id = ${id} AND kind = ${kind} RETURNING data, expires_at`,
      })

      return Ceremonies.of({
        begin: ({ id: explicitId, kind, schema, data }) =>
          Effect.gen(function* () {
            const id = explicitId ?? (yield* randomBase64Url(16))
            const now = yield* Clock.currentTimeMillis
            const encoded = yield* Schema.encodeEffect(schema)(data)
            yield* sql`DELETE FROM ceremonies WHERE expires_at <= ${now}`
            yield* sql`INSERT INTO ceremonies ${sql.insert({ id, kind, data: encoded, expires_at: now + ttlForKind(kind) })}`
            return id
          }).pipe(Effect.orDie),

        take: ({ id, kind, schema }) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const row = yield* takeRow({ id, kind })
            if (Option.isNone(row) || row.value.expires_at <= now) return Option.none()
            return yield* Schema.decodeEffect(schema)(row.value.data).pipe(
              Effect.tapError(() => Effect.logWarning(`a ${kind} ceremony is not in this version's shape; the person starts again`)),
              Effect.option,
            )
          }).pipe(Effect.orDie),
      })
    }),
  )
}
