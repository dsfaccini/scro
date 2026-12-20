import { SqliteClient, SqliteMigrator } from "@effect/sql-sqlite-node"
import { Effect, Layer, Schema } from "effect"
import { SqlClient } from "effect/sql"

/** Every `migrations/<id>_<name>.ts` file, run once each in id order. */
export const migrationFiles = import.meta.glob("./migrations/*.ts")

const MaxMigration = Schema.Array(Schema.Struct({ id: Schema.NullOr(Schema.Number) }))

/**
 * The scro SQLite database: a `node:sqlite` connection behind `SqlClient`,
 * with foreign keys on and every migration applied. A database that holds a
 * migration newer than this build's newest was written by a newer gate that
 * a rollback left behind; this gate would ignore what that migration added,
 * so it refuses to start. The migrator runs none of this build's migrations
 * on such a database, since each id is below the newest it holds.
 */
export const sqliteLayer = (filename: string) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* sql`PRAGMA foreign_keys = ON`
      const loader = SqliteMigrator.fromGlob(migrationFiles)
      yield* SqliteMigrator.run({ loader })
      const newest = Math.max(0, ...(yield* loader).map(([id]) => id))
      const [held] = yield* Schema.decodeUnknownEffect(MaxMigration)(yield* sql`SELECT max(migration_id) AS id FROM effect_sql_migrations`).pipe(
        Effect.orDie,
      )
      if (held !== undefined && held.id !== null && held.id > newest) {
        return yield* new SqliteMigrator.MigrationError({
          kind: "BadState",
          message: `The database holds migration ${held.id}, and this scro gate knows migrations up to ${newest} only: a newer gate wrote it. Run that gate version or a newer one.`,
        })
      }
    }),
  ).pipe(Layer.provideMerge(SqliteClient.layer({ filename })))
