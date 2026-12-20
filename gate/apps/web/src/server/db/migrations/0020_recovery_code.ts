import { Effect } from "effect"
import { SqlClient } from "effect/sql"

export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // The one-time recovery code `scro-gate-admin recover` prints on the server's
  // console (persona-03 §2): only its hash, until it is used or expires.
  yield* sql`
    CREATE TABLE recovery_code (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      code_hash TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    ) STRICT
  `

  // A passkey registered with a recovery code is a passkey change of its own
  // kind. SQLite cannot change a CHECK constraint, so the table is rebuilt.
  yield* sql`
    CREATE TABLE passkey_changes_next (
      id INTEGER PRIMARY KEY,
      kind TEXT NOT NULL CHECK (kind IN ('passkey.setup', 'passkey.add', 'passkey.remove', 'passkey.recover')),
      passkey_id TEXT NOT NULL,
      change TEXT NOT NULL,
      signed_by TEXT,
      signature TEXT,
      created_at INTEGER NOT NULL
    ) STRICT
  `
  yield* sql`INSERT INTO passkey_changes_next SELECT id, kind, passkey_id, change, signed_by, signature, created_at FROM passkey_changes`
  yield* sql`DROP TABLE passkey_changes`
  yield* sql`ALTER TABLE passkey_changes_next RENAME TO passkey_changes`
})
