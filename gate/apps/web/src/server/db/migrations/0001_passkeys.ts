import { Effect } from "effect"
import { SqlClient } from "effect/sql"

// Times are unix milliseconds.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient

  // id is the WebAuthn credential id, base64url.
  yield* sql`
    CREATE TABLE passkeys (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      public_key BLOB NOT NULL,
      counter INTEGER NOT NULL,
      transports TEXT NOT NULL,
      aaguid TEXT NOT NULL,
      backed_up INTEGER NOT NULL,
      user_handle TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      last_used_at INTEGER
    ) STRICT
  `

  // One row per passkey setup, add or remove. change is the canonical JSON the
  // signature (an AuthenticationResponseJSON) covers. Setup has no signature:
  // the setup code authorized it.
  yield* sql`
    CREATE TABLE passkey_changes (
      id INTEGER PRIMARY KEY,
      kind TEXT NOT NULL CHECK (kind IN ('passkey.setup', 'passkey.add', 'passkey.remove')),
      passkey_id TEXT NOT NULL,
      change TEXT NOT NULL,
      signed_by TEXT,
      signature TEXT,
      created_at INTEGER NOT NULL
    ) STRICT
  `

  yield* sql`
    CREATE TABLE sessions (
      token_hash TEXT PRIMARY KEY,
      passkey_id TEXT NOT NULL REFERENCES passkeys (id) ON DELETE CASCADE,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    ) STRICT
  `

  yield* sql`
    CREATE TABLE setup_code (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      code_hash TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    ) STRICT
  `

  // A pending WebAuthn ceremony: the challenge the server issued and what the
  // response will authorize. session_hash binds it to the session that began it.
  yield* sql`
    CREATE TABLE ceremonies (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      challenge TEXT NOT NULL,
      session_hash TEXT REFERENCES sessions (token_hash) ON DELETE CASCADE,
      data TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    ) STRICT
  `
})
