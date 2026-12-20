import { Clock, Effect } from "effect"
import { SqlClient } from "effect/sql"

// Phase 4 (C3, C2): every passkey ceremony runs on the vault page, against the
// proxy process's one passkey list. Times are unix milliseconds.
export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const now = yield* Clock.currentTimeMillis

  // The gate's own passkeys, its setup code and its recovery code go: the
  // proxy process keeps the one list (C2), and losing every passkey means a
  // fresh setup (proxy D124). passkey_changes stays as history.
  // Sessions and ceremonies named those passkeys, so they end too; push
  // subscriptions end with them, and the person subscribes again after
  // signing in on the vault page.
  yield* sql`DROP TABLE ceremonies`
  yield* sql`DROP TABLE push_subscriptions`
  yield* sql`DROP TABLE sessions`
  yield* sql`DROP TABLE passkeys`
  yield* sql`DROP TABLE setup_code`
  yield* sql`DROP TABLE recovery_code`

  // passkey_id is a credential id on the proxy process's list. A session or
  // subscription of a passkey that left the list is deleted when the gate
  // next reads it (`Sessions.keepPasskeys`).
  yield* sql`
    CREATE TABLE sessions (
      token_hash TEXT PRIMARY KEY,
      passkey_id TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    ) STRICT
  `
  yield* sql`CREATE INDEX sessions_passkey ON sessions (passkey_id)`
  yield* sql`
    CREATE TABLE push_subscriptions (
      endpoint TEXT PRIMARY KEY,
      p256dh TEXT NOT NULL,
      auth TEXT NOT NULL,
      session_hash TEXT NOT NULL,
      passkey_id TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      seen_at INTEGER NOT NULL,
      user_agent TEXT
    ) STRICT
  `
  yield* sql`CREATE INDEX push_subscriptions_session ON push_subscriptions (session_hash)`
  yield* sql`CREATE INDEX push_subscriptions_passkey ON push_subscriptions (passkey_id)`

  // A pending vault ceremony (`proxy/docs/vault-relay.md` §1): bound to the
  // object its begin named and to its nonce, never to a session. data holds
  // what finish rebuilds the challenge from. Taken once.
  yield* sql`
    CREATE TABLE ceremonies (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      data TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    ) STRICT
  `

  // A policy draft the UI origin stored for the vault page to sign, under a
  // 128-bit id: a base version, a policy, and the proposal it applies with
  // the accepted edit indexes, if any.
  yield* sql`
    CREATE TABLE policy_drafts (
      id TEXT PRIMARY KEY,
      base INTEGER,
      policy TEXT NOT NULL,
      proposal TEXT,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    ) STRICT
  `

  // A sign-in (C18): the hash of the sign-in nonce the UI origin hands off,
  // the hash of the cookie it set on that browser, and, once the vault page's
  // assertion verified, the hash of the sign-in code and the passkey that signed.
  yield* sql`
    CREATE TABLE signins (
      nonce_hash TEXT PRIMARY KEY,
      cookie_hash TEXT NOT NULL,
      code_hash TEXT UNIQUE,
      passkey_id TEXT,
      expires_at INTEGER NOT NULL
    ) STRICT
  `

  // The last sign count the gate saw per credential id; it refuses a decrease.
  yield* sql`
    CREATE TABLE sign_counts (
      credential_id TEXT PRIMARY KEY,
      sign_count INTEGER NOT NULL,
      seen_at INTEGER NOT NULL
    ) STRICT
  `

  // The signer's public key beside each kept assertion, as JSON
  // {credential_id, public_key (SPKI DER, base64url), alg}, so it verifies
  // again with no list. NULL for what a gate passkey signed before phase 4:
  // a policy version from then is re-signed once on the vault page.
  yield* sql`ALTER TABLE policy_versions ADD COLUMN signer_key TEXT`
  yield* sql`ALTER TABLE approvals ADD COLUMN signer_key TEXT`
  yield* sql`ALTER TABLE audit ADD COLUMN signer_key TEXT`

  yield* expireBeforeIntentV3(now)
})

/**
 * The vault page refuses an intent before version 3 (vault-relay.md §4), so a
 * pending approval over one expires at the deploy; the agent's retry opens a
 * version 3 one instead of joining it.
 */
export const expireBeforeIntentV3 = (now: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const stale = sql`status = 'pending' AND json_extract(intent, '$.version') IS NOT 3`
    yield* sql`
      INSERT INTO audit (at, kind, agent_id, approval_id, data)
      SELECT ${now}, 'approval.expire', agent_id, id, '{"reason":"intent_version"}' FROM approvals WHERE ${stale}
    `
    yield* sql`
      UPDATE approvals
      SET status = 'expired', deadline = NULL,
          state = json_object('_tag', 'Expired', 'createdAt', json_extract(state, '$.createdAt'), 'expiredAt', ${now})
      WHERE ${stale}
    `
  })
