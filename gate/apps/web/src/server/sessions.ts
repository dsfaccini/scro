import { effectivePrincipalId } from "@scro/core"
import { Clock, Context, Effect, Layer, Option, Redacted, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { textSizeOf } from "../lib/text-size-cookie"
import { sessionMaxMillis, WebConfig } from "./config"
import { randomBase64Url, sha256Base64Url } from "./crypto"
import {
  deriveSeamSubkey,
  emptyBodySha256,
  formatGateSessionCookieV2,
  httpRequestDigest,
  type HttpV1Purpose,
  isTimestampWithinWindow,
  parseHttpV1ProofHeader,
  rawPathAndQuery,
  seamSubkeyLabels,
  type SessionBindingView,
  sha256Hex,
  verifyGateSessionCookieV2,
} from "./device-proof"
import { DeviceAuthority, GateFence, GateSessionKey, type VaultDeviceDecisionResponse } from "./fence"
import { ApiError, readAtMost, respond } from "./http"
import { countSession } from "./telemetry/usage"

export interface Session {
  /** SHA-256 of the cookie token. The token itself is never stored. */
  readonly tokenHash: string
  /** The credential id, on the proxy process's list, of the passkey that signed in on the vault page. */
  readonly passkeyId: string
  /** Durable human principal owning this session (defaults to `"owner"`). */
  readonly principalId?: string
  /** Principal-scoped sign-out epoch captured when the session started. */
  readonly principalSignoutEpoch?: number
  readonly expiresAt: number
  /** Known installation id (`B32`), present in enforced R21 sessions. */
  readonly deviceId?: string | null
  /** UI-origin installation key id (`B32`), present in enforced R21 sessions. */
  readonly uiDeviceId?: string | null
  /** Non-bearer `gate_binding_id` (`B16`), present in enforced R21 sessions. */
  readonly bindingId?: string | null
  readonly enforcementGeneration?: number
  readonly deviceRevocationVersion?: number
  readonly globalSignoutEpoch?: number
}

export interface StagedSessionInput {
  readonly tokenHash: string
  readonly passkeyId: string
  readonly principalId?: string
  /** Snapshotted `principal_signout_epochs` value captured at `verifyWithWitness`. */
  readonly principalSignoutEpoch?: number
  readonly deviceId: string
  readonly uiDeviceId: string
  readonly bindingId: string
  readonly enforcementGeneration: number
  readonly deviceRevocationVersion: number
  readonly globalSignoutEpoch: number
  readonly stagedRowId: string
}

const SessionRow = Schema.Struct({
  token_hash: Schema.String,
  passkey_id: Schema.String,
  principal_id: Schema.String,
  principal_signout_epoch: Schema.Number,
  expires_at: Schema.Number,
  device_id: Schema.NullOr(Schema.String),
  ui_device_id: Schema.NullOr(Schema.String),
  binding_id: Schema.NullOr(Schema.String),
  enforcement_generation: Schema.Number,
  device_revocation_version: Schema.Number,
  global_signout_epoch: Schema.Number,
})

const GateMetaLightRow = Schema.Struct({
  vault_id: Schema.NullOr(Schema.String),
  enforcement_mode: Schema.String,
  enforcement_generation: Schema.Number,
  global_signout_epoch: Schema.Number,
  last_fence_seq: Schema.Number,
  pending_reconcile_vault_id: Schema.NullOr(Schema.String),
  pending_reconcile_generation: Schema.Number,
})

const rowToSession = (row: typeof SessionRow.Type): Session => ({
  tokenHash: row.token_hash,
  passkeyId: row.passkey_id,
  principalId: row.principal_id,
  principalSignoutEpoch: row.principal_signout_epoch,
  expiresAt: row.expires_at,
  deviceId: row.device_id,
  uiDeviceId: row.ui_device_id,
  bindingId: row.binding_id,
  enforcementGeneration: row.enforcement_generation,
  deviceRevocationVersion: row.device_revocation_version,
  globalSignoutEpoch: row.global_signout_epoch,
})

export class Sessions extends Context.Service<
  Sessions,
  {
    /** Starts a staged-mode (gen 0) session for a passkey that signed in on the vault page. Returns the cookie token. */
    start(passkeyId: string, principalId?: string, principalSignoutEpoch?: number): Effect.Effect<string>
    /** Inserts an enforced R21 session strictly unpublished (`published = 0`) during Class 2 Tx #2. */
    stageEnforced(input: StagedSessionInput): Effect.Effect<void>
    /** Flips a staged session to `published = 1` during Class 2 Tx #3a; returns `true` iff `changes === 1`. */
    activateStaged(stagedRowId: string): Effect.Effect<boolean>
    /** Deletes ONLY a staged unpublished session during Class 2 Tx #3b. */
    deleteStaged(stagedRowId: string): Effect.Effect<void>
    /** Whether a published session with `tokenHash` is currently live and unexpired. */
    isPublishedActive(tokenHash: string): Effect.Effect<boolean>
    /** The live published session of a staged cookie token; `touch: false` avoids moving push subscription `seen_at`. */
    find(token: string, options?: { readonly touch?: boolean }): Effect.Effect<Option.Option<Session>>
    /** Read-only lookup of a live published enforced session matching `tokenHash` and its bound tuple (NEVER extends expiry or `seen_at`!). */
    findEnforced(input: {
      readonly tokenHash: string
      readonly deviceId: string
      readonly bindingId: string
      readonly enforcementGeneration: number
      readonly deviceRevocationVersion: number
      readonly globalSignoutEpoch: number
    }): Effect.Effect<Option.Option<Session>>
    /** Extends an enforced session's idle expiry and renews its push subscriptions' `seen_at` ONLY AFTER request proof and live authority succeed. */
    touchEnforced(tokenHash: string): Effect.Effect<void>
    /** Ends one session, live or not. In enforced mode marks push subscriptions ended/ineligible instead of deleting retained security-notice rows. */
    end(tokenHash: string): Effect.Effect<void>
    /** Ends every session of one principal (default `"owner"`), bumping `principal_signout_epochs` and returning ended sessions for Proxy cleanup. Push subscriptions stay retained (C272). */
    endAll(principalId?: string): Effect.Effect<ReadonlyArray<{ readonly tokenHash: string; readonly deviceId: string | null }>>
    /** Ends every session across the entire vault, on every device and principal. Push subscriptions stay retained (C272). */
    readonly endAllVaultWide: Effect.Effect<void>
    /**
     * Ends the sessions of every passkey not in `credentialIds`, the proxy
     * process's list. Its push subscriptions get lock alerts only, for
     * `passkeyGoneAlertsMillis`, then end; a passkey back on the list gets
     * them back.
     */
    keepPasskeys(credentialIds: ReadonlyArray<string>): Effect.Effect<void>
  }
>()("@scro/web/server/sessions/Sessions") {
  static readonly layer = Layer.effect(
    Sessions,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      // A session ends after this long without a request; each request moves the end out again.
      const { sessionIdleMillis } = yield* WebConfig

      const readGateMeta = SqlSchema.findOneOption({
        Request: Schema.Void,
        Result: GateMetaLightRow,
        execute: () =>
          sql`SELECT vault_id, enforcement_mode, enforcement_generation, global_signout_epoch,
                     last_fence_seq, pending_reconcile_vault_id, pending_reconcile_generation
              FROM gate_meta WHERE id = 1`,
      })

      const currentPrincipalEpoch = (principalId: string) =>
        sql`SELECT epoch FROM principal_signout_epochs WHERE principal_id = ${principalId} LIMIT 1`.pipe(
          Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ epoch: Schema.Number })))),
          Effect.map((rows) => rows[0]?.epoch ?? 0),
          Effect.orDie,
        )

      const start = (passkeyId: string, principalId?: string, principalSignoutEpoch?: number) =>
        Effect.gen(function* () {
          const token = yield* randomBase64Url(32)
          const now = yield* Clock.currentTimeMillis
          const pid = effectivePrincipalId(principalId)
          const pEpoch = principalSignoutEpoch ?? (yield* currentPrincipalEpoch(pid))
          yield* sql`DELETE FROM sessions WHERE expires_at <= ${now}`
          yield* sql`INSERT INTO sessions ${sql.insert({
            token_hash: sha256Base64Url(token),
            passkey_id: passkeyId,
            principal_id: pid,
            principal_signout_epoch: pEpoch,
            created_at: now,
            expires_at: now + sessionIdleMillis,
            enforcement_generation: 0,
            published: 1,
          })}`
          return token
        }).pipe(Effect.orDie)

      const stageEnforced = (input: StagedSessionInput) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const pid = effectivePrincipalId(input.principalId)
          const pEpoch = input.principalSignoutEpoch ?? (yield* currentPrincipalEpoch(pid))
          yield* sql`INSERT INTO sessions ${sql.insert({
            token_hash: input.tokenHash,
            passkey_id: input.passkeyId,
            principal_id: pid,
            principal_signout_epoch: pEpoch,
            created_at: now,
            expires_at: now + sessionIdleMillis,
            device_id: input.deviceId,
            ui_device_id: input.uiDeviceId,
            binding_id: input.bindingId,
            enforcement_generation: input.enforcementGeneration,
            device_revocation_version: input.deviceRevocationVersion,
            global_signout_epoch: input.globalSignoutEpoch,
            published: 0,
            staged_row_id: input.stagedRowId,
          })}`
        }).pipe(Effect.asVoid, Effect.orDie)

      const activateStagedRow = SqlSchema.findOneOption({
        Request: Schema.String,
        Result: Schema.Struct({
          token_hash: Schema.String,
          device_id: Schema.NullOr(Schema.String),
          ui_device_id: Schema.NullOr(Schema.String),
        }),
        execute: (stagedRowId) =>
          sql`UPDATE sessions
              SET published = 1
              WHERE staged_row_id = ${stagedRowId} AND published = 0
              RETURNING token_hash, device_id, ui_device_id`,
      })

      const retireSessions = (sessionHash: string) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const rows = yield* SqlSchema.findAll({
            Request: Schema.Void,
            Result: Schema.Struct({
              registration_id: Schema.NullOr(Schema.String),
              notice_namespace: Schema.NullOr(Schema.String),
              pairing_id: Schema.NullOr(Schema.String),
              recipient_fingerprint: Schema.NullOr(Schema.String),
              session_hash: Schema.String,
              passkey_id: Schema.String,
              enrollment_operation_id: Schema.NullOr(Schema.String),
              legacy_device_key_digest: Schema.NullOr(Schema.String),
              device_key: Schema.NullOr(Schema.String),
              notice_version: Schema.Number,
            }),
            execute: () =>
              sql`SELECT registration_id, notice_namespace, pairing_id, recipient_fingerprint,
                         session_hash, passkey_id, enrollment_operation_id, legacy_device_key_digest, device_key, notice_version
                  FROM push_subscriptions
                  WHERE session_hash = ${sessionHash} AND status != 'staged'`,
          })()
          for (const r of rows) {
            const sessCreated = yield* SqlSchema.findAll({
              Request: Schema.Void,
              Result: Schema.Struct({ created_at: Schema.Number }),
              execute: () => sql`SELECT created_at FROM sessions WHERE token_hash = ${r.session_hash} LIMIT 1`,
            })()
            const expiresAtMs = (sessCreated[0]?.created_at ?? now) + sessionMaxMillis
            if (r.notice_version === 1 && r.notice_namespace !== null && r.pairing_id !== null) {
              yield* sql`
                INSERT INTO notice_retired_bindings (
                  registration_id, namespace, pairing_id, recipient_fingerprint,
                  owner_session_hash, passkey_id, enrollment_operation_id, retired_by_operation_id,
                  legacy_device_key_digest, retired_at_ms, expires_at_ms
                ) VALUES (
                  ${r.registration_id}, ${r.notice_namespace}, ${r.pairing_id}, ${r.recipient_fingerprint},
                  ${r.session_hash}, ${r.passkey_id}, ${r.enrollment_operation_id}, NULL,
                  ${r.legacy_device_key_digest}, ${now}, ${expiresAtMs}
                )
              `
              yield* sql`
                UPDATE notice_enrollment_operations
                SET state = 'retired', receipt_json = NULL
                WHERE namespace = ${r.notice_namespace}
                  AND owner_session_hash = ${r.session_hash}
                  AND pairing_id = ${r.pairing_id}
              `
              if (r.legacy_device_key_digest !== null && r.registration_id !== null) {
                yield* sql`
                  INSERT INTO notice_legacy_key_reservations (
                    legacy_device_key_digest, namespace, registration_id, reason, reserved_at_ms
                  ) VALUES (
                    ${r.legacy_device_key_digest}, ${r.notice_namespace}, ${r.registration_id}, 'v1_retired', ${now}
                  )
                  ON CONFLICT (legacy_device_key_digest) DO NOTHING
                `
              }
            } else if (r.notice_version === 0 && r.device_key !== null) {
              yield* sql`
                INSERT INTO notice_legacy_incarnation_barriers (
                  owner_session_hash, legacy_device_key_digest, removed_at_ms, expires_at_ms
                ) VALUES (
                  ${r.session_hash}, ${sha256Base64Url(r.device_key)}, ${now}, ${expiresAtMs}
                )
                ON CONFLICT (owner_session_hash, legacy_device_key_digest)
                DO UPDATE SET removed_at_ms = ${now}, expires_at_ms = max(expires_at_ms, ${expiresAtMs})
              `
            }
          }
        }).pipe(Effect.catchCause(() => Effect.void))

      const activateStaged = (stagedRowId: string) =>
        Effect.gen(function* () {
          const activatedOpt = yield* activateStagedRow(stagedRowId)
          if (Option.isNone(activatedOpt)) return false
          const { token_hash: newTokenHash, device_id: devId, ui_device_id: uiDevId } = activatedOpt.value
          if (devId !== null && uiDevId !== null) {
            // Frozen v12 (§5.2): atomically retire any prior published session for the EXACT
            // `(device_id, ui_device_id)` pair and end its ordinary push eligibility while
            // preserving retained security-notice subscriptions and their original expiry
            // (`seen_at`, `relay_expires_at`, `passkey_gone_at`). One-component overlaps and
            // unrelated sessions remain untouched.
            const replacedSessions = yield* SqlSchema.findAll({
              Request: Schema.Void,
              Result: Schema.Struct({ token_hash: Schema.String }),
              execute: () =>
                sql`SELECT token_hash FROM sessions
                    WHERE device_id = ${devId}
                      AND ui_device_id = ${uiDevId}
                      AND token_hash != ${newTokenHash}
                      AND published = 1`,
            })().pipe(Effect.catchCause(() => Effect.succeed([])))
            for (const old of replacedSessions) {
              yield* retireSessions(old.token_hash)
            }
            yield* sql`
              UPDATE push_subscriptions
              SET ordinary_eligible = 0, status = 'ended'
              WHERE session_hash IN (
                SELECT token_hash FROM sessions
                WHERE device_id = ${devId}
                  AND ui_device_id = ${uiDevId}
                  AND token_hash != ${newTokenHash}
                  AND published = 1
              )
                AND status != 'staged'
            `
            yield* sql`
              DELETE FROM push_subscriptions
              WHERE session_hash IN (
                SELECT token_hash FROM sessions
                WHERE device_id = ${devId}
                  AND ui_device_id = ${uiDevId}
                  AND token_hash != ${newTokenHash}
                  AND published = 1
              )
                AND status = 'staged'
            `
            yield* sql`
              DELETE FROM sessions
              WHERE device_id = ${devId}
                AND ui_device_id = ${uiDevId}
                AND token_hash != ${newTokenHash}
                AND published = 1
            `
          }
          return true
        }).pipe(sql.withTransaction, Effect.orDie)

      const deleteStaged = (stagedRowId: string) =>
        sql`DELETE FROM sessions WHERE staged_row_id = ${stagedRowId} AND published = 0`.pipe(Effect.asVoid, Effect.orDie)

      const isPublishedActive = (tokenHash: string) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const rows = yield* sql`
            SELECT 1 FROM sessions s
            WHERE s.token_hash = ${tokenHash}
              AND s.published = 1
              AND s.expires_at > ${now}
              AND s.principal_signout_epoch = COALESCE(
                (SELECT e.epoch FROM principal_signout_epochs e WHERE e.principal_id = s.principal_id),
                0
              )
            LIMIT 1
          `
          return rows.length === 1
        }).pipe(Effect.orDie)

      // Slides the idle end out to `now + sessionIdleMillis`, never past the absolute end.
      const findRow = SqlSchema.findOneOption({
        Request: Schema.Struct({ tokenHash: Schema.String, now: Schema.Number }),
        Result: SessionRow,
        execute: ({ tokenHash, now }) =>
          sql`UPDATE sessions
              SET expires_at = min(${now + sessionIdleMillis}, created_at + ${sessionMaxMillis})
              WHERE token_hash = ${tokenHash}
                AND published = 1
                AND expires_at > ${now}
                AND principal_signout_epoch = COALESCE(
                  (SELECT e.epoch FROM principal_signout_epochs e WHERE e.principal_id = sessions.principal_id),
                  0
                )
              RETURNING token_hash, passkey_id, principal_id, principal_signout_epoch, expires_at, device_id, ui_device_id, binding_id,
                        enforcement_generation, device_revocation_version, global_signout_epoch`,
      })

      const findEnforcedRow = SqlSchema.findOneOption({
        Request: Schema.Struct({
          tokenHash: Schema.String,
          deviceId: Schema.String,
          bindingId: Schema.String,
          enforcementGeneration: Schema.Number,
          deviceRevocationVersion: Schema.Number,
          globalSignoutEpoch: Schema.Number,
          now: Schema.Number,
        }),
        Result: SessionRow,
        execute: (p) =>
          sql`SELECT token_hash, passkey_id, principal_id, principal_signout_epoch, expires_at, device_id, ui_device_id, binding_id,
                     enforcement_generation, device_revocation_version, global_signout_epoch
              FROM sessions
              WHERE token_hash = ${p.tokenHash}
                AND published = 1
                AND expires_at > ${p.now}
                AND device_id = ${p.deviceId}
                AND binding_id = ${p.bindingId}
                AND enforcement_generation = ${p.enforcementGeneration}
                AND device_revocation_version = ${p.deviceRevocationVersion}
                AND global_signout_epoch = ${p.globalSignoutEpoch}
                AND principal_signout_epoch = COALESCE(
                  (SELECT e.epoch FROM principal_signout_epochs e WHERE e.principal_id = sessions.principal_id),
                  0
                )`,
      })

      // Each signed-in request is a visit: the push subscriptions this session
      // registered live `pushSubscriptionIdleMillis` past it.
      const find = (token: string, options?: { readonly touch?: boolean }) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const row = yield* findRow({ tokenHash: sha256Base64Url(token), now })
          if (Option.isNone(row)) return Option.none<Session>()
          if (options?.touch !== false) {
            yield* sql`UPDATE push_subscriptions SET seen_at = ${now} WHERE session_hash = ${row.value.token_hash} AND status != 'staged'`
          }
          return Option.some(rowToSession(row.value))
        }).pipe(Effect.orDie)

      // Strictly read-only: NEVER mutates `sessions.expires_at` or `push_subscriptions.seen_at`
      // before ECDSA proof + live Proxy authority succeed (GS-B1).
      const findEnforced = (input: {
        readonly tokenHash: string
        readonly deviceId: string
        readonly bindingId: string
        readonly enforcementGeneration: number
        readonly deviceRevocationVersion: number
        readonly globalSignoutEpoch: number
      }) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const revoked = yield* sql`SELECT 1 FROM revoked_devices WHERE device_id = ${input.deviceId} LIMIT 1`
          if (revoked.length > 0) return Option.none<Session>()
          const row = yield* findEnforcedRow({ ...input, now })
          if (Option.isNone(row)) return Option.none<Session>()
          return Option.some(rowToSession(row.value))
        }).pipe(Effect.orDie)

      const touchEnforced = (tokenHash: string) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const updated = yield* sql`
            UPDATE sessions
            SET expires_at = min(${now + sessionIdleMillis}, created_at + ${sessionMaxMillis})
            WHERE token_hash = ${tokenHash}
              AND published = 1
              AND expires_at > ${now}
              AND principal_signout_epoch = COALESCE(
                (SELECT e.epoch FROM principal_signout_epochs e WHERE e.principal_id = sessions.principal_id),
                0
              )
            RETURNING token_hash
          `
          if (updated.length === 1) {
            yield* sql`UPDATE push_subscriptions SET seen_at = ${now} WHERE session_hash = ${tokenHash} AND status != 'staged'`
          }
        }).pipe(sql.withTransaction, Effect.asVoid, Effect.orDie)

      const end = (tokenHash: string) =>
        Effect.gen(function* () {
          const metaOpt = yield* readGateMeta()
          const enforced = Option.isSome(metaOpt) && metaOpt.value.enforcement_generation >= 1
          yield* retireSessions(tokenHash)
          yield* sql`DELETE FROM sessions WHERE token_hash = ${tokenHash}`
          if (enforced) {
            // §5.2 & §5.4 #6: immediately disable ordinary delivery on local SQLite while retaining
            // live push subscriptions for permitted security notices until their existing expiry.
            yield* sql`UPDATE push_subscriptions SET ordinary_eligible = 0, status = 'ended' WHERE session_hash = ${tokenHash} AND status != 'staged'`
            yield* sql`DELETE FROM push_subscriptions WHERE session_hash = ${tokenHash} AND status = 'staged'`
          } else {
            yield* sql`DELETE FROM push_subscriptions WHERE session_hash = ${tokenHash}`
          }
        }).pipe(sql.withTransaction, Effect.asVoid, Effect.orDie)

      const endAll = (principalId?: string) =>
        Effect.gen(function* () {
          const pid = effectivePrincipalId(principalId)
          const endedSessions = yield* SqlSchema.findAll({
            Request: Schema.String,
            Result: Schema.Struct({ token_hash: Schema.String, device_id: Schema.NullOr(Schema.String) }),
            execute: (p) => sql`SELECT token_hash, device_id FROM sessions WHERE principal_id = ${p}`,
          })(pid).pipe(Effect.catchCause(() => Effect.succeed([])))
          yield* sql`
            INSERT INTO principal_signout_epochs (principal_id, epoch) VALUES (${pid}, 1)
            ON CONFLICT (principal_id) DO UPDATE SET epoch = epoch + 1
          `
          const distinctSessions = yield* SqlSchema.findAll({
            Request: Schema.String,
            Result: Schema.Struct({ session_hash: Schema.String }),
            execute: (p) =>
              sql`SELECT DISTINCT ps.session_hash
                  FROM push_subscriptions ps
                  JOIN sessions s ON s.token_hash = ps.session_hash
                  WHERE s.principal_id = ${p} AND ps.status != 'staged'`,
          })(pid).pipe(Effect.catchCause(() => Effect.succeed([])))
          for (const row of distinctSessions) {
            yield* retireSessions(row.session_hash)
          }
          yield* sql`
            UPDATE push_subscriptions
            SET ordinary_eligible = 0, status = 'ended'
            WHERE session_hash IN (SELECT token_hash FROM sessions WHERE principal_id = ${pid})
              AND status != 'staged'
          `
          yield* sql`
            DELETE FROM push_subscriptions
            WHERE session_hash IN (SELECT token_hash FROM sessions WHERE principal_id = ${pid})
              AND status = 'staged'
          `
          yield* sql`DELETE FROM sessions WHERE principal_id = ${pid}`
          // Only delete verified sign-ins bound to this principal; unverified pre-verify rows
          // carry the default `principal_id = 'owner'` before a passkey identifies the principal.
          yield* sql`DELETE FROM signins WHERE principal_id = ${pid} AND code_hash IS NOT NULL`
          return endedSessions.map((row) => ({ tokenHash: row.token_hash, deviceId: row.device_id }))
        }).pipe(sql.withTransaction, Effect.orDie)

      const endAllVaultWide = Effect.gen(function* () {
        const distinctSessions = yield* SqlSchema.findAll({
          Request: Schema.Void,
          Result: Schema.Struct({ session_hash: Schema.String }),
          execute: () => sql`SELECT DISTINCT session_hash FROM push_subscriptions WHERE status != 'staged'`,
        })().pipe(Effect.catchCause(() => Effect.succeed([])))
        for (const row of distinctSessions) {
          yield* retireSessions(row.session_hash)
        }
        yield* sql`DELETE FROM sessions`
        yield* sql`DELETE FROM signins`
        yield* sql`UPDATE push_subscriptions SET ordinary_eligible = 0, status = 'ended' WHERE status != 'staged'`
        yield* sql`DELETE FROM push_subscriptions WHERE status = 'staged'`
      }).pipe(sql.withTransaction, Effect.asVoid, Effect.orDie)

      const keepPasskeys = (credentialIds: ReadonlyArray<string>) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const listed = JSON.stringify(credentialIds)
          yield* sql`DELETE FROM sessions WHERE passkey_id NOT IN (SELECT value FROM json_each(${listed}))`
          yield* sql`UPDATE push_subscriptions SET passkey_gone_at = ${now}
              WHERE passkey_gone_at IS NULL AND passkey_id NOT IN (SELECT value FROM json_each(${listed}))`
          yield* sql`UPDATE push_subscriptions SET passkey_gone_at = NULL
              WHERE passkey_gone_at IS NOT NULL AND passkey_id IN (SELECT value FROM json_each(${listed}))`
        }).pipe(sql.withTransaction, Effect.asVoid, Effect.orDie)

      return Sessions.of({
        start,
        stageEnforced,
        activateStaged,
        deleteStaged,
        isPublishedActive,
        find,
        findEnforced,
        touchEnforced,
        end,
        endAll,
        endAllVaultWide,
        keepPasskeys,
      })
    }),
  )
}

// The __Host- prefix makes the browser refuse the cookie unless it is Secure,
// host-only and Path=/, so no subdomain can plant one. Plain http://localhost
// cannot set Secure cookies in every browser, so it uses the bare name.
const cookieName = (secure: boolean) => (secure ? "__Host-scro-session" : "scro-session")

const cookie = (secure: boolean, value: string, maxAgeSeconds: number) =>
  [
    `${cookieName(secure)}=${value}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${maxAgeSeconds}`,
    ...(secure ? ["Secure"] : []),
  ].join("; ")

// The cookie lives as long as the session can; the server enforces the idle end.
export const sessionCookie = (token: string) =>
  WebConfig.useSync((config) => cookie(config.secureCookies, token, sessionMaxMillis / 1000))

export const clearedSessionCookie = WebConfig.useSync((config) => cookie(config.secureCookies, "", 0))

/** Resolves the 32-byte key used for `__Host-scro-session` v2 cookie MACs. Fails closed `503` if missing (GS-B2). */
export const resolveGateSessionKey = Effect.gen(function* () {
  const override = yield* Effect.serviceOption(GateSessionKey)
  if (Option.isSome(override)) return override.value
  const config = yield* WebConfig
  const secret = config.seamSecret === undefined ? "" : Redacted.value(config.seamSecret)
  if (secret.length === 0) {
    return yield* new ApiError({ status: 503, message: "seam_secret_missing: enforced session key is not configured." })
  }
  return deriveSeamSubkey(secret, seamSubkeyLabels.gateSession)
})

/** Formats the signed v2 session string (`v2.<token>.<deviceId>.<gen>.<revVer>.<signoutEpoch>.<bindingId>.<mac>`). */
export const sessionTokenValueV2 = (input: {
  readonly token: string
  readonly deviceId: string
  readonly enforcementGeneration: string
  readonly deviceRevocationVersion: string
  readonly globalSignoutEpoch: string
  readonly gateBindingId: string
}) =>
  Effect.gen(function* () {
    const key = yield* resolveGateSessionKey
    const value = formatGateSessionCookieV2(key, input)
    if (value === undefined) return yield* Effect.die("invalid v2 session cookie parts")
    return value
  })

/** Formats a signed `__Host-scro-session` v2 `Set-Cookie` header value. */
export const sessionCookieV2 = (input: {
  readonly token: string
  readonly deviceId: string
  readonly enforcementGeneration: string
  readonly deviceRevocationVersion: string
  readonly globalSignoutEpoch: string
  readonly gateBindingId: string
}) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    const value = yield* sessionTokenValueV2(input)
    return cookie(config.secureCookies, value, sessionMaxMillis / 1000)
  })

const rawSessionCookie = (request: Request, secure: boolean): Option.Option<string> => {
  const name = cookieName(secure)
  for (const part of (request.headers.get("cookie") ?? "").split(";")) {
    const trimmed = part.trim()
    const eq = trimmed.indexOf("=")
    if (eq <= 0) continue
    const key = trimmed.slice(0, eq)
    const value = trimmed.slice(eq + 1)
    if (key === name && value) return Option.some(value)
  }
  return Option.none()
}

const rawSessionToken = (
  request: Request,
  config: { readonly cookieFreeSession: boolean; readonly secureCookies: boolean },
): Option.Option<string> => {
  if (config.cookieFreeSession) {
    const header = request.headers.get("x-scro-session")?.trim() ?? ""
    return header === "" ? Option.none() : Option.some(header)
  }
  return rawSessionCookie(request, config.secureCookies)
}

export const readLocalMeta = Effect.gen(function* () {
  const fenceOpt = yield* Effect.serviceOption(GateFence)
  if (Option.isSome(fenceOpt)) return yield* fenceOpt.value.meta
  const sqlOpt = yield* Effect.serviceOption(SqlClient.SqlClient)
  if (Option.isNone(sqlOpt)) {
    return {
      vaultId: null,
      enforcementMode: "staged" as const,
      enforcementGeneration: 0,
      globalSignoutEpoch: 0,
      lastFenceSeq: 0,
      lastRevSeq: 0,
      pendingReconcileVaultId: null,
      pendingReconcileGeneration: 0,
    }
  }
  const rows = yield* Schema.decodeUnknownEffect(Schema.Array(GateMetaLightRow))(
    yield* sqlOpt.value`
      SELECT vault_id, enforcement_mode, enforcement_generation, global_signout_epoch,
             last_fence_seq, pending_reconcile_vault_id, pending_reconcile_generation
      FROM gate_meta WHERE id = 1
    `.pipe(Effect.orDie),
  ).pipe(Effect.orDie)
  const r = rows[0]
  if (r === undefined) {
    return {
      vaultId: null,
      enforcementMode: "staged" as const,
      enforcementGeneration: 0,
      globalSignoutEpoch: 0,
      lastFenceSeq: 0,
      lastRevSeq: 0,
      pendingReconcileVaultId: null,
      pendingReconcileGeneration: 0,
    }
  }
  return {
    vaultId: r.vault_id,
    enforcementMode: r.enforcement_mode,
    enforcementGeneration: r.enforcement_generation,
    globalSignoutEpoch: r.global_signout_epoch,
    lastFenceSeq: r.last_fence_seq,
    lastRevSeq: 0,
    pendingReconcileVaultId: r.pending_reconcile_vault_id,
    pendingReconcileGeneration: r.pending_reconcile_generation,
  }
})

/** The session the request's cookie (or `X-Scro-Session` in cookie-free mode) names, if it is live and valid for the active enforcement generation. */
export const currentSession = (request: Request, options?: { readonly touch?: boolean }) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    const sessions = yield* Sessions
    const meta = yield* readLocalMeta
    if (meta.enforcementMode === "fenced" || meta.enforcementMode === "reset_pending" || meta.enforcementMode === "uninitialized") {
      return Option.none<Session>()
    }
    if (config.cookieFreeSession && meta.enforcementGeneration < 1) {
      return Option.none<Session>()
    }
    const raw = rawSessionToken(request, config)
    if (Option.isNone(raw)) return Option.none<Session>()
    if (meta.enforcementGeneration >= 1) {
      // Legacy v1 cookies are immediately rejected once enforced (§1.5).
      if (!raw.value.startsWith("v2.")) return Option.none<Session>()
      const key = yield* resolveGateSessionKey
      const verified = verifyGateSessionCookieV2(raw.value, key)
      if (verified === undefined) return Option.none<Session>()
      if (
        Number(verified.enforcementGeneration) !== meta.enforcementGeneration ||
        Number(verified.globalSignoutEpoch) !== meta.globalSignoutEpoch
      ) {
        return Option.none<Session>()
      }
      return yield* sessions.findEnforced({
        tokenHash: verified.tokenHash,
        deviceId: verified.deviceId,
        bindingId: verified.gateBindingId,
        enforcementGeneration: meta.enforcementGeneration,
        deviceRevocationVersion: Number(verified.deviceRevocationVersion),
        globalSignoutEpoch: meta.globalSignoutEpoch,
      })
    }
    return yield* sessions.find(raw.value, options)
  })

/** Non-bearer `sessionBinding` view for `GET /api/session` and `POST /api/signin/finish` (§1.5). */
export const sessionBindingOf = (session: Session, vaultId: string | null): SessionBindingView | null => {
  if (
    vaultId === null ||
    session.deviceId === null ||
    session.deviceId === undefined ||
    session.bindingId === null ||
    session.bindingId === undefined ||
    session.enforcementGeneration === undefined ||
    session.enforcementGeneration < 1
  ) {
    return null
  }
  return {
    gate_binding_id: session.bindingId,
    vault_id: vaultId,
    device_id: session.deviceId,
    ui_device_id: session.uiDeviceId ?? session.deviceId,
    enforcement_generation: String(session.enforcementGeneration),
    device_revocation_version: String(session.deviceRevocationVersion ?? 1),
    global_signout_epoch: String(session.globalSignoutEpoch ?? 1),
  }
}

/** The token hash of the session the request's cookie (or `X-Scro-Session` in cookie-free mode) names, whether or not that session is live (handles both v1 and v2 values). */
export const cookieSessionHash = (request: Request) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    const raw = rawSessionToken(request, config)
    if (Option.isNone(raw)) return Option.none<string>()
    if (raw.value.startsWith("v2.")) {
      const keyOpt = yield* Effect.option(resolveGateSessionKey)
      if (Option.isSome(keyOpt)) {
        const verified = verifyGateSessionCookieV2(raw.value, keyOpt.value)
        if (verified !== undefined) return Option.some(verified.tokenHash)
      }
      // For local logout on a stale/expired v2 cookie, extract the token segment if well-formed.
      const parts = raw.value.split(".")
      const tokenPart = parts[1]
      return parts.length === 8 && tokenPart !== undefined && tokenPart.length > 0
        ? Option.some(sha256Base64Url(tokenPart))
        : Option.none<string>()
    }
    return Option.some(sha256Base64Url(raw.value))
  })

/** Verified enforced request result carrying the live session and signed `VaultDeviceDecision` (when enforced). */
export interface AuthorizedRequest {
  readonly session: Session
  readonly enforced: boolean
  readonly decision?: VaultDeviceDecisionResponse
  readonly method: string
  readonly pathAndQuery: string
  readonly bodySha256: string
}

/**
 * Verifies the active session AND (in `enforced` mode) the exact `Type C (http_v1)`
 * `X-Scro-Device-Proof` header and live Proxy `authorize-request` decision (`§1.4`, `§5.2`).
 * In `staged` mode (`gen === 0`), preserves existing cookie-only auth.
 */
export const authorizeGateRequest = (
  request: Request,
  purpose: Exclude<HttpV1Purpose, "vault.read" | "gate.signin_finish">,
  rawBodyBytes: Uint8Array = new Uint8Array(),
  options: { readonly touchSession?: boolean } = {},
) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    const meta = yield* readLocalMeta
    const method = request.method.toUpperCase()
    const pathAndQuery = rawPathAndQuery(request.url)
    const bodySha256 = rawBodyBytes.byteLength === 0 ? emptyBodySha256 : sha256Hex(rawBodyBytes)

    if (meta.enforcementMode === "fenced" || meta.enforcementMode === "reset_pending") {
      return yield* new ApiError({ status: 503, message: `Gate is ${meta.enforcementMode}; protected access is closed.` })
    }
    if (meta.enforcementMode === "uninitialized") {
      return yield* new ApiError({ status: 503, message: "Vault is not set up yet." })
    }

    // Staged (gen === 0): cookie-free mode strictly requires R21 enforced mode.
    if (meta.enforcementGeneration < 1) {
      if (config.cookieFreeSession) {
        return yield* new ApiError({
          status: 403,
          message: "cookie_free_requires_enforced: cookie-free session transport requires R21 enforced mode.",
        })
      }
      const session = yield* currentSession(request, { touch: options.touchSession !== false })
      if (Option.isNone(session)) {
        return yield* new ApiError({ status: 401, message: "Sign in on the vault page first" })
      }
      return { session: session.value, enforced: false, method, pathAndQuery, bodySha256 } satisfies AuthorizedRequest
    }

    // Enforced (gen >= 1): fail closed if Fence or DeviceAuthority is absent!
    const fenceOpt = yield* Effect.serviceOption(GateFence)
    const authorityOpt = yield* Effect.serviceOption(DeviceAuthority)
    if (Option.isNone(fenceOpt) || Option.isNone(authorityOpt) || meta.vaultId === null) {
      return yield* new ApiError({ status: 503, message: "Device authority fence is unavailable." })
    }
    const fence = fenceOpt.value
    const authority = authorityOpt.value

    // 1. Verify v2 session value (from X-Scro-Session in cookie-free mode, else Cookie) & generation match.
    const rawCookie = rawSessionToken(request, config)
    if (Option.isNone(rawCookie)) {
      return yield* new ApiError({ status: 401, message: "Sign in on the vault page first" })
    }
    if (!rawCookie.value.startsWith("v2.")) {
      return yield* new ApiError({ status: 401, message: "Legacy session cookies are rejected in enforced mode. Sign in again." })
    }
    const key = yield* resolveGateSessionKey
    const parsedCookie = verifyGateSessionCookieV2(rawCookie.value, key)
    if (parsedCookie === undefined) {
      return yield* new ApiError({ status: 401, message: "Invalid session cookie. Sign in again." })
    }
    if (Number(parsedCookie.enforcementGeneration) !== meta.enforcementGeneration) {
      return yield* new ApiError({ status: 409, message: "enforcement_generation_mismatch: session belongs to a retired generation." })
    }
    if (Number(parsedCookie.globalSignoutEpoch) !== meta.globalSignoutEpoch) {
      return yield* new ApiError({ status: 401, message: "Session ended by global sign-out. Sign in again." })
    }

    // 2. Require X-Scro-Device-Proof header (copied cookie without installation proof fails closed 401!).
    const proofHeader = request.headers.get("x-scro-device-proof")
    if (proofHeader === null || proofHeader === "") {
      return yield* new ApiError({ status: 401, message: "device_proof_required: installation proof header is missing." })
    }
    const proof = parseHttpV1ProofHeader(proofHeader)
    if (proof === undefined) {
      return yield* new ApiError({ status: 400, message: "Invalid X-Scro-Device-Proof envelope." })
    }
    if (proof.purpose !== purpose) {
      return yield* new ApiError({ status: 403, message: `device_proof_invalid: expected purpose ${purpose}.` })
    }
    const nowMs = yield* Clock.currentTimeMillis
    if (!isTimestampWithinWindow(proof.timestamp_s, nowMs)) {
      return yield* new ApiError({ status: 401, message: "proof_expired: request proof timestamp outside ±60s window." })
    }

    // 3. Check local revocation & live published session binding.
    if (yield* fence.isDeviceRevoked(parsedCookie.deviceId)) {
      return yield* new ApiError({ status: 409, message: "device_revoked: this installation was forgotten or revoked." })
    }
    const sessionOpt = yield* (yield* Sessions).findEnforced({
      tokenHash: parsedCookie.tokenHash,
      deviceId: parsedCookie.deviceId,
      bindingId: parsedCookie.gateBindingId,
      enforcementGeneration: meta.enforcementGeneration,
      deviceRevocationVersion: Number(parsedCookie.deviceRevocationVersion),
      globalSignoutEpoch: meta.globalSignoutEpoch,
    })
    if (Option.isNone(sessionOpt)) {
      return yield* new ApiError({ status: 401, message: "Sign in on the vault page first" })
    }
    const session = sessionOpt.value
    const expectedKeyId = session.uiDeviceId ?? parsedCookie.deviceId
    if (
      proof.device_id !== parsedCookie.deviceId ||
      proof.key_id !== expectedKeyId ||
      proof.session_binding_id !== parsedCookie.gateBindingId ||
      proof.enforcement_generation !== String(meta.enforcementGeneration) ||
      proof.device_revocation_version !== parsedCookie.deviceRevocationVersion ||
      proof.global_signout_epoch !== parsedCookie.globalSignoutEpoch
    ) {
      const genMismatch = proof.enforcement_generation !== String(meta.enforcementGeneration)
      return yield* new ApiError({
        status: genMismatch ? 409 : 403,
        message: genMismatch ? "enforcement_generation_mismatch" : "device_proof_invalid: proof bindings do not match session.",
      })
    }

    // 4. Read-only replay check (§1.4 step 3 — before consuming nonce!).
    if (fence.replayCache.has(proof.key_id, proof.purpose, proof.request_nonce, nowMs)) {
      return yield* new ApiError({ status: 401, message: "proof_replayed: request nonce already used." })
    }

    // 5. Authorize request synchronously with Proxy (verifies ECDSA signature + live Fence + known device + passkey + session).
    const requestDigest = httpRequestDigest(method, pathAndQuery, bodySha256)
    const decision = yield* authority
      .authorizeRequest({
        vault_id: meta.vaultId,
        enforcement_generation: String(meta.enforcementGeneration),
        device_id: parsedCookie.deviceId,
        device_revocation_version: parsedCookie.deviceRevocationVersion,
        global_signout_epoch: parsedCookie.globalSignoutEpoch,
        session_binding_id: parsedCookie.gateBindingId,
        session_hash: session.tokenHash,
        passkey_id: session.passkeyId,
        purpose,
        request_digest: requestDigest,
        proof_header: proofHeader,
      })
      .pipe(
        Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })),
      )

    yield* fence
      .verifyVaultDecision({
        decision,
        expectedDeviceId: parsedCookie.deviceId,
        expectedDeviceRevocationVersion: parsedCookie.deviceRevocationVersion,
        expectedGlobalSignoutEpoch: parsedCookie.globalSignoutEpoch,
        expectedSessionBindingId: parsedCookie.gateBindingId,
        expectedSessionHash: session.tokenHash,
        expectedPasskeyId: session.passkeyId,
        expectedPurpose: purpose,
        expectedRequestDigest: requestDigest,
      })
      .pipe(Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })))

    // 6. Atomically consume request_nonce ONLY after signature and live authority succeeded (§1.4 step 6).
    if (!fence.replayCache.consume(proof.key_id, proof.purpose, proof.request_nonce, nowMs)) {
      return yield* new ApiError({ status: 401, message: "proof_replayed: request nonce already used." })
    }

    // 7. Renew session idle expiry & push subscription `seen_at` ONLY AFTER proof & authority succeeded (GS-B1),
    // unless caller marked this a passive read (`touchSession: false`).
    if (options.touchSession !== false) {
      yield* (yield* Sessions).touchEnforced(session.tokenHash)
    }

    return {
      session,
      enforced: true,
      decision,
      method,
      pathAndQuery,
      bodySha256,
    } satisfies AuthorizedRequest
  })

/** Internal context carrying an already-verified request across a route-level guard wrapper. */
class PreAuthorizedRequest extends Context.Service<PreAuthorizedRequest, AuthorizedRequest>()(
  "@scro/web/server/sessions/PreAuthorizedRequest",
) {}

/**
 * Requires an authenticated session, automatically enforcing `http_v1` proof
 * (`gate.read` for GET, `gate.session_action` for POST/other) when `enforced`.
 * Reuses a route-level `PreAuthorizedRequest` if already verified so request nonces are never double-consumed.
 */
export const requireSession = (
  request: Request,
  options: {
    readonly purpose?: Exclude<HttpV1Purpose, "vault.read" | "gate.signin_finish">
    readonly rawBodyBytes?: Uint8Array
  } = {},
) =>
  Effect.gen(function* () {
    const pre = yield* Effect.serviceOption(PreAuthorizedRequest)
    if (Option.isSome(pre)) return pre.value.session
    const defaultPurpose: Exclude<HttpV1Purpose, "vault.read" | "gate.signin_finish"> =
      request.method.toUpperCase() === "GET" ? "gate.read" : "gate.session_action"
    const auth = yield* authorizeGateRequest(request, options.purpose ?? defaultPurpose, options.rawBodyBytes)
    yield* countSession(auth.session.tokenHash, textSizeOf(request.headers.get("cookie")))
    return auth.session
  })

/**
 * Reads a same-origin JSON `POST` body and authenticates the session + `Type C (http_v1)`
 * proof over the exact raw HTTP body bytes (`§1.4`). In staged mode (`gen === 0`),
 * preserves legacy `requireSession` -> `readJson` order.
 */
export const readAuthenticatedJson = <T>(
  schema: Schema.Decoder<T>,
  request: Request,
  purpose: Exclude<HttpV1Purpose, "vault.read" | "gate.signin_finish"> = "gate.session_action",
) =>
  Effect.gen(function* () {
    const meta = yield* readLocalMeta
    if (meta.enforcementGeneration < 1 && meta.enforcementMode === "staged") {
      const session = yield* requireSession(request, { purpose })
      const config = yield* WebConfig
      if (request.headers.get("origin") !== config.origin) {
        return yield* new ApiError({ status: 403, message: "Cross-origin request refused" })
      }
      if (!request.headers.get("content-type")?.startsWith("application/json")) {
        return yield* new ApiError({ status: 415, message: "Send application/json" })
      }
      if (Number(request.headers.get("content-length") ?? 0) > 64 * 1024) {
        return yield* new ApiError({ status: 413, message: "Request body too large" })
      }
      const rawBytes = yield* Effect.tryPromise({
        try: () => readAtMost(request.body, 64 * 1024),
        catch: () => new ApiError({ status: 400, message: "Unreadable request body" }),
      })
      if (rawBytes === undefined) return yield* new ApiError({ status: 413, message: "Request body too large" })
      const parsed = yield* Effect.try({
        try: (): unknown => JSON.parse(new TextDecoder().decode(rawBytes)),
        catch: () => new ApiError({ status: 400, message: "Request body is not JSON" }),
      })
      const body = yield* Schema.decodeUnknownEffect(schema)(parsed).pipe(
        Effect.mapError(() => new ApiError({ status: 400, message: "Invalid request body" })),
      )
      return { session, body, enforced: false as const, rawBytes }
    }

    const config = yield* WebConfig
    if (request.headers.get("origin") !== config.origin) {
      return yield* new ApiError({ status: 403, message: "Cross-origin request refused" })
    }
    if (!request.headers.get("content-type")?.startsWith("application/json")) {
      return yield* new ApiError({ status: 415, message: "Send application/json" })
    }
    if (Number(request.headers.get("content-length") ?? 0) > 64 * 1024) {
      return yield* new ApiError({ status: 413, message: "Request body too large" })
    }
    const rawBytes = yield* Effect.tryPromise({
      try: () => readAtMost(request.body, 64 * 1024),
      catch: () => new ApiError({ status: 400, message: "Unreadable request body" }),
    })
    if (rawBytes === undefined) return yield* new ApiError({ status: 413, message: "Request body too large" })
    const pre = yield* Effect.serviceOption(PreAuthorizedRequest)
    const auth = Option.isSome(pre) ? pre.value : yield* authorizeGateRequest(request, purpose, rawBytes)
    const parsed = yield* Effect.try({
      try: (): unknown => JSON.parse(new TextDecoder().decode(rawBytes)),
      catch: () => new ApiError({ status: 400, message: "Request body is not JSON" }),
    })
    const body = yield* Schema.decodeUnknownEffect(schema)(parsed).pipe(
      Effect.mapError(() => new ApiError({ status: 400, message: "Invalid request body" })),
    )
    return { session: auth.session, body, enforced: true as const, rawBytes }
  })

/** Local publication-live check executed BOTH before and after awaited `check-live` (`GS-B3`, Repo #3). */
const assertLocalPublicationLive = (
  fence: typeof GateFence.Service,
  sessions: typeof Sessions.Service,
  session: Session,
) =>
  Effect.gen(function* () {
    const meta = yield* fence.meta
    const deviceId = session.deviceId
    const bindingId = session.bindingId
    if (
      meta.vaultId === null ||
      deviceId === null ||
      deviceId === undefined ||
      bindingId === null ||
      bindingId === undefined ||
      meta.enforcementMode !== "enforced"
    ) {
      return yield* new ApiError({ status: 503, message: "Gate fence is closed." })
    }
    if (session.enforcementGeneration !== meta.enforcementGeneration) {
      return yield* new ApiError({
        status: 409,
        message: "enforcement_generation_mismatch: response withheld after generation transition.",
      })
    }
    if (yield* fence.isDeviceRevoked(deviceId)) {
      return yield* new ApiError({ status: 409, message: "device_revoked: response withheld after revocation." })
    }
    if ((session.globalSignoutEpoch ?? 0) < meta.globalSignoutEpoch) {
      return yield* new ApiError({ status: 401, message: "signout_epoch_stale: response withheld after global sign-out." })
    }
    if (!(yield* sessions.isPublishedActive(session.tokenHash))) {
      return yield* new ApiError({ status: 401, message: "session_ended: response withheld after logout or principal sign-out." })
    }
    return { meta: { ...meta, vaultId: meta.vaultId }, deviceId, bindingId }
  })

/**
 * Full §5.2 protected Gate read boundary:
 * 1. Pre-read: v2 cookie + `http_v1` `gate.read` + `authorize-request` (`VaultDeviceDecision`).
 * 2. Gather: executes `gather` (zero network I/O inside SQLite), serializes exact immutable
 *    bytes, computes `snapshot_sha256`, and rechecks local revocations.
 * 3. Post-gather publication point: `POST /v1/devices/check-live` -> verifies `PublicationAllow`
 *    MAC over exact `snapshot_sha256` before flushing a single response byte!
 * In `staged` mode (`gen === 0`), runs `requireSession` + `gather` with `Cache-Control: no-store`.
 */
export const protectedRead = <R>(
  request: Request,
  gather: (session: Session) => Effect.Effect<Response, ApiError, R>,
  options: { readonly rawBodyBytes?: Uint8Array; readonly touchSession?: boolean } = {},
) =>
  Effect.gen(function* () {
    const auth = yield* authorizeGateRequest(request, "gate.read", options.rawBodyBytes, {
      touchSession: options.touchSession !== false,
    })
    yield* countSession(auth.session.tokenHash, textSizeOf(request.headers.get("cookie")))
    if (!auth.enforced || auth.decision === undefined) {
      const response = yield* gather(auth.session)
      const headers = new Headers(response.headers)
      headers.set("cache-control", "no-store")
      headers.set("pragma", "no-cache")
      return new Response(response.body, { status: response.status, headers })
    }

    const fenceOpt = yield* Effect.serviceOption(GateFence)
    const authorityOpt = yield* Effect.serviceOption(DeviceAuthority)
    if (Option.isNone(fenceOpt) || Option.isNone(authorityOpt)) {
      return yield* new ApiError({ status: 503, message: "Device authority fence is unavailable." })
    }
    const fence = fenceOpt.value
    const authority = authorityOpt.value

    // Step 2: Gather immutable response bytes (zero network I/O held inside SQLite).
    const response = yield* gather(auth.session)
    const bodyBytes = new Uint8Array(
      yield* Effect.tryPromise({
        try: () => response.arrayBuffer(),
        catch: () => new ApiError({ status: 500, message: "Failed to buffer protected response snapshot." }),
      }),
    )
    const snapshotSha256 = sha256Hex(bodyBytes)

    const sessions = yield* Sessions
    // Recheck local session, generation, revoked_devices & global_signout_epoch BEFORE check-live.
    const { meta, deviceId, bindingId } = yield* assertLocalPublicationLive(fence, sessions, auth.session)

    // Step 3: Synchronous post-gather publication point (`check-live` -> `PublicationAllow`).
    const allow = yield* authority
      .checkLive({
        vault_id: meta.vaultId,
        enforcement_generation: String(meta.enforcementGeneration),
        decision_id: auth.decision.decision_id,
        device_id: deviceId,
        device_revocation_version: String(auth.session.deviceRevocationVersion ?? 1),
        global_signout_epoch: String(auth.session.globalSignoutEpoch ?? 1),
        session_hash: auth.session.tokenHash,
        session_binding_id: bindingId,
        passkey_id: auth.session.passkeyId,
        method: auth.method,
        path_and_query: auth.pathAndQuery,
        snapshot_sha256: snapshotSha256,
      })
      .pipe(Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })))

    yield* fence
      .verifyPublicationAllow({
        allow,
        expectedDecisionId: auth.decision.decision_id,
        expectedDeviceId: deviceId,
        expectedDeviceRevocationVersion: String(auth.session.deviceRevocationVersion ?? 1),
        expectedGlobalSignoutEpoch: String(auth.session.globalSignoutEpoch ?? 1),
        expectedSessionBindingId: bindingId,
        expectedSessionHash: auth.session.tokenHash,
        expectedPasskeyId: auth.session.passkeyId,
        expectedMethod: auth.method,
        expectedPathAndQuery: auth.pathAndQuery,
        expectedSnapshotSha256: snapshotSha256,
      })
      .pipe(Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })))

    // Re-check local session/epoch/generation/revocation AFTER awaited check-live so a local logout
    // or revocation landing while check-live was in flight never flushes buffered response bytes!
    yield* assertLocalPublicationLive(fence, sessions, auth.session)

    const headers = new Headers(response.headers)
    headers.set("cache-control", "no-store")
    headers.set("pragma", "no-cache")
    return new Response(bodyBytes, { status: response.status, headers })
  })

/**
 * Route-level §5.2 protected GET wrapper for handlers whose server module lives outside Row 3
 * (e.g. `routes/api/cloudflare/accounts.ts`, `routes/api/workflow-scan.ts`).
 * Runs full pre-read `authorize-request` + post-gather `check-live` `PublicationAllow`
 * while passing `PreAuthorizedRequest` so inner `requireSession` never double-consumes the nonce.
 */
export const protectedReadRoute =
  <R>(handler: (request: Request) => Effect.Effect<Response, never, R>) =>
  (request: Request) =>
    respond(
      protectedRead(request, (session) =>
        handler(request).pipe(
          Effect.provideService(PreAuthorizedRequest, {
            session,
            enforced: false,
            method: request.method.toUpperCase(),
            pathAndQuery: rawPathAndQuery(request.url),
            bodySha256: emptyBodySha256,
          }),
        ),
      ),
    )

/**
 * Route-level §5.2 authenticated POST wrapper for handlers whose server module lives outside Row 3
 * (e.g. `routes/api/policy/discover.ts`, `routes/api/workflow-scan.ts`).
 * Hashes the exact raw HTTP body bytes before `authorizeGateRequest`, replays those exact bytes
 * into a cloned `Request` for the inner handler, and optionally enforces post-gather `check-live`
 * `PublicationAllow` when `protectedResponse` is true (e.g. `POST /api/policy/discover`).
 */
export const authenticatedPostRoute =
  <R>(
    handler: (request: Request) => Effect.Effect<Response, never, R>,
    options: { readonly protectedResponse?: boolean } = {},
  ) =>
  (request: Request) =>
    respond(
      Effect.gen(function* () {
        const meta = yield* readLocalMeta
        if (meta.enforcementGeneration < 1 && meta.enforcementMode === "staged") {
          const response = yield* handler(request)
          const headers = new Headers(response.headers)
          headers.set("cache-control", "no-store")
          headers.set("pragma", "no-cache")
          return new Response(response.body, { status: response.status, headers })
        }
        const config = yield* WebConfig
        if (request.headers.get("origin") !== config.origin) {
          return yield* new ApiError({ status: 403, message: "Cross-origin request refused" })
        }
        if (Number(request.headers.get("content-length") ?? 0) > 64 * 1024) {
          return yield* new ApiError({ status: 413, message: "Request body too large" })
        }
        const rawBytes = yield* Effect.tryPromise({
          try: () => readAtMost(request.body, 64 * 1024),
          catch: () => new ApiError({ status: 400, message: "Unreadable request body" }),
        })
        if (rawBytes === undefined) return yield* new ApiError({ status: 413, message: "Request body too large" })
        const auth = yield* authorizeGateRequest(request, "gate.session_action", rawBytes)
        const forwarded = new Request(request.url, {
          method: request.method,
          headers: request.headers,
          body: new Uint8Array(rawBytes),
        })
        const response = yield* handler(forwarded).pipe(Effect.provideService(PreAuthorizedRequest, auth))
        if (!options.protectedResponse || !auth.enforced || auth.decision === undefined) {
          const headers = new Headers(response.headers)
          headers.set("cache-control", "no-store")
          headers.set("pragma", "no-cache")
          return new Response(response.body, { status: response.status, headers })
        }
        const fenceOpt = yield* Effect.serviceOption(GateFence)
        const authorityOpt = yield* Effect.serviceOption(DeviceAuthority)
        if (Option.isNone(fenceOpt) || Option.isNone(authorityOpt)) {
          return yield* new ApiError({ status: 503, message: "Device authority fence is unavailable." })
        }
        const bodyBytes = new Uint8Array(
          yield* Effect.tryPromise({
            try: () => response.arrayBuffer(),
            catch: () => new ApiError({ status: 500, message: "Failed to buffer protected response snapshot." }),
          }),
        )
        const snapshotSha256 = sha256Hex(bodyBytes)
        const sessions = yield* Sessions
        const { meta: curMeta, deviceId, bindingId } = yield* assertLocalPublicationLive(
          fenceOpt.value,
          sessions,
          auth.session,
        )
        const allow = yield* authorityOpt.value
          .checkLive({
            vault_id: curMeta.vaultId,
            enforcement_generation: String(curMeta.enforcementGeneration),
            decision_id: auth.decision.decision_id,
            device_id: deviceId,
            device_revocation_version: String(auth.session.deviceRevocationVersion ?? 1),
            global_signout_epoch: String(auth.session.globalSignoutEpoch ?? 1),
            session_hash: auth.session.tokenHash,
            session_binding_id: bindingId,
            passkey_id: auth.session.passkeyId,
            method: auth.method,
            path_and_query: auth.pathAndQuery,
            snapshot_sha256: snapshotSha256,
          })
          .pipe(Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })))
        yield* fenceOpt.value
          .verifyPublicationAllow({
            allow,
            expectedDecisionId: auth.decision.decision_id,
            expectedDeviceId: deviceId,
            expectedDeviceRevocationVersion: String(auth.session.deviceRevocationVersion ?? 1),
            expectedGlobalSignoutEpoch: String(auth.session.globalSignoutEpoch ?? 1),
            expectedSessionBindingId: bindingId,
            expectedSessionHash: auth.session.tokenHash,
            expectedPasskeyId: auth.session.passkeyId,
            expectedMethod: auth.method,
            expectedPathAndQuery: auth.pathAndQuery,
            expectedSnapshotSha256: snapshotSha256,
          })
          .pipe(Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })))
        // Re-check local session/epoch/generation/revocation AFTER awaited check-live!
        yield* assertLocalPublicationLive(fenceOpt.value, sessions, auth.session)
        const headers = new Headers(response.headers)
        headers.set("cache-control", "no-store")
        headers.set("pragma", "no-cache")
        return new Response(bodyBytes, { status: response.status, headers })
      }),
    )
