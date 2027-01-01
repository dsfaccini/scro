/**
 * Signed iOS notices v1 store, external launch/restore fence, serialized
 * Waiting capture producer, owner-bound registration/retirement state machine,
 * and C3 vault-origin recovery grant lifecycle.
 */
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { canonicalJson } from "@scro/core"
import { Clock, Context, Effect, Layer, Option, Result, Schema, Semaphore } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { NoticeKind } from "../../lib/approval-api"
import type { WaitingItem } from "../../lib/waiting-api"
import { sessionMaxMillis, WebConfig } from "../config"
import { pushSubscriptionIdleMillis } from "./push-subscriptions"
import { randomBase64Url } from "../crypto"
import { withDurableAuthorityWrite } from "../durable-authority-epoch"
import type { Session } from "../sessions"
import {
  type AllowlistedRegistrationReceipt,
  buildAllowlistedReceipt,
  generateP384SigningKey,
  isB16,
  isB32,
  isDPlus,
  legacyDeviceIdOf,
  loadValidatedP384PrivateKey,
  p384PointFingerprintB32,
  signRotation,
  type V1MuteRequest,
  type V1RecoveryRedeemRequest,
  type V1RecoveryStartRequest,
  type V1RegistrationRequest,
  type V1UnregisterRequest,
} from "./signed-notice"

export type ExternalNoticeFenceState =
  | { readonly _tag: "Fenced"; readonly reason: string; readonly namespace?: string }
  | {
      readonly _tag: "RecoveryAllowed"
      readonly namespace: string
      readonly launchGeneration: string
      readonly minEpoch?: bigint
    }
  | {
      readonly _tag: "Ready"
      readonly namespace: string
      readonly launchGeneration: string
      readonly minEpoch?: bigint
    }

const ExternalFenceFileSchema = Schema.Struct({
  namespace: Schema.String.check(Schema.makeFilter((v: string) => (isB32(v) ? undefined : "invalid namespace"))),
  launch_generation: Schema.String.check(
    Schema.makeFilter((v: string) => (isB16(v) ? undefined : "invalid launch_generation")),
  ),
  state: Schema.Literals(["ready", "fenced", "recovery_allowed"]),
  min_epoch: Schema.optionalKey(
    Schema.String.check(Schema.makeFilter((v: string) => (isDPlus(v) ? undefined : "invalid min_epoch"))),
  ),
})
const decodeExternalFenceFile = Schema.decodeUnknownOption(ExternalFenceFileSchema, { onExcessProperty: "error" })

/** Reads the external notice fence marker file outside SQLite. Any missing/invalid marker fails closed. */
export const readExternalNoticeFenceFile = (filePath: string | undefined): ExternalNoticeFenceState => {
  if (filePath === undefined || filePath.length === 0) {
    return { _tag: "Fenced", reason: "notice_fence_unconfigured" }
  }
  try {
    const raw = readFileSync(filePath, "utf8")
    const parsed: unknown = JSON.parse(raw)
    const decoded = decodeExternalFenceFile(parsed)
    if (Option.isNone(decoded)) return { _tag: "Fenced", reason: "notice_fence_malformed" }
    const f = decoded.value
    const minEpoch = f.min_epoch === undefined ? undefined : BigInt(f.min_epoch)
    if (f.state === "fenced") {
      return { _tag: "Fenced", reason: "notice_fence_active", namespace: f.namespace }
    }
    if (f.state === "recovery_allowed") {
      return {
        _tag: "RecoveryAllowed",
        namespace: f.namespace,
        launchGeneration: f.launch_generation,
        ...(minEpoch === undefined ? {} : { minEpoch }),
      }
    }
    return {
      _tag: "Ready",
      namespace: f.namespace,
      launchGeneration: f.launch_generation,
      ...(minEpoch === undefined ? {} : { minEpoch }),
    }
  } catch {
    return { _tag: "Fenced", reason: "notice_fence_unreadable" }
  }
}

export class NoticeFence extends Context.Service<
  NoticeFence,
  {
    readonly current: Effect.Effect<ExternalNoticeFenceState>
  }
>()("@scro/web/server/notify/signed-notice-store/NoticeFence") {
  static readonly layer = Layer.effect(
    NoticeFence,
    Effect.gen(function* () {
      const config = yield* WebConfig
      return NoticeFence.of({
        current: Effect.sync(() => readExternalNoticeFenceFile(config.noticeFencePath)),
      })
    }),
  )
}

export interface NoticeKeyView {
  readonly epoch: string
  readonly key_id: string
  readonly public_key: string
}

export interface NoticeRotationView {
  readonly predecessor_epoch: string
  readonly predecessor_key_id: string
  readonly successor: NoticeKeyView
  readonly signature: string
}

export type DiscoveryReply =
  | {
      readonly state: "ready"
      readonly namespace: string
      readonly current: NoticeKeyView
      readonly rotations: ReadonlyArray<NoticeRotationView>
    }
  | { readonly state: "fenced"; readonly namespace: string }
  | { readonly state: "recovery_required"; readonly namespace: string }

export type NoticeStoreError =
  | { readonly _tag: "BadRequest"; readonly message: string }
  | { readonly _tag: "Unauthorized"; readonly message: string }
  | { readonly _tag: "Forbidden"; readonly message: string }
  | { readonly _tag: "NotFound"; readonly message: string }
  | { readonly _tag: "Conflict"; readonly message: string }
  | { readonly _tag: "Gone"; readonly message: string }
  | { readonly _tag: "Unavailable"; readonly message: string }

const badRequest = (message: string): NoticeStoreError => ({ _tag: "BadRequest", message })
const notFound = (message: string): NoticeStoreError => ({ _tag: "NotFound", message })
const conflict = (message: string): NoticeStoreError => ({ _tag: "Conflict", message })
const gone = (message: string): NoticeStoreError => ({ _tag: "Gone", message })
const unavailable = (message: string): NoticeStoreError => ({ _tag: "Unavailable", message })

const sha256B32 = (value: string): string => createHash("sha256").update(value, "utf8").digest("base64url")

const ReceiptSchema = Schema.Struct({
  state: Schema.Literal("committed"),
  operation_id: Schema.String,
  registration: Schema.Struct({
    registration_id: Schema.String,
    registration_revision: Schema.String,
    namespace: Schema.String,
    pairing_id: Schema.String,
    recipient_fingerprint: Schema.String,
    capabilities: Schema.Struct({ settlement: Schema.Boolean }),
    muted: Schema.Array(NoticeKind),
  }),
})
const decodeReceipt = Schema.decodeUnknownOption(ReceiptSchema)

const UnregReceiptSchema = Schema.Struct({
  state: Schema.Literal("retired"),
  operation_id: Schema.String,
  namespace: Schema.String,
  pairing_id: Schema.String,
  registration_id: Schema.NullOr(Schema.String),
})
const decodeUnregReceipt = Schema.decodeUnknownOption(UnregReceiptSchema)

const SnapshotSchema = Schema.Struct({
  revision: Schema.String,
  launchGeneration: Schema.String,
  capturedAtMs: Schema.Number,
  count: Schema.Number,
  items: Schema.Array(Schema.Unknown),
  unread: Schema.Array(Schema.Literals(["vault", "keys", "tokens"])),
  holding: Schema.Array(Schema.String),
  partial: Schema.Boolean,
})
const decodeSnapshot = Schema.decodeUnknownOption(SnapshotSchema)

const ApprovalStateMiniSchema = Schema.Struct({
  _tag: Schema.String,
  approvedAt: Schema.optionalKey(Schema.Number),
  deniedAt: Schema.optionalKey(Schema.Number),
  settledAt: Schema.optionalKey(Schema.Number),
  by: Schema.optionalKey(Schema.Struct({ _tag: Schema.String })),
})
const decodeApprovalStateMini = Schema.decodeUnknownOption(ApprovalStateMiniSchema)

/** Digest of a canonical request body without storing relay tokens. */
const requestDigestOf = (obj: Readonly<Record<string, unknown>>): string => {
  const withoutRelay: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(obj)) {
    if (k === "relay_token") continue
    withoutRelay[k] = v
  }
  return createHash("sha256").update(Result.getOrThrow(canonicalJson(withoutRelay)), "utf8").digest("hex")
}

export const legacyDeviceKeyDigestOf = (deviceKeyB65: string): string => sha256B32(deviceKeyB65)

const toUint8 = (blob: unknown): Uint8Array | undefined => {
  if (blob instanceof Uint8Array) return blob
  if (blob instanceof ArrayBuffer) return new Uint8Array(blob)
  return undefined
}

export interface DecisionEvidence {
  readonly approval_id: string
  readonly state: "approved" | "denied" | "settled_grant" | "settled_policy" | "pending" | "unknown"
  readonly decided_at_ms: string | null
}

export interface CapturedWaitingSnapshot {
  readonly revision: string
  readonly launchGeneration: string
  readonly capturedAtMs: number
  readonly count: number
  readonly items: ReadonlyArray<WaitingItem>
  readonly unread: ReadonlyArray<"vault" | "keys" | "tokens">
  readonly holding: ReadonlyArray<string>
  readonly partial: boolean
}

export interface V1OwnedDeviceBinding {
  readonly namespace: string
  readonly pairing_id: string
  readonly recipient_fingerprint: string
}

export interface SettlementRecipient {
  readonly subscriptionId: string
  readonly subscriptionRevision: string
  readonly destinationSha256: string
  readonly deviceId: string | null
  readonly passkeyId: string
  readonly sessionBindingId: string | null
  readonly sessionHash: string
  readonly deviceRevocationVersion: string
  readonly globalSignoutEpoch: string
  readonly enforcementGeneration: number
  readonly registrationId: string
  readonly namespace: string
  readonly pairingId: string
  readonly recipientPublicKey: string
  readonly recipientFingerprint: string
  readonly relayToken: string
  readonly relayExpiresAtS: number
}

export interface AlertRecipient extends SettlementRecipient {
  readonly muted: ReadonlyArray<NoticeKind>
}

export type LapseReason = "inactivity" | "relay" | "both"

export interface LapseAlertRecipient extends AlertRecipient {
  readonly seenAt: number
  readonly lapseNoticedAt: number | null
  readonly relayLapseNoticedFor: number | null
  readonly lapseReason: LapseReason
}

export interface SignedNoticeStoreShape {
  readonly withNamespaceLock: <A, E, R>(eff: Effect.Effect<A, E, R>) => Effect.Effect<A, E, R>
  readonly ensureSigningKey: Effect.Effect<Option.Option<NoticeKeyView>>
  readonly rotateSigningKey: Effect.Effect<Result.Result<NoticeRotationView, NoticeStoreError>>
  readonly loadActiveKey: Effect.Effect<
    Option.Option<{
      readonly namespace: string
      readonly epoch: bigint
      readonly keyId: string
      readonly publicKeyB97: string
      readonly privateKey: NonNullable<ReturnType<typeof loadValidatedP384PrivateKey>>
      readonly launchGeneration: string
    }>
  >
  readonly discovery: (known?: {
    readonly epoch: string
    readonly keyId: string
  }) => Effect.Effect<Result.Result<DiscoveryReply, NoticeStoreError>>
  readonly register: (
    req: V1RegistrationRequest,
    session: Session,
    userAgent: string | null,
    options?: {
      readonly stagedMode?: boolean
      readonly registrationIdOverride?: string
      readonly skipLegacyCheck?: boolean
    },
  ) => Effect.Effect<Result.Result<AllowlistedRegistrationReceipt, NoticeStoreError>>
  readonly getRegistrationReceipt: (
    operationId: string,
    session: Session,
  ) => Effect.Effect<Result.Result<AllowlistedRegistrationReceipt, NoticeStoreError>>
  readonly unregister: (
    req: V1UnregisterRequest,
    session: Session,
  ) => Effect.Effect<
    Result.Result<
      {
        readonly state: "retired"
        readonly operation_id: string
        readonly namespace: string
        readonly pairing_id: string
        readonly registration_id: string | null
        readonly committedMutation: boolean
        readonly userAgent: string | null
      },
      NoticeStoreError
    >
  >
  readonly setMuted: (
    req: V1MuteRequest,
    session: Session,
  ) => Effect.Effect<Result.Result<AllowlistedRegistrationReceipt, NoticeStoreError>>
  readonly recordSessionEndRetirement: (sessionHash: string, enforced: boolean) => Effect.Effect<void>
  readonly recordAllSessionsEndRetirement: (enforced: boolean) => Effect.Effect<void>
  readonly recordLegacyRemovalBarrier: (ownerSessionHash: string, deviceKeyB65: string) => Effect.Effect<void>
  readonly isLegacyKeyReserved: (deviceKeyB65: string) => Effect.Effect<boolean>
  readonly isLegacyKeyBlockedForUpgrade: (ownerSessionHash: string, deviceKeyB65: string) => Effect.Effect<boolean>
  readonly v1BindingForDevice: (
    registrationId: string,
    sessionHash: string,
  ) => Effect.Effect<Option.Option<V1OwnedDeviceBinding>>
  readonly isV1Row: (registrationId: string) => Effect.Effect<boolean>
  readonly setOrdinaryEligible: (registrationId: string, sessionHash: string, eligible: boolean) => Effect.Effect<boolean>
  readonly deactivateRegistration: (registrationId: string, sessionHash: string) => Effect.Effect<void>
  readonly allocateSendSequence: (registrationId: string, sessionHash: string) => Effect.Effect<Option.Option<bigint>>
  readonly listSettlementRecipients: (
    namespace: string,
    nowMs: number,
  ) => Effect.Effect<ReadonlyArray<SettlementRecipient>>
  readonly listAlertRecipients: (
    namespace: string,
    nowMs: number,
  ) => Effect.Effect<ReadonlyArray<AlertRecipient>>
  readonly listV1LapseRecipients: (
    namespace: string,
    nowMs: number,
    idleWindowMillis: number,
    relayWindowMillis: number,
  ) => Effect.Effect<ReadonlyArray<LapseAlertRecipient>>
  readonly markV1LapseNoticed: (input: {
    readonly registrationId: string
    readonly sessionHash: string
    readonly seenAt: number
    readonly relayExpiresAtS: number
    readonly reason: LapseReason
    readonly nowMs: number
  }) => Effect.Effect<void>
  readonly hasActiveV1AlertRecipients: Effect.Effect<boolean>
  readonly recheckSettlementRecipientBeforeTransmit: (
    recipient: SettlementRecipient,
    nowMs: number,
  ) => Effect.Effect<"ok" | "ineligible" | "retired" | "token_expired" | "binding_mismatch">
  readonly recheckAlertRecipientBeforeTransmit: (
    recipient: AlertRecipient,
    nowMs: number,
  ) => Effect.Effect<"ok" | "ineligible" | "retired" | "token_expired" | "binding_mismatch">
  readonly commitWaitingCapture: (input: {
    readonly count: number
    readonly items: ReadonlyArray<WaitingItem>
    readonly unread: ReadonlyArray<"vault" | "keys" | "tokens">
    readonly holding: ReadonlyArray<string>
    readonly partial: boolean
    readonly capturedAtMs: number
  }) => Effect.Effect<Option.Option<CapturedWaitingSnapshot>>
  readonly latestWaitingCapture: Effect.Effect<Option.Option<CapturedWaitingSnapshot>>
  readonly readDecisions: (approvalIds: ReadonlyArray<string>) => Effect.Effect<ReadonlyArray<DecisionEvidence>>
  readonly checkWaitingBinding: (input: {
    readonly namespace: string
    readonly registrationId: string
    readonly pairingId: string
    readonly recipientFingerprint: string
    readonly session: Session
    readonly knownEpoch?: string
    readonly knownKeyId?: string
  }) => Effect.Effect<
    Result.Result<
      | { readonly mode: "versioned"; readonly namespace: string; readonly epoch: string; readonly keyId: string; readonly launchGeneration: string }
      | { readonly mode: "browse"; readonly namespace: string },
      NoticeStoreError
    >
  >
  readonly startRecovery: (
    req: V1RecoveryStartRequest,
    session: Session,
    vaultOrigin: string,
  ) => Effect.Effect<
    Result.Result<
      {
        readonly recovery_id: string
        readonly vault_url: string
        readonly expires_at_s: string
        readonly successor: NoticeKeyView
      },
      NoticeStoreError
    >
  >
  readonly loadRecoveryForVaultBegin: (
    recoveryId: string,
    ceremonyId: string,
    nonceB16: string,
  ) => Effect.Effect<
    Result.Result<
      {
        readonly recoveryId: string
        readonly signedChangeJson: string
        readonly namespace: string
        readonly registrationId: string
        readonly pairingId: string
        readonly recipientFingerprint: string
        readonly pinnedKeyId: string
        readonly successor: NoticeKeyView
        readonly retainedEpochFloor: string
      },
      NoticeStoreError
    >
  >
  readonly authorizeRecoveryAfterAssertion: (input: {
    readonly ceremonyId: string
    readonly nowS: bigint
    readonly beforeCommitInTx?: Effect.Effect<void, never, SqlClient.SqlClient> | undefined
  }) => Effect.Effect<
    Result.Result<
      { readonly state: "authorized"; readonly recovery_id: string; readonly expires_at_s: string },
      NoticeStoreError
    >
  >
  readonly getRecoveryStatus: (
    recoveryId: string,
    session: Session,
  ) => Effect.Effect<
    Result.Result<
      | { readonly state: "pending" | "authorized"; readonly recovery_id: string; readonly expires_at_s: string }
      | {
          readonly state: "committed"
          readonly recovery_id: string
          readonly namespace: string
          readonly registration_id: string
          readonly pairing_id: string
          readonly recipient_fingerprint: string
          readonly registration_revision: string
          readonly current: NoticeKeyView
        },
      NoticeStoreError
    >
  >
  readonly redeemRecovery: (
    req: V1RecoveryRedeemRequest,
    session: Session,
    beforePublish?: () => Effect.Effect<void>,
  ) => Effect.Effect<
    Result.Result<
      {
        readonly state: "committed"
        readonly recovery_id: string
        readonly namespace: string
        readonly registration_id: string
        readonly pairing_id: string
        readonly recipient_fingerprint: string
        readonly registration_revision: string
        readonly current: NoticeKeyView
      },
      NoticeStoreError
    >
  >
  readonly wipeExpiredProposals: Effect.Effect<void>
}

export class SignedNoticeStore extends Context.Service<SignedNoticeStore, SignedNoticeStoreShape>()(
  "@scro/web/server/notify/signed-notice-store/SignedNoticeStore",
) {
  static readonly layer = Layer.effect(
    SignedNoticeStore,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const fence = yield* NoticeFence
      const namespaceSem = yield* Semaphore.make(1)
      const withNamespaceLock = <A, E, R>(eff: Effect.Effect<A, E, R>) => namespaceSem.withPermits(1)(eff)

      const SigningRow = Schema.Struct({
        namespace: Schema.String,
        active_epoch: Schema.String,
        active_key_id: Schema.String,
        public_key_b97: Schema.String,
        private_key_pkcs8: Schema.Unknown,
        last_snapshot_revision: Schema.String,
        fenced_reason: Schema.NullOr(Schema.String),
      })
      const readSigningRow = SqlSchema.findOneOption({
        Request: Schema.Void,
        Result: SigningRow,
        execute: () =>
          sql`SELECT namespace, active_epoch, active_key_id, public_key_b97, private_key_pkcs8, last_snapshot_revision, fenced_reason
              FROM notice_signing_state WHERE id = 1`,
      })

      const RotationRow = Schema.Struct({
        namespace: Schema.String,
        predecessor_epoch: Schema.String,
        predecessor_key_id: Schema.String,
        successor_epoch: Schema.String,
        successor_key_id: Schema.String,
        successor_public_key_b97: Schema.String,
        signature_b96: Schema.String,
      })

      const sessionAbsEndMs = (sessionHash: string, now: number) =>
        Effect.gen(function* () {
          const rows = yield* SqlSchema.findAll({
            Request: Schema.Void,
            Result: Schema.Struct({ created_at: Schema.Number }),
            execute: () => sql`SELECT created_at FROM sessions WHERE token_hash = ${sessionHash} LIMIT 1`,
          })()
          const created = rows[0]?.created_at ?? now
          return created + sessionMaxMillis
        })

      const isLiveOwnerSession = (session: Session, now: number) =>
        sql`SELECT 1 FROM sessions
            WHERE token_hash = ${session.tokenHash}
              AND passkey_id = ${session.passkeyId}
              AND (published = 1 OR enforcement_generation = 0)
              AND expires_at > ${now}
            LIMIT 1`.pipe(Effect.map((rows) => rows.length === 1))

      const isEnforcedGate = () =>
        sql`SELECT enforcement_generation FROM gate_meta WHERE id = 1`.pipe(
          Effect.map((rows) => {
            const first = rows[0]
            if (typeof first !== "object" || first === null || !("enforcement_generation" in first)) return false
            return Number(first.enforcement_generation) >= 1
          }),
        )

      const retireV1RowInTx = (input: {
        readonly registrationId: string | null
        readonly namespace: string
        readonly pairingId: string
        readonly recipientFingerprint: string | null
        readonly ownerSessionHash: string
        readonly passkeyId: string
        readonly enrollmentOperationId: string | null
        readonly retiredByOperationId: string | null
        readonly legacyDeviceKeyDigest: string | null
        readonly now: number
        readonly expiresAtMs: number
        readonly enforced: boolean
      }) =>
        Effect.gen(function* () {
          yield* sql`
            INSERT INTO notice_retired_bindings (
              registration_id, namespace, pairing_id, recipient_fingerprint,
              owner_session_hash, passkey_id, enrollment_operation_id, retired_by_operation_id,
              legacy_device_key_digest, retired_at_ms, expires_at_ms
            ) VALUES (
              ${input.registrationId}, ${input.namespace}, ${input.pairingId}, ${input.recipientFingerprint},
              ${input.ownerSessionHash}, ${input.passkeyId}, ${input.enrollmentOperationId}, ${input.retiredByOperationId},
              ${input.legacyDeviceKeyDigest}, ${input.now}, ${input.expiresAtMs}
            )
          `
          if (input.enrollmentOperationId !== null) {
            yield* sql`
              UPDATE notice_enrollment_operations
              SET state = 'retired', receipt_json = NULL
              WHERE namespace = ${input.namespace}
                AND owner_session_hash = ${input.ownerSessionHash}
                AND operation_id = ${input.enrollmentOperationId}
            `
          }
          yield* sql`
            UPDATE notice_enrollment_operations
            SET state = 'retired', receipt_json = NULL
            WHERE namespace = ${input.namespace}
              AND owner_session_hash = ${input.ownerSessionHash}
              AND pairing_id = ${input.pairingId}
          `
          if (input.legacyDeviceKeyDigest !== null && input.registrationId !== null) {
            yield* sql`
              INSERT INTO notice_legacy_key_reservations (
                legacy_device_key_digest, namespace, registration_id, reason, reserved_at_ms
              ) VALUES (
                ${input.legacyDeviceKeyDigest}, ${input.namespace}, ${input.registrationId}, 'v1_retired', ${input.now}
              )
              ON CONFLICT (legacy_device_key_digest) DO NOTHING
            `
          }
          if (input.registrationId !== null) {
            if (input.enforced) {
              // Decision C: retain ended row solely for generic R21 security notices;
              // v1 handlers check status = 'active' AND ordinary_eligible = 1 AND no retirement row.
              yield* sql`
                UPDATE push_subscriptions
                SET ordinary_eligible = 0, status = 'ended', settlement_capable = 0
                WHERE registration_id = ${input.registrationId}
                  AND session_hash = ${input.ownerSessionHash}
                  AND status != 'staged'
              `
            } else {
              yield* sql`
                DELETE FROM push_subscriptions
                WHERE registration_id = ${input.registrationId}
                  AND session_hash = ${input.ownerSessionHash}
                  AND status != 'staged'
              `
            }
          }
        })

      const decodeMutedKinds = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Array(NoticeKind)))

      const readCarriedMutedInTx = (input: {
        readonly namespace: string
        readonly pairingId: string
        readonly passkeyId: string
        readonly ownerSessionHash: string
        readonly sessionDeviceId: string | null | undefined
        readonly enforced: boolean
      }) =>
        Effect.gen(function* () {
          const empty: ReadonlyArray<NoticeKind> = []
          // In enforced mode, require a non-empty device_id match so a synced passkey
          // on another device never leaks mutes across devices (C272).
          if (
            input.enforced &&
            (input.sessionDeviceId === null ||
              input.sessionDeviceId === undefined ||
              input.sessionDeviceId.length === 0)
          ) {
            return empty
          }
          const rows = yield* SqlSchema.findAll({
            Request: Schema.Void,
            Result: Schema.Struct({ muted: Schema.String }),
            execute: () =>
              sql`SELECT muted
                  FROM push_subscriptions
                  WHERE notice_namespace = ${input.namespace}
                    AND pairing_id = ${input.pairingId}
                    AND passkey_id = ${input.passkeyId}
                    AND session_hash != ${input.ownerSessionHash}
                    AND notice_version = 1
                    AND status = 'active'
                    AND NOT EXISTS (
                      SELECT 1 FROM notice_retired_bindings b
                      WHERE b.namespace = push_subscriptions.notice_namespace
                        AND b.registration_id = push_subscriptions.registration_id
                    )
                    AND (${input.enforced ? 1 : 0} = 0 OR (device_id IS NOT NULL AND device_id = ${input.sessionDeviceId ?? ""}))
                  ORDER BY seen_at DESC, created_at DESC
                  LIMIT 1`,
          })()
          const row = rows[0]
          if (row === undefined) return empty
          return Option.getOrElse(decodeMutedKinds(row.muted), () => empty)
        })

      const retireSupersededV1RowsInTx = (input: {
        readonly namespace: string
        readonly pairingId: string
        readonly passkeyId: string
        readonly ownerSessionHash: string
        readonly sessionDeviceId: string | null | undefined
        readonly retiredByOperationId: string | null
        readonly now: number
        readonly enforced: boolean
      }) =>
        Effect.gen(function* () {
          // In enforced mode, require a non-empty device_id match so a synced passkey
          // on another device can never silence that device's registration (C272).
          if (
            input.enforced &&
            (input.sessionDeviceId === null ||
              input.sessionDeviceId === undefined ||
              input.sessionDeviceId.length === 0)
          ) {
            return
          }
          const deviceId = input.sessionDeviceId ?? ""
          const olderRows = yield* SqlSchema.findAll({
            Request: Schema.Void,
            Result: Schema.Struct({
              registration_id: Schema.NullOr(Schema.String),
              pairing_id: Schema.NullOr(Schema.String),
              recipient_fingerprint: Schema.NullOr(Schema.String),
              session_hash: Schema.String,
              passkey_id: Schema.String,
              enrollment_operation_id: Schema.NullOr(Schema.String),
              legacy_device_key_digest: Schema.NullOr(Schema.String),
            }),
            execute: () =>
              sql`SELECT registration_id, pairing_id, recipient_fingerprint, session_hash, passkey_id,
                         enrollment_operation_id, legacy_device_key_digest
                  FROM push_subscriptions
                  WHERE notice_namespace = ${input.namespace}
                    AND passkey_id = ${input.passkeyId}
                    AND session_hash != ${input.ownerSessionHash}
                    AND notice_version = 1
                    AND status = 'active'
                    AND pairing_id IS NOT NULL
                    AND (
                      (${input.enforced ? 1 : 0} = 0 AND pairing_id = ${input.pairingId})
                      OR (
                        ${input.enforced ? 1 : 0} = 1
                        AND device_id IS NOT NULL
                        AND device_id = ${deviceId}
                        AND (pairing_id = ${input.pairingId} OR enforcement_generation >= 1)
                      )
                    )`,
          })()
          for (const old of olderRows) {
            if (old.pairing_id === null) continue
            const oldExpiresAtMs = yield* sessionAbsEndMs(old.session_hash, input.now)
            yield* retireV1RowInTx({
              registrationId: old.registration_id,
              namespace: input.namespace,
              pairingId: old.pairing_id,
              recipientFingerprint: old.recipient_fingerprint,
              ownerSessionHash: old.session_hash,
              passkeyId: old.passkey_id,
              enrollmentOperationId: old.enrollment_operation_id,
              retiredByOperationId: input.retiredByOperationId,
              legacyDeviceKeyDigest: old.legacy_device_key_digest,
              now: input.now,
              expiresAtMs: oldExpiresAtMs,
              enforced: input.enforced,
            })
          }
        })

      const ensureSigningKey = withNamespaceLock(
        Effect.gen(function* () {
          const f = yield* fence.current
          if (f._tag !== "Ready") return Option.none<NoticeKeyView>()
          const existing = yield* readSigningRow().pipe(Effect.orDie)
          if (Option.isSome(existing)) {
            const row = existing.value
            if (row.namespace !== f.namespace || row.fenced_reason !== null) return Option.none<NoticeKeyView>()
            const raw = toUint8(row.private_key_pkcs8)
            if (raw === undefined || loadValidatedP384PrivateKey(raw, row.public_key_b97, row.active_key_id) === undefined) {
              return Option.none<NoticeKeyView>()
            }
            if (f.minEpoch !== undefined && BigInt(row.active_epoch) < f.minEpoch) return Option.none<NoticeKeyView>()
            return Option.some<NoticeKeyView>({
              epoch: row.active_epoch,
              key_id: row.active_key_id,
              public_key: row.public_key_b97,
            })
          }
          const generated = generateP384SigningKey()
          const initialEpoch = f.minEpoch !== undefined && f.minEpoch > 1n ? String(f.minEpoch) : "1"
          const now = yield* Clock.currentTimeMillis
          yield* sql`
            INSERT INTO notice_signing_state (
              id, namespace, active_epoch, active_key_id, public_key_b97, private_key_pkcs8,
              last_snapshot_revision, fenced_reason, updated_at
            ) VALUES (
              1, ${f.namespace}, ${initialEpoch}, ${generated.keyIdB32}, ${generated.publicKeyB97},
              ${generated.privateKeyPkcs8}, '0', NULL, ${now}
            )
            ON CONFLICT (id) DO NOTHING
          `.pipe(Effect.orDie)
          const loaded = yield* readSigningRow().pipe(Effect.orDie)
          if (Option.isNone(loaded)) return Option.none<NoticeKeyView>()
          return Option.some<NoticeKeyView>({
            epoch: loaded.value.active_epoch,
            key_id: loaded.value.active_key_id,
            public_key: loaded.value.public_key_b97,
          })
        }),
      )

      const loadActiveKey = Effect.gen(function* () {
        const f = yield* fence.current
        if (f._tag !== "Ready") return Option.none()
        const existing = yield* readSigningRow().pipe(Effect.orDie)
        if (Option.isNone(existing)) return Option.none()
        const row = existing.value
        if (row.namespace !== f.namespace || row.fenced_reason !== null) return Option.none()
        if (f.minEpoch !== undefined && BigInt(row.active_epoch) < f.minEpoch) return Option.none()
        const raw = toUint8(row.private_key_pkcs8)
        if (raw === undefined) return Option.none()
        const privateKey = loadValidatedP384PrivateKey(raw, row.public_key_b97, row.active_key_id)
        if (privateKey === undefined) return Option.none()
        return Option.some({
          namespace: row.namespace,
          epoch: BigInt(row.active_epoch),
          keyId: row.active_key_id,
          publicKeyB97: row.public_key_b97,
          privateKey,
          launchGeneration: f.launchGeneration,
        })
      })

      const rotateSigningKey = withNamespaceLock(
        Effect.gen(function* () {
          const f = yield* fence.current
          if (f._tag !== "Ready") return Result.fail(unavailable("Notice signing is fenced."))
          const existing = yield* readSigningRow().pipe(Effect.orDie)
          if (Option.isNone(existing)) return Result.fail(unavailable("No active signing key exists."))
          const row = existing.value
          if (row.namespace !== f.namespace || row.fenced_reason !== null) {
            return Result.fail(unavailable("Notice signing key does not match active launch authorization."))
          }
          const raw = toUint8(row.private_key_pkcs8)
          const predPriv = raw === undefined ? undefined : loadValidatedP384PrivateKey(raw, row.public_key_b97, row.active_key_id)
          if (predPriv === undefined) return Result.fail(unavailable("Stored signing key failed P-384 validation."))
          const predEpoch = BigInt(row.active_epoch)
          const succEpoch = predEpoch + 1n
          const generated = generateP384SigningKey()
          const sig = signRotation(predPriv, {
            namespace: row.namespace,
            predecessorKeyId: row.active_key_id,
            predecessorEpoch: predEpoch,
            successorPublicKeyB97: generated.publicKeyB97,
            successorKeyId: generated.keyIdB32,
            successorEpoch: succEpoch,
          })
          const now = yield* Clock.currentTimeMillis
          const view: NoticeRotationView = {
            predecessor_epoch: String(predEpoch),
            predecessor_key_id: row.active_key_id,
            successor: {
              epoch: String(succEpoch),
              key_id: generated.keyIdB32,
              public_key: generated.publicKeyB97,
            },
            signature: sig,
          }
          yield* Effect.gen(function* () {
            yield* sql`
              INSERT INTO notice_key_rotations (
                namespace, predecessor_epoch, predecessor_key_id,
                successor_epoch, successor_key_id, successor_public_key_b97,
                signature_b96, launch_generation, created_at
              ) VALUES (
                ${row.namespace}, ${String(predEpoch)}, ${row.active_key_id},
                ${String(succEpoch)}, ${generated.keyIdB32}, ${generated.publicKeyB97},
                ${sig}, ${f.launchGeneration}, ${now}
              )
            `
            yield* sql`
              UPDATE notice_signing_state
              SET active_epoch = ${String(succEpoch)},
                  active_key_id = ${generated.keyIdB32},
                  public_key_b97 = ${generated.publicKeyB97},
                  private_key_pkcs8 = ${generated.privateKeyPkcs8},
                  updated_at = ${now}
              WHERE id = 1
            `
          }).pipe(sql.withTransaction, Effect.orDie)
          return Result.succeed(view)
        }),
      )

      const discovery = (known?: { readonly epoch: string; readonly keyId: string }) =>
        withNamespaceLock(
          Effect.gen(function* () {
            const f = yield* fence.current
            const existing = yield* readSigningRow().pipe(Effect.orDie)
            const ns =
              f._tag === "Fenced"
                ? (f.namespace ?? (Option.isSome(existing) ? existing.value.namespace : ""))
                : f.namespace
            if (f._tag === "Fenced") {
              return Result.succeed<DiscoveryReply>({ state: "fenced", namespace: ns })
            }
            if (f._tag === "RecoveryAllowed") {
              return Result.succeed<DiscoveryReply>({ state: "recovery_required", namespace: ns })
            }
            if (Option.isNone(existing)) {
              return Result.succeed<DiscoveryReply>({ state: "fenced", namespace: ns })
            }
            const row = existing.value
            if (row.namespace !== f.namespace || row.fenced_reason !== null) {
              return Result.succeed<DiscoveryReply>({ state: "recovery_required", namespace: ns })
            }
            if (f.minEpoch !== undefined && BigInt(row.active_epoch) < f.minEpoch) {
              return Result.succeed<DiscoveryReply>({ state: "recovery_required", namespace: ns })
            }
            const raw = toUint8(row.private_key_pkcs8)
            if (raw === undefined || loadValidatedP384PrivateKey(raw, row.public_key_b97, row.active_key_id) === undefined) {
              return Result.succeed<DiscoveryReply>({ state: "fenced", namespace: ns })
            }
            const current: NoticeKeyView = {
              epoch: row.active_epoch,
              key_id: row.active_key_id,
              public_key: row.public_key_b97,
            }
            if (known === undefined || (known.epoch === current.epoch && known.keyId === current.key_id)) {
              return Result.succeed<DiscoveryReply>({ state: "ready", namespace: ns, current, rotations: [] })
            }
            // Walk ordered contiguous rotation chain from known pin to current key.
            const rotations: Array<NoticeRotationView> = []
            let cursorEpoch = known.epoch
            let cursorKeyId = known.keyId
            for (let step = 0; step < 64; step++) {
              const hops = yield* SqlSchema.findAll({
                Request: Schema.Void,
                Result: RotationRow,
                execute: () =>
                  sql`SELECT namespace, predecessor_epoch, predecessor_key_id,
                             successor_epoch, successor_key_id, successor_public_key_b97, signature_b96
                      FROM notice_key_rotations
                      WHERE namespace = ${ns} AND predecessor_epoch = ${cursorEpoch} AND predecessor_key_id = ${cursorKeyId}
                      LIMIT 1`,
              })().pipe(Effect.orDie)
              const hop = hops[0]
              if (hop === undefined) break
              rotations.push({
                predecessor_epoch: hop.predecessor_epoch,
                predecessor_key_id: hop.predecessor_key_id,
                successor: {
                  epoch: hop.successor_epoch,
                  key_id: hop.successor_key_id,
                  public_key: hop.successor_public_key_b97,
                },
                signature: hop.signature_b96,
              })
              cursorEpoch = hop.successor_epoch
              cursorKeyId = hop.successor_key_id
              if (cursorEpoch === current.epoch && cursorKeyId === current.key_id) {
                return Result.succeed<DiscoveryReply>({ state: "ready", namespace: ns, current, rotations })
              }
            }
            return Result.succeed<DiscoveryReply>({ state: "recovery_required", namespace: ns })
          }),
        )

      const register: SignedNoticeStoreShape["register"] = (req, session, userAgent, options) =>
        Effect.gen(function* () {
          const stagedMode = options?.stagedMode === true
          const now = yield* Clock.currentTimeMillis
          const relayExpMs = BigInt(req.relay_expires_at_s) * 1000n
          if (relayExpMs <= BigInt(now)) {
            return Result.fail(badRequest("Relay token has expired."))
          }
          const f = yield* fence.current
          if (f._tag === "Fenced") {
            return Result.fail(unavailable("Notice registration is fenced."))
          }
          if (req.namespace !== f.namespace) {
            return Result.fail(notFound("Unknown gate namespace."))
          }
          const reqDigest = requestDigestOf(req)

          return yield* Effect.gen(function* () {
            if (!(yield* isLiveOwnerSession(session, now))) {
              return Result.fail<NoticeStoreError>({
                _tag: "Unauthorized",
                message: "Session is no longer active.",
              })
            }
            const enforced = yield* isEnforcedGate()
            const expiresAtMs = yield* sessionAbsEndMs(session.tokenHash, now)

            // Check replay barrier for (namespace, owner_session_hash, operation_id).
            const existingOpRows = yield* SqlSchema.findAll({
              Request: Schema.Void,
              Result: Schema.Struct({
                request_digest: Schema.String,
                state: Schema.String,
                receipt_json: Schema.NullOr(Schema.String),
                operation: Schema.String,
              }),
              execute: () =>
                sql`SELECT request_digest, state, receipt_json, operation
                    FROM notice_enrollment_operations
                    WHERE namespace = ${req.namespace}
                      AND owner_session_hash = ${session.tokenHash}
                      AND operation_id = ${req.operation_id}
                    LIMIT 1`,
            })()
            const existingOp = existingOpRows[0]
            if (existingOp !== undefined) {
              if (existingOp.operation !== req.operation || existingOp.request_digest !== reqDigest) {
                return Result.fail(conflict("Operation ID was already used for a different request."))
              }
              if (existingOp.state === "retired") {
                return Result.fail(gone("This enrollment binding has been retired."))
              }
              if (existingOp.state === "superseded" || existingOp.receipt_json === null) {
                return Result.fail(conflict("This operation receipt has been superseded."))
              }
              const decodedReceipt = decodeReceipt(JSON.parse(existingOp.receipt_json))
              if (Option.isNone(decodedReceipt)) return Result.fail(conflict("Stored receipt is malformed."))
              return Result.succeed(decodedReceipt.value)
            }

            if (req.operation === "create") {
              const recipientFp = p384PointFingerprintB32(req.recipient_public_key)
              if (recipientFp === undefined) return Result.fail(badRequest("Invalid P-384 recipient public key."))
              // Enforce at most one enrollment for (namespace, owner, pairing_id), including retired bindings.
              const retiredRows = yield* sql`
                SELECT 1 FROM notice_retired_bindings
                WHERE namespace = ${req.namespace} AND owner_session_hash = ${session.tokenHash} AND pairing_id = ${req.pairing_id}
                LIMIT 1
              `
              if (retiredRows.length > 0) return Result.fail(gone("This pairing has been retired."))
              const livePairing = yield* sql`
                SELECT 1 FROM push_subscriptions
                WHERE notice_namespace = ${req.namespace} AND session_hash = ${session.tokenHash}
                  AND pairing_id = ${req.pairing_id} AND notice_version = 1 AND status != 'staged' AND status != 'ended'
                LIMIT 1
              `
              if (livePairing.length > 0) return Result.fail(conflict("Pairing already has an active registration."))
              const carriedMuted = yield* readCarriedMutedInTx({
                namespace: req.namespace,
                pairingId: req.pairing_id,
                passkeyId: session.passkeyId,
                ownerSessionHash: session.tokenHash,
                sessionDeviceId: session.deviceId,
                enforced,
              })
              if (!stagedMode) {
                yield* retireSupersededV1RowsInTx({
                  namespace: req.namespace,
                  pairingId: req.pairing_id,
                  passkeyId: session.passkeyId,
                  ownerSessionHash: session.tokenHash,
                  sessionDeviceId: session.deviceId,
                  retiredByOperationId: req.operation_id,
                  now,
                  enforced,
                })
              }
              const regId = yield* randomBase64Url(32)
              const syntheticDeviceKey = `v1:${regId}`
              const subId = regId
              const destSha = createHash("sha256")
                .update(["scro-apns-v1-destination", req.recipient_public_key, req.relay_token, req.pairing_id, req.namespace].join("\0"), "utf8")
                .digest("hex")
              yield* sql`
                INSERT INTO push_subscriptions (
                  subscription_id, device_key, relay_token, relay_expires_at,
                  session_hash, passkey_id, created_at, seen_at, user_agent, muted,
                  device_id, session_binding_id, enforcement_generation, device_revocation_version, global_signout_epoch,
                  ordinary_eligible, subscription_revision, destination_sha256, status,
                  registration_id, notice_namespace, pairing_id, recipient_public_key, recipient_fingerprint,
                  registration_revision, send_sequence, settlement_capable, legacy_device_key_digest,
                  notice_version, enrollment_operation_id
                ) VALUES (
                  ${subId}, ${syntheticDeviceKey}, ${req.relay_token}, ${Number(req.relay_expires_at_s)},
                  ${session.tokenHash}, ${session.passkeyId}, ${now}, ${now}, ${userAgent === null ? null : userAgent.slice(0, 200)}, ${JSON.stringify(carriedMuted)},
                  ${session.deviceId ?? null}, ${session.bindingId ?? null},
                  ${session.enforcementGeneration ?? 0}, ${session.deviceRevocationVersion ?? 0}, ${session.globalSignoutEpoch ?? 0},
                  ${enforced && !stagedMode ? 1 : 0}, 1, ${destSha}, 'active',
                  ${regId}, ${req.namespace}, ${req.pairing_id}, ${req.recipient_public_key}, ${recipientFp},
                  1, 0, ${req.capabilities.settlement ? 1 : 0}, NULL,
                  1, ${req.operation_id}
                )
              `
              const receipt = buildAllowlistedReceipt({
                operationId: req.operation_id,
                registrationId: regId,
                registrationRevision: "1",
                namespace: req.namespace,
                pairingId: req.pairing_id,
                recipientFingerprint: recipientFp,
                settlementCapable: req.capabilities.settlement,
                muted: carriedMuted,
              })
              yield* sql`
                INSERT INTO notice_enrollment_operations (
                  namespace, owner_session_hash, operation_id, operation, pairing_id,
                  registration_id, recipient_fingerprint, request_digest, response_status, receipt_json,
                  state, expires_at_ms, created_at_ms
                ) VALUES (
                  ${req.namespace}, ${session.tokenHash}, ${req.operation_id}, 'create', ${req.pairing_id},
                  ${regId}, ${recipientFp}, ${reqDigest}, 200, ${JSON.stringify(receipt)},
                  'current', ${expiresAtMs}, ${now}
                )
              `
              return Result.succeed(receipt)
            }

            if (req.operation === "upgrade") {
              if (req.expected_registration_revision !== "0") {
                return Result.fail(conflict("Legacy upgrade requires expected_registration_revision '0'."))
              }
              const recipientFp = p384PointFingerprintB32(req.recipient_public_key)
              if (recipientFp === undefined) return Result.fail(badRequest("Invalid P-384 recipient public key."))
              const derivedLegacyId = legacyDeviceIdOf(req.previous_device_key)
              if (derivedLegacyId !== req.registration_id) {
                return Result.fail(conflict("registration_id does not match previous_device_key."))
              }
              const legacyDigest = legacyDeviceKeyDigestOf(req.previous_device_key)
              // Cross-session migrated/v1-retired reservation check.
              const crossRes = yield* sql`
                SELECT 1 FROM notice_legacy_key_reservations WHERE legacy_device_key_digest = ${legacyDigest} LIMIT 1
              `
              if (crossRes.length > 0) {
                return Result.fail(conflict("This legacy key is already reserved."))
              }
              // Same-session legacy-incarnation barrier: replacement stays legacy-only!
              const incBarrier = yield* sql`
                SELECT 1 FROM notice_legacy_incarnation_barriers
                WHERE owner_session_hash = ${session.tokenHash}
                  AND legacy_device_key_digest = ${legacyDigest}
                  AND expires_at_ms > ${now}
                LIMIT 1
              `
              if (incBarrier.length > 0) {
                return Result.fail(conflict("Legacy row was replaced; explicit re-pair with a fresh key is required."))
              }
              const retiredPairing = yield* sql`
                SELECT 1 FROM notice_retired_bindings
                WHERE namespace = ${req.namespace} AND owner_session_hash = ${session.tokenHash} AND pairing_id = ${req.pairing_id}
                LIMIT 1
              `
              if (retiredPairing.length > 0) return Result.fail(gone("This pairing has been retired."))

              const legacyRows = yield* SqlSchema.findAll({
                Request: Schema.Void,
                Result: Schema.Struct({
                  session_hash: Schema.String,
                  passkey_id: Schema.String,
                  muted: Schema.String,
                  notice_version: Schema.Number,
                  status: Schema.String,
                  subscription_revision: Schema.Number,
                }),
                execute: () =>
                  sql`SELECT session_hash, passkey_id, muted, notice_version, status, subscription_revision
                      FROM push_subscriptions
                      WHERE device_key = ${req.previous_device_key} AND status != 'staged'
                      LIMIT 1`,
              })()
              const legacy = legacyRows[0]
              if (legacy === undefined) return Result.fail(notFound("Legacy registration not found."))
              if (legacy.session_hash !== session.tokenHash || legacy.passkey_id !== session.passkeyId) {
                return Result.fail(notFound("Legacy registration not found."))
              }
              if (legacy.notice_version !== 0 || legacy.status !== "active") {
                return Result.fail(conflict("Registration is not an active legacy row."))
              }
              const mutedList = Schema.decodeUnknownOption(Schema.Array(NoticeKind))(
                JSON.parse(legacy.muted),
              )
              const muted: ReadonlyArray<NoticeKind> = Option.isSome(mutedList) ? mutedList.value : []
              const destSha = createHash("sha256")
                .update(["scro-apns-v1-destination", req.recipient_public_key, req.relay_token, req.pairing_id, req.namespace].join("\0"), "utf8")
                .digest("hex")
              const updated = yield* sql`
                UPDATE push_subscriptions
                SET subscription_id = COALESCE(subscription_id, ${derivedLegacyId}),
                    relay_token = ${req.relay_token},
                    relay_expires_at = ${Number(req.relay_expires_at_s)},
                    seen_at = ${now},
                    destination_sha256 = ${destSha},
                    ordinary_eligible = ${enforced && !stagedMode ? 1 : 0},
                    subscription_revision = subscription_revision + 1,
                    registration_id = ${derivedLegacyId},
                    notice_namespace = ${req.namespace},
                    pairing_id = ${req.pairing_id},
                    recipient_public_key = ${req.recipient_public_key},
                    recipient_fingerprint = ${recipientFp},
                    registration_revision = 1,
                    settlement_capable = ${req.capabilities.settlement ? 1 : 0},
                    legacy_device_key_digest = ${legacyDigest},
                    notice_version = 1,
                    enrollment_operation_id = ${req.operation_id}
                WHERE device_key = ${req.previous_device_key}
                  AND session_hash = ${session.tokenHash}
                  AND passkey_id = ${session.passkeyId}
                  AND notice_version = 0
                  AND status = 'active'
                RETURNING registration_id
              `
              if (updated.length !== 1) return Result.fail(conflict("Legacy registration changed concurrently."))
              if (!stagedMode) {
                yield* retireSupersededV1RowsInTx({
                  namespace: req.namespace,
                  pairingId: req.pairing_id,
                  passkeyId: session.passkeyId,
                  ownerSessionHash: session.tokenHash,
                  sessionDeviceId: session.deviceId,
                  retiredByOperationId: req.operation_id,
                  now,
                  enforced,
                })
              }
              yield* sql`
                INSERT INTO notice_legacy_key_reservations (
                  legacy_device_key_digest, namespace, registration_id, reason, reserved_at_ms
                ) VALUES (
                  ${legacyDigest}, ${req.namespace}, ${derivedLegacyId}, 'migrated', ${now}
                )
              `
              const receipt = buildAllowlistedReceipt({
                operationId: req.operation_id,
                registrationId: derivedLegacyId,
                registrationRevision: "1",
                namespace: req.namespace,
                pairingId: req.pairing_id,
                recipientFingerprint: recipientFp,
                settlementCapable: req.capabilities.settlement,
                muted,
              })
              yield* sql`
                INSERT INTO notice_enrollment_operations (
                  namespace, owner_session_hash, operation_id, operation, pairing_id,
                  registration_id, recipient_fingerprint, request_digest, response_status, receipt_json,
                  state, expires_at_ms, created_at_ms
                ) VALUES (
                  ${req.namespace}, ${session.tokenHash}, ${req.operation_id}, 'upgrade', ${req.pairing_id},
                  ${derivedLegacyId}, ${recipientFp}, ${reqDigest}, 200, ${JSON.stringify(receipt)},
                  'current', ${expiresAtMs}, ${now}
                )
              `
              return Result.succeed(receipt)
            }

            // operation === "refresh"
            const retired = yield* sql`
              SELECT 1 FROM notice_retired_bindings
              WHERE namespace = ${req.namespace} AND registration_id = ${req.registration_id}
              LIMIT 1
            `
            if (retired.length > 0) return Result.fail(gone("Registration has been retired."))
            const rows = yield* SqlSchema.findAll({
              Request: Schema.Void,
              Result: Schema.Struct({
                session_hash: Schema.String,
                passkey_id: Schema.String,
                notice_namespace: Schema.NullOr(Schema.String),
                pairing_id: Schema.NullOr(Schema.String),
                recipient_public_key: Schema.NullOr(Schema.String),
                recipient_fingerprint: Schema.NullOr(Schema.String),
                registration_revision: Schema.NullOr(Schema.Number),
                muted: Schema.String,
                notice_version: Schema.Number,
                status: Schema.String,
                ordinary_eligible: Schema.Number,
                enforcement_generation: Schema.Number,
                enrollment_operation_id: Schema.NullOr(Schema.String),
                settlement_capable: Schema.Number,
              }),
              execute: () =>
                sql`SELECT session_hash, passkey_id, notice_namespace, pairing_id, recipient_public_key,
                           recipient_fingerprint, registration_revision, muted, notice_version, status,
                           ordinary_eligible, enforcement_generation, enrollment_operation_id, settlement_capable
                    FROM push_subscriptions
                    WHERE registration_id = ${req.registration_id} AND status != 'staged'
                    LIMIT 1`,
            })()
            const row = rows[0]
            if (row === undefined || row.session_hash !== session.tokenHash || row.passkey_id !== session.passkeyId) {
              return Result.fail(notFound("Registration not found."))
            }
            if (
              row.notice_version !== 1 ||
              row.status !== "active" ||
              (row.enforcement_generation >= 1 && row.ordinary_eligible !== 1) ||
              row.notice_namespace !== req.namespace ||
              row.pairing_id !== req.pairing_id ||
              row.recipient_fingerprint !== req.recipient_fingerprint ||
              row.recipient_public_key === null ||
              row.registration_revision === null
            ) {
              return Result.fail(conflict("Registration binding mismatch or retired."))
            }
            if (String(row.registration_revision) !== req.expected_registration_revision) {
              return Result.fail(conflict("Stale registration_revision."))
            }
            const nextRev = row.registration_revision + 1
            const nextSettlementCapable =
              req.capabilities === undefined ? row.settlement_capable === 1 : req.capabilities.settlement
            const destSha = createHash("sha256")
              .update(["scro-apns-v1-destination", row.recipient_public_key, req.relay_token, req.pairing_id, req.namespace].join("\0"), "utf8")
              .digest("hex")
            // Refresh NEVER resets send_sequence, NEVER changes recipient key, preserves mutes.
            const updated = yield* sql`
              UPDATE push_subscriptions
              SET relay_token = ${req.relay_token},
                  relay_expires_at = ${Number(req.relay_expires_at_s)},
                  seen_at = ${now},
                  destination_sha256 = ${destSha},
                  subscription_revision = subscription_revision + 1,
                  registration_revision = ${nextRev},
                  settlement_capable = ${nextSettlementCapable ? 1 : 0}
              WHERE registration_id = ${req.registration_id}
                AND session_hash = ${session.tokenHash}
                AND registration_revision = ${row.registration_revision}
                AND notice_version = 1
                AND status = 'active'
              RETURNING muted
            `
            if (updated.length !== 1) return Result.fail(conflict("Registration changed concurrently."))
            // Supersede prior live receipts for this pairing (replay barrier remains intact!).
            yield* sql`
              UPDATE notice_enrollment_operations
              SET state = 'superseded', receipt_json = NULL
              WHERE namespace = ${req.namespace}
                AND owner_session_hash = ${session.tokenHash}
                AND pairing_id = ${req.pairing_id}
                AND state = 'current'
            `
            const mutedList = Schema.decodeUnknownOption(Schema.Array(NoticeKind))(
              JSON.parse(row.muted),
            )
            const muted: ReadonlyArray<NoticeKind> = Option.isSome(mutedList) ? mutedList.value : []
            const receipt = buildAllowlistedReceipt({
              operationId: req.operation_id,
              registrationId: req.registration_id,
              registrationRevision: String(nextRev),
              namespace: req.namespace,
              pairingId: req.pairing_id,
              recipientFingerprint: req.recipient_fingerprint,
              settlementCapable: nextSettlementCapable,
              muted,
            })
            yield* sql`
              INSERT INTO notice_enrollment_operations (
                namespace, owner_session_hash, operation_id, operation, pairing_id,
                registration_id, recipient_fingerprint, request_digest, response_status, receipt_json,
                state, expires_at_ms, created_at_ms
              ) VALUES (
                ${req.namespace}, ${session.tokenHash}, ${req.operation_id}, 'refresh', ${req.pairing_id},
                ${req.registration_id}, ${req.recipient_fingerprint}, ${reqDigest}, 200, ${JSON.stringify(receipt)},
                'current', ${expiresAtMs}, ${now}
              )
            `
            return Result.succeed(receipt)
          }).pipe(sql.withTransaction, Effect.orDie)
        })

      const getRegistrationReceipt: SignedNoticeStoreShape["getRegistrationReceipt"] = (operationId, session) =>
        Effect.gen(function* () {
          const f = yield* fence.current
          if (f._tag === "Fenced") return Result.fail(unavailable("Notice service is fenced."))
          const rows = yield* SqlSchema.findAll({
            Request: Schema.Void,
            Result: Schema.Struct({
              state: Schema.String,
              receipt_json: Schema.NullOr(Schema.String),
              expires_at_ms: Schema.Number,
            }),
            execute: () =>
              sql`SELECT state, receipt_json, expires_at_ms
                  FROM notice_enrollment_operations
                  WHERE namespace = ${f.namespace}
                    AND owner_session_hash = ${session.tokenHash}
                    AND operation_id = ${operationId}
                  LIMIT 1`,
          })().pipe(Effect.orDie)
          const row = rows[0]
          const now = yield* Clock.currentTimeMillis
          if (row === undefined || row.expires_at_ms <= now) {
            return Result.fail(notFound("Enrollment receipt not found."))
          }
          if (row.state === "retired") return Result.fail(gone("This enrollment binding has been retired."))
          if (row.state === "superseded" || row.receipt_json === null) {
            return Result.fail(conflict("This enrollment receipt has been superseded."))
          }
          const decodedReceipt = decodeReceipt(JSON.parse(row.receipt_json))
          if (Option.isNone(decodedReceipt)) return Result.fail(conflict("Stored receipt is malformed."))
          return Result.succeed(decodedReceipt.value)
        })

      const unregister: SignedNoticeStoreShape["unregister"] = (req, session) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const f = yield* fence.current
          if (f._tag === "Fenced") return Result.fail(unavailable("Notice service is fenced."))
          if (req.namespace !== f.namespace) return Result.fail(notFound("Unknown gate namespace."))
          const reqDigest = requestDigestOf(req)

          return yield* Effect.gen(function* () {
            if (!(yield* isLiveOwnerSession(session, now))) {
              return Result.fail({ _tag: "Unauthorized", message: "Session is no longer active." } satisfies NoticeStoreError)
            }
            const enforced = yield* isEnforcedGate()
            const expiresAtMs = yield* sessionAbsEndMs(session.tokenHash, now)

            // Exact replay of removal operation_id returns cached 200 receipt with committedMutation: false.
            const prevOpRows = yield* SqlSchema.findAll({
              Request: Schema.Void,
              Result: Schema.Struct({
                operation: Schema.String,
                request_digest: Schema.String,
                receipt_json: Schema.NullOr(Schema.String),
              }),
              execute: () =>
                sql`SELECT operation, request_digest, receipt_json
                    FROM notice_enrollment_operations
                    WHERE namespace = ${req.namespace}
                      AND owner_session_hash = ${session.tokenHash}
                      AND operation_id = ${req.operation_id}
                    LIMIT 1`,
            })()
            const prevOp = prevOpRows[0]
            if (prevOp !== undefined) {
              if (prevOp.operation !== "unregister" || prevOp.request_digest !== reqDigest || prevOp.receipt_json === null) {
                return Result.fail(conflict("Operation ID was already used for a different request."))
              }
              const decodedUnreg = decodeUnregReceipt(JSON.parse(prevOp.receipt_json))
              if (Option.isNone(decodedUnreg)) return Result.fail(conflict("Stored receipt is malformed."))
              return Result.succeed({ ...decodedUnreg.value, committedMutation: false, userAgent: null })
            }

            const recordUnregReceipt = (regId: string | null) => {
              const receipt = {
                state: "retired" as const,
                operation_id: req.operation_id,
                namespace: req.namespace,
                pairing_id: req.pairing_id,
                registration_id: regId,
              }
              return sql`
                INSERT INTO notice_enrollment_operations (
                  namespace, owner_session_hash, operation_id, operation, pairing_id,
                  registration_id, recipient_fingerprint, request_digest, response_status, receipt_json,
                  state, expires_at_ms, created_at_ms
                ) VALUES (
                  ${req.namespace}, ${session.tokenHash}, ${req.operation_id}, 'unregister', ${req.pairing_id},
                  ${regId}, ${req.target.recipient_fingerprint}, ${reqDigest}, 200, ${JSON.stringify(receipt)},
                  'current', ${expiresAtMs}, ${now}
                )
              `.pipe(Effect.as(receipt))
            }

            if (req.target.kind === "registered") {
              const target = req.target
              const rows = yield* SqlSchema.findAll({
                Request: Schema.Void,
                Result: Schema.Struct({
                  session_hash: Schema.String,
                  passkey_id: Schema.String,
                  notice_namespace: Schema.NullOr(Schema.String),
                  pairing_id: Schema.NullOr(Schema.String),
                  recipient_fingerprint: Schema.NullOr(Schema.String),
                  legacy_device_key_digest: Schema.NullOr(Schema.String),
                  enrollment_operation_id: Schema.NullOr(Schema.String),
                  user_agent: Schema.NullOr(Schema.String),
                  notice_version: Schema.Number,
                  status: Schema.String,
                }),
                execute: () =>
                  sql`SELECT session_hash, passkey_id, notice_namespace, pairing_id, recipient_fingerprint,
                             legacy_device_key_digest, enrollment_operation_id, user_agent, notice_version, status
                      FROM push_subscriptions
                      WHERE registration_id = ${target.registration_id} AND status != 'staged'
                      LIMIT 1`,
              })()
              const row = rows[0]
              if (row === undefined) {
                const alreadyRetired = yield* sql`
                  SELECT 1 FROM notice_retired_bindings
                  WHERE namespace = ${req.namespace} AND owner_session_hash = ${session.tokenHash}
                    AND registration_id = ${target.registration_id} AND pairing_id = ${req.pairing_id}
                    AND recipient_fingerprint = ${target.recipient_fingerprint}
                  LIMIT 1
                `
                if (alreadyRetired.length > 0) return Result.fail(gone("Registration is already retired."))
                return Result.fail(notFound("Registration not found."))
              }
              if (row.session_hash !== session.tokenHash || row.passkey_id !== session.passkeyId) {
                return Result.fail(notFound("Registration not found."))
              }
              if (row.status === "ended") return Result.fail(gone("Registration is already retired."))
              if (
                row.notice_version !== 1 ||
                row.notice_namespace !== req.namespace ||
                row.pairing_id !== req.pairing_id ||
                row.recipient_fingerprint !== target.recipient_fingerprint
              ) {
                return Result.fail(conflict("Registration binding mismatch."))
              }
              yield* retireV1RowInTx({
                registrationId: target.registration_id,
                namespace: req.namespace,
                pairingId: req.pairing_id,
                recipientFingerprint: target.recipient_fingerprint,
                ownerSessionHash: session.tokenHash,
                passkeyId: session.passkeyId,
                enrollmentOperationId: row.enrollment_operation_id,
                retiredByOperationId: req.operation_id,
                legacyDeviceKeyDigest: row.legacy_device_key_digest,
                now,
                expiresAtMs,
                enforced,
              })
              const receipt = yield* recordUnregReceipt(target.registration_id)
              return Result.succeed({ ...receipt, committedMutation: true, userAgent: row.user_agent })
            }

            if (req.target.kind === "upgrading") {
              const target = req.target
              const derivedLegacyId = legacyDeviceIdOf(target.previous_device_key)
              if (derivedLegacyId !== target.registration_id) {
                return Result.fail(conflict("registration_id does not match previous_device_key."))
              }
              const legacyDigest = legacyDeviceKeyDigestOf(target.previous_device_key)
              // If the unmigrated legacy row was removed and re-registered by the same session, refuse!
              const incBarrier = yield* sql`
                SELECT 1 FROM notice_legacy_incarnation_barriers
                WHERE owner_session_hash = ${session.tokenHash}
                  AND legacy_device_key_digest = ${legacyDigest}
                  AND expires_at_ms > ${now}
                LIMIT 1
              `
              if (incBarrier.length > 0) {
                return Result.fail(conflict("Legacy row was replaced; pending upgrade cannot retire replacement."))
              }
              const rows = yield* SqlSchema.findAll({
                Request: Schema.Void,
                Result: Schema.Struct({
                  session_hash: Schema.String,
                  passkey_id: Schema.String,
                  notice_version: Schema.Number,
                  notice_namespace: Schema.NullOr(Schema.String),
                  pairing_id: Schema.NullOr(Schema.String),
                  recipient_fingerprint: Schema.NullOr(Schema.String),
                  enrollment_operation_id: Schema.NullOr(Schema.String),
                  legacy_device_key_digest: Schema.NullOr(Schema.String),
                  user_agent: Schema.NullOr(Schema.String),
                  status: Schema.String,
                }),
                execute: () =>
                  sql`SELECT session_hash, passkey_id, notice_version, notice_namespace, pairing_id,
                             recipient_fingerprint, enrollment_operation_id, legacy_device_key_digest, user_agent, status
                      FROM push_subscriptions
                      WHERE device_key = ${target.previous_device_key} AND status != 'staged'
                      LIMIT 1`,
              })()
              const row = rows[0]
              if (row === undefined) {
                const alreadyRetired = yield* sql`
                  SELECT 1 FROM notice_retired_bindings
                  WHERE namespace = ${req.namespace} AND owner_session_hash = ${session.tokenHash}
                    AND registration_id = ${target.registration_id} AND pairing_id = ${req.pairing_id}
                  LIMIT 1
                `
                if (alreadyRetired.length > 0) return Result.fail(gone("Registration is already retired."))
                return Result.fail(notFound("Registration not found."))
              }
              if (row.session_hash !== session.tokenHash || row.passkey_id !== session.passkeyId) {
                return Result.fail(notFound("Registration not found."))
              }
              if (row.status === "ended") return Result.fail(gone("Registration is already retired."))
              if (row.notice_version === 0) {
                // Upgrade has NOT committed yet: retire legacy row AND reserve key cross-session.
                yield* retireV1RowInTx({
                  registrationId: target.registration_id,
                  namespace: req.namespace,
                  pairingId: req.pairing_id,
                  recipientFingerprint: target.recipient_fingerprint,
                  ownerSessionHash: session.tokenHash,
                  passkeyId: session.passkeyId,
                  enrollmentOperationId: target.upgrade_operation_id,
                  retiredByOperationId: req.operation_id,
                  legacyDeviceKeyDigest: legacyDigest,
                  now,
                  expiresAtMs,
                  enforced,
                })
                // Remove legacy row unconditionally since it's unmigrated (unless enforced retains ended).
                if (!enforced) {
                  yield* sql`DELETE FROM push_subscriptions WHERE device_key = ${target.previous_device_key} AND session_hash = ${session.tokenHash} AND status != 'staged'`
                } else {
                  yield* sql`UPDATE push_subscriptions SET ordinary_eligible = 0, status = 'ended' WHERE device_key = ${target.previous_device_key} AND session_hash = ${session.tokenHash} AND status != 'staged'`
                }
                const receipt = yield* recordUnregReceipt(target.registration_id)
                return Result.succeed({ ...receipt, committedMutation: true, userAgent: row.user_agent })
              }
              // Upgrade DID commit: require exact immutable upgrade operation + pairing + fingerprint + legacy digest!
              if (
                row.notice_namespace !== req.namespace ||
                row.pairing_id !== req.pairing_id ||
                row.recipient_fingerprint !== target.recipient_fingerprint ||
                row.enrollment_operation_id !== target.upgrade_operation_id ||
                row.legacy_device_key_digest !== legacyDigest
              ) {
                return Result.fail(conflict("Upgraded registration binding mismatch."))
              }
              yield* retireV1RowInTx({
                registrationId: target.registration_id,
                namespace: req.namespace,
                pairingId: req.pairing_id,
                recipientFingerprint: target.recipient_fingerprint,
                ownerSessionHash: session.tokenHash,
                passkeyId: session.passkeyId,
                enrollmentOperationId: target.upgrade_operation_id,
                retiredByOperationId: req.operation_id,
                legacyDeviceKeyDigest: legacyDigest,
                now,
                expiresAtMs,
                enforced,
              })
              const receipt = yield* recordUnregReceipt(target.registration_id)
              return Result.succeed({ ...receipt, committedMutation: true, userAgent: row.user_agent })
            }

            // target.kind === "creating"
            const target = req.target
            const rows = yield* SqlSchema.findAll({
              Request: Schema.Void,
              Result: Schema.Struct({
                registration_id: Schema.NullOr(Schema.String),
                session_hash: Schema.String,
                passkey_id: Schema.String,
                recipient_fingerprint: Schema.NullOr(Schema.String),
                pairing_id: Schema.NullOr(Schema.String),
                user_agent: Schema.NullOr(Schema.String),
                status: Schema.String,
              }),
              execute: () =>
                sql`SELECT registration_id, session_hash, passkey_id, recipient_fingerprint, pairing_id, user_agent, status
                    FROM push_subscriptions
                    WHERE notice_namespace = ${req.namespace}
                      AND session_hash = ${session.tokenHash}
                      AND enrollment_operation_id = ${target.create_operation_id}
                      AND status != 'staged'
                    LIMIT 1`,
            })()
            const row = rows[0]
            if (row !== undefined) {
              if (
                row.passkey_id !== session.passkeyId ||
                row.pairing_id !== req.pairing_id ||
                row.recipient_fingerprint !== target.recipient_fingerprint
              ) {
                return Result.fail(conflict("Create target binding mismatch."))
              }
              if (row.status === "ended") return Result.fail(gone("Registration is already retired."))
              yield* retireV1RowInTx({
                registrationId: row.registration_id,
                namespace: req.namespace,
                pairingId: req.pairing_id,
                recipientFingerprint: target.recipient_fingerprint,
                ownerSessionHash: session.tokenHash,
                passkeyId: session.passkeyId,
                enrollmentOperationId: target.create_operation_id,
                retiredByOperationId: req.operation_id,
                legacyDeviceKeyDigest: null,
                now,
                expiresAtMs,
                enforced,
              })
              const receipt = yield* recordUnregReceipt(row.registration_id)
              return Result.succeed({ ...receipt, committedMutation: true, userAgent: row.user_agent })
            }
            // No create has committed yet: record prospective retirement & consume create_operation_id!
            yield* retireV1RowInTx({
              registrationId: null,
              namespace: req.namespace,
              pairingId: req.pairing_id,
              recipientFingerprint: target.recipient_fingerprint,
              ownerSessionHash: session.tokenHash,
              passkeyId: session.passkeyId,
              enrollmentOperationId: target.create_operation_id,
              retiredByOperationId: req.operation_id,
              legacyDeviceKeyDigest: null,
              now,
              expiresAtMs,
              enforced,
            })
            yield* sql`
              INSERT INTO notice_enrollment_operations (
                namespace, owner_session_hash, operation_id, operation, pairing_id,
                registration_id, recipient_fingerprint, request_digest, response_status, receipt_json,
                state, expires_at_ms, created_at_ms
              ) VALUES (
                ${req.namespace}, ${session.tokenHash}, ${target.create_operation_id}, 'create', ${req.pairing_id},
                NULL, ${target.recipient_fingerprint}, ${reqDigest}, 410, NULL,
                'retired', ${expiresAtMs}, ${now}
              )
              ON CONFLICT (namespace, owner_session_hash, operation_id)
              DO UPDATE SET state = 'retired', receipt_json = NULL
            `
            const receipt = yield* recordUnregReceipt(null)
            return Result.succeed({ ...receipt, committedMutation: true, userAgent: null })
          }).pipe(sql.withTransaction, Effect.orDie)
        })

      const setMuted: SignedNoticeStoreShape["setMuted"] = (req, session) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const f = yield* fence.current
          if (f._tag === "Fenced") return Result.fail(unavailable("Notice service is fenced."))
          if (req.namespace !== f.namespace) return Result.fail(notFound("Unknown gate namespace."))
          const reqDigest = requestDigestOf(req)

          return yield* Effect.gen(function* () {
            if (!(yield* isLiveOwnerSession(session, now))) {
              return Result.fail({ _tag: "Unauthorized", message: "Session is no longer active." } satisfies NoticeStoreError)
            }
            const expiresAtMs = yield* sessionAbsEndMs(session.tokenHash, now)
            const prevOpRows = yield* SqlSchema.findAll({
              Request: Schema.Void,
              Result: Schema.Struct({
                operation: Schema.String,
                request_digest: Schema.String,
                state: Schema.String,
                receipt_json: Schema.NullOr(Schema.String),
              }),
              execute: () =>
                sql`SELECT operation, request_digest, state, receipt_json
                    FROM notice_enrollment_operations
                    WHERE namespace = ${req.namespace}
                      AND owner_session_hash = ${session.tokenHash}
                      AND operation_id = ${req.operation_id}
                    LIMIT 1`,
            })()
            const prevOp = prevOpRows[0]
            if (prevOp !== undefined) {
              if (prevOp.operation !== "mute" || prevOp.request_digest !== reqDigest) {
                return Result.fail(conflict("Operation ID was already used for a different request."))
              }
              if (prevOp.state === "retired") return Result.fail(gone("Registration has been retired."))
              if (prevOp.state === "superseded" || prevOp.receipt_json === null) {
                return Result.fail(conflict("This mute receipt has been superseded."))
              }
              const decodedReceipt = decodeReceipt(JSON.parse(prevOp.receipt_json))
              if (Option.isNone(decodedReceipt)) return Result.fail(conflict("Stored receipt is malformed."))
              return Result.succeed(decodedReceipt.value)
            }
            const retired = yield* sql`
              SELECT 1 FROM notice_retired_bindings
              WHERE namespace = ${req.namespace} AND registration_id = ${req.registration_id}
              LIMIT 1
            `
            if (retired.length > 0) return Result.fail(gone("Registration has been retired."))
            const rows = yield* SqlSchema.findAll({
              Request: Schema.Void,
              Result: Schema.Struct({
                session_hash: Schema.String,
                passkey_id: Schema.String,
                notice_namespace: Schema.NullOr(Schema.String),
                pairing_id: Schema.NullOr(Schema.String),
                recipient_fingerprint: Schema.NullOr(Schema.String),
                registration_revision: Schema.NullOr(Schema.Number),
                notice_version: Schema.Number,
                status: Schema.String,
                ordinary_eligible: Schema.Number,
                enforcement_generation: Schema.Number,
                settlement_capable: Schema.Number,
              }),
              execute: () =>
                sql`SELECT session_hash, passkey_id, notice_namespace, pairing_id, recipient_fingerprint,
                           registration_revision, notice_version, status, ordinary_eligible, enforcement_generation,
                           settlement_capable
                    FROM push_subscriptions
                    WHERE registration_id = ${req.registration_id} AND status != 'staged'
                    LIMIT 1`,
            })()
            const row = rows[0]
            if (row === undefined || row.session_hash !== session.tokenHash || row.passkey_id !== session.passkeyId) {
              return Result.fail(notFound("Registration not found."))
            }
            if (
              row.notice_version !== 1 ||
              row.status !== "active" ||
              (row.enforcement_generation >= 1 && row.ordinary_eligible !== 1) ||
              row.notice_namespace !== req.namespace ||
              row.pairing_id !== req.pairing_id ||
              row.recipient_fingerprint !== req.recipient_fingerprint
            ) {
              return Result.fail(conflict("Registration binding mismatch."))
            }
            if (row.registration_revision === null || String(row.registration_revision) !== req.expected_registration_revision) {
              return Result.fail(conflict("Stale registration_revision."))
            }
            const nextRev = row.registration_revision + 1
            const updated = yield* sql`
              UPDATE push_subscriptions
              SET muted = ${JSON.stringify(req.muted)},
                  registration_revision = ${nextRev},
                  subscription_revision = subscription_revision + 1
              WHERE registration_id = ${req.registration_id}
                AND session_hash = ${session.tokenHash}
                AND registration_revision = ${row.registration_revision}
                AND notice_version = 1
                AND status = 'active'
              RETURNING registration_id
            `
            if (updated.length !== 1) return Result.fail(conflict("Registration changed concurrently."))
            yield* sql`
              UPDATE notice_enrollment_operations
              SET state = 'superseded', receipt_json = NULL
              WHERE namespace = ${req.namespace}
                AND owner_session_hash = ${session.tokenHash}
                AND pairing_id = ${req.pairing_id}
                AND state = 'current'
            `
            const receipt = buildAllowlistedReceipt({
              operationId: req.operation_id,
              registrationId: req.registration_id,
              registrationRevision: String(nextRev),
              namespace: req.namespace,
              pairingId: req.pairing_id,
              recipientFingerprint: req.recipient_fingerprint,
              settlementCapable: row.settlement_capable === 1,
              muted: req.muted,
            })
            yield* sql`
              INSERT INTO notice_enrollment_operations (
                namespace, owner_session_hash, operation_id, operation, pairing_id,
                registration_id, recipient_fingerprint, request_digest, response_status, receipt_json,
                state, expires_at_ms, created_at_ms
              ) VALUES (
                ${req.namespace}, ${session.tokenHash}, ${req.operation_id}, 'mute', ${req.pairing_id},
                ${req.registration_id}, ${req.recipient_fingerprint}, ${reqDigest}, 200, ${JSON.stringify(receipt)},
                'current', ${expiresAtMs}, ${now}
              )
            `
            return Result.succeed(receipt)
          }).pipe(sql.withTransaction, Effect.orDie)
        })

      const recordSessionEndRetirement = (sessionHash: string, enforced: boolean) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const expiresAtMs = yield* sessionAbsEndMs(sessionHash, now)
          const rows = yield* SqlSchema.findAll({
            Request: Schema.Void,
            Result: Schema.Struct({
              registration_id: Schema.NullOr(Schema.String),
              notice_namespace: Schema.NullOr(Schema.String),
              pairing_id: Schema.NullOr(Schema.String),
              recipient_fingerprint: Schema.NullOr(Schema.String),
              passkey_id: Schema.String,
              enrollment_operation_id: Schema.NullOr(Schema.String),
              legacy_device_key_digest: Schema.NullOr(Schema.String),
              device_key: Schema.NullOr(Schema.String),
              notice_version: Schema.Number,
            }),
            execute: () =>
              sql`SELECT registration_id, notice_namespace, pairing_id, recipient_fingerprint,
                         passkey_id, enrollment_operation_id, legacy_device_key_digest, device_key, notice_version
                  FROM push_subscriptions
                  WHERE session_hash = ${sessionHash} AND status != 'staged'`,
          })()
          for (const r of rows) {
            if (r.notice_version === 1 && r.notice_namespace !== null && r.pairing_id !== null) {
              yield* retireV1RowInTx({
                registrationId: r.registration_id,
                namespace: r.notice_namespace,
                pairingId: r.pairing_id,
                recipientFingerprint: r.recipient_fingerprint,
                ownerSessionHash: sessionHash,
                passkeyId: r.passkey_id,
                enrollmentOperationId: r.enrollment_operation_id,
                retiredByOperationId: null,
                legacyDeviceKeyDigest: r.legacy_device_key_digest,
                now,
                expiresAtMs,
                enforced,
              })
            } else if (r.notice_version === 0 && r.device_key !== null) {
              yield* sql`
                INSERT INTO notice_legacy_incarnation_barriers (
                  owner_session_hash, legacy_device_key_digest, removed_at_ms, expires_at_ms
                ) VALUES (
                  ${sessionHash}, ${legacyDeviceKeyDigestOf(r.device_key)}, ${now}, ${expiresAtMs}
                )
                ON CONFLICT (owner_session_hash, legacy_device_key_digest)
                DO UPDATE SET removed_at_ms = ${now}, expires_at_ms = max(expires_at_ms, ${expiresAtMs})
              `
            }
          }
        }).pipe(Effect.orDie)

      const recordAllSessionsEndRetirement = (enforced: boolean) =>
        Effect.gen(function* () {
          const rows = yield* SqlSchema.findAll({
            Request: Schema.Void,
            Result: Schema.Struct({ session_hash: Schema.String }),
            execute: () => sql`SELECT DISTINCT session_hash FROM push_subscriptions WHERE status != 'staged'`,
          })()
          for (const r of rows) {
            yield* recordSessionEndRetirement(r.session_hash, enforced)
          }
        }).pipe(Effect.orDie)

      const recordLegacyRemovalBarrier = (ownerSessionHash: string, deviceKeyB65: string) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const expiresAtMs = yield* sessionAbsEndMs(ownerSessionHash, now)
          yield* sql`
            INSERT INTO notice_legacy_incarnation_barriers (
              owner_session_hash, legacy_device_key_digest, removed_at_ms, expires_at_ms
            ) VALUES (
              ${ownerSessionHash}, ${legacyDeviceKeyDigestOf(deviceKeyB65)}, ${now}, ${expiresAtMs}
            )
            ON CONFLICT (owner_session_hash, legacy_device_key_digest)
            DO UPDATE SET removed_at_ms = ${now}, expires_at_ms = max(expires_at_ms, ${expiresAtMs})
          `
        }).pipe(Effect.orDie)

      const isLegacyKeyReserved = (deviceKeyB65: string) =>
        sql`SELECT 1 FROM notice_legacy_key_reservations
            WHERE legacy_device_key_digest = ${legacyDeviceKeyDigestOf(deviceKeyB65)}
            LIMIT 1`.pipe(
          Effect.map((rows) => rows.length > 0),
          Effect.orDie,
        )

      const isLegacyKeyBlockedForUpgrade = (ownerSessionHash: string, deviceKeyB65: string) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const rows = yield* sql`
            SELECT 1 FROM notice_legacy_incarnation_barriers
            WHERE owner_session_hash = ${ownerSessionHash}
              AND legacy_device_key_digest = ${legacyDeviceKeyDigestOf(deviceKeyB65)}
              AND expires_at_ms > ${now}
            LIMIT 1
          `
          return rows.length > 0
        }).pipe(Effect.orDie)

      const v1BindingForDevice = (registrationId: string, sessionHash: string) =>
        SqlSchema.findAll({
          Request: Schema.Void,
          Result: Schema.Struct({
            notice_namespace: Schema.NullOr(Schema.String),
            pairing_id: Schema.NullOr(Schema.String),
            recipient_fingerprint: Schema.NullOr(Schema.String),
          }),
          execute: () =>
            sql`SELECT notice_namespace, pairing_id, recipient_fingerprint
                FROM push_subscriptions
                WHERE registration_id = ${registrationId}
                  AND session_hash = ${sessionHash}
                  AND notice_version = 1
                  AND status = 'active'
                LIMIT 1`,
        })().pipe(
          Effect.map((rows) => {
            const r = rows[0]
            if (r === undefined || r.notice_namespace === null || r.pairing_id === null || r.recipient_fingerprint === null) {
              return Option.none<V1OwnedDeviceBinding>()
            }
            return Option.some<V1OwnedDeviceBinding>({
              namespace: r.notice_namespace,
              pairing_id: r.pairing_id,
              recipient_fingerprint: r.recipient_fingerprint,
            })
          }),
          Effect.orDie,
        )

      const isV1Row = (registrationId: string) =>
        sql`SELECT 1 FROM push_subscriptions WHERE registration_id = ${registrationId} AND notice_version = 1 AND status != 'staged' LIMIT 1`.pipe(
          Effect.map((rows) => rows.length > 0),
          Effect.orDie,
        )

      const setOrdinaryEligible: SignedNoticeStoreShape["setOrdinaryEligible"] = (registrationId, sessionHash, eligible) =>
        Effect.gen(function* () {
          const rows = yield* SqlSchema.findAll({
            Request: Schema.Void,
            Result: Schema.Struct({
              notice_namespace: Schema.NullOr(Schema.String),
              pairing_id: Schema.NullOr(Schema.String),
              passkey_id: Schema.String,
              device_id: Schema.NullOr(Schema.String),
              enrollment_operation_id: Schema.NullOr(Schema.String),
            }),
            execute: () =>
              sql`UPDATE push_subscriptions
                  SET ordinary_eligible = ${eligible ? 1 : 0}
                  WHERE registration_id = ${registrationId}
                    AND session_hash = ${sessionHash}
                    AND notice_version = 1
                    AND status = 'active'
                  RETURNING notice_namespace, pairing_id, passkey_id, device_id, enrollment_operation_id`,
          })()
          const row = rows[0]
          if (row === undefined) return false
          if (eligible && row.notice_namespace !== null && row.pairing_id !== null) {
            const now = yield* Clock.currentTimeMillis
            const enforced = yield* isEnforcedGate()
            yield* retireSupersededV1RowsInTx({
              namespace: row.notice_namespace,
              pairingId: row.pairing_id,
              passkeyId: row.passkey_id,
              ownerSessionHash: sessionHash,
              sessionDeviceId: row.device_id,
              retiredByOperationId: row.enrollment_operation_id,
              now,
              enforced,
            })
          }
          return true
        }).pipe(sql.withTransaction, Effect.orDie)

      const deactivateRegistration: SignedNoticeStoreShape["deactivateRegistration"] = (registrationId, sessionHash) =>
        sql`UPDATE push_subscriptions
            SET ordinary_eligible = 0, status = 'ended'
            WHERE registration_id = ${registrationId}
              AND session_hash = ${sessionHash}
              AND notice_version = 1
              AND status != 'staged'`.pipe(Effect.asVoid, Effect.orDie)

      const allocateSendSequence = (registrationId: string, sessionHash: string) =>
        SqlSchema.findAll({
          Request: Schema.Void,
          Result: Schema.Struct({ send_sequence: Schema.Number }),
          execute: () =>
            sql`UPDATE push_subscriptions
                SET send_sequence = send_sequence + 1
                WHERE registration_id = ${registrationId}
                  AND session_hash = ${sessionHash}
                  AND notice_version = 1
                  AND status = 'active'
                RETURNING send_sequence`,
        })().pipe(
          Effect.map((rows) => (rows[0] === undefined ? Option.none<bigint>() : Option.some(BigInt(rows[0].send_sequence)))),
          Effect.orDie,
        )

      const SettlementRowSchema = Schema.Struct({
        subscription_id: Schema.String,
        subscription_revision: Schema.Number,
        destination_sha256: Schema.NullOr(Schema.String),
        device_id: Schema.NullOr(Schema.String),
        passkey_id: Schema.String,
        session_binding_id: Schema.NullOr(Schema.String),
        session_hash: Schema.String,
        device_revocation_version: Schema.Number,
        global_signout_epoch: Schema.Number,
        enforcement_generation: Schema.Number,
        ordinary_eligible: Schema.Number,
        status: Schema.String,
        notice_version: Schema.Number,
        settlement_capable: Schema.Number,
        registration_id: Schema.NullOr(Schema.String),
        notice_namespace: Schema.NullOr(Schema.String),
        pairing_id: Schema.NullOr(Schema.String),
        recipient_public_key: Schema.NullOr(Schema.String),
        recipient_fingerprint: Schema.NullOr(Schema.String),
        relay_token: Schema.NullOr(Schema.String),
        relay_expires_at: Schema.NullOr(Schema.Number),
        muted: Schema.String,
        created_at: Schema.Number,
        seen_at: Schema.Number,
        lapse_noticed_at: Schema.NullOr(Schema.Number),
        relay_lapse_noticed_for: Schema.NullOr(Schema.Number),
      })

      const mapSettlementRow = (row: typeof SettlementRowSchema.Type): SettlementRecipient | undefined => {
        if (
          row.registration_id === null ||
          row.notice_namespace === null ||
          row.pairing_id === null ||
          row.recipient_public_key === null ||
          row.recipient_fingerprint === null ||
          row.relay_token === null ||
          row.relay_expires_at === null ||
          row.destination_sha256 === null
        ) {
          return undefined
        }
        return {
          subscriptionId: row.subscription_id,
          subscriptionRevision: String(row.subscription_revision),
          destinationSha256: row.destination_sha256,
          deviceId: row.device_id,
          passkeyId: row.passkey_id,
          sessionBindingId: row.session_binding_id,
          sessionHash: row.session_hash,
          deviceRevocationVersion: String(row.device_revocation_version),
          globalSignoutEpoch: String(row.global_signout_epoch),
          enforcementGeneration: row.enforcement_generation,
          registrationId: row.registration_id,
          namespace: row.notice_namespace,
          pairingId: row.pairing_id,
          recipientPublicKey: row.recipient_public_key,
          recipientFingerprint: row.recipient_fingerprint,
          relayToken: row.relay_token,
          relayExpiresAtS: row.relay_expires_at,
        }
      }

      const listV1Recipients = (namespace: string, nowMs: number, requireSettlementCapable: boolean) =>
        SqlSchema.findAll({
          Request: Schema.Void,
          Result: SettlementRowSchema,
          execute: () =>
            sql`SELECT p.subscription_id, p.subscription_revision, p.destination_sha256,
                       p.device_id, p.passkey_id, p.session_binding_id, p.session_hash,
                       p.device_revocation_version, p.global_signout_epoch,
                       p.enforcement_generation, p.ordinary_eligible, p.status,
                       p.notice_version, p.settlement_capable,
                       p.registration_id, p.notice_namespace, p.pairing_id,
                       p.recipient_public_key, p.recipient_fingerprint,
                       p.relay_token, p.relay_expires_at, p.muted,
                       p.created_at, p.seen_at, p.lapse_noticed_at, p.relay_lapse_noticed_for
                FROM push_subscriptions p
                JOIN gate_meta m ON m.id = 1
                WHERE p.notice_version = 1
                  AND p.status = 'active'
                  AND (${requireSettlementCapable ? 1 : 0} = 0 OR p.settlement_capable = 1)
                  AND p.notice_namespace = ${namespace}
                  AND p.relay_token IS NOT NULL
                  AND p.relay_expires_at * 1000 > ${nowMs}
                  AND p.recipient_public_key IS NOT NULL
                  AND p.passkey_gone_at IS NULL
                  AND p.seen_at > ${nowMs - pushSubscriptionIdleMillis}
                  AND (m.enforcement_generation = 0 OR (
                    p.ordinary_eligible = 1
                    AND p.enforcement_generation = m.enforcement_generation
                    AND p.global_signout_epoch = m.global_signout_epoch
                    AND p.device_id IS NOT NULL
                    AND p.device_id NOT IN (SELECT device_id FROM revoked_devices)
                  ))
                  AND NOT EXISTS (
                    SELECT 1 FROM notice_retired_bindings rb
                    WHERE rb.namespace = p.notice_namespace
                      AND rb.owner_session_hash = p.session_hash
                      AND (rb.registration_id = p.registration_id OR rb.pairing_id = p.pairing_id)
                  )`,
        })().pipe(Effect.orDie)

      const listSettlementRecipients: SignedNoticeStoreShape["listSettlementRecipients"] = (namespace, nowMs) =>
        listV1Recipients(namespace, nowMs, true).pipe(
          Effect.map((rows) => rows.flatMap((row) => {
            const mapped = mapSettlementRow(row)
            return mapped === undefined ? [] : [mapped]
          })),
        )

      const listAlertRecipients: SignedNoticeStoreShape["listAlertRecipients"] = (namespace, nowMs) =>
        listV1Recipients(namespace, nowMs, false).pipe(
          Effect.map((rows) => rows.flatMap((row) => {
            const mapped = mapSettlementRow(row)
            if (mapped === undefined) return []
            const muted: ReadonlyArray<NoticeKind> = Option.getOrElse(decodeMutedKinds(row.muted), () => [])
            return [{ ...mapped, muted }]
          })),
        )

      const listV1LapseRecipients: SignedNoticeStoreShape["listV1LapseRecipients"] = (
        namespace,
        nowMs,
        idleWindowMillis,
        relayWindowMillis,
      ) =>
        listV1Recipients(namespace, nowMs, false).pipe(
          Effect.map((rows) =>
            rows.flatMap((row) => {
              const mapped = mapSettlementRow(row)
              if (mapped === undefined) return []
              const inactivityDeadlineMs =
                row.enforcement_generation >= 1
                  ? Math.min(row.created_at + pushSubscriptionIdleMillis, row.seen_at + pushSubscriptionIdleMillis)
                  : row.seen_at + pushSubscriptionIdleMillis
              const relayDeadlineMs = mapped.relayExpiresAtS * 1000
              const inactivityDue =
                nowMs >= inactivityDeadlineMs - idleWindowMillis &&
                nowMs < inactivityDeadlineMs &&
                (row.enforcement_generation >= 1
                  ? row.lapse_noticed_at === null
                  : row.lapse_noticed_at === null || row.lapse_noticed_at < row.seen_at)
              const relayDue =
                nowMs >= relayDeadlineMs - relayWindowMillis &&
                nowMs < relayDeadlineMs &&
                (row.relay_lapse_noticed_for === null || row.relay_lapse_noticed_for !== mapped.relayExpiresAtS)
              if (!inactivityDue && !relayDue) return []
              const lapseReason: LapseReason = inactivityDue && relayDue ? "both" : inactivityDue ? "inactivity" : "relay"
              const muted: ReadonlyArray<NoticeKind> = Option.getOrElse(decodeMutedKinds(row.muted), () => [])
              return [
                {
                  ...mapped,
                  muted,
                  seenAt: row.seen_at,
                  lapseNoticedAt: row.lapse_noticed_at,
                  relayLapseNoticedFor: row.relay_lapse_noticed_for,
                  lapseReason,
                },
              ]
            }),
          ),
        )

      const markV1LapseNoticed: SignedNoticeStoreShape["markV1LapseNoticed"] = ({
        registrationId,
        sessionHash,
        seenAt,
        relayExpiresAtS,
        reason,
        nowMs,
      }) =>
        Effect.gen(function* () {
          if (reason === "inactivity" || reason === "both") {
            yield* sql`UPDATE push_subscriptions
                       SET lapse_noticed_at = ${nowMs}
                       WHERE registration_id = ${registrationId}
                         AND session_hash = ${sessionHash}
                         AND notice_version = 1
                         AND status = 'active'
                         AND passkey_gone_at IS NULL
                         AND (
                           (enforcement_generation >= 1 AND lapse_noticed_at IS NULL)
                           OR (
                             enforcement_generation < 1
                             AND seen_at = ${seenAt}
                             AND (lapse_noticed_at IS NULL OR lapse_noticed_at < seen_at)
                           )
                         )`
          }
          if (reason === "relay" || reason === "both") {
            yield* sql`UPDATE push_subscriptions
                       SET relay_lapse_noticed_for = ${relayExpiresAtS}
                       WHERE registration_id = ${registrationId}
                         AND session_hash = ${sessionHash}
                         AND notice_version = 1
                         AND status = 'active'
                         AND relay_expires_at = ${relayExpiresAtS}
                         AND passkey_gone_at IS NULL
                         AND (relay_lapse_noticed_for IS NULL OR relay_lapse_noticed_for != ${relayExpiresAtS})`
          }
        }).pipe(sql.withTransaction, Effect.asVoid, Effect.orDie)

      const hasActiveV1AlertRecipients: SignedNoticeStoreShape["hasActiveV1AlertRecipients"] = sql`
        SELECT 1 FROM push_subscriptions
        WHERE notice_version = 1
          AND status = 'active'
          AND passkey_gone_at IS NULL
        LIMIT 1
      `.pipe(
        Effect.map((rows) => rows.length > 0),
        Effect.orDie,
      )

      const recheckV1RecipientBeforeTransmit = (
        recipient: SettlementRecipient,
        nowMs: number,
        requireSettlementCapable: boolean,
      ) =>
        Effect.gen(function* () {
          const retired = yield* sql`
            SELECT 1 FROM notice_retired_bindings
            WHERE namespace = ${recipient.namespace}
              AND owner_session_hash = ${recipient.sessionHash}
              AND (registration_id = ${recipient.registrationId} OR pairing_id = ${recipient.pairingId})
            LIMIT 1
          `.pipe(Effect.orDie)
          if (retired.length > 0) return "retired" as const

          const rows = yield* SqlSchema.findAll({
            Request: Schema.Void,
            Result: SettlementRowSchema,
            execute: () =>
              sql`SELECT p.subscription_id, p.subscription_revision, p.destination_sha256,
                         p.device_id, p.passkey_id, p.session_binding_id, p.session_hash,
                         p.device_revocation_version, p.global_signout_epoch,
                         p.enforcement_generation, p.ordinary_eligible, p.status,
                         p.notice_version, p.settlement_capable,
                         p.registration_id, p.notice_namespace, p.pairing_id,
                         p.recipient_public_key, p.recipient_fingerprint,
                         p.relay_token, p.relay_expires_at, p.muted,
                         p.created_at, p.seen_at, p.lapse_noticed_at, p.relay_lapse_noticed_for
                  FROM push_subscriptions p
                  JOIN gate_meta m ON m.id = 1
                  WHERE p.registration_id = ${recipient.registrationId}
                    AND p.session_hash = ${recipient.sessionHash}
                    AND p.status != 'staged'
                    AND p.passkey_gone_at IS NULL
                    AND p.seen_at > ${nowMs - pushSubscriptionIdleMillis}
                    AND (m.enforcement_generation = 0 OR (
                      p.ordinary_eligible = 1
                      AND p.enforcement_generation = m.enforcement_generation
                      AND p.global_signout_epoch = m.global_signout_epoch
                      AND p.device_id IS NOT NULL
                      AND p.device_id NOT IN (SELECT device_id FROM revoked_devices)
                    ))
                  LIMIT 1`,
          })().pipe(Effect.orDie)
          const row = rows[0]
          if (
            row === undefined ||
            row.notice_version !== 1 ||
            row.status !== "active" ||
            (requireSettlementCapable && row.settlement_capable !== 1) ||
            row.recipient_public_key === null
          ) {
            return "ineligible" as const
          }
          if (
            row.notice_namespace !== recipient.namespace ||
            row.pairing_id !== recipient.pairingId ||
            row.recipient_fingerprint !== recipient.recipientFingerprint ||
            row.relay_token !== recipient.relayToken ||
            String(row.subscription_revision) !== recipient.subscriptionRevision ||
            row.destination_sha256 !== recipient.destinationSha256
          ) {
            return "binding_mismatch" as const
          }
          if (row.relay_expires_at === null || row.relay_expires_at * 1000 <= nowMs) {
            return "token_expired" as const
          }
          return "ok" as const
        })

      const recheckSettlementRecipientBeforeTransmit: SignedNoticeStoreShape["recheckSettlementRecipientBeforeTransmit"] = (
        recipient,
        nowMs,
      ) => recheckV1RecipientBeforeTransmit(recipient, nowMs, true)

      const recheckAlertRecipientBeforeTransmit: SignedNoticeStoreShape["recheckAlertRecipientBeforeTransmit"] = (
        recipient,
        nowMs,
      ) => recheckV1RecipientBeforeTransmit(recipient, nowMs, false)

      const commitWaitingCapture: SignedNoticeStoreShape["commitWaitingCapture"] = (input) =>
        withNamespaceLock(
          Effect.gen(function* () {
            const f = yield* fence.current
            if (f._tag !== "Ready") return Option.none<CapturedWaitingSnapshot>()
            return yield* Effect.gen(function* () {
              const curRows = yield* SqlSchema.findAll({
                Request: Schema.Void,
                Result: Schema.Struct({
                  revision: Schema.String,
                  captured_at_ms: Schema.Number,
                  launch_generation: Schema.NullOr(Schema.String),
                  payload_json: Schema.String,
                }),
                execute: () =>
                  sql`SELECT revision, captured_at_ms, launch_generation, payload_json
                      FROM notice_snapshot_state WHERE id = 1`,
              })()
              const cur = curRows[0]
              // Reject older observations so they never receive a newer revision.
              if (cur !== undefined && input.capturedAtMs < cur.captured_at_ms) {
                return Option.none<CapturedWaitingSnapshot>()
              }
              const nextRev = cur === undefined ? "1" : String(BigInt(cur.revision) + 1n)
              const snapshot: CapturedWaitingSnapshot = {
                revision: nextRev,
                launchGeneration: f.launchGeneration,
                capturedAtMs: input.capturedAtMs,
                count: input.count,
                items: input.items,
                unread: input.unread,
                holding: input.holding,
                partial: input.partial,
              }
              const payloadJson = JSON.stringify(snapshot)
              yield* sql`
                INSERT INTO notice_snapshot_state (id, revision, launch_generation, captured_at_ms, payload_json)
                VALUES (1, ${nextRev}, ${f.launchGeneration}, ${input.capturedAtMs}, ${payloadJson})
                ON CONFLICT (id) DO UPDATE
                SET revision = ${nextRev},
                    launch_generation = ${f.launchGeneration},
                    captured_at_ms = ${input.capturedAtMs},
                    payload_json = ${payloadJson}
              `
              yield* sql`
                UPDATE notice_signing_state SET last_snapshot_revision = ${nextRev} WHERE id = 1
              `
              return Option.some(snapshot)
            }).pipe(sql.withTransaction, Effect.orDie)
          }),
        )

      const latestWaitingCapture = SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ payload_json: Schema.String }),
        execute: () => sql`SELECT payload_json FROM notice_snapshot_state WHERE id = 1`,
      })().pipe(
        Effect.map((rows) => {
          const r = rows[0]
          if (r === undefined) return Option.none<CapturedWaitingSnapshot>()
          const decodedSnap = decodeSnapshot(JSON.parse(r.payload_json))
          if (Option.isNone(decodedSnap)) return Option.none<CapturedWaitingSnapshot>()
          const s = decodedSnap.value
          return Option.some<CapturedWaitingSnapshot>({
            revision: s.revision,
            launchGeneration: s.launchGeneration,
            capturedAtMs: s.capturedAtMs,
            count: s.count,
            items: s.items.filter((x): x is WaitingItem => typeof x === "object" && x !== null && "kind" in x && "id" in x),
            unread: s.unread,
            holding: s.holding,
            partial: s.partial,
          })
        }),
        Effect.orDie,
      )

      const readDecisions: SignedNoticeStoreShape["readDecisions"] = (approvalIds) =>
        Effect.gen(function* () {
          if (approvalIds.length === 0) return []
          const listJson = JSON.stringify(approvalIds)
          const rows = yield* SqlSchema.findAll({
            Request: Schema.Void,
            Result: Schema.Struct({
              id: Schema.String,
              status: Schema.String,
              state: Schema.String,
              approved_at: Schema.NullOr(Schema.Number),
              denied_by_person: Schema.NullOr(Schema.Number),
            }),
            execute: () =>
              sql`SELECT id, status, state, approved_at, denied_by_person
                  FROM approvals
                  WHERE id IN (SELECT value FROM json_each(${listJson}))`,
          })().pipe(Effect.orDie)
          const byId = new Map(rows.map((r) => [r.id, r]))
          return approvalIds.map((id): DecisionEvidence => {
            const row = byId.get(id)
            if (row === undefined) return { approval_id: id, state: "unknown", decided_at_ms: null }
            if (row.status === "pending") return { approval_id: id, state: "pending", decided_at_ms: null }
            let parsedState: typeof ApprovalStateMiniSchema.Type | undefined
            try {
              const p = decodeApprovalStateMini(JSON.parse(row.state))
              if (Option.isSome(p)) parsedState = p.value
            } catch {
              return { approval_id: id, state: "unknown", decided_at_ms: null }
            }
            if (parsedState === undefined) return { approval_id: id, state: "unknown", decided_at_ms: null }
            const tag = parsedState._tag
            const approvedAt = parsedState.approvedAt ?? row.approved_at
            if ((tag === "Approved" || tag === "Consumed") && typeof approvedAt === "number") {
              return { approval_id: id, state: "approved", decided_at_ms: String(Math.trunc(approvedAt)) }
            }
            if ((tag === "Expired" || tag === "Withdrawn") && typeof approvedAt === "number") {
              return { approval_id: id, state: "approved", decided_at_ms: String(Math.trunc(approvedAt)) }
            }
            if (tag === "Denied" && row.denied_by_person === 1 && typeof parsedState.deniedAt === "number") {
              return { approval_id: id, state: "denied", decided_at_ms: String(Math.trunc(parsedState.deniedAt)) }
            }
            if (tag === "Settled" && typeof parsedState.settledAt === "number") {
              const by = parsedState.by
              if (by !== undefined) {
                if (by._tag === "Grant") {
                  return { approval_id: id, state: "settled_grant", decided_at_ms: String(Math.trunc(parsedState.settledAt)) }
                }
                if (by._tag === "Version") {
                  return { approval_id: id, state: "settled_policy", decided_at_ms: String(Math.trunc(parsedState.settledAt)) }
                }
              }
            }
            return { approval_id: id, state: "unknown", decided_at_ms: null }
          })
        })

      const checkWaitingBinding: SignedNoticeStoreShape["checkWaitingBinding"] = (input) =>
        Effect.gen(function* () {
          const rows = yield* SqlSchema.findAll({
            Request: Schema.Void,
            Result: Schema.Struct({
              session_hash: Schema.String,
              passkey_id: Schema.String,
              notice_namespace: Schema.NullOr(Schema.String),
              pairing_id: Schema.NullOr(Schema.String),
              recipient_fingerprint: Schema.NullOr(Schema.String),
              notice_version: Schema.Number,
              status: Schema.String,
              ordinary_eligible: Schema.Number,
              enforcement_generation: Schema.Number,
            }),
            execute: () =>
              sql`SELECT session_hash, passkey_id, notice_namespace, pairing_id, recipient_fingerprint,
                         notice_version, status, ordinary_eligible, enforcement_generation
                  FROM push_subscriptions
                  WHERE registration_id = ${input.registrationId} AND status != 'staged'
                  LIMIT 1`,
          })().pipe(Effect.orDie)
          const row = rows[0]
          if (row === undefined || row.session_hash !== input.session.tokenHash || row.passkey_id !== input.session.passkeyId) {
            return Result.fail(notFound("Registration not found."))
          }
          const f = yield* fence.current
          const signing = yield* readSigningRow().pipe(Effect.orDie)
          const ns =
            f._tag === "Fenced"
              ? (f.namespace ?? (Option.isSome(signing) ? signing.value.namespace : input.namespace))
              : f.namespace
          if (
            f._tag !== "Ready" ||
            Option.isNone(signing) ||
            signing.value.fenced_reason !== null ||
            signing.value.namespace !== f.namespace ||
            row.notice_version !== 1 ||
            row.status !== "active" ||
            (row.enforcement_generation >= 1 && row.ordinary_eligible !== 1) ||
            row.notice_namespace !== input.namespace ||
            row.pairing_id !== input.pairingId ||
            row.recipient_fingerprint !== input.recipientFingerprint ||
            input.knownEpoch === undefined ||
            input.knownKeyId === undefined ||
            input.knownEpoch !== signing.value.active_epoch ||
            input.knownKeyId !== signing.value.active_key_id
          ) {
            return Result.succeed({ mode: "browse" as const, namespace: ns })
          }
          return Result.succeed({
            mode: "versioned" as const,
            namespace: signing.value.namespace,
            epoch: signing.value.active_epoch,
            keyId: signing.value.active_key_id,
            launchGeneration: f.launchGeneration,
          })
        })

      const startRecovery: SignedNoticeStoreShape["startRecovery"] = (req, session, vaultOrigin) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const nowS = BigInt(Math.floor(now / 1000))
          const f = yield* fence.current
          if (f._tag === "Fenced") {
            return Result.fail(unavailable("No active recovery authorization."))
          }
          if (req.namespace !== f.namespace) return Result.fail(notFound("Unknown gate namespace."))
          return yield* withDurableAuthorityWrite(
            sql,
            Effect.gen(function* () {
              if (!(yield* isLiveOwnerSession(session, now))) {
                return Result.fail({ _tag: "Unauthorized", message: "Session is no longer active." } satisfies NoticeStoreError)
              }
              const rows = yield* SqlSchema.findAll({
                Request: Schema.Void,
                Result: Schema.Struct({
                  session_hash: Schema.String,
                  passkey_id: Schema.String,
                  notice_namespace: Schema.NullOr(Schema.String),
                  pairing_id: Schema.NullOr(Schema.String),
                  recipient_fingerprint: Schema.NullOr(Schema.String),
                  registration_revision: Schema.NullOr(Schema.Number),
                  notice_version: Schema.Number,
                  status: Schema.String,
                  ordinary_eligible: Schema.Number,
                  enforcement_generation: Schema.Number,
                }),
                execute: () =>
                  sql`SELECT session_hash, passkey_id, notice_namespace, pairing_id, recipient_fingerprint,
                             registration_revision, notice_version, status, ordinary_eligible, enforcement_generation
                      FROM push_subscriptions
                      WHERE registration_id = ${req.registration_id} AND status != 'staged'
                      LIMIT 1`,
              })()
              const row = rows[0]
              if (row === undefined || row.session_hash !== session.tokenHash || row.passkey_id !== session.passkeyId) {
                return Result.fail(notFound("Registration not found."))
              }
              if (
                row.notice_version !== 1 ||
                row.status !== "active" ||
                (row.enforcement_generation >= 1 && row.ordinary_eligible !== 1) ||
                row.notice_namespace !== req.namespace ||
                row.pairing_id !== req.pairing_id ||
                row.recipient_fingerprint !== req.recipient_fingerprint ||
                row.registration_revision === null ||
                String(row.registration_revision) !== req.registration_revision
              ) {
                return Result.fail(conflict("Registration binding or revision mismatch."))
              }
              const signing = yield* readSigningRow()
              const currentEpoch = Option.isSome(signing) ? BigInt(signing.value.active_epoch) : 0n
              const floor = BigInt(req.retained_epoch_floor)
              const minExternal = f.minEpoch ?? 0n
              const base = currentEpoch > floor ? currentEpoch : floor
              const succEpoch = (base > minExternal ? base : minExternal) + 1n
              const generated = generateP384SigningKey()
              const recoveryId = yield* randomBase64Url(16)
              const expiresAtS = String(nowS + 300n)
              yield* sql`
                INSERT INTO notice_recovery_proposals (
                  recovery_id, ceremony_id, namespace, registration_id, pairing_id,
                  recipient_fingerprint, registration_revision, owner_session_hash, owner_passkey_id,
                  launch_generation, pinned_key_id, retained_epoch_floor, expected_gate_epoch,
                  successor_epoch, successor_key_id, successor_public_key_b97, successor_private_key_pkcs8,
                  signed_change_json, nonce_b16, state, expires_at_s, grant_expires_at_s, committed_at_s, created_at_ms
                ) VALUES (
                  ${recoveryId}, NULL, ${req.namespace}, ${req.registration_id}, ${req.pairing_id},
                  ${req.recipient_fingerprint}, ${req.registration_revision}, ${session.tokenHash}, ${session.passkeyId},
                  ${f.launchGeneration}, ${req.pinned_key_id}, ${req.retained_epoch_floor}, ${String(currentEpoch)},
                  ${String(succEpoch)}, ${generated.keyIdB32}, ${generated.publicKeyB97}, ${generated.privateKeyPkcs8},
                  NULL, NULL, 'pending', ${expiresAtS}, NULL, NULL, ${now}
                )
              `
              return Result.succeed({
                recovery_id: recoveryId,
                vault_url: `${vaultOrigin}/#notice-recovery=${recoveryId}`,
                expires_at_s: expiresAtS,
                successor: {
                  epoch: String(succEpoch),
                  key_id: generated.keyIdB32,
                  public_key: generated.publicKeyB97,
                },
              })
            }).pipe(sql.withTransaction, Effect.orDie),
          )
        })

      const ProposalRow = Schema.Struct({
        recovery_id: Schema.String,
        ceremony_id: Schema.NullOr(Schema.String),
        namespace: Schema.String,
        registration_id: Schema.String,
        pairing_id: Schema.String,
        recipient_fingerprint: Schema.String,
        registration_revision: Schema.String,
        owner_session_hash: Schema.String,
        owner_passkey_id: Schema.String,
        launch_generation: Schema.String,
        pinned_key_id: Schema.String,
        retained_epoch_floor: Schema.String,
        expected_gate_epoch: Schema.String,
        successor_epoch: Schema.String,
        successor_key_id: Schema.String,
        successor_public_key_b97: Schema.String,
        successor_private_key_pkcs8: Schema.Unknown,
        state: Schema.String,
        expires_at_s: Schema.String,
        grant_expires_at_s: Schema.NullOr(Schema.String),
      })

      const verifyOwnerAndBinding = (prop: typeof ProposalRow.Type, now: number) =>
        Effect.gen(function* () {
          const sess = yield* sql`
            SELECT 1 FROM sessions
            WHERE token_hash = ${prop.owner_session_hash}
              AND passkey_id = ${prop.owner_passkey_id}
              AND (published = 1 OR enforcement_generation = 0)
              AND expires_at > ${now}
            LIMIT 1
          `
          if (sess.length !== 1) return false
          const reg = yield* sql`
            SELECT 1 FROM push_subscriptions
            WHERE registration_id = ${prop.registration_id}
              AND session_hash = ${prop.owner_session_hash}
              AND passkey_id = ${prop.owner_passkey_id}
              AND notice_namespace = ${prop.namespace}
              AND pairing_id = ${prop.pairing_id}
              AND recipient_fingerprint = ${prop.recipient_fingerprint}
              AND CAST(registration_revision AS TEXT) = ${prop.registration_revision}
              AND notice_version = 1
              AND status = 'active'
              AND (enforcement_generation = 0 OR ordinary_eligible = 1)
            LIMIT 1
          `
          return reg.length === 1
        })

      const wipeProposalKey = (recoveryId: string, nextState: "expired" | "consumed_refused") =>
        sql`UPDATE notice_recovery_proposals
            SET state = ${nextState}, successor_private_key_pkcs8 = NULL
            WHERE recovery_id = ${recoveryId}`

      const loadRecoveryForVaultBegin: SignedNoticeStoreShape["loadRecoveryForVaultBegin"] = (
        recoveryId,
        ceremonyId,
        nonceB16,
      ) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const nowS = BigInt(Math.floor(now / 1000))
          const f = yield* fence.current
          if (f._tag === "Fenced") return Result.fail(unavailable("No active recovery authorization."))
          return yield* withDurableAuthorityWrite(
            sql,
            Effect.gen(function* () {
              const rows = yield* SqlSchema.findAll({
                Request: Schema.Void,
                Result: ProposalRow,
                execute: () => sql`SELECT * FROM notice_recovery_proposals WHERE recovery_id = ${recoveryId} LIMIT 1`,
              })()
              const prop = rows[0]
              if (prop === undefined) return Result.fail(notFound("Recovery proposal not found."))
              if (prop.state !== "pending") return Result.fail(gone("Recovery proposal is no longer pending."))
              if (BigInt(prop.expires_at_s) <= nowS) {
                yield* wipeProposalKey(recoveryId, "expired")
                return Result.fail(gone("Recovery proposal has expired."))
              }
              if (prop.launch_generation !== f.launchGeneration || prop.namespace !== f.namespace) {
                yield* wipeProposalKey(recoveryId, "consumed_refused")
                return Result.fail(conflict("Recovery proposal belongs to a retired launch generation."))
              }
              if (!(yield* verifyOwnerAndBinding(prop, now))) {
                return Result.fail(conflict("Original owner session or registration binding changed."))
              }
              const signing = yield* readSigningRow()
              const curEpoch = Option.isSome(signing) ? signing.value.active_epoch : "0"
              if (curEpoch !== prop.expected_gate_epoch) {
                return Result.fail(conflict("Gate signing epoch changed since recovery started."))
              }
              const successor: NoticeKeyView = {
                epoch: prop.successor_epoch,
                key_id: prop.successor_key_id,
                public_key: prop.successor_public_key_b97,
              }
              const changeJson = Result.getOrThrow(
                canonicalJson({
                  kind: "notice.recover",
                  nonce: nonceB16,
                  recovery_id: prop.recovery_id,
                  namespace: prop.namespace,
                  registration_id: prop.registration_id,
                  pairing_id: prop.pairing_id,
                  recipient_fingerprint: prop.recipient_fingerprint,
                  registration_revision: prop.registration_revision,
                  launch_generation: prop.launch_generation,
                  pinned_key_id: prop.pinned_key_id,
                  retained_epoch_floor: prop.retained_epoch_floor,
                  expected_gate_epoch: prop.expected_gate_epoch,
                  successor,
                }),
              )
              yield* sql`
                UPDATE notice_recovery_proposals
                SET ceremony_id = ${ceremonyId}, signed_change_json = ${changeJson}, nonce_b16 = ${nonceB16}
                WHERE recovery_id = ${recoveryId} AND state = 'pending'
              `
              return Result.succeed({
                recoveryId: prop.recovery_id,
                signedChangeJson: changeJson,
                namespace: prop.namespace,
                registrationId: prop.registration_id,
                pairingId: prop.pairing_id,
                recipientFingerprint: prop.recipient_fingerprint,
                pinnedKeyId: prop.pinned_key_id,
                successor,
                retainedEpochFloor: prop.retained_epoch_floor,
              })
            }).pipe(sql.withTransaction, Effect.orDie),
          )
        })

      const authorizeRecoveryAfterAssertion: SignedNoticeStoreShape["authorizeRecoveryAfterAssertion"] = ({
        ceremonyId,
        nowS,
        beforeCommitInTx,
      }) =>
        Effect.gen(function* () {
          const now = Number(nowS) * 1000
          const f = yield* fence.current
          if (f._tag === "Fenced") return Result.fail(unavailable("No active recovery authorization."))
          return yield* withDurableAuthorityWrite(
            sql,
            Effect.gen(function* () {
              const rows = yield* SqlSchema.findAll({
                Request: Schema.Void,
                Result: ProposalRow,
                execute: () => sql`SELECT * FROM notice_recovery_proposals WHERE ceremony_id = ${ceremonyId} LIMIT 1`,
              })()
              const prop = rows[0]
              if (prop === undefined) return Result.fail(gone("Recovery ceremony not found."))
              if (prop.state !== "pending") return Result.fail(gone("Recovery ceremony already used."))
              if (BigInt(prop.expires_at_s) <= nowS) {
                yield* wipeProposalKey(prop.recovery_id, "expired")
                return Result.fail(gone("Recovery proposal expired."))
              }
              if (prop.launch_generation !== f.launchGeneration || prop.namespace !== f.namespace) {
                yield* wipeProposalKey(prop.recovery_id, "consumed_refused")
                return Result.fail(conflict("Recovery launch generation changed."))
              }
              if (!(yield* verifyOwnerAndBinding(prop, now))) {
                return Result.fail(conflict("Original owner session or registration binding changed."))
              }
              const signing = yield* readSigningRow()
              const curEpoch = Option.isSome(signing) ? signing.value.active_epoch : "0"
              if (curEpoch !== prop.expected_gate_epoch) {
                return Result.fail(conflict("Gate signing epoch changed."))
              }
              const grantExpiresAtS = String(nowS + 300n)
              const updated = yield* sql`
                UPDATE notice_recovery_proposals
                SET state = 'authorized', grant_expires_at_s = ${grantExpiresAtS}
                WHERE recovery_id = ${prop.recovery_id} AND state = 'pending'
                RETURNING recovery_id
              `
              if (updated.length !== 1) return Result.fail(gone("Recovery ceremony already used."))
              if (beforeCommitInTx !== undefined) {
                yield* beforeCommitInTx.pipe(Effect.provideService(SqlClient.SqlClient, sql))
              }
              return Result.succeed({
                state: "authorized" as const,
                recovery_id: prop.recovery_id,
                expires_at_s: grantExpiresAtS,
              })
            }).pipe(sql.withTransaction, Effect.orDie),
          )
        })

      const getRecoveryStatus: SignedNoticeStoreShape["getRecoveryStatus"] = (recoveryId, session) =>
        withNamespaceLock(
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const nowS = BigInt(Math.floor(now / 1000))
            const f = yield* fence.current
            if (f._tag === "Fenced") return Result.fail(unavailable("No active recovery authorization."))
            const rows = yield* SqlSchema.findAll({
              Request: Schema.Void,
              Result: ProposalRow,
              execute: () => sql`SELECT * FROM notice_recovery_proposals WHERE recovery_id = ${recoveryId} LIMIT 1`,
            })().pipe(Effect.orDie)
            const prop = rows[0]
            if (prop === undefined || prop.owner_session_hash !== session.tokenHash || prop.owner_passkey_id !== session.passkeyId) {
              return Result.fail(notFound("Recovery proposal not found."))
            }
            if (prop.launch_generation !== f.launchGeneration || prop.namespace !== f.namespace) {
              return Result.fail(conflict("Recovery launch generation changed."))
            }
            if (!(yield* verifyOwnerAndBinding(prop, now).pipe(Effect.orDie))) {
              return Result.fail(conflict("Registration binding or owner session changed."))
            }
            if (prop.state === "pending" || prop.state === "authorized") {
              const exp = prop.state === "authorized" ? (prop.grant_expires_at_s ?? prop.expires_at_s) : prop.expires_at_s
              if (BigInt(exp) <= nowS) {
                yield* wipeProposalKey(prop.recovery_id, "expired").pipe(Effect.orDie)
                return Result.fail(gone("Recovery grant has expired."))
              }
              const signing = yield* readSigningRow().pipe(Effect.orDie)
              const curEpoch = Option.isSome(signing) ? signing.value.active_epoch : "0"
              if (curEpoch !== prop.expected_gate_epoch) {
                return Result.fail(conflict("Gate signing epoch changed."))
              }
              return Result.succeed({ state: prop.state, recovery_id: prop.recovery_id, expires_at_s: exp })
            }
            if (prop.state === "committed") {
              // Final-publication check: verify exact successor is STILL the active key & epoch!
              const signing = yield* readSigningRow().pipe(Effect.orDie)
              if (
                Option.isNone(signing) ||
                signing.value.active_key_id !== prop.successor_key_id ||
                signing.value.active_epoch !== prop.successor_epoch
              ) {
                return Result.fail(conflict("Recovered signing key has been superseded."))
              }
              return Result.succeed({
                state: "committed" as const,
                recovery_id: prop.recovery_id,
                namespace: prop.namespace,
                registration_id: prop.registration_id,
                pairing_id: prop.pairing_id,
                recipient_fingerprint: prop.recipient_fingerprint,
                registration_revision: prop.registration_revision,
                current: {
                  epoch: prop.successor_epoch,
                  key_id: prop.successor_key_id,
                  public_key: prop.successor_public_key_b97,
                },
              })
            }
            return Result.fail(gone("Recovery proposal is no longer active."))
          }),
        )

      const redeemRecovery: SignedNoticeStoreShape["redeemRecovery"] = (req, session, beforePublish) =>
        Effect.gen(function* () {
          const promote = yield* withNamespaceLock(
            Effect.gen(function* () {
              const now = yield* Clock.currentTimeMillis
              const nowS = BigInt(Math.floor(now / 1000))
              const f = yield* fence.current
              if (f._tag === "Fenced") return Result.fail(unavailable("No active recovery authorization."))
              return yield* withDurableAuthorityWrite(
                sql,
                Effect.gen(function* () {
                  const rows = yield* SqlSchema.findAll({
                    Request: Schema.Void,
                    Result: ProposalRow,
                    execute: () => sql`SELECT * FROM notice_recovery_proposals WHERE recovery_id = ${req.recovery_id} LIMIT 1`,
                  })()
                  const prop = rows[0]
                  if (prop === undefined || prop.owner_session_hash !== session.tokenHash || prop.owner_passkey_id !== session.passkeyId) {
                    return Result.fail(notFound("Recovery proposal not found."))
                  }
                  if (prop.state !== "authorized") {
                    return Result.fail(gone("Recovery grant is missing, already consumed, or expired."))
                  }
                  if (prop.grant_expires_at_s === null || BigInt(prop.grant_expires_at_s) <= nowS) {
                    yield* wipeProposalKey(prop.recovery_id, "expired")
                    return Result.fail(gone("Recovery grant has expired."))
                  }
                  if (
                    prop.launch_generation !== f.launchGeneration ||
                    prop.namespace !== f.namespace ||
                    prop.namespace !== req.namespace ||
                    prop.registration_id !== req.registration_id ||
                    prop.pairing_id !== req.pairing_id ||
                    prop.recipient_fingerprint !== req.recipient_fingerprint ||
                    prop.registration_revision !== req.registration_revision ||
                    prop.successor_key_id !== req.proposed_key_id ||
                    prop.successor_epoch !== req.proposed_epoch
                  ) {
                    return Result.fail(conflict("Recovery tuple or launch generation mismatch."))
                  }
                  if (!(yield* verifyOwnerAndBinding(prop, now))) {
                    return Result.fail(conflict("Owner session or registration binding changed."))
                  }
                  const signing = yield* readSigningRow()
                  const curEpoch = Option.isSome(signing) ? signing.value.active_epoch : "0"
                  if (curEpoch !== prop.expected_gate_epoch) {
                    return Result.fail(conflict("Gate signing epoch changed."))
                  }
                  if (BigInt(prop.successor_epoch) <= BigInt(prop.retained_epoch_floor)) {
                    return Result.fail(conflict("Proposed epoch does not exceed retained floor."))
                  }
                  const rawKey = toUint8(prop.successor_private_key_pkcs8)
                  if (
                    rawKey === undefined ||
                    loadValidatedP384PrivateKey(rawKey, prop.successor_public_key_b97, prop.successor_key_id) === undefined
                  ) {
                    yield* wipeProposalKey(prop.recovery_id, "consumed_refused")
                    return Result.fail(unavailable("Stored successor signing key failed P-384 validation."))
                  }
                  // Atomically consume grant, wipe private key from proposal, and promote successor key!
                  const consumed = yield* sql`
                    UPDATE notice_recovery_proposals
                    SET state = 'committed', committed_at_s = ${String(nowS)}, successor_private_key_pkcs8 = NULL
                    WHERE recovery_id = ${prop.recovery_id} AND state = 'authorized'
                    RETURNING recovery_id
                  `
                  if (consumed.length !== 1) {
                    return Result.fail(gone("Recovery grant was already consumed."))
                  }
                  yield* sql`
                    INSERT INTO notice_signing_state (
                      id, namespace, active_epoch, active_key_id, public_key_b97, private_key_pkcs8,
                      last_snapshot_revision, fenced_reason, updated_at
                    ) VALUES (
                      1, ${prop.namespace}, ${prop.successor_epoch}, ${prop.successor_key_id},
                      ${prop.successor_public_key_b97}, ${rawKey}, '0', NULL, ${now}
                    )
                    ON CONFLICT (id) DO UPDATE
                    SET namespace = ${prop.namespace},
                        active_epoch = ${prop.successor_epoch},
                        active_key_id = ${prop.successor_key_id},
                        public_key_b97 = ${prop.successor_public_key_b97},
                        private_key_pkcs8 = ${rawKey},
                        fenced_reason = NULL,
                        updated_at = ${now}
                  `
                  return Result.succeed({
                    state: "committed" as const,
                    recovery_id: prop.recovery_id,
                    namespace: prop.namespace,
                    registration_id: prop.registration_id,
                    pairing_id: prop.pairing_id,
                    recipient_fingerprint: prop.recipient_fingerprint,
                    registration_revision: prop.registration_revision,
                    current: {
                      epoch: prop.successor_epoch,
                      key_id: prop.successor_key_id,
                      public_key: prop.successor_public_key_b97,
                    },
                  })
                }).pipe(sql.withTransaction, Effect.orDie),
              )
            }),
          )
          if (Result.isFailure(promote)) return promote
          // Optional test hook simulating a response held after promotion commits and before handoff.
          if (beforePublish !== undefined) yield* beforePublish()
          // Final publication recheck ordered under namespaceLock against subsequent promotions!
          return yield* withNamespaceLock(
            Effect.gen(function* () {
              const now = yield* Clock.currentTimeMillis
              const f = yield* fence.current
              if (f._tag === "Fenced" || f.launchGeneration !== (yield* SqlSchema.findAll({
                Request: Schema.Void,
                Result: Schema.Struct({ launch_generation: Schema.String }),
                execute: () => sql`SELECT launch_generation FROM notice_recovery_proposals WHERE recovery_id = ${req.recovery_id} LIMIT 1`,
              })().pipe(Effect.orDie))[0]?.launch_generation) {
                return Result.fail(conflict("Launch generation changed before response handoff."))
              }
              const signing = yield* readSigningRow().pipe(Effect.orDie)
              if (
                Option.isNone(signing) ||
                signing.value.active_key_id !== promote.success.current.key_id ||
                signing.value.active_epoch !== promote.success.current.epoch
              ) {
                return Result.fail(conflict("Recovered signing key was superseded before response handoff."))
              }
              const propRows = yield* SqlSchema.findAll({
                Request: Schema.Void,
                Result: ProposalRow,
                execute: () => sql`SELECT * FROM notice_recovery_proposals WHERE recovery_id = ${req.recovery_id} LIMIT 1`,
              })().pipe(Effect.orDie)
              const prop = propRows[0]
              if (prop === undefined || !(yield* verifyOwnerAndBinding(prop, now).pipe(Effect.orDie))) {
                return Result.fail(conflict("Owner session or registration binding changed before response handoff."))
              }
              return promote
            }),
          )
        })

      const wipeExpiredProposals = Effect.gen(function* () {
        const nowS = String(BigInt(Math.floor((yield* Clock.currentTimeMillis) / 1000)))
        yield* sql`
          UPDATE notice_recovery_proposals
          SET state = 'expired', successor_private_key_pkcs8 = NULL
          WHERE successor_private_key_pkcs8 IS NOT NULL
            AND (
              (state = 'pending' AND CAST(expires_at_s AS INTEGER) <= CAST(${nowS} AS INTEGER))
              OR (state = 'authorized' AND CAST(COALESCE(grant_expires_at_s, expires_at_s) AS INTEGER) <= CAST(${nowS} AS INTEGER))
              OR state IN ('committed', 'expired', 'consumed_refused')
            )
        `.pipe(Effect.orDie)
      })

      return SignedNoticeStore.of({
        withNamespaceLock,
        ensureSigningKey,
        rotateSigningKey,
        loadActiveKey,
        discovery,
        register,
        getRegistrationReceipt,
        unregister,
        setMuted,
        recordSessionEndRetirement,
        recordAllSessionsEndRetirement,
        recordLegacyRemovalBarrier,
        isLegacyKeyReserved,
        isLegacyKeyBlockedForUpgrade,
        v1BindingForDevice,
        isV1Row,
        setOrdinaryEligible,
        deactivateRegistration,
        allocateSendSequence,
        listSettlementRecipients,
        listAlertRecipients,
        listV1LapseRecipients,
        markV1LapseNoticed,
        hasActiveV1AlertRecipients,
        recheckSettlementRecipientBeforeTransmit,
        recheckAlertRecipientBeforeTransmit,
        commitWaitingCapture,
        latestWaitingCapture,
        readDecisions,
        checkWaitingBinding,
        startRecovery,
        loadRecoveryForVaultBegin,
        authorizeRecoveryAfterAssertion,
        getRecoveryStatus,
        redeemRecovery,
        wipeExpiredProposals,
      })
    }),
  )
}
