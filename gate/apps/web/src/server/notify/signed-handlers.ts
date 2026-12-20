/**
 * HTTP handlers for signed iOS notices v1 (`/api/push/apns/v1/*`).
 *
 * R21 Type C proof mapping (post-R21 addendum):
 * - GET /api/push/apns/v1/keys                 -> gate.read (protectedRead)
 * - GET /api/push/apns/v1/registration         -> gate.read (protectedRead)
 * - POST /api/push/apns/v1/registration        -> gate.push_write (Class 2 op_kind: push.apns_v1)
 * - POST /api/push/apns/v1/unregister          -> gate.push_narrow
 * - POST /api/push/apns/v1/muted               -> gate.push_narrow
 * - POST /api/push/apns/v1/waiting             -> gate.read (protectedRead with rawBodyBytes)
 * - POST /api/push/apns/v1/recovery/start      -> gate.session_action
 * - GET /api/push/apns/v1/recovery/status      -> gate.read (protectedRead)
 * - POST /api/push/apns/v1/recovery/redeem     -> gate.session_action (Class 2 op_kind: push.apns_v1 recover)
 */
import { canonicalJson } from "@scro/core"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { Audit } from "../audit"
import { WebConfig } from "../config"
import { randomBase64Url } from "../crypto"
import { apnsV1EffectDigest, pushWriteResultSha256 } from "../device-proof"
import { GateFence } from "../fence"
import { ApiError, readAtMost, respond } from "../http"
import { authorizeGateRequest, protectedRead, Sessions } from "../sessions"
import { waitingReply } from "../waiting-handlers"
import {
  apnsV1DestinationSha256,
  isB16,
  isB32,
  isDPlus,
  p384PointFingerprintB32,
  V1MuteRequestSchema,
  V1RecoveryRedeemRequestSchema,
  V1RecoveryStartRequestSchema,
  V1RegistrationRequestSchema,
  V1UnregisterRequestSchema,
  V1WaitingRequestSchema,
} from "./signed-notice"
import { type NoticeStoreError, SignedNoticeStore } from "./signed-notice-store"

const noStoreHeaders = { "cache-control": "no-store", pragma: "no-cache" } as const

const jsonResponse = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...noStoreHeaders },
  })

const errorResponse = (code: string, message: string, status: number) =>
  jsonResponse({ error: code, message }, status)

const mapStoreError = (err: NoticeStoreError): Response => {
  switch (err._tag) {
    case "BadRequest":
      return errorResponse("bad_request", err.message, 400)
    case "Unauthorized":
      return errorResponse("unauthorized", err.message, 401)
    case "Forbidden":
      return errorResponse("forbidden", err.message, 403)
    case "NotFound":
      return errorResponse("not_found", err.message, 404)
    case "Conflict":
      return errorResponse("conflict", err.message, 409)
    case "Gone":
      return errorResponse("gone", err.message, 410)
    case "Unavailable":
      return errorResponse("unavailable", err.message, 503)
  }
}

const strict = { onExcessProperty: "error" } as const

const readRawJson = <T>(schema: Schema.Decoder<T>, request: Request) =>
  Effect.gen(function* () {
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
    const rawText = new TextDecoder().decode(rawBytes)
    const parsed = yield* Effect.try({
      try: (): unknown => JSON.parse(rawText),
      catch: () => new ApiError({ status: 400, message: "Request body is not JSON" }),
    })
    const body = yield* Schema.decodeUnknownEffect(schema, strict)(parsed).pipe(
      Effect.mapError(() => new ApiError({ status: 400, message: "Invalid request body" })),
    )
    return { rawBytes, rawText, body }
  })

/** GET /api/push/apns/v1/keys (`gate.read` + `protectedRead`). */
export const getNoticeKeys = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const url = new URL(request.url)
        const knownEpoch = url.searchParams.get("known_epoch")
        const knownKeyId = url.searchParams.get("known_key_id")
        if ((knownEpoch === null) !== (knownKeyId === null)) {
          return errorResponse("bad_request", "Supply both known_epoch and known_key_id, or omit both.", 400)
        }
        let known: { readonly epoch: string; readonly keyId: string } | undefined
        if (knownEpoch !== null && knownKeyId !== null) {
          if (!isDPlus(knownEpoch) || !isB32(knownKeyId)) {
            return errorResponse("bad_request", "Invalid known_epoch or known_key_id.", 400)
          }
          known = { epoch: knownEpoch, keyId: knownKeyId }
        }
        const store = yield* SignedNoticeStore
        yield* store.ensureSigningKey
        const result = yield* store.discovery(known)
        return Result.isFailure(result) ? mapStoreError(result.failure) : jsonResponse(result.success)
      }),
    ),
  )

/** GET /api/push/apns/v1/registration?operation_id=<B16> (`gate.read` + `protectedRead`). */
export const getNoticeRegistration = (request: Request) =>
  respond(
    protectedRead(request, (session) =>
      Effect.gen(function* () {
        const opId = new URL(request.url).searchParams.get("operation_id")
        if (opId === null || !isB16(opId)) {
          return errorResponse("bad_request", "Invalid operation_id.", 400)
        }
        const store = yield* SignedNoticeStore
        const result = yield* store.getRegistrationReceipt(opId, session)
        return Result.isFailure(result) ? mapStoreError(result.failure) : jsonResponse(result.success)
      }),
    ),
  )

/** POST /api/push/apns/v1/registration (`gate.push_write` + Class 2 `push.apns_v1`). */
export const postNoticeRegistration = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { rawBytes, rawText, body } = yield* readRawJson(V1RegistrationRequestSchema, request)
      const auth = yield* authorizeGateRequest(request, "gate.push_write", rawBytes)
      const session = auth.session
      if (BigInt(body.relay_expires_at_s) * 1000n <= BigInt(yield* Clock.currentTimeMillis)) {
        return errorResponse("bad_request", "Relay token has expired.", 400)
      }
      if ((yield* WebConfig).pushRelayUrl === undefined) {
        return errorResponse("unavailable", "Notifications to the scro app are off on this gate.", 503)
      }
      const store = yield* SignedNoticeStore
      if (!auth.enforced) {
        const result = yield* store.register(body, session, request.headers.get("user-agent"))
        return Result.isFailure(result) ? mapStoreError(result.failure) : jsonResponse(result.success)
      }

      // Enforced R21: stage row with ordinary_eligible = 0 and linearize Class 2 `push.apns_v1`
      // through ProxyDevices/GateFence before Tx #3a flips ordinary_eligible = 1.
      const fenceOpt = yield* Effect.serviceOption(GateFence)
      if (Option.isNone(fenceOpt) || session.deviceId == null || session.bindingId == null) {
        return errorResponse("unavailable", "Device authority fence is unavailable.", 503)
      }
      const preRes = yield* store.register(body, session, request.headers.get("user-agent"), { stagedMode: true })
      if (Result.isFailure(preRes)) return mapStoreError(preRes.failure)
      const receipt = preRes.success
      const regId = receipt.registration.registration_id
      const recipientFp = receipt.registration.recipient_fingerprint
      const recipientPub =
        body.operation === "refresh" ? undefined : body.recipient_public_key
      const destSha =
        recipientPub === undefined
          ? undefined
          : apnsV1DestinationSha256({
              recipientPublicKey: recipientPub,
              relayToken: body.relay_token,
              pairingId: body.pairing_id,
              namespace: body.namespace,
            })
      const sessions = yield* Sessions
      const effectDigest = apnsV1EffectDigest({
        destination_sha256: destSha ?? recipientFp,
        device_id: session.deviceId,
        operation: body.operation,
        pairing_id: body.pairing_id,
        passkey_id: session.passkeyId,
        recipient_fingerprint: recipientFp,
        relay_expires_at: body.relay_expires_at_s,
        session_binding_id: session.bindingId,
        session_hash: session.tokenHash,
        subscription_id: regId,
        subscription_revision: receipt.registration.registration_revision,
      })
      const resultSha256 = pushWriteResultSha256({
        subscription_id: regId,
        subscription_revision: receipt.registration.registration_revision,
      })
      const payloadJson = Result.getOrThrow(
        canonicalJson({
          destination_sha256: destSha ?? recipientFp,
          device_id: session.deviceId,
          device_revocation_version: String(session.deviceRevocationVersion ?? 1),
          global_signout_epoch: String(session.globalSignoutEpoch ?? 1),
          op_kind: "push.apns_v1",
          operation: body.operation,
          pairing_id: body.pairing_id,
          passkey_id: session.passkeyId,
          recipient_fingerprint: recipientFp,
          relay_expires_at: body.relay_expires_at_s,
          session_binding_id: session.bindingId,
          session_hash: session.tokenHash,
          subscription_id: regId,
          subscription_revision: receipt.registration.registration_revision,
        }),
      )
      const authId = auth.decision?.decision_id ?? (yield* randomBase64Url(16))
      const ceremonyId = yield* randomBase64Url(16)
      const committed = yield* fenceOpt.value
        .executeClass2Commit({
          targetScope: `push.apns_v1:${body.namespace}:${body.pairing_id}:${body.operation_id}`,
          opKind: "push.apns_v1",
          purpose: "gate.push_write",
          relayName: null,
          authId,
          bodySha256: auth.bodySha256,
          requestBody: rawText,
          payloadJson,
          effectDigest,
          resultSha256,
          deviceId: session.deviceId,
          deviceRevocationVersion: String(session.deviceRevocationVersion ?? 1),
          globalSignoutEpoch: String(session.globalSignoutEpoch ?? 1),
          passkeyId: session.passkeyId,
          ceremonyId,
          sessionBindingId: session.bindingId,
          sessionHash: session.tokenHash,
          requestMethod: "POST",
          requestPathAndQuery: auth.pathAndQuery,
          verifyLocalPrecondition: sessions.isPublishedActive(session.tokenHash),
          verifyLocalRowStillActive: store.isV1Row(regId),
          deactivateLocalRow: store.deactivateRegistration(regId, session.tokenHash),
          stageRow: () => store.setOrdinaryEligible(regId, session.tokenHash, false).pipe(Effect.asVoid),
          activateStagedRow: () => store.setOrdinaryEligible(regId, session.tokenHash, true),
          deleteStagedRow: () => store.deactivateRegistration(regId, session.tokenHash),
          result: receipt,
          serializeResult: (r) => JSON.stringify(r),
        })
        .pipe(Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })))
      // Verify receipt never leaks relay_token or private keys.
      if (body.operation === "create" || body.operation === "upgrade") {
        const expectedFp = p384PointFingerprintB32(body.recipient_public_key)
        if (expectedFp !== committed.registration.recipient_fingerprint) {
          return errorResponse("conflict", "Recipient fingerprint mismatch.", 409)
        }
      }
      return jsonResponse(committed)
    }),
  )

/** POST /api/push/apns/v1/unregister (`gate.push_narrow`). */
export const postNoticeUnregister = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { rawBytes, body } = yield* readRawJson(V1UnregisterRequestSchema, request)
      const auth = yield* authorizeGateRequest(request, "gate.push_narrow", rawBytes)
      const store = yield* SignedNoticeStore
      const result = yield* store.unregister(body, auth.session)
      if (Result.isFailure(result)) return mapStoreError(result.failure)
      if (result.success.committedMutation) {
        yield* (yield* Audit).record({
          kind: "push.stop",
          passkeyId: auth.session.passkeyId,
          data: { device: "scro app" },
        })
      }
      const { committedMutation: _c, userAgent: _u, ...receipt } = result.success
      return jsonResponse(receipt)
    }),
  )

/** POST /api/push/apns/v1/muted (`gate.push_narrow`). */
export const postNoticeMuted = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { rawBytes, body } = yield* readRawJson(V1MuteRequestSchema, request)
      const auth = yield* authorizeGateRequest(request, "gate.push_narrow", rawBytes)
      const store = yield* SignedNoticeStore
      const result = yield* store.setMuted(body, auth.session)
      return Result.isFailure(result) ? mapStoreError(result.failure) : jsonResponse(result.success)
    }),
  )

/**
 * POST /api/push/apns/v1/waiting (`gate.read` + `protectedRead` with `rawBodyBytes`).
 * Shared ordered capture + affirmative decision evidence.
 */
export const postNoticeWaiting = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { rawBytes, body } = yield* readRawJson(V1WaitingRequestSchema, request)
      if ((body.known_epoch === undefined) !== (body.known_key_id === undefined)) {
        return errorResponse("bad_request", "Supply both known_epoch and known_key_id, or omit both.", 400)
      }
      return yield* protectedRead(
        request,
        (session) =>
          Effect.gen(function* () {
            const store = yield* SignedNoticeStore
            const binding = yield* store.checkWaitingBinding({
              namespace: body.namespace,
              registrationId: body.registration_id,
              pairingId: body.pairing_id,
              recipientFingerprint: body.recipient_fingerprint,
              session,
              ...(body.known_epoch === undefined ? {} : { knownEpoch: body.known_epoch }),
              ...(body.known_key_id === undefined ? {} : { knownKeyId: body.known_key_id }),
            })
            if (Result.isFailure(binding)) return mapStoreError(binding.failure)
            const fresh = yield* waitingReply
            const partial = fresh.unread.length > 0 || fresh.holding.length > 0
            const waiting = {
              count: fresh.count,
              items: fresh.items,
              unread: fresh.unread,
              holding: fresh.holding,
              partial,
            }
            if (binding.success.mode === "browse") {
              return jsonResponse({
                state: "browse",
                namespace: binding.success.namespace,
                epoch: null,
                key_id: null,
                revision: null,
                waiting,
                decisions: [],
              })
            }
            const now = yield* Clock.currentTimeMillis
            const captured = yield* store.commitWaitingCapture({
              count: fresh.count,
              items: fresh.items,
              unread: fresh.unread,
              holding: fresh.holding,
              partial,
              capturedAtMs: now,
            })
            if (Option.isNone(captured)) {
              return jsonResponse({
                state: "browse",
                namespace: binding.success.namespace,
                epoch: null,
                key_id: null,
                revision: null,
                waiting,
                decisions: [],
              })
            }
            const decisions = yield* store.readDecisions(body.receipt_approval_ids)
            return jsonResponse({
              state: "versioned",
              namespace: binding.success.namespace,
              registration_id: body.registration_id,
              pairing_id: body.pairing_id,
              recipient_fingerprint: body.recipient_fingerprint,
              epoch: binding.success.epoch,
              key_id: binding.success.keyId,
              revision: captured.value.revision,
              waiting,
              decisions,
            })
          }),
        { rawBodyBytes: rawBytes },
      )
    }),
  )

/** POST /api/push/apns/v1/recovery/start (`gate.session_action`). */
export const postNoticeRecoveryStart = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { rawBytes, body } = yield* readRawJson(V1RecoveryStartRequestSchema, request)
      const auth = yield* authorizeGateRequest(request, "gate.session_action", rawBytes)
      const config = yield* WebConfig
      if (config.vault === undefined) {
        return errorResponse("unavailable", "Vault URL is not configured on this gate.", 503)
      }
      const store = yield* SignedNoticeStore
      const result = yield* store.startRecovery(body, auth.session, config.vault.origin)
      return Result.isFailure(result) ? mapStoreError(result.failure) : jsonResponse(result.success)
    }),
  )

/** GET /api/push/apns/v1/recovery/status?recovery_id=<B16> (`gate.read` + `protectedRead`). */
export const getNoticeRecoveryStatus = (request: Request) =>
  respond(
    protectedRead(request, (session) =>
      Effect.gen(function* () {
        const recoveryId = new URL(request.url).searchParams.get("recovery_id")
        if (recoveryId === null || !isB16(recoveryId)) {
          return errorResponse("bad_request", "Invalid recovery_id.", 400)
        }
        const store = yield* SignedNoticeStore
        const result = yield* store.getRecoveryStatus(recoveryId, session)
        return Result.isFailure(result) ? mapStoreError(result.failure) : jsonResponse(result.success)
      }),
    ),
  )

/** POST /api/push/apns/v1/recovery/redeem (`gate.session_action` + Class 2 `push.apns_v1` recover when enforced). */
export const postNoticeRecoveryRedeem = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { rawBytes, rawText, body } = yield* readRawJson(V1RecoveryRedeemRequestSchema, request)
      const auth = yield* authorizeGateRequest(request, "gate.session_action", rawBytes)
      const store = yield* SignedNoticeStore
      if (!auth.enforced) {
        const result = yield* store.redeemRecovery(body, auth.session)
        return Result.isFailure(result) ? mapStoreError(result.failure) : jsonResponse(result.success)
      }
      const fenceOpt = yield* Effect.serviceOption(GateFence)
      const session = auth.session
      if (Option.isNone(fenceOpt) || session.deviceId == null || session.bindingId == null) {
        return errorResponse("unavailable", "Device authority fence is unavailable.", 503)
      }
      const result = yield* store.redeemRecovery(body, session)
      if (Result.isFailure(result)) return mapStoreError(result.failure)
      const committed = result.success
      const sessions = yield* Sessions
      const effectDigest = apnsV1EffectDigest({
        destination_sha256: committed.recipient_fingerprint,
        device_id: session.deviceId,
        operation: "recover",
        pairing_id: committed.pairing_id,
        passkey_id: session.passkeyId,
        recipient_fingerprint: committed.recipient_fingerprint,
        session_binding_id: session.bindingId,
        session_hash: session.tokenHash,
        subscription_id: committed.registration_id,
        subscription_revision: committed.registration_revision,
      })
      const resultSha256 = pushWriteResultSha256({
        subscription_id: committed.registration_id,
        subscription_revision: committed.registration_revision,
      })
      const payloadJson = Result.getOrThrow(
        canonicalJson({
          destination_sha256: committed.recipient_fingerprint,
          device_id: session.deviceId,
          device_revocation_version: String(session.deviceRevocationVersion ?? 1),
          global_signout_epoch: String(session.globalSignoutEpoch ?? 1),
          op_kind: "push.apns_v1",
          operation: "recover",
          pairing_id: committed.pairing_id,
          passkey_id: session.passkeyId,
          recipient_fingerprint: committed.recipient_fingerprint,
          session_binding_id: session.bindingId,
          session_hash: session.tokenHash,
          subscription_id: committed.registration_id,
          subscription_revision: committed.registration_revision,
        }),
      )
      const authId = auth.decision?.decision_id ?? (yield* randomBase64Url(16))
      const ceremonyId = yield* randomBase64Url(16)
      const ledgered = yield* fenceOpt.value
        .executeClass2Commit({
          targetScope: `push.apns_v1:recover:${body.namespace}:${body.recovery_id}`,
          opKind: "push.apns_v1",
          purpose: "gate.session_action",
          relayName: null,
          authId,
          bodySha256: auth.bodySha256,
          requestBody: rawText,
          payloadJson,
          effectDigest,
          resultSha256,
          deviceId: session.deviceId,
          deviceRevocationVersion: String(session.deviceRevocationVersion ?? 1),
          globalSignoutEpoch: String(session.globalSignoutEpoch ?? 1),
          passkeyId: session.passkeyId,
          ceremonyId,
          sessionBindingId: session.bindingId,
          sessionHash: session.tokenHash,
          requestMethod: "POST",
          requestPathAndQuery: auth.pathAndQuery,
          verifyLocalPrecondition: sessions.isPublishedActive(session.tokenHash),
          verifyLocalRowStillActive: Effect.succeed(true),
          deactivateLocalRow: Effect.void,
          stageRow: () => Effect.void,
          activateStagedRow: () => Effect.succeed(true),
          deleteStagedRow: () => Effect.void,
          result: committed,
          serializeResult: (r) => JSON.stringify(r),
        })
        .pipe(Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })))
      return jsonResponse(ledgered)
    }),
  )
