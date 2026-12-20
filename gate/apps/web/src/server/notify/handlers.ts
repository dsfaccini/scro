import { canonicalJson } from "@scro/core"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { MuteRequest, StopDeviceRequest, UnsubscribeRequest } from "../../lib/approval-api"
import { deviceName } from "../../lib/device"
import { Audit } from "../audit"
import { WebConfig } from "../config"
import { randomBase64Url, sha256Base64Url } from "../crypto"
import { parseStrictJsonObject, pushApnsEffectDigest, pushSubscribeEffectDigest, pushWriteResultSha256 } from "../device-proof"
import { GateFence, type PendingCommitRecord } from "../fence"
import { ApiError, readAtMost, respond } from "../http"
import { authorizeGateRequest, protectedRead, Sessions } from "../sessions"
import {
  ApnsMuteRequest,
  ApnsRegistration,
  ApnsUnregistration,
  passkeyGoneAlertsMillis,
  type PushDevice,
  PushSubscriptionJson,
  PushSubscriptions,
} from "./push-subscriptions"
import { VapidKeys } from "./vapid"

const matchDurablePendingPush = (
  row: PendingCommitRecord,
  expected: {
    readonly opKind: "push.subscribe" | "push.apns"
    readonly destinationSha256: string
    readonly deviceId: string
    readonly passkeyId: string
    readonly sessionBindingId: string
    readonly sessionHash: string
    readonly relayExpiresAt?: string
  },
):
  | {
      readonly commitId: string
      readonly subscriptionId: string
      readonly subscriptionRevision: number
      readonly authId?: string
      readonly ceremonyId?: string
    }
  | undefined => {
  if (
    row.op_kind !== expected.opKind ||
    row.device_id !== expected.deviceId ||
    row.passkey_id !== expected.passkeyId
  ) {
    return undefined
  }
  const parsed = parseStrictJsonObject(row.payload_json)
  if (parsed === undefined) return undefined
  if (
    parsed.op_kind !== expected.opKind ||
    parsed.destination_sha256 !== expected.destinationSha256 ||
    parsed.device_id !== expected.deviceId ||
    parsed.passkey_id !== expected.passkeyId ||
    parsed.session_binding_id !== expected.sessionBindingId ||
    parsed.session_hash !== expected.sessionHash
  ) {
    return undefined
  }
  if (expected.relayExpiresAt !== undefined && String(parsed.relay_expires_at ?? "") !== expected.relayExpiresAt) {
    return undefined
  }
  const subId = typeof parsed.subscription_id === "string" && parsed.subscription_id.length > 0 ? parsed.subscription_id : undefined
  const rawRev = parsed.subscription_revision
  const subRev = typeof rawRev === "string" || typeof rawRev === "number" ? Number(rawRev) : Number.NaN
  if (subId === undefined || !Number.isSafeInteger(subRev) || subRev < 1) return undefined
  return {
    commitId: row.commit_id,
    subscriptionId: subId,
    subscriptionRevision: subRev,
    ...(row.auth_id === null ? {} : { authId: row.auth_id }),
    ...(row.ceremony_id === null ? {} : { ceremonyId: row.ceremony_id }),
  }
}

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
    const parsed = yield* Effect.try({
      try: (): unknown => JSON.parse(new TextDecoder().decode(rawBytes)),
      catch: () => new ApiError({ status: 400, message: "Request body is not JSON" }),
    })
    const body = yield* Schema.decodeUnknownEffect(schema)(parsed).pipe(
      Effect.mapError(() => new ApiError({ status: 400, message: "Invalid request body" })),
    )
    return { rawBytes, body }
  })

/** GET /api/push/key: the VAPID public key the browser subscribes with (protected read `gate.read`). */
export const pushKey = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        return Response.json({ publicKey: (yield* VapidKeys).publicKey })
      }),
    ),
  )

/**
 * POST /api/push/subscribe: registers Web Push notifications.
 * Enforced R21: `gate.push_write` + Class 2 `live_publication` (`staged_unpublished` -> `Class2PublishAllow` -> Tx #3a `ordinary_eligible = 1`).
 */
export const pushSubscribe = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { rawBytes, body: subscription } = yield* readRawJson(PushSubscriptionJson, request)
      const auth = yield* authorizeGateRequest(request, "gate.push_write", rawBytes)
      const session = auth.session
      const subscriptions = yield* PushSubscriptions

      if (!auth.enforced) {
        if (!(yield* subscriptions.add(subscription, session, request.headers.get("user-agent")))) {
          return yield* new ApiError({
            status: 409,
            message: "Another session registered this device's notifications. Sign out everywhere on the passkeys page, sign in again, then turn notifications on.",
          })
        }
        const muted = Option.getOrElse(yield* subscriptions.muted({ endpoint: subscription.endpoint }, session.tokenHash), () => [])
        return Response.json({ ok: true, muted }, { headers: { "cache-control": "no-store", pragma: "no-cache" } })
      }

      const planOpt = yield* subscriptions.planWebPushStage(subscription, session)
      if (Option.isNone(planOpt)) {
        return yield* new ApiError({
          status: 409,
          message: "Another session registered this device's notifications. Sign out everywhere on the passkeys page, sign in again, then turn notifications on.",
        })
      }
      const plan = planOpt.value
      const fenceOpt = yield* Effect.serviceOption(GateFence)
      if (Option.isNone(fenceOpt)) {
        return yield* new ApiError({ status: 503, message: "Device authority fence is unavailable." })
      }
      const fence = fenceOpt.value
      const sessions = yield* Sessions
      if (session.deviceId == null || session.bindingId == null) {
        return yield* new ApiError({ status: 401, message: "Session lacks enforced device binding." })
      }
      const targetScope = `push.web:${sha256Base64Url(subscription.endpoint)}`
      // Reconnect to any active prepared / staged_unpublished commit for this exact (owner, destination)
      // BEFORE computing digests so lost-reply prepared retries and deleted-prior-live staged retries
      // preserve the exact durable (subscriptionId, subscriptionRevision, commitId, authId, ceremonyId)!
      const activePending = yield* fence.findActivePendingByScope(targetScope)
      const matchedPending = Option.isSome(activePending)
        ? matchDurablePendingPush(activePending.value, {
            opKind: "push.subscribe",
            destinationSha256: plan.destinationSha256,
            deviceId: session.deviceId,
            passkeyId: session.passkeyId,
            sessionBindingId: session.bindingId,
            sessionHash: session.tokenHash,
          })
        : undefined
      const effectivePlan =
        matchedPending === undefined
          ? plan
          : {
              ...plan,
              subscriptionId: matchedPending.subscriptionId,
              subscriptionRevision: matchedPending.subscriptionRevision,
            }
      const revStr = String(effectivePlan.subscriptionRevision)
      const effectDigest = pushSubscribeEffectDigest({
        destination_sha256: effectivePlan.destinationSha256,
        device_id: session.deviceId,
        passkey_id: session.passkeyId,
        session_binding_id: session.bindingId,
        session_hash: session.tokenHash,
        subscription_id: effectivePlan.subscriptionId,
        subscription_revision: revStr,
      })
      const resultSha256 = pushWriteResultSha256({
        subscription_id: effectivePlan.subscriptionId,
        subscription_revision: revStr,
      })
      const payloadJson = Result.getOrThrow(
        canonicalJson({
          auth: subscription.keys.auth,
          destination_sha256: effectivePlan.destinationSha256,
          device_id: session.deviceId,
          device_revocation_version: String(session.deviceRevocationVersion ?? 1),
          endpoint: subscription.endpoint,
          global_signout_epoch: String(session.globalSignoutEpoch ?? 1),
          muted: effectivePlan.muted,
          op_kind: "push.subscribe",
          p256dh: subscription.keys.p256dh,
          passkey_id: session.passkeyId,
          session_binding_id: session.bindingId,
          session_hash: session.tokenHash,
          subscription_id: effectivePlan.subscriptionId,
          subscription_revision: revStr,
          user_agent: request.headers.get("user-agent"),
        }),
      )
      // Lost-reply retry AFTER Tx #3a committed: if an identical active row already matches
      // this exact (session, destination) and a published pending_commits entry exists, recheck
      // via fresh Class2PublishAllow, verify exact stored operation result parity, and return it!
      if (matchedPending === undefined && plan.matchingActiveRevision !== undefined) {
        const activeRevStr = String(plan.matchingActiveRevision)
        const activeDigest = pushSubscribeEffectDigest({
          destination_sha256: plan.destinationSha256,
          device_id: session.deviceId,
          passkey_id: session.passkeyId,
          session_binding_id: session.bindingId,
          session_hash: session.tokenHash,
          subscription_id: plan.subscriptionId,
          subscription_revision: activeRevStr,
        })
        const publishedOpt = yield* fence.findLatestPublishedByScopeAndDigest(targetScope, activeDigest)
        if (Option.isSome(publishedOpt)) {
          const expectedRetryJson = Result.getOrThrow(
            canonicalJson({
              ok: true,
              subscription_id: plan.subscriptionId,
              subscription_revision: activeRevStr,
              muted: plan.muted,
            }),
          )
          const storedResultJson = yield* fence
            .recheckPublishedClass2({
              commitId: publishedOpt.value.commit_id,
              opKind: "push.subscribe",
              deviceId: session.deviceId,
              deviceRevocationVersion: String(session.deviceRevocationVersion ?? 1),
              globalSignoutEpoch: String(session.globalSignoutEpoch ?? 1),
              passkeyId: session.passkeyId,
              sessionBindingId: session.bindingId,
              sessionHash: session.tokenHash,
              expectedResultJson: expectedRetryJson,
              verifyLocalRowStillActive: subscriptions.verifyOrdinaryRecipientLive({
                subscriptionId: plan.subscriptionId,
                subscriptionRevision: plan.matchingActiveRevision,
                destinationSha256: plan.destinationSha256,
                sessionHash: session.tokenHash,
              }),
              deactivateLocalRow: subscriptions.deactivateStaleOrdinary({
                subscriptionId: plan.subscriptionId,
                sessionHash: session.tokenHash,
                subscriptionRevision: plan.matchingActiveRevision,
              }),
            })
            .pipe(Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })))
          return new Response(storedResultJson, {
            status: 200,
            headers: { "content-type": "application/json", "cache-control": "no-store", pragma: "no-cache" },
          })
        }
      }

      const reusableCommitId = matchedPending?.commitId
      const authId = matchedPending?.authId ?? auth.decision?.decision_id ?? (yield* randomBase64Url(16))
      const ceremonyId = matchedPending?.ceremonyId ?? (yield* randomBase64Url(16))

      const res = yield* fence
        .executeClass2Commit({
          ...(reusableCommitId === undefined ? {} : { commitId: reusableCommitId }),
          targetScope,
          opKind: "push.subscribe",
          purpose: "gate.push_write",
          relayName: null,
          authId,
          bodySha256: auth.bodySha256,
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
          verifyLocalRowStillActive: subscriptions.verifyOrdinaryRecipientLive({
            subscriptionId: effectivePlan.subscriptionId,
            subscriptionRevision: effectivePlan.subscriptionRevision,
            destinationSha256: effectivePlan.destinationSha256,
            sessionHash: session.tokenHash,
          }),
          deactivateLocalRow: subscriptions.deactivateStaleOrdinary({
            subscriptionId: effectivePlan.subscriptionId,
            sessionHash: session.tokenHash,
            subscriptionRevision: effectivePlan.subscriptionRevision,
          }),
          stageRow: (stagedRowId) =>
            subscriptions.stageWebPush({
              stagedRowId,
              plan: effectivePlan,
              subscription,
              session,
              userAgent: request.headers.get("user-agent"),
            }),
          activateStagedRow: (stagedRowId) =>
            subscriptions.activateStaged(stagedRowId, effectivePlan.subscriptionRevision, effectivePlan.subscriptionId),
          deleteStagedRow: (stagedRowId) => subscriptions.deleteStaged(stagedRowId),
          result: {
            ok: true,
            subscription_id: effectivePlan.subscriptionId,
            subscription_revision: revStr,
            muted: effectivePlan.muted,
          },
          serializeResult: (r) =>
            Result.getOrThrow(
              canonicalJson({
                ok: true,
                subscription_id: r.subscription_id,
                subscription_revision: r.subscription_revision,
                muted: r.muted,
              }),
            ),
        })
        .pipe(Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })))

      return Response.json(res, { headers: { "cache-control": "no-store", pragma: "no-cache" } })
    }),
  )

/** POST /api/push/muted: narrowing (`gate.push_narrow`). Mutes ordinary alerts ONLY — never R21 security notices. */
export const pushMute = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { rawBytes, body } = yield* readRawJson(MuteRequest, request)
      const auth = yield* authorizeGateRequest(request, "gate.push_narrow", rawBytes)
      if (!(yield* (yield* PushSubscriptions).setMuted({ endpoint: body.endpoint }, auth.session.tokenHash, body.muted))) {
        return yield* new ApiError({ status: 404, message: "This device gets no notifications. Turn them on first." })
      }
      return Response.json({ ok: true, muted: body.muted }, { headers: { "cache-control": "no-store", pragma: "no-cache" } })
    }),
  )

/** POST /api/push/unsubscribe: narrowing (`gate.push_narrow`, exact-owner `removeOwn`). */
export const pushUnsubscribe = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { rawBytes, body } = yield* readRawJson(UnsubscribeRequest, request)
      const auth = yield* authorizeGateRequest(request, "gate.push_narrow", rawBytes)
      yield* (yield* PushSubscriptions).removeOwn({ endpoint: body.endpoint }, auth.session.tokenHash)
      return Response.json({ ok: true }, { headers: { "cache-control": "no-store", pragma: "no-cache" } })
    }),
  )

/**
 * POST /api/push/apns: registers the scro app's APNs device.
 * Enforced R21: `gate.push_write` + Class 2 `live_publication` (`staged_unpublished` -> `Class2PublishAllow` -> Tx #3a `ordinary_eligible = 1`).
 */
export const pushApnsRegister = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { rawBytes, body: registration } = yield* readRawJson(ApnsRegistration, request)
      const auth = yield* authorizeGateRequest(request, "gate.push_write", rawBytes)
      const session = auth.session
      if (registration.relay_expires_at * 1000 <= (yield* Clock.currentTimeMillis)) {
        return yield* new ApiError({
          status: 400,
          message: "This relay token has expired. Register with the push relay again, then send its new relay token.",
        })
      }
      if ((yield* WebConfig).pushRelayUrl === undefined) {
        return yield* new ApiError({
          status: 503,
          message:
            "Notifications to the scro app are off on this scro: its gate process sets SCRO_GATE_PUSH_RELAY_URL to off. Remove that setting to use scro's push relay, or set it to another relay's https URL.",
        })
      }

      const subscriptions = yield* PushSubscriptions
      if (!auth.enforced) {
        const muted = yield* subscriptions.addApns(registration, session, request.headers.get("user-agent"))
        if (Option.isNone(muted)) {
          return yield* new ApiError({ status: 409, message: "This session cannot register that device key. Pair the scro app again to create a new key." })
        }
        return Response.json(
          { id: sha256Base64Url(registration.device_key), muted: muted.value },
          { headers: { "cache-control": "no-store", pragma: "no-cache" } },
        )
      }

      const planOpt = yield* subscriptions.planApnsStage(registration, session)
      if (Option.isNone(planOpt)) {
        return yield* new ApiError({ status: 409, message: "This session cannot register that device key. Pair the scro app again to create a new key." })
      }
      const plan = planOpt.value
      const fenceOpt = yield* Effect.serviceOption(GateFence)
      if (Option.isNone(fenceOpt)) {
        return yield* new ApiError({ status: 503, message: "Device authority fence is unavailable." })
      }
      const fence = fenceOpt.value
      const sessions = yield* Sessions
      if (session.deviceId == null || session.bindingId == null) {
        return yield* new ApiError({ status: 401, message: "Session lacks enforced device binding." })
      }
      const targetScope = `push.apns:${sha256Base64Url(registration.device_key)}`
      const activePending = yield* fence.findActivePendingByScope(targetScope)
      const matchedPending = Option.isSome(activePending)
        ? matchDurablePendingPush(activePending.value, {
            opKind: "push.apns",
            destinationSha256: plan.destinationSha256,
            deviceId: session.deviceId,
            passkeyId: session.passkeyId,
            sessionBindingId: session.bindingId,
            sessionHash: session.tokenHash,
            relayExpiresAt: String(registration.relay_expires_at),
          })
        : undefined
      const effectivePlan =
        matchedPending === undefined
          ? plan
          : {
              ...plan,
              subscriptionId: matchedPending.subscriptionId,
              subscriptionRevision: matchedPending.subscriptionRevision,
            }
      const revStr = String(effectivePlan.subscriptionRevision)
      const effectDigest = pushApnsEffectDigest({
        destination_sha256: effectivePlan.destinationSha256,
        device_id: session.deviceId,
        passkey_id: session.passkeyId,
        relay_expires_at: registration.relay_expires_at,
        session_binding_id: session.bindingId,
        session_hash: session.tokenHash,
        subscription_id: effectivePlan.subscriptionId,
        subscription_revision: revStr,
      })
      const resultSha256 = pushWriteResultSha256({
        subscription_id: effectivePlan.subscriptionId,
        subscription_revision: revStr,
      })
      const apnsDeviceId = sha256Base64Url(registration.device_key)
      const payloadJson = Result.getOrThrow(
        canonicalJson({
          destination_sha256: effectivePlan.destinationSha256,
          device_id: session.deviceId,
          device_key: registration.device_key,
          device_revocation_version: String(session.deviceRevocationVersion ?? 1),
          global_signout_epoch: String(session.globalSignoutEpoch ?? 1),
          id: apnsDeviceId,
          muted: effectivePlan.muted,
          op_kind: "push.apns",
          passkey_id: session.passkeyId,
          relay_expires_at: String(registration.relay_expires_at),
          relay_token: registration.relay_token,
          session_binding_id: session.bindingId,
          session_hash: session.tokenHash,
          subscription_id: effectivePlan.subscriptionId,
          subscription_revision: revStr,
          user_agent: request.headers.get("user-agent"),
        }),
      )
      if (matchedPending === undefined && plan.matchingActiveRevision !== undefined) {
        const activeRevStr = String(plan.matchingActiveRevision)
        const activeDigest = pushApnsEffectDigest({
          destination_sha256: plan.destinationSha256,
          device_id: session.deviceId,
          passkey_id: session.passkeyId,
          relay_expires_at: registration.relay_expires_at,
          session_binding_id: session.bindingId,
          session_hash: session.tokenHash,
          subscription_id: plan.subscriptionId,
          subscription_revision: activeRevStr,
        })
        const publishedOpt = yield* fence.findLatestPublishedByScopeAndDigest(targetScope, activeDigest)
        if (Option.isSome(publishedOpt)) {
          const expectedRetryJson = Result.getOrThrow(
            canonicalJson({
              id: apnsDeviceId,
              subscription_id: plan.subscriptionId,
              subscription_revision: activeRevStr,
              muted: plan.muted,
            }),
          )
          const storedResultJson = yield* fence
            .recheckPublishedClass2({
              commitId: publishedOpt.value.commit_id,
              opKind: "push.apns",
              deviceId: session.deviceId,
              deviceRevocationVersion: String(session.deviceRevocationVersion ?? 1),
              globalSignoutEpoch: String(session.globalSignoutEpoch ?? 1),
              passkeyId: session.passkeyId,
              sessionBindingId: session.bindingId,
              sessionHash: session.tokenHash,
              expectedResultJson: expectedRetryJson,
              verifyLocalRowStillActive: subscriptions.verifyOrdinaryRecipientLive({
                subscriptionId: plan.subscriptionId,
                subscriptionRevision: plan.matchingActiveRevision,
                destinationSha256: plan.destinationSha256,
                sessionHash: session.tokenHash,
              }),
              deactivateLocalRow: subscriptions.deactivateStaleOrdinary({
                subscriptionId: plan.subscriptionId,
                sessionHash: session.tokenHash,
                subscriptionRevision: plan.matchingActiveRevision,
              }),
            })
            .pipe(Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })))
          return new Response(storedResultJson, {
            status: 200,
            headers: { "content-type": "application/json", "cache-control": "no-store", pragma: "no-cache" },
          })
        }
      }

      const reusableCommitId = matchedPending?.commitId
      const authId = matchedPending?.authId ?? auth.decision?.decision_id ?? (yield* randomBase64Url(16))
      const ceremonyId = matchedPending?.ceremonyId ?? (yield* randomBase64Url(16))

      const res = yield* fence
        .executeClass2Commit({
          ...(reusableCommitId === undefined ? {} : { commitId: reusableCommitId }),
          targetScope,
          opKind: "push.apns",
          purpose: "gate.push_write",
          relayName: null,
          authId,
          bodySha256: auth.bodySha256,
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
          verifyLocalRowStillActive: subscriptions.verifyOrdinaryRecipientLive({
            subscriptionId: effectivePlan.subscriptionId,
            subscriptionRevision: effectivePlan.subscriptionRevision,
            destinationSha256: effectivePlan.destinationSha256,
            sessionHash: session.tokenHash,
          }),
          deactivateLocalRow: subscriptions.deactivateStaleOrdinary({
            subscriptionId: effectivePlan.subscriptionId,
            sessionHash: session.tokenHash,
            subscriptionRevision: effectivePlan.subscriptionRevision,
          }),
          stageRow: (stagedRowId) =>
            subscriptions.stageApns({
              stagedRowId,
              plan: effectivePlan,
              registration,
              session,
              userAgent: request.headers.get("user-agent"),
            }),
          activateStagedRow: (stagedRowId) =>
            subscriptions.activateStaged(stagedRowId, effectivePlan.subscriptionRevision, effectivePlan.subscriptionId),
          deleteStagedRow: (stagedRowId) => subscriptions.deleteStaged(stagedRowId),
          result: {
            id: sha256Base64Url(registration.device_key),
            subscription_id: effectivePlan.subscriptionId,
            subscription_revision: revStr,
            muted: effectivePlan.muted,
          },
          serializeResult: (r) =>
            Result.getOrThrow(
              canonicalJson({
                id: r.id,
                subscription_id: r.subscription_id,
                subscription_revision: r.subscription_revision,
                muted: r.muted,
              }),
            ),
        })
        .pipe(Effect.mapError((err) => new ApiError({ status: err.status, message: `${err.code}: ${err.message}` })))

      return Response.json(res, { headers: { "cache-control": "no-store", pragma: "no-cache" } })
    }),
  )

/** POST /api/push/apns/unregister: narrowing (`gate.push_narrow`). */
export const pushApnsUnregister = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { rawBytes, body } = yield* readRawJson(ApnsUnregistration, request)
      const auth = yield* authorizeGateRequest(request, "gate.push_narrow", rawBytes)
      yield* (yield* PushSubscriptions).removeOwn({ deviceKey: body.device_key }, auth.session.tokenHash)
      return Response.json({ ok: true }, { headers: { "cache-control": "no-store", pragma: "no-cache" } })
    }),
  )

/** POST /api/push/apns/muted: narrowing (`gate.push_narrow`). */
export const pushApnsMute = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { rawBytes, body } = yield* readRawJson(ApnsMuteRequest, request)
      const auth = yield* authorizeGateRequest(request, "gate.push_narrow", rawBytes)
      if (!(yield* (yield* PushSubscriptions).setMuted({ deviceKey: body.device_key }, auth.session.tokenHash, body.muted))) {
        return yield* new ApiError({ status: 404, message: "This device gets no notifications. Turn them on first." })
      }
      return Response.json({ ok: true, muted: body.muted }, { headers: { "cache-control": "no-store", pragma: "no-cache" } })
    }),
  )

/** What the passkeys page calls a device: the scro app, or the browser and system its User-Agent names. */
const nameOf = (device: Pick<PushDevice, "kind" | "userAgent">) => (device.kind === "Apns" ? "scro app" : deviceName(device.userAgent))

/** GET /api/push/devices: protected read (`gate.read` + `check-live`). */
export const listPushDevices = (request: Request) =>
  respond(
    protectedRead(request, (session) =>
      Effect.gen(function* () {
        const devices = yield* (yield* PushSubscriptions).devices(session.tokenHash)
        return Response.json({
          devices: devices.map((device) => ({
            id: device.id,
            name: nameOf(device),
            registeredAt: device.createdAt,
            seenAt: device.seenAt,
            passkey: device.passkeyId,
            signedIn: device.sessionLive,
            thisBrowser: device.thisSession,
            lockAlertsUntil: device.passkeyGoneAt === null ? null : device.passkeyGoneAt + passkeyGoneAlertsMillis,
            ...(device.noticeRegistration === undefined ? {} : { notice_registration: device.noticeRegistration }),
          })),
        })
      }),
    ),
  )

/** POST /api/push/devices/stop: narrowing (`gate.push_narrow`, C272 `403 NotOwn`). */
export const stopPushDevice = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { rawBytes, body } = yield* readRawJson(StopDeviceRequest, request)
      const auth = yield* authorizeGateRequest(request, "gate.push_narrow", rawBytes)
      const session = auth.session
      const stopped = yield* (yield* PushSubscriptions).stop(body.id, session.tokenHash)
      if (stopped._tag === "NotFound") {
        return yield* new ApiError({ status: 404, message: "No device with this id gets notifications. Reload the page." })
      }
      if (stopped._tag === "NotOwn") {
        return yield* new ApiError({
          status: 403,
          message: "Only that device stops its own notifications. Stop them on it, or remove its passkey on the vault page.",
        })
      }
      if (stopped._tag === "SignedV1") {
        return yield* new ApiError({
          status: 409,
          message: "This device uses signed notifications. Reload the page to stop it.",
        })
      }
      yield* (yield* Audit).record({
        kind: "push.stop",
        passkeyId: session.passkeyId,
        data: { device: nameOf(stopped) },
      })
      return Response.json({ ok: true }, { headers: { "cache-control": "no-store", pragma: "no-cache" } })
    }),
  )
