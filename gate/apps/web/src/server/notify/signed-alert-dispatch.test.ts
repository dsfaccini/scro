import { createHash, generateKeyPairSync } from "node:crypto"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Effect, Layer, Option, Redacted, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { TestClock } from "effect/testing"
import { appLayer } from "../app-layer"
import { WebConfig } from "../config"
import { openBaseP384 } from "./hpke-p384"
import { lapseNoticeMillis, lapseNotices } from "./lapse-notices"
import {
  Notifier,
  OrdinaryNotifyPolicy,
  OrdinaryNotifyProxySeam,
  OutboundFetch,
  readSecurityNoticeDevices,
  signOrdinaryDispatchAllow,
} from "./notifier"
import { passkeyGoneAlertsMillis, pushSubscriptionIdleMillis, PushSubscriptions } from "./push-subscriptions"
import {
  apnsV1DestinationSha256,
  checkNoticeFrameFreshness,
  decodeSignedNoticeFrame,
  maxNoticeLifetimeS,
  noticeHpkeInfo,
  p384PointFingerprintB32,
  parseSignedAlertPlaintext,
  parseSignedSettlementPlaintext,
  verifyNoticeFrameSignature,
} from "./signed-notice"
import { type ExternalNoticeFenceState, NoticeFence, SignedNoticeStore } from "./signed-notice-store"
import { SilentSettlementEmitter } from "./silent-settlement"

const makeP384Recipient = () => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-384" })
  const jwk = publicKey.export({ format: "jwk" })
  const privJwk = privateKey.export({ format: "jwk" })
  if (jwk.kty !== "EC" || typeof jwk.x !== "string" || typeof jwk.y !== "string" || typeof privJwk.d !== "string") {
    throw new Error("not P-384")
  }
  const pubRaw = Buffer.concat([Buffer.from([0x04]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")])
  return {
    publicKeyB97: pubRaw.toString("base64url"),
    publicRaw: new Uint8Array(pubRaw),
    privateScalar: new Uint8Array(Buffer.from(privJwk.d, "base64url")),
    fingerprint: p384PointFingerprintB32(pubRaw.toString("base64url")) ?? "",
  }
}

const b16 = (byte: number): string => Buffer.alloc(16, byte).toString("base64url")
const b32 = (byte: number): string => Buffer.alloc(32, byte).toString("base64url")
const relayTok = (tag: string): string => `${tag}${"r".repeat(120 - tag.length)}`
const aprId = (byte: number): string => `apr_${Buffer.alloc(12, byte).toString("base64url")}`

interface CapturedRequest {
  readonly url: string
  readonly body: string
}

const makeAppTestLayer = (opts: {
  readonly fenceRef: { current: ExternalNoticeFenceState }
  readonly captured: Array<CapturedRequest>
  readonly seamSecret?: string
  readonly enforced?: boolean
  readonly proxyCheck?: Layer.Layer<OrdinaryNotifyProxySeam>
  readonly relayResponder?: (url: string, init?: RequestInit) => Response
}) => {
  const cfg = Layer.succeed(
    WebConfig,
    WebConfig.of({
      origin: "https://gate.example.test",
      databasePath: ":memory:",
      vault: new URL("https://vault.example.test"),
      ...(opts.seamSecret === undefined ? {} : { brokerFetch: { _tag: "Tcp", url: "http://127.0.0.1:9999" }, brokerFetchUrl: "http://127.0.0.1:9999", seamSecret: Redacted.make(opts.seamSecret) }),
      pushRelayUrl: "https://relay.example.test",
      secureCookies: true,
      sessionIdleMillis: 86_400_000,
      uiOnly: false,
      trustProxy: true,
      cookieFreeSession: false,
    }),
  )
  const fence = Layer.succeed(NoticeFence, NoticeFence.of({ current: Effect.sync(() => opts.fenceRef.current) }))
  const outbound = Layer.succeed(
    OutboundFetch,
    OutboundFetch.of({
      fetch: (url, init) => {
        opts.captured.push({ url, body: typeof init?.body === "string" ? init.body : "" })
        return Promise.resolve(
          opts.relayResponder?.(url, init) ?? new Response(JSON.stringify({ status: "sent" }), { status: 200 }),
        )
      },
    }),
  )
  return appLayer(cfg, {
    noticeFence: fence,
    outbound,
    ordinaryNotifyPolicy: opts.enforced
      ? OrdinaryNotifyPolicy.failClosed
      : Layer.succeed(OrdinaryNotifyPolicy, OrdinaryNotifyPolicy.of({ requireAuthority: false })),
    ...(opts.proxyCheck === undefined ? {} : { ordinaryNotifyProxy: opts.proxyCheck }),
  })
}

const seedSession = (
  tokenHash: string,
  passkeyId: string,
  nowMs: number,
  opts?: { readonly enforced?: boolean; readonly deviceId?: string },
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const expiresAt = nowMs + 86_400_000
    yield* sql`
      INSERT INTO sessions (
        token_hash, passkey_id, created_at, expires_at,
        device_id, binding_id, enforcement_generation,
        device_revocation_version, global_signout_epoch, published
      ) VALUES (
        ${tokenHash}, ${passkeyId}, ${nowMs}, ${expiresAt},
        ${opts?.deviceId ?? null}, ${opts?.enforced ? b16(0x41) : null}, ${opts?.enforced ? 1 : 0},
        ${opts?.enforced ? 1 : 0}, ${opts?.enforced ? 1 : 0}, ${opts?.enforced ? 1 : 1}
      )
    `
    return {
      tokenHash,
      passkeyId,
      createdAt: nowMs,
      expiresAt,
      deviceId: opts?.deviceId ?? null,
      bindingId: opts?.enforced ? b16(0x41) : null,
      enforcementGeneration: opts?.enforced ? 1 : 0,
      deviceRevocationVersion: opts?.enforced ? 1 : 0,
      globalSignoutEpoch: opts?.enforced ? 1 : 0,
    }
  })

const SendBodySchema = Schema.Struct({
  relay_token: Schema.String,
  notice: Schema.String,
  level: Schema.Literal("active"),
  ttl: Schema.Number,
})

const SendBackgroundBodySchema = Schema.Struct({
  relay_token: Schema.String,
  notice: Schema.String,
  ttl: Schema.Number,
})

const makeP256DeviceKey = (): string => {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" })
  const jwk = publicKey.export({ format: "jwk" })
  if (jwk.kty !== "EC" || typeof jwk.x !== "string" || typeof jwk.y !== "string") {
    throw new Error("not P-256")
  }
  return Buffer.concat([Buffer.from([0x04]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]).toString(
    "base64url",
  )
}

describe("signed iOS alert dispatch via Notifier", () => {
  it.effect("seals and sends SCN v1 alert frames on staged gen=0 approval notice with exact iOS plaintext fields", () => {
    const ns = b32(0x11)
    const lg = b16(0x22)
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      yield* TestClock.setTime(1_800_000_000_000)
      const store = yield* SignedNoticeStore
      const notifier = yield* Notifier
      const now = yield* Clock.currentTimeMillis
      const relayExpS = String(Math.floor(now / 1000) + 3600)

      yield* store.ensureSigningKey
      const keyOpt = yield* store.loadActiveKey
      assert.isTrue(Option.isSome(keyOpt))
      if (Option.isNone(keyOpt)) return
      const activeKey = keyOpt.value

      const session = yield* seedSession(b32(0xa1), "pk-1", now)
      const recipient = makeP384Recipient()
      const regRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x01),
          namespace: ns,
          pairing_id: b16(0x11),
          recipient_public_key: recipient.publicKeyB97,
          relay_token: relayTok("alrt"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        session,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(regRes))

      const id = aprId(0x07)
      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: "Merge PR: \"octo/hello#12\"",
        url: `https://gate.example.test/approvals/${id}`,
        waits: [`approval:${id}`],
      })

      assert.strictEqual(captured.length, 1)
      const req = captured[0]
      assert.strictEqual(req?.url, "https://relay.example.test/v1/send")
      const body = Schema.decodeUnknownSync(SendBodySchema, { onExcessProperty: "error" })(
        JSON.parse(req?.body ?? "{}"),
      )
      assert.strictEqual(body.relay_token, relayTok("alrt"))
      assert.strictEqual(body.level, "active")

      const frame = decodeSignedNoticeFrame(body.notice)
      assert.isDefined(frame)
      if (frame === undefined) return
      assert.strictEqual(frame.namespace, ns)
      assert.strictEqual(frame.keyId, activeKey.keyId)
      assert.strictEqual(frame.recipientFingerprint, recipient.fingerprint)
      assert.strictEqual(frame.epoch, activeKey.epoch)
      assert.strictEqual(frame.sequence, 1n)
      assert.strictEqual(frame.revision, 1n)
      assert.isTrue(frame.expiresAtS - frame.issuedAtS > 0n && frame.expiresAtS - frame.issuedAtS <= maxNoticeLifetimeS)
      assert.isTrue(verifyNoticeFrameSignature(activeKey.publicKeyB97, frame))
      assert.isTrue(checkNoticeFrameFreshness(frame, BigInt(Math.floor(now / 1000))))

      const ptBytes = yield* Effect.promise(() =>
        openBaseP384({
          recipientPrivateScalar: recipient.privateScalar,
          recipientPublicKey: recipient.publicRaw,
          info: noticeHpkeInfo,
          aad: new Uint8Array(0),
          hpkeBytes: frame.hpkeBytes,
        }),
      )
      const parsed = parseSignedAlertPlaintext(Buffer.from(ptBytes).toString("utf8"))
      assert.isDefined(parsed)
      assert.strictEqual(parsed?.purpose, "alert")
      assert.strictEqual(parsed?.title, "scro: approval needed")
      assert.strictEqual(parsed?.body, "Merge PR: \"octo/hello#12\"")
      assert.strictEqual(parsed?.url, `https://gate.example.test/approvals/${id}`)
      assert.deepStrictEqual(parsed?.waits, [`approval:${id}`])

      // Second alert increments send_sequence monotonically to 2.
      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: "Second request",
        url: `https://gate.example.test/approvals/${aprId(0x08)}`,
        waits: [`approval:${aprId(0x08)}`],
      })
      assert.strictEqual(captured.length, 2)
      const body2 = Schema.decodeUnknownSync(SendBodySchema)(JSON.parse(captured[1]?.body ?? "{}"))
      const frame2 = decodeSignedNoticeFrame(body2.notice)
      assert.strictEqual(frame2?.sequence, 2n)
    }).pipe(Effect.provide(makeAppTestLayer({ fenceRef, captured })))
  })

  it.effect("skips muted kinds without allocating send_sequence or sending", () => {
    const ns = b32(0x12)
    const lg = b16(0x23)
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      yield* TestClock.setTime(1_800_000_000_000)
      const store = yield* SignedNoticeStore
      const notifier = yield* Notifier
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const relayExpS = String(Math.floor(now / 1000) + 3600)

      yield* store.ensureSigningKey
      const session = yield* seedSession(b32(0xb1), "pk-b1", now)
      const recipient = makeP384Recipient()
      const regRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x11),
          namespace: ns,
          pairing_id: b16(0x12),
          recipient_public_key: recipient.publicKeyB97,
          relay_token: relayTok("mute"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        session,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(regRes))
      if (Result.isFailure(regRes)) return
      const regId = regRes.success.registration.registration_id

      const muteRes = yield* store.setMuted(
        {
          operation_id: b16(0x13),
          namespace: ns,
          pairing_id: b16(0x12),
          registration_id: regId,
          recipient_fingerprint: recipient.fingerprint,
          expected_registration_revision: "1",
          muted: ["proposal"],
        },
        session,
      )
      assert.isTrue(Result.isSuccess(muteRes))

      yield* notifier.notify({
        kind: "proposal",
        title: "scro: proposal",
        body: "Ignored",
        url: "https://gate.example.test/proposals",
      })
      assert.strictEqual(captured.length, 0)
      const seqRows = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ send_sequence: Schema.Number }),
        execute: () => sql`SELECT send_sequence FROM push_subscriptions WHERE registration_id = ${regId}`,
      })()
      assert.strictEqual(seqRows[0]?.send_sequence, 0)
    }).pipe(Effect.provide(makeAppTestLayer({ fenceRef, captured })))
  })

  it.effect("fails closed when NoticeFence is not Ready: zero v1 sends and zero legacy fallback", () => {
    const ns = b32(0x14)
    const lg = b16(0x25)
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      yield* TestClock.setTime(1_800_000_000_000)
      const store = yield* SignedNoticeStore
      const notifier = yield* Notifier
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const relayExpS = String(Math.floor(now / 1000) + 3600)

      yield* store.ensureSigningKey
      const session = yield* seedSession(b32(0xc1), "pk-c1", now)
      const recipient = makeP384Recipient()
      const regRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x21),
          namespace: ns,
          pairing_id: b16(0x22),
          recipient_public_key: recipient.publicKeyB97,
          relay_token: relayTok("fenc"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        session,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(regRes))
      if (Result.isFailure(regRes)) return
      const regId = regRes.success.registration.registration_id

      fenceRef.current = { _tag: "Fenced", reason: "notice_fence_active", namespace: ns }
      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: "Must not send",
        url: `https://gate.example.test/approvals/${aprId(0x21)}`,
        waits: [`approval:${aprId(0x21)}`],
      })
      assert.strictEqual(captured.length, 0)
      const seqRows = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ send_sequence: Schema.Number }),
        execute: () => sql`SELECT send_sequence FROM push_subscriptions WHERE registration_id = ${regId}`,
      })()
      assert.strictEqual(seqRows[0]?.send_sequence, 0)
    }).pipe(Effect.provide(makeAppTestLayer({ fenceRef, captured })))
  })

  it.effect("enforces ordinary_eligible=1 and R21 checkOrdinaryNotify permit, deactivating rejected recipient", () => {
    const ns = b32(0x41)
    const lg = b16(0x42)
    const vaultId = "a".repeat(64)
    const seamSecret = "test-seam-secret-0123456789abcdef"
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    const observedChecks: Array<{ readonly payloadSha256: string; readonly destSha256: string }> = []
    let rejectSubId: string | undefined

    const proxyCheck = Layer.succeed(
      OrdinaryNotifyProxySeam,
      OrdinaryNotifyProxySeam.of({
        checkOrdinaryNotify: (req) =>
          Effect.gen(function* () {
            const nowS = Math.floor((yield* Clock.currentTimeMillis) / 1000)
            const authorized: Array<{
              destination_sha256: string
              device_id: string
              device_revocation_version: string
              passkey_id: string
              session_binding_id: string
              session_hash: string
              subscription_id: string
              subscription_revision: string
            }> = []
            const rejected: Array<{ reason: string; subscription_id: string }> = []
            for (const rec of req.recipients) {
              observedChecks.push({ payloadSha256: req.payload_sha256, destSha256: rec.destination_sha256 })
              if (rec.subscription_id === rejectSubId) {
                rejected.push({ reason: "revoked", subscription_id: rec.subscription_id })
              } else {
                authorized.push({
                  destination_sha256: rec.destination_sha256,
                  device_id: rec.device_id,
                  device_revocation_version: rec.device_revocation_version,
                  passkey_id: rec.passkey_id,
                  session_binding_id: rec.session_binding_id,
                  session_hash: rec.session_hash,
                  subscription_id: rec.subscription_id,
                  subscription_revision: rec.subscription_revision,
                })
              }
            }
            const payload = {
              authorized_recipients: authorized,
              dispatch_batch_id: req.dispatch_batch_id,
              enforcement_generation: req.enforcement_generation,
              expires_at_s: String(nowS + 10),
              fence_seq: "1",
              global_signout_epoch: req.recipients[0]?.global_signout_epoch ?? "1",
              issued_at_s: String(nowS),
              notification_id: req.notification_id,
              payload_sha256: req.payload_sha256,
              purpose: "ordinary.notify.dispatch" as const,
              rejected_recipients: rejected,
              v: 1 as const,
              vault_id: req.vault_id,
            }
            return Option.some({ ...payload, mac: signOrdinaryDispatchAllow(payload, seamSecret) })
          }),
      }),
    )

    return Effect.gen(function* () {
      yield* TestClock.setTime(1_800_000_000_000)
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore
      const subs = yield* PushSubscriptions
      const notifier = yield* Notifier
      const now = yield* Clock.currentTimeMillis
      const relayExpS = String(Math.floor(now / 1000) + 3600)

      yield* sql`
        UPDATE gate_meta
        SET enforcement_mode = 'enforced', enforcement_generation = 1, global_signout_epoch = 1, vault_id = ${vaultId}
        WHERE id = 1
      `
      yield* store.ensureSigningKey

      const sOk = yield* seedSession(b32(0xd1), "pk-d1", now, { enforced: true, deviceId: b32(0xe1) })
      const sRej = yield* seedSession(b32(0xd2), "pk-d2", now, { enforced: true, deviceId: b32(0xe2) })
      const rOk = makeP384Recipient()
      const rRej = makeP384Recipient()

      const okRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x71),
          namespace: ns,
          pairing_id: b16(0x72),
          recipient_public_key: rOk.publicKeyB97,
          relay_token: relayTok("eok"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        sOk,
        "scro-ios",
      )
      const rejRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x73),
          namespace: ns,
          pairing_id: b16(0x74),
          recipient_public_key: rRej.publicKeyB97,
          relay_token: relayTok("erej"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        sRej,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(okRes))
      assert.isTrue(Result.isSuccess(rejRes))
      if (Result.isFailure(okRes) || Result.isFailure(rejRes)) return
      const rejId = rejRes.success.registration.registration_id
      rejectSubId = rejId

      // Legacy listOrdinaryEligibleFor and recheckOrdinaryBeforeTransmit MUST exclude v1 rows.
      const legacyList = yield* subs.listOrdinaryEligibleFor("approval", now)
      assert.strictEqual(legacyList.length, 0)
      const okId = okRes.success.registration.registration_id
      const okDestSha = apnsV1DestinationSha256({
        recipientPublicKey: rOk.publicKeyB97,
        relayToken: relayTok("eok"),
        pairingId: b16(0x72),
        namespace: ns,
      })
      assert.strictEqual(
        yield* subs.recheckOrdinaryBeforeTransmit(
          {
            subscriptionId: okId,
            subscriptionRevision: "1",
            destinationSha256: okDestSha,
            sessionHash: sOk.tokenHash,
          },
          now,
        ),
        "subscription_revision_stale",
      )

      const id = aprId(0x31)
      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: "Enforced check",
        url: `https://gate.example.test/approvals/${id}`,
        waits: [`approval:${id}`],
      })

      assert.strictEqual(captured.length, 1)
      const body = Schema.decodeUnknownSync(SendBodySchema)(JSON.parse(captured[0]?.body ?? "{}"))
      assert.strictEqual(body.relay_token, relayTok("eok"))

      const expectedDestSha = apnsV1DestinationSha256({
        recipientPublicKey: rOk.publicKeyB97,
        relayToken: relayTok("eok"),
        pairingId: b16(0x72),
        namespace: ns,
      })
      assert.isTrue(observedChecks.some((c) => c.destSha256 === expectedDestSha))
      const frame = decodeSignedNoticeFrame(body.notice)
      assert.isDefined(frame)
      if (frame === undefined) return
      const pt = Buffer.from(
        yield* Effect.promise(() =>
          openBaseP384({
            recipientPrivateScalar: rOk.privateScalar,
            recipientPublicKey: rOk.publicRaw,
            info: noticeHpkeInfo,
            aad: new Uint8Array(0),
            hpkeBytes: frame.hpkeBytes,
          }),
        ),
      ).toString("utf8")
      const expectedPayloadSha = createHash("sha256").update(pt, "utf8").digest("hex")
      assert.isTrue(observedChecks.every((c) => c.payloadSha256 === expectedPayloadSha))

      // Rejected recipient was deactivated.
      const rejRows = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ ordinary_eligible: Schema.Number, status: Schema.String }),
        execute: () =>
          sql`SELECT ordinary_eligible, status FROM push_subscriptions WHERE registration_id = ${rejId}`,
      })()
      assert.strictEqual(rejRows[0]?.ordinary_eligible, 0)
      assert.strictEqual(rejRows[0]?.status, "active")
    }).pipe(Effect.provide(makeAppTestLayer({ fenceRef, captured, seamSecret, enforced: true, proxyCheck })))
  })

  it.effect("deactivates registration on relay 410 unregistered response", () => {
    const ns = b32(0x51)
    const lg = b16(0x52)
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      yield* TestClock.setTime(1_800_000_000_000)
      const store = yield* SignedNoticeStore
      const notifier = yield* Notifier
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const relayExpS = String(Math.floor(now / 1000) + 3600)

      yield* store.ensureSigningKey
      const session = yield* seedSession(b32(0xf1), "pk-f1", now)
      const recipient = makeP384Recipient()
      const regRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x81),
          namespace: ns,
          pairing_id: b16(0x82),
          recipient_public_key: recipient.publicKeyB97,
          relay_token: relayTok("gone"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        session,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(regRes))
      if (Result.isFailure(regRes)) return
      const regId = regRes.success.registration.registration_id

      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: "Gone device",
        url: `https://gate.example.test/approvals/${aprId(0x41)}`,
        waits: [`approval:${aprId(0x41)}`],
      })
      assert.strictEqual(captured.length, 1)

      const rows = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ status: Schema.String, ordinary_eligible: Schema.Number }),
        execute: () =>
          sql`SELECT status, ordinary_eligible FROM push_subscriptions WHERE registration_id = ${regId}`,
      })()
      assert.strictEqual(rows[0]?.status, "ended")
      assert.strictEqual(rows[0]?.ordinary_eligible, 0)
    }).pipe(
      Effect.provide(
        makeAppTestLayer({
          fenceRef,
          captured,
          relayResponder: () =>
            new Response(JSON.stringify({ error: "unregistered" }), {
              status: 410,
              headers: { "content-type": "application/json" },
            }),
        }),
      ),
    )
  })

  it.effect("end-to-end lifecycle: create -> alert -> legacy expiry cleanup preserves v1 -> refresh -> silent settlement", () => {
    const ns = b32(0x61)
    const lg = b16(0x62)
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      const t0 = 1_800_000_000_000
      yield* TestClock.setTime(t0)
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore
      const subs = yield* PushSubscriptions
      const notifier = yield* Notifier
      const settlement = yield* SilentSettlementEmitter

      yield* store.ensureSigningKey
      const keyOpt = yield* store.loadActiveKey
      assert.isTrue(Option.isSome(keyOpt))
      if (Option.isNone(keyOpt)) return
      const activeKey = keyOpt.value

      // 1. Create a v1 registration (settlement-capable) and assert 32-byte registration_id.
      const session = yield* seedSession(b32(0x63), "pk-lc-1", t0)
      const recipient = makeP384Recipient()
      const shortRelayExpS = Math.floor(t0 / 1000) + 2400 // ~40 min (Sandbox-like)
      const regRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x64),
          namespace: ns,
          pairing_id: b16(0x65),
          recipient_public_key: recipient.publicKeyB97,
          relay_token: relayTok("lc1"),
          relay_expires_at_s: String(shortRelayExpS),
          capabilities: { settlement: true },
        },
        session,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(regRes))
      if (Result.isFailure(regRes)) return
      const regId = regRes.success.registration.registration_id
      assert.strictEqual(regId.length, 43)
      assert.strictEqual(Buffer.from(regId, "base64url").length, 32)
      assert.strictEqual(regRes.success.registration.registration_revision, "1")

      // 2. Dispatch an ordinary waiting-approval alert and verify SCN v1 frame + record seq1.
      const id = aprId(0x66)
      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: "Lifecycle approval",
        url: `https://gate.example.test/approvals/${id}`,
        waits: [`approval:${id}`],
      })
      assert.strictEqual(captured.length, 1)
      const alertReq = captured[0]
      assert.strictEqual(alertReq?.url, "https://relay.example.test/v1/send")
      const alertBody = Schema.decodeUnknownSync(SendBodySchema, { onExcessProperty: "error" })(
        JSON.parse(alertReq?.body ?? "{}"),
      )
      assert.strictEqual(alertBody.relay_token, relayTok("lc1"))
      assert.strictEqual(alertBody.level, "active")
      const alertFrame = decodeSignedNoticeFrame(alertBody.notice)
      assert.isDefined(alertFrame)
      if (alertFrame === undefined) return
      assert.isTrue(verifyNoticeFrameSignature(activeKey.publicKeyB97, alertFrame))
      assert.isTrue(checkNoticeFrameFreshness(alertFrame, BigInt(Math.floor(t0 / 1000))))
      const alertPt = yield* Effect.promise(() =>
        openBaseP384({
          recipientPrivateScalar: recipient.privateScalar,
          recipientPublicKey: recipient.publicRaw,
          info: noticeHpkeInfo,
          aad: new Uint8Array(0),
          hpkeBytes: alertFrame.hpkeBytes,
        }),
      )
      const parsedAlert = parseSignedAlertPlaintext(Buffer.from(alertPt).toString("utf8"))
      assert.isDefined(parsedAlert)
      assert.strictEqual(parsedAlert?.purpose, "alert")
      assert.deepStrictEqual(parsedAlert?.waits, [`approval:${id}`])
      const seq1 = alertFrame.sequence
      assert.strictEqual(seq1, 1n)

      // 3. Advance past relay_expires_at and verify legacy expiry cleanup deletes ONLY legacy rows.
      const tExpired = (shortRelayExpS + 60) * 1000
      yield* TestClock.setTime(tExpired)

      // Seed a second v1 row with backdated seen_at + passkey_gone_at to test all expiry predicates.
      const session2 = yield* seedSession(b32(0x67), "pk-lc-2", tExpired)
      const recipient2 = makeP384Recipient()
      const regRes2 = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x68),
          namespace: ns,
          pairing_id: b16(0x69),
          recipient_public_key: recipient2.publicKeyB97,
          relay_token: relayTok("lc2"),
          relay_expires_at_s: String(shortRelayExpS + 7200),
          capabilities: { settlement: false },
        },
        session2,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(regRes2))
      if (Result.isFailure(regRes2)) return
      const regId2 = regRes2.success.registration.registration_id
      yield* sql`
        UPDATE push_subscriptions
        SET seen_at = ${tExpired - pushSubscriptionIdleMillis},
            passkey_gone_at = ${tExpired - passkeyGoneAlertsMillis}
        WHERE registration_id = ${regId2}
      `

      // Seed a third v1 row inside the lapse-notice window to confirm lapseNotices uses signed v1 (never unsigned v0).
      const session3 = yield* seedSession(b32(0x6a), "pk-lc-3", tExpired)
      const recipient3 = makeP384Recipient()
      const regRes3 = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x6b),
          namespace: ns,
          pairing_id: b16(0x6c),
          recipient_public_key: recipient3.publicKeyB97,
          relay_token: relayTok("lc3"),
          relay_expires_at_s: String(shortRelayExpS + 7200),
          capabilities: { settlement: false },
        },
        session3,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(regRes3))
      if (Result.isFailure(regRes3)) return
      const regId3 = regRes3.success.registration.registration_id
      const lapseSeenAt = tExpired - pushSubscriptionIdleMillis + lapseNoticeMillis - 60_000
      yield* sql`
        UPDATE push_subscriptions
        SET seen_at = ${lapseSeenAt}, passkey_gone_at = NULL, lapse_noticed_at = NULL
        WHERE registration_id = ${regId3}
      `

      // Seed legacy (notice_version = 0) APNs rows: one live, one relay-expired, one idle-expired, one passkey-gone-expired.
      const legacyLiveKey = makeP256DeviceKey()
      const legacyRelayExpKey = makeP256DeviceKey()
      const legacySeenExpKey = makeP256DeviceKey()
      const legacyPasskeyExpKey = makeP256DeviceKey()
      const insertLegacy = (
        deviceKey: string,
        tok: string,
        relayExpiresAt: number,
        seenAt: number,
        passkeyGoneAt: number | null,
      ) =>
        sql`
          INSERT INTO push_subscriptions (
            device_key, relay_token, relay_expires_at,
            session_hash, passkey_id, created_at, seen_at, passkey_gone_at,
            status, notice_version, enforcement_generation, ordinary_eligible
          ) VALUES (
            ${deviceKey}, ${tok}, ${relayExpiresAt},
            ${session.tokenHash}, ${session.passkeyId}, ${t0}, ${seenAt}, ${passkeyGoneAt},
            'active', 0, 0, 0
          )
        `
      yield* insertLegacy(legacyLiveKey, relayTok("lliv"), Math.floor(tExpired / 1000) + 3600, tExpired, null)
      yield* insertLegacy(legacyRelayExpKey, relayTok("lrel"), shortRelayExpS, tExpired, null)
      yield* insertLegacy(
        legacySeenExpKey,
        relayTok("lsee"),
        Math.floor(tExpired / 1000) + 3600,
        tExpired - pushSubscriptionIdleMillis,
        null,
      )
      yield* insertLegacy(
        legacyPasskeyExpKey,
        relayTok("lpk"),
        Math.floor(tExpired / 1000) + 3600,
        tExpired,
        tExpired - passkeyGoneAlertsMillis,
      )

      // Invoke liveSecurityRows (via listSecurityNoticeRecipientsAt), readSecurityNoticeDevices, live (via list), ordinaryEligible, and lapseNotices.
      const secRecipients = yield* subs.listSecurityNoticeRecipientsAt(tExpired)
      assert.strictEqual(secRecipients.length, 1)
      assert.strictEqual(secRecipients[0]?.device._tag, "Apns")
      if (secRecipients[0]?.device._tag === "Apns") {
        assert.strictEqual(secRecipients[0].device.device.deviceKey, legacyLiveKey)
      }

      // Verify readSecurityNoticeDevices returns only legacy live row and does not prune v1 rows.
      const readSec = yield* readSecurityNoticeDevices(sql, tExpired, Option.none())
      assert.strictEqual(readSec.length, 1)
      assert.strictEqual(readSec[0]?._tag, "Apns")
      if (readSec[0]?._tag === "Apns") {
        assert.strictEqual(readSec[0].device.deviceKey, legacyLiveKey)
      }

      // Verify live() returns only legacy live row.
      const liveDevices = yield* subs.list
      assert.strictEqual(liveDevices.length, 1)
      assert.strictEqual(liveDevices[0]?._tag, "Apns")
      if (liveDevices[0]?._tag === "Apns") {
        assert.strictEqual(liveDevices[0].device.deviceKey, legacyLiveKey)
      }

      // Verify ordinaryEligible() excludes v1 rows.
      assert.strictEqual((yield* subs.listOrdinaryEligibleFor("approval", tExpired)).length, 0)

      // Verify lapseNotices sends a signed P-384 HPKE v1 alert (never unsigned v0) for regId3 and marks lapse_noticed_at without bumping seen_at.
      const sendsBeforeLapse = captured.length
      yield* lapseNotices
      assert.strictEqual(captured.length, sendsBeforeLapse + 1)
      const lapseBody = Schema.decodeUnknownSync(SendBodySchema, { onExcessProperty: "error" })(
        JSON.parse(captured[sendsBeforeLapse]?.body ?? "{}"),
      )
      assert.strictEqual(lapseBody.relay_token, relayTok("lc3"))
      assert.strictEqual(lapseBody.level, "active")
      const lapseFrame = decodeSignedNoticeFrame(lapseBody.notice)
      assert.isDefined(lapseFrame)
      if (lapseFrame === undefined) return
      assert.isTrue(verifyNoticeFrameSignature(activeKey.publicKeyB97, lapseFrame))
      const lapsePt = yield* Effect.promise(() =>
        openBaseP384({
          recipientPrivateScalar: recipient3.privateScalar,
          recipientPublicKey: recipient3.publicRaw,
          info: noticeHpkeInfo,
          aad: new Uint8Array(0),
          hpkeBytes: lapseFrame.hpkeBytes,
        }),
      )
      const parsedLapse = parseSignedAlertPlaintext(Buffer.from(lapsePt).toString("utf8"))
      assert.isDefined(parsedLapse)
      assert.strictEqual(parsedLapse?.purpose, "alert")
      assert.strictEqual(parsedLapse?.title, "Notifications will stop soon")
      assert.strictEqual(parsedLapse?.body, "Open scro to keep getting approval requests on this iPhone.")
      assert.strictEqual(parsedLapse?.url, "https://gate.example.test/passkeys")
      assert.deepStrictEqual(parsedLapse?.waits, [])
      assert.isUndefined(parsedLapse?.waiting)
      const lapseRows = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ lapse_noticed_at: Schema.NullOr(Schema.Number), seen_at: Schema.Number }),
        execute: () => sql`SELECT lapse_noticed_at, seen_at FROM push_subscriptions WHERE registration_id = ${regId3}`,
      })()
      assert.strictEqual(lapseRows[0]?.lapse_noticed_at, tExpired)
      assert.strictEqual(lapseRows[0]?.seen_at, lapseSeenAt)

      // Verify all three expired legacy rows were deleted.
      const remainingLegacy = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ device_key: Schema.String }),
        execute: () =>
          sql`SELECT device_key FROM push_subscriptions WHERE notice_version = 0 ORDER BY device_key`,
      })()
      assert.deepStrictEqual(
        remainingLegacy.map((r) => r.device_key),
        [legacyLiveKey],
      )

      // Verify ALL v1 rows survived, with regId's send_sequence and registration_revision intact.
      const v1Rows = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({
          registration_id: Schema.String,
          device_key: Schema.String,
          relay_token: Schema.String,
          registration_revision: Schema.Number,
          send_sequence: Schema.Number,
          status: Schema.String,
        }),
        execute: () =>
          sql`SELECT registration_id, device_key, relay_token, registration_revision, send_sequence, status
              FROM push_subscriptions
              WHERE notice_version = 1
              ORDER BY registration_id`,
      })()
      assert.strictEqual(v1Rows.length, 3)
      const primaryRow = v1Rows.find((r) => r.registration_id === regId)
      assert.isDefined(primaryRow)
      assert.strictEqual(primaryRow?.registration_revision, 1)
      assert.strictEqual(primaryRow?.send_sequence, 1)
      assert.strictEqual(primaryRow?.status, "active")

      // Verify legacy remove() cannot delete a v1 row even given its synthetic device_key and relay_token.
      if (primaryRow !== undefined) {
        yield* subs.remove({ deviceKey: primaryRow.device_key, relayToken: primaryRow.relay_token })
        const stillThere = yield* sql`SELECT 1 FROM push_subscriptions WHERE registration_id = ${regId}`
        assert.strictEqual(stillThere.length, 1)
      }

      // 4. Refresh the expired v1 registration with a new relay token + future relay_expires_at.
      const refreshedExpS = Math.floor(tExpired / 1000) + 3600
      const refreshRes = yield* store.register(
        {
          operation: "refresh",
          operation_id: b16(0x6d),
          namespace: ns,
          pairing_id: b16(0x65),
          registration_id: regId,
          recipient_fingerprint: recipient.fingerprint,
          expected_registration_revision: "1",
          relay_token: relayTok("lc1r"),
          relay_expires_at_s: String(refreshedExpS),
          capabilities: { settlement: true },
        },
        session,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(refreshRes))
      if (Result.isFailure(refreshRes)) return
      assert.strictEqual(refreshRes.success.state, "committed")
      assert.strictEqual(refreshRes.success.registration.registration_revision, "2")

      const afterRefresh = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ registration_revision: Schema.Number, send_sequence: Schema.Number }),
        execute: () =>
          sql`SELECT registration_revision, send_sequence FROM push_subscriptions WHERE registration_id = ${regId}`,
      })()
      assert.strictEqual(afterRefresh[0]?.registration_revision, 2)
      assert.strictEqual(afterRefresh[0]?.send_sequence, 1)

      // 5. Trigger silent settlement for the decided approval and verify POST /v1/send-background with sequence > seq1.
      yield* settlement.emitDecisions([
        { approval_id: id, state: "approved", decided_at_ms: String(tExpired) },
      ])
      const flushSummary = yield* settlement.flushNow({ ignoreCoalesceWindow: true })
      assert.strictEqual(flushSummary.sent, 1)
      assert.strictEqual(captured.length, 3)

      const bgReq = captured[2]
      assert.strictEqual(bgReq?.url, "https://relay.example.test/v1/send-background")
      const bgBody = Schema.decodeUnknownSync(SendBackgroundBodySchema, { onExcessProperty: "error" })(
        JSON.parse(bgReq?.body ?? "{}"),
      )
      assert.strictEqual(bgBody.relay_token, relayTok("lc1r"))
      const bgFrame = decodeSignedNoticeFrame(bgBody.notice)
      assert.isDefined(bgFrame)
      if (bgFrame === undefined) return
      assert.isTrue(verifyNoticeFrameSignature(activeKey.publicKeyB97, bgFrame))
      assert.isTrue(checkNoticeFrameFreshness(bgFrame, BigInt(Math.floor(tExpired / 1000))))
      assert.isTrue(bgFrame.sequence > seq1)
      assert.strictEqual(bgFrame.sequence, 2n)

      const bgPt = yield* Effect.promise(() =>
        openBaseP384({
          recipientPrivateScalar: recipient.privateScalar,
          recipientPublicKey: recipient.publicRaw,
          info: noticeHpkeInfo,
          aad: new Uint8Array(0),
          hpkeBytes: bgFrame.hpkeBytes,
        }),
      )
      const parsedSettlement = parseSignedSettlementPlaintext(Buffer.from(bgPt).toString("utf8"))
      assert.isDefined(parsedSettlement)
      assert.strictEqual(parsedSettlement?.purpose, "settlement")
      assert.deepStrictEqual(parsedSettlement?.decisions, [
        { approval_id: id, state: "approved", decided_at_ms: String(tExpired) },
      ])
    }).pipe(Effect.provide(makeAppTestLayer({ fenceRef, captured })))
  })
})
