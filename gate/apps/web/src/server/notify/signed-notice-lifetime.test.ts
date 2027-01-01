import { generateKeyPairSync } from "node:crypto"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Effect, Layer, Option, Redacted, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { TestClock } from "effect/testing"
import { appLayer } from "../app-layer"
import { sessionMaxMillis, WebConfig } from "../config"
import { Sessions } from "../sessions"
import { openBaseP384 } from "./hpke-p384"
import {
  lapseNoticeMillis,
  lapseNotices,
  relayLapseNoticeMillis,
  signedV1EnforcedInactivityLapseBody,
  signedV1LapseBody,
  signedV1LapseTitle,
} from "./lapse-notices"
import {
  Notifier,
  OrdinaryNotifyPolicy,
  OrdinaryNotifyProxySeam,
  OutboundFetch,
  signOrdinaryDispatchAllow,
} from "./notifier"
import { pushSubscriptionIdleMillis } from "./push-subscriptions"
import {
  decodeSignedNoticeFrame,
  legacyDeviceIdOf,
  noticeHpkeInfo,
  p384PointFingerprintB32,
  parseSignedAlertPlaintext,
  verifyNoticeFrameSignature,
} from "./signed-notice"
import { type ExternalNoticeFenceState, NoticeFence, SignedNoticeStore } from "./signed-notice-store"

const dayMs = 24 * 60 * 60 * 1000
const hourMs = 60 * 60 * 1000
const b16 = (byte: number): string => Buffer.alloc(16, byte).toString("base64url")
const b32 = (byte: number): string => Buffer.alloc(32, byte).toString("base64url")
const relayTok = (tag: string): string => `${tag}${"r".repeat(120 - tag.length)}`
const aprId = (byte: number): string => `apr_${Buffer.alloc(12, byte).toString("base64url")}`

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

const makeP256PublicKeyB65 = (): string => {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" })
  const jwk = publicKey.export({ format: "jwk" })
  if (jwk.kty !== "EC" || typeof jwk.x !== "string" || typeof jwk.y !== "string") throw new Error("not P-256")
  return Buffer.concat([Buffer.from([0x04]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]).toString(
    "base64url",
  )
}

interface CapturedRequest {
  readonly url: string
  readonly body: string
}

const SendBodySchema = Schema.Struct({
  relay_token: Schema.String,
  notice: Schema.String,
  level: Schema.Literal("active"),
  ttl: Schema.Number,
})

const makeEnforcedProxyCheck = (seamSecret: string) =>
  Layer.succeed(
    OrdinaryNotifyProxySeam,
    OrdinaryNotifyProxySeam.of({
      checkOrdinaryNotify: (req) =>
        Effect.gen(function* () {
          const nowS = Math.floor((yield* Clock.currentTimeMillis) / 1000)
          const payload = {
            authorized_recipients: req.recipients.map((rec) => ({
              destination_sha256: rec.destination_sha256,
              device_id: rec.device_id,
              device_revocation_version: rec.device_revocation_version,
              passkey_id: rec.passkey_id,
              session_binding_id: rec.session_binding_id,
              session_hash: rec.session_hash,
              subscription_id: rec.subscription_id,
              subscription_revision: rec.subscription_revision,
            })),
            dispatch_batch_id: req.dispatch_batch_id,
            enforcement_generation: req.enforcement_generation,
            expires_at_s: String(nowS + 10),
            fence_seq: "1",
            global_signout_epoch: req.recipients[0]?.global_signout_epoch ?? "1",
            issued_at_s: String(nowS),
            notification_id: req.notification_id,
            payload_sha256: req.payload_sha256,
            purpose: "ordinary.notify.dispatch" as const,
            rejected_recipients: [],
            v: 1 as const,
            vault_id: req.vault_id,
          }
          return Option.some({ ...payload, mac: signOrdinaryDispatchAllow(payload, seamSecret) })
        }),
    }),
  )

const makeAppLayer = (opts: {
  readonly fenceRef: { current: ExternalNoticeFenceState }
  readonly captured: Array<CapturedRequest>
  readonly seamSecret?: string
  readonly enforced?: boolean
  readonly relayResponder?: (url: string, init?: RequestInit) => Response
}) => {
  const cfg = Layer.succeed(
    WebConfig,
    WebConfig.of({
      origin: "https://gate.example.test",
      databasePath: ":memory:",
      vault: new URL("https://vault.example.test"),
      ...(opts.seamSecret === undefined
        ? {}
        : { brokerFetch: { _tag: "Tcp", url: "http://127.0.0.1:9999" }, brokerFetchUrl: "http://127.0.0.1:9999", seamSecret: Redacted.make(opts.seamSecret) }),
      pushRelayUrl: "https://relay.example.test",
      secureCookies: true,
      sessionIdleMillis: dayMs,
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
    ...(opts.seamSecret === undefined ? {} : { ordinaryNotifyProxy: makeEnforcedProxyCheck(opts.seamSecret) }),
  })
}

const seedSession = (
  tokenHash: string,
  passkeyId: string,
  nowMs: number,
  opts?: {
    readonly enforced?: boolean
    readonly deviceId?: string
    readonly published?: boolean
    readonly bindingByte?: number
  },
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const expiresAt = nowMs + dayMs
    const enforced = opts?.enforced === true
    const published = opts?.published === undefined ? true : opts.published
    const bindingId = enforced ? b16(opts.bindingByte ?? 0x41) : null
    yield* sql`
      INSERT INTO sessions (
        token_hash, passkey_id, created_at, expires_at,
        device_id, binding_id, enforcement_generation,
        device_revocation_version, global_signout_epoch, published
      ) VALUES (
        ${tokenHash}, ${passkeyId}, ${nowMs}, ${expiresAt},
        ${opts?.deviceId ?? null}, ${bindingId}, ${enforced ? 1 : 0},
        ${enforced ? 1 : 0}, ${enforced ? 1 : 0}, ${published ? 1 : 0}
      )
    `
    return {
      tokenHash,
      passkeyId,
      expiresAt,
      deviceId: opts?.deviceId ?? null,
      bindingId,
      enforcementGeneration: enforced ? 1 : 0,
      deviceRevocationVersion: enforced ? 1 : 0,
      globalSignoutEpoch: enforced ? 1 : 0,
    }
  })

const openAlert = async (
  encodedFrame: string,
  signingPublicKeyB97: string,
  recipient: ReturnType<typeof makeP384Recipient>,
) => {
  const frame = decodeSignedNoticeFrame(encodedFrame)
  assert.isDefined(frame)
  if (frame === undefined) throw new Error("frame undefined")
  assert.isTrue(verifyNoticeFrameSignature(signingPublicKeyB97, frame))
  const pt = await openBaseP384({
    recipientPrivateScalar: recipient.privateScalar,
    recipientPublicKey: recipient.publicRaw,
    info: noticeHpkeInfo,
    aad: new Uint8Array(0),
    hpkeBytes: frame.hpkeBytes,
  })
  const text = Buffer.from(pt).toString("utf8")
  const raw: unknown = JSON.parse(text)
  const parsed = parseSignedAlertPlaintext(text)
  assert.isDefined(parsed)
  return { frame, text, raw, parsed }
}

describe("signed iOS v1 lifetime decoupling", () => {
  it.effect("continues delivering signed v1 alerts and settlements after 24h idle, 7d max expiry, and Sessions.start pruning without bumping seen_at", () => {
    const ns = b32(0x21)
    const lg = b16(0x22)
    const vaultId = "b".repeat(64)
    const seamSecret = "test-seam-secret-lifetime-01234567"
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      const t0 = 1_800_000_000_000
      yield* TestClock.setTime(t0)
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore
      const sessions = yield* Sessions
      const notifier = yield* Notifier

      yield* sql`
        UPDATE gate_meta
        SET enforcement_mode = 'enforced', enforcement_generation = 1, global_signout_epoch = 1, vault_id = ${vaultId}
        WHERE id = 1
      `
      yield* store.ensureSigningKey
      const keyOpt = yield* store.loadActiveKey
      assert.isTrue(Option.isSome(keyOpt))
      if (Option.isNone(keyOpt)) return

      const session = yield* seedSession(b32(0x31), "pk-life", t0, { enforced: true, deviceId: b32(0x32) })
      const recipient = makeP384Recipient()
      const relayExpS = Math.floor((t0 + 45 * dayMs) / 1000)
      const regRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x33),
          namespace: ns,
          pairing_id: b16(0x34),
          recipient_public_key: recipient.publicKeyB97,
          relay_token: relayTok("life1"),
          relay_expires_at_s: String(relayExpS),
          capabilities: { settlement: true },
        },
        session,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(regRes))
      if (Result.isFailure(regRes)) return
      const regId = regRes.success.registration.registration_id

      // Advance past 24h idle AND 7d max session expiry, then prune expired sessions via Sessions.start.
      const tAfterMax = t0 + sessionMaxMillis + hourMs
      yield* TestClock.setTime(tAfterMax)
      yield* sessions.start("pk-other")
      const oldSessRows = yield* sql`SELECT 1 FROM sessions WHERE token_hash = ${session.tokenHash}`
      assert.strictEqual(oldSessRows.length, 0)

      // Alerts and settlements both still work!
      const alerts = yield* store.listAlertRecipients(ns, tAfterMax)
      assert.strictEqual(alerts.length, 1)
      const settlements = yield* store.listSettlementRecipients(ns, tAfterMax)
      assert.strictEqual(settlements.length, 1)
      const firstAlert = alerts[0]
      const firstSettlement = settlements[0]
      if (firstAlert === undefined || firstSettlement === undefined) return
      assert.strictEqual(yield* store.recheckAlertRecipientBeforeTransmit(firstAlert, tAfterMax), "ok")
      assert.strictEqual(yield* store.recheckSettlementRecipientBeforeTransmit(firstSettlement, tAfterMax), "ok")

      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: "Still delivered after session pruning",
        url: `https://gate.example.test/approvals/${aprId(0x11)}`,
        waits: [`approval:${aprId(0x11)}`],
      })
      assert.strictEqual(captured.length, 1)

      // Outbound push delivery must NEVER bump seen_at.
      const seenRows = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ seen_at: Schema.Number }),
        execute: () => sql`SELECT seen_at FROM push_subscriptions WHERE registration_id = ${regId}`,
      })()
      assert.strictEqual(seenRows[0]?.seen_at, t0)

      // Once seen_at passes 30d, delivery stops fail-closed.
      const tPast30d = t0 + pushSubscriptionIdleMillis
      yield* TestClock.setTime(tPast30d)
      assert.strictEqual((yield* store.listAlertRecipients(ns, tPast30d)).length, 0)
      assert.strictEqual(yield* store.recheckAlertRecipientBeforeTransmit(firstAlert, tPast30d), "ineligible")
      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: "Must stop at 30d",
        url: `https://gate.example.test/approvals/${aprId(0x12)}`,
        waits: [`approval:${aprId(0x12)}`],
      })
      assert.strictEqual(captured.length, 1)

      // If seen_at is fresh but relay_expires_at has passed, delivery stops fail-closed.
      yield* sql`UPDATE push_subscriptions SET seen_at = ${tPast30d} WHERE registration_id = ${regId}`
      const tPastRelay = relayExpS * 1000
      yield* TestClock.setTime(tPastRelay)
      assert.strictEqual((yield* store.listAlertRecipients(ns, tPastRelay)).length, 0)
      assert.strictEqual(yield* store.recheckAlertRecipientBeforeTransmit(firstAlert, tPastRelay), "token_expired")
    }).pipe(Effect.provide(makeAppLayer({ fenceRef, captured, seamSecret, enforced: true })))
  })

  it.effect("blocks v1 notices immediately on logout, endAll/epoch bump, passkey removal, device revocation, retirement, generation mismatch, and unpublished session registration", () => {
    const ns = b32(0x41)
    const lg = b16(0x42)
    const vaultId = "c".repeat(64)
    const seamSecret = "test-seam-secret-guards-0123456789"
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      const t0 = 1_800_000_000_000
      yield* TestClock.setTime(t0)
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore
      const sessions = yield* Sessions

      yield* sql`
        UPDATE gate_meta
        SET enforcement_mode = 'enforced', enforcement_generation = 1, global_signout_epoch = 1, vault_id = ${vaultId}
        WHERE id = 1
      `
      yield* store.ensureSigningKey
      const relayExpS = String(Math.floor((t0 + 40 * dayMs) / 1000))

      // Unpublished staged session (published = 0) cannot register an active v1 row.
      const sUnpub = yield* seedSession(b32(0x50), "pk-u", t0, {
        enforced: true,
        deviceId: b32(0x60),
        published: false,
      })
      const unpubRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x50),
          namespace: ns,
          pairing_id: b16(0x60),
          recipient_public_key: makeP384Recipient().publicKeyB97,
          relay_token: relayTok("unpub"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        sUnpub,
        "scro-ios",
      )
      assert.isTrue(Result.isFailure(unpubRes))
      if (Result.isFailure(unpubRes)) assert.strictEqual(unpubRes.failure._tag, "Unauthorized")

      const registerDevice = (tag: string, byte: number, passkeyId: string) =>
        Effect.gen(function* () {
          const sess = yield* seedSession(b32(byte), passkeyId, t0, {
            enforced: true,
            deviceId: b32(byte + 0x40),
            bindingByte: byte,
          })
          const rec = makeP384Recipient()
          const res = yield* store.register(
            {
              operation: "create",
              operation_id: b16(byte),
              namespace: ns,
              pairing_id: b16(byte + 0x20),
              recipient_public_key: rec.publicKeyB97,
              relay_token: relayTok(tag),
              relay_expires_at_s: relayExpS,
              capabilities: { settlement: false },
            },
            sess,
            "scro-ios",
          )
          assert.isTrue(Result.isSuccess(res))
          if (Result.isFailure(res)) throw new Error("register failed")
          return { sess, rec, regId: res.success.registration.registration_id, pairingId: b16(byte + 0x20) }
        })

      const dLogout = yield* registerDevice("lo", 0x51, "pk-lo")
      const dPasskey = yield* registerDevice("pk", 0x52, "pk-rm")
      const dRevoked = yield* registerDevice("rv", 0x53, "pk-rv")
      const dRetired = yield* registerDevice("rt", 0x54, "pk-rt")
      const dSurvive = yield* registerDevice("sv", 0x55, "pk-sv")

      assert.strictEqual((yield* store.listAlertRecipients(ns, t0)).length, 5)

      // 1. Explicit logout (Sessions.end)
      yield* sessions.end(dLogout.sess.tokenHash)
      assert.strictEqual((yield* store.listAlertRecipients(ns, t0)).length, 4)

      // 2. Passkey removal (keepPasskeys)
      yield* sessions.keepPasskeys(["pk-rv", "pk-rt", "pk-sv"])
      assert.isFalse((yield* store.listAlertRecipients(ns, t0)).some((r) => r.registrationId === dPasskey.regId))

      // 3. Device revocation (revoked_devices)
      yield* sql`INSERT INTO revoked_devices (device_id, revoked_at_rev_seq, revoked_at_fence_seq)
                 VALUES (${dRevoked.sess.deviceId}, 1, 1)`
      assert.strictEqual((yield* store.listAlertRecipients(ns, t0)).length, 2)

      // 4. notice_retired_bindings
      yield* sql`INSERT INTO notice_retired_bindings (
                   registration_id, namespace, pairing_id, recipient_fingerprint,
                   owner_session_hash, passkey_id, enrollment_operation_id, retired_by_operation_id,
                   legacy_device_key_digest, retired_at_ms, expires_at_ms
                 ) VALUES (
                   ${dRetired.regId}, ${ns}, ${dRetired.pairingId}, ${dRetired.rec.fingerprint},
                   ${dRetired.sess.tokenHash}, ${dRetired.sess.passkeyId}, NULL, NULL,
                   NULL, ${t0}, ${t0 + sessionMaxMillis}
                 )`
      const onlySurvive = yield* store.listAlertRecipients(ns, t0)
      assert.deepStrictEqual(
        onlySurvive.map((r) => r.registrationId),
        [dSurvive.regId],
      )
      const survivor = onlySurvive[0]
      if (survivor === undefined) return

      // 5. global_signout_epoch bump kills immediately even without deleting rows
      yield* sql`UPDATE gate_meta SET global_signout_epoch = 2 WHERE id = 1`
      assert.strictEqual((yield* store.listAlertRecipients(ns, t0)).length, 0)
      assert.strictEqual(yield* store.recheckAlertRecipientBeforeTransmit(survivor, t0), "ineligible")
      yield* sql`UPDATE gate_meta SET global_signout_epoch = 1 WHERE id = 1`
      assert.strictEqual((yield* store.listAlertRecipients(ns, t0)).length, 1)

      // 5b. enforcement_generation bump kills immediately even without deleting rows
      yield* sql`UPDATE gate_meta SET enforcement_generation = 2 WHERE id = 1`
      assert.strictEqual((yield* store.listAlertRecipients(ns, t0)).length, 0)
      assert.strictEqual(yield* store.recheckAlertRecipientBeforeTransmit(survivor, t0), "ineligible")
      yield* sql`UPDATE gate_meta SET enforcement_generation = 1 WHERE id = 1`
      assert.strictEqual((yield* store.listAlertRecipients(ns, t0)).length, 1)

      // 6. Sessions.endAllVaultWide kills immediately
      yield* sessions.endAllVaultWide
      assert.strictEqual((yield* store.listAlertRecipients(ns, t0)).length, 0)
      assert.strictEqual(yield* store.recheckAlertRecipientBeforeTransmit(survivor, t0), "retired")
    }).pipe(Effect.provide(makeAppLayer({ fenceRef, captured, seamSecret, enforced: true })))
  })
})

describe("transactional same-phone deduplication on v1 registration", () => {
  it.effect("retires older matching (namespace, pairing_id, passkey_id[, device_id]) across sessions, keeps same-session 409, and protects other devices/passkeys/pairings", () => {
    const ns = b32(0x71)
    const lg = b16(0x72)
    const vaultId = "d".repeat(64)
    const seamSecret = "test-seam-secret-dedup-01234567890"
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      const t0 = 1_800_000_000_000
      yield* TestClock.setTime(t0)
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore
      const sessions = yield* Sessions

      yield* sql`
        UPDATE gate_meta
        SET enforcement_mode = 'enforced', enforcement_generation = 1, global_signout_epoch = 1, vault_id = ${vaultId}
        WHERE id = 1
      `
      yield* store.ensureSigningKey
      const relayExpS = String(Math.floor((t0 + 40 * dayMs) / 1000))
      const pairingSame = b16(0x80)
      const pairingOther = b16(0x81)
      const devPhone = b32(0x90)
      const devOther = b32(0x91)

      const s1 = yield* seedSession(b32(0xa1), "pk-sync", t0, { enforced: true, deviceId: devPhone, bindingByte: 0xa1 })
      const sOtherDev = yield* seedSession(b32(0xa2), "pk-sync", t0, {
        enforced: true,
        deviceId: devOther,
        bindingByte: 0xa2,
      })
      const sOtherPasskey = yield* seedSession(b32(0xa3), "pk-other", t0, {
        enforced: true,
        deviceId: devPhone,
        bindingByte: 0xa3,
      })

      const r1 = makeP384Recipient()
      const res1 = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0xb1),
          namespace: ns,
          pairing_id: pairingSame,
          recipient_public_key: r1.publicKeyB97,
          relay_token: relayTok("p1old"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s1,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(res1))
      if (Result.isFailure(res1)) return
      const reg1 = res1.success.registration.registration_id

      // Same-session duplicate create still returns 409 Conflict!
      const dupSame = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0xb2),
          namespace: ns,
          pairing_id: pairingSame,
          recipient_public_key: r1.publicKeyB97,
          relay_token: relayTok("p1dup"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s1,
        "scro-ios",
      )
      assert.isTrue(Result.isFailure(dupSame))
      if (Result.isFailure(dupSame)) assert.strictEqual(dupSame.failure._tag, "Conflict")

      // Different device with synced passkey and SAME pairing_id: must NOT retire phone 1!
      const rOtherDev = makeP384Recipient()
      const resOtherDev = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0xb3),
          namespace: ns,
          pairing_id: pairingSame,
          recipient_public_key: rOtherDev.publicKeyB97,
          relay_token: relayTok("otherdev"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        sOtherDev,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(resOtherDev))
      if (Result.isFailure(resOtherDev)) return
      const regOtherDev = resOtherDev.success.registration.registration_id

      // Different passkey on same device and same pairing_id: untouched!
      const rOtherPk = makeP384Recipient()
      const resOtherPk = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0xb4),
          namespace: ns,
          pairing_id: pairingSame,
          recipient_public_key: rOtherPk.publicKeyB97,
          relay_token: relayTok("otherpk"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        sOtherPasskey,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(resOtherPk))
      if (Result.isFailure(resOtherPk)) return
      const regOtherPk = resOtherPk.success.registration.registration_id

      // Different device with a different pairing_id and synced passkey: untouched!
      const sOtherPair = yield* seedSession(b32(0xa4), "pk-sync", t0, {
        enforced: true,
        deviceId: b32(0x92),
        bindingByte: 0xa4,
      })
      const rOtherPair = makeP384Recipient()
      const resOtherPair = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0xb5),
          namespace: ns,
          pairing_id: pairingOther,
          recipient_public_key: rOtherPair.publicKeyB97,
          relay_token: relayTok("otherpair"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        sOtherPair,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(resOtherPair))
      if (Result.isFailure(resOtherPair)) return
      const regOtherPair = resOtherPair.success.registration.registration_id

      // All 4 registrations active before s1 expires and s2 re-registers!
      assert.strictEqual((yield* store.listAlertRecipients(ns, t0)).length, 4)

      // Advance past s1 expiry and prune s1 via Sessions.start.
      const t2 = t0 + dayMs + 60_000
      yield* TestClock.setTime(t2)
      yield* sessions.start("pk-prune")
      assert.strictEqual((yield* sql`SELECT 1 FROM sessions WHERE token_hash = ${s1.tokenHash}`).length, 0)

      // Phone 1 signs in again (new session s2, same device_id, same passkey, same pairing_id) and stages a create.
      const s2 = yield* seedSession(b32(0xa5), "pk-sync", t2, {
        enforced: true,
        deviceId: devPhone,
        bindingByte: 0xa5,
      })
      const r2 = makeP384Recipient()
      const stagedRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0xb6),
          namespace: ns,
          pairing_id: pairingSame,
          recipient_public_key: r2.publicKeyB97,
          relay_token: relayTok("p1new"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s2,
        "scro-ios",
        { stagedMode: true },
      )
      assert.isTrue(Result.isSuccess(stagedRes))
      if (Result.isFailure(stagedRes)) return
      const reg2 = stagedRes.success.registration.registration_id

      // While still staged (ordinary_eligible = 0), reg1 must remain active.
      assert.isTrue((yield* store.listAlertRecipients(ns, t2)).some((r) => r.registrationId === reg1))

      // Activation atomically flips reg2 to ordinary_eligible = 1 AND retires reg1!
      assert.isTrue(yield* store.setOrdinaryEligible(reg2, s2.tokenHash, true))
      const activeIds = (yield* store.listAlertRecipients(ns, t2)).map((r) => r.registrationId)
      assert.sameMembers(activeIds, [reg2, regOtherDev, regOtherPk, regOtherPair])

      // Verify notice_retired_bindings retired ONLY s1.tokenHash, never s2.tokenHash!
      const retiredRows = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({
          owner_session_hash: Schema.String,
          registration_id: Schema.NullOr(Schema.String),
        }),
        execute: () => sql`SELECT owner_session_hash, registration_id FROM notice_retired_bindings`,
      })()
      assert.deepStrictEqual(retiredRows, [{ owner_session_hash: s1.tokenHash, registration_id: reg1 }])

      // Verify legacy upgrade in non-enforced mode rejects bad registration_id before retiring anything.
      yield* sql`UPDATE gate_meta SET enforcement_mode = 'staged', enforcement_generation = 0, global_signout_epoch = 0 WHERE id = 1`
      const legacyKey = makeP256PublicKeyB65()
      const s3 = yield* seedSession(b32(0xa6), "pk-sync", t2)
      yield* sql`
        INSERT INTO push_subscriptions (
          device_key, relay_token, relay_expires_at,
          session_hash, passkey_id, created_at, seen_at, status, notice_version
        ) VALUES (
          ${legacyKey}, ${relayTok("leg")}, ${Number(relayExpS)},
          ${s3.tokenHash}, ${s3.passkeyId}, ${t2}, ${t2}, 'active', 0
        )
      `
      const upRec = makeP384Recipient()
      const badUpRes = yield* store.register(
        {
          operation: "upgrade",
          operation_id: b16(0xb7),
          registration_id: reg2,
          namespace: ns,
          pairing_id: pairingSame,
          previous_device_key: legacyKey,
          expected_registration_revision: "0",
          recipient_public_key: upRec.publicKeyB97,
          relay_token: relayTok("upnew"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s3,
        "scro-ios",
      )
      assert.isTrue(Result.isFailure(badUpRes))
      const reg2Still = yield* sql`SELECT 1 FROM push_subscriptions WHERE registration_id = ${reg2} AND status = 'active'`
      assert.strictEqual(reg2Still.length, 1)

      // Direct succeeding upgrade retires the older same-phone v1 row (reg2) and keeps only the upgraded row active.
      const legacyId = legacyDeviceIdOf(legacyKey)
      const okUpRes = yield* store.register(
        {
          operation: "upgrade",
          operation_id: b16(0xb8),
          registration_id: legacyId,
          namespace: ns,
          pairing_id: pairingSame,
          previous_device_key: legacyKey,
          expected_registration_revision: "0",
          recipient_public_key: upRec.publicKeyB97,
          relay_token: relayTok("upok"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s3,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(okUpRes))
      const afterUpIds = (yield* store.listAlertRecipients(ns, t2)).map((r) => r.registrationId)
      assert.isTrue(afterUpIds.includes(legacyId))
      assert.isFalse(afterUpIds.includes(reg2))
      const retiredAfterUp = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({
          owner_session_hash: Schema.String,
          registration_id: Schema.NullOr(Schema.String),
        }),
        execute: () =>
          sql`SELECT owner_session_hash, registration_id FROM notice_retired_bindings WHERE registration_id = ${reg2}`,
      })()
      assert.deepStrictEqual(retiredAfterUp, [{ owner_session_hash: s2.tokenHash, registration_id: reg2 }])
    }).pipe(Effect.provide(makeAppLayer({ fenceRef, captured, seamSecret, enforced: true })))
  })
})

describe("signed P-384 HPKE v1 lapse notices", () => {
  it.effect("separates 7d inactivity and 24h relay-expiry windows, prevents visit spam on relay expiry, re-arms on refresh, retries after failure, and never falls back to v0", () => {
    const ns = b32(0xc1)
    const lg = b16(0xc2)
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    let failNext = false
    return Effect.gen(function* () {
      const t0 = 1_800_000_000_000
      yield* TestClock.setTime(t0)
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore
      const sessions = yield* Sessions

      yield* store.ensureSigningKey
      const keyOpt = yield* store.loadActiveKey
      assert.isTrue(Option.isSome(keyOpt))
      if (Option.isNone(keyOpt)) return
      const activeKey = keyOpt.value

      // Device A: seen_at + 30d is sooner than relay_expires_at (60d).
      const sA = yield* seedSession(b32(0xd1), "pk-l1", t0)
      const rA = makeP384Recipient()
      const regA = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0xd1),
          namespace: ns,
          pairing_id: b16(0xe1),
          recipient_public_key: rA.publicKeyB97,
          relay_token: relayTok("lapseA"),
          relay_expires_at_s: String(Math.floor((t0 + 60 * dayMs) / 1000)),
          capabilities: { settlement: false },
        },
        sA,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(regA))
      if (Result.isFailure(regA)) return
      const regAId = regA.success.registration.registration_id

      // Device B: relay_expires_at (10d) is sooner than seen_at + 30d.
      const sB = yield* seedSession(b32(0xd2), "pk-l2", t0)
      const rB = makeP384Recipient()
      const bRelayExpS = Math.floor((t0 + 10 * dayMs) / 1000)
      const bRelayExpMs = bRelayExpS * 1000
      const regB = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0xd2),
          namespace: ns,
          pairing_id: b16(0xe2),
          recipient_public_key: rB.publicKeyB97,
          relay_token: relayTok("lapseB"),
          relay_expires_at_s: String(bRelayExpS),
          capabilities: { settlement: false },
        },
        sB,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(regB))
      if (Result.isFailure(regB)) return
      const regBId = regB.success.registration.registration_id

      // Active phone with 5 days left on relay_expires_at (fresh seen_at): 0 lapse alerts!
      yield* TestClock.setTime(bRelayExpMs - 5 * dayMs)
      yield* sql`UPDATE push_subscriptions SET seen_at = ${bRelayExpMs - 5 * dayMs} WHERE registration_id = ${regBId}`
      yield* sessions.start("pk-prune")
      yield* lapseNotices
      assert.strictEqual(captured.length, 0)

      // Just before B's 24h relay window (t0 + 9d - 1ms): still 0 lapse alerts.
      const bSeenBeforeWindow = bRelayExpMs - relayLapseNoticeMillis - 1
      yield* TestClock.setTime(bSeenBeforeWindow)
      yield* sql`UPDATE push_subscriptions SET seen_at = ${bSeenBeforeWindow} WHERE registration_id = ${regBId}`
      yield* lapseNotices
      assert.strictEqual(captured.length, 0)

      // At B's 24h relay window:
      // 1) Failure does NOT set relay_lapse_noticed_for.
      failNext = true
      const bWindowStart = bRelayExpMs - relayLapseNoticeMillis
      yield* TestClock.setTime(bWindowStart)
      yield* lapseNotices
      assert.strictEqual(captured.length, 1)
      const failedRow = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({
          lapse_noticed_at: Schema.NullOr(Schema.Number),
          relay_lapse_noticed_for: Schema.NullOr(Schema.Number),
        }),
        execute: () =>
          sql`SELECT lapse_noticed_at, relay_lapse_noticed_for FROM push_subscriptions WHERE registration_id = ${regBId}`,
      })()
      assert.strictEqual(failedRow[0]?.lapse_noticed_at, null)
      assert.strictEqual(failedRow[0]?.relay_lapse_noticed_for, null)

      // 2) Next run succeeds, sends exact iOS 1.0 5-key payload, sets relay_lapse_noticed_for without touching seen_at.
      failNext = false
      yield* lapseNotices
      assert.strictEqual(captured.length, 2)
      const bBody = Schema.decodeUnknownSync(SendBodySchema, { onExcessProperty: "error" })(
        JSON.parse(captured[1]?.body ?? "{}"),
      )
      assert.strictEqual(bBody.relay_token, relayTok("lapseB"))
      const openedB = yield* Effect.promise(() => openAlert(bBody.notice, activeKey.publicKeyB97, rB))
      assert.deepStrictEqual(openedB.raw, {
        purpose: "alert",
        title: signedV1LapseTitle,
        body: signedV1LapseBody,
        url: "https://gate.example.test/passkeys",
        waits: [],
      })
      const bRow = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({
          lapse_noticed_at: Schema.NullOr(Schema.Number),
          relay_lapse_noticed_for: Schema.NullOr(Schema.Number),
          seen_at: Schema.Number,
        }),
        execute: () =>
          sql`SELECT lapse_noticed_at, relay_lapse_noticed_for, seen_at FROM push_subscriptions WHERE registration_id = ${regBId}`,
      })()
      assert.strictEqual(bRow[0]?.lapse_noticed_at, null)
      assert.strictEqual(bRow[0]?.relay_lapse_noticed_for, bRelayExpS)
      assert.strictEqual(bRow[0]?.seen_at, bSeenBeforeWindow)

      // Active phone in the last 24h of relay_expires_at gets strictly 1 alert across multiple visits bumping seen_at!
      yield* TestClock.setTime(bWindowStart + 2 * hourMs)
      yield* sql`UPDATE push_subscriptions SET seen_at = ${bWindowStart + 2 * hourMs} WHERE registration_id = ${regBId}`
      yield* lapseNotices
      yield* TestClock.setTime(bWindowStart + 6 * hourMs)
      yield* sql`UPDATE push_subscriptions SET seen_at = ${bWindowStart + 6 * hourMs} WHERE registration_id = ${regBId}`
      yield* lapseNotices
      assert.strictEqual(captured.length, 2)

      // Refreshing B's relay_expires_at to a newer value arms the relay lapse alert cleanly again!
      const bNewRelayExpS = Math.floor((t0 + 14 * dayMs) / 1000)
      const bNewRelayExpMs = bNewRelayExpS * 1000
      const sBRefresh = yield* seedSession(b32(0xd3), "pk-l2", bWindowStart + 6 * hourMs)
      yield* sql`UPDATE push_subscriptions SET session_hash = ${sBRefresh.tokenHash} WHERE registration_id = ${regBId}`
      const refreshedB = yield* store.register(
        {
          operation: "refresh",
          operation_id: b16(0xd4),
          registration_id: regBId,
          namespace: ns,
          pairing_id: b16(0xe2),
          recipient_fingerprint: rB.fingerprint,
          expected_registration_revision: "1",
          relay_token: relayTok("lapseB2"),
          relay_expires_at_s: String(bNewRelayExpS),
        },
        sBRefresh,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(refreshedB))
      // Before new 24h window: still 0 extra alerts.
      yield* TestClock.setTime(bNewRelayExpMs - 2 * dayMs)
      yield* lapseNotices
      assert.strictEqual(captured.length, 2)
      // Inside new 24h window: sends 1 new alert for the renewed relay_expires_at!
      yield* TestClock.setTime(bNewRelayExpMs - relayLapseNoticeMillis)
      yield* lapseNotices
      assert.strictEqual(captured.length, 3)
      const b2Body = Schema.decodeUnknownSync(SendBodySchema)(JSON.parse(captured[2]?.body ?? "{}"))
      assert.strictEqual(b2Body.relay_token, relayTok("lapseB2"))
      yield* lapseNotices
      assert.strictEqual(captured.length, 3)

      // Advance to A's 7d inactivity window (t0 + 23d); B is already expired so only A sends.
      const tAWindow = t0 + pushSubscriptionIdleMillis - lapseNoticeMillis
      yield* TestClock.setTime(tAWindow)
      yield* lapseNotices
      assert.strictEqual(captured.length, 4)
      const aBody = Schema.decodeUnknownSync(SendBodySchema)(JSON.parse(captured[3]?.body ?? "{}"))
      assert.strictEqual(aBody.relay_token, relayTok("lapseA"))
      const openedA = yield* Effect.promise(() => openAlert(aBody.notice, activeKey.publicKeyB97, rA))
      assert.strictEqual(openedA.parsed?.title, signedV1LapseTitle)
      assert.deepStrictEqual(openedA.parsed?.waits, [])

      // Fenced NoticeFence suppresses any lapse send.
      fenceRef.current = { _tag: "Fenced", reason: "maintenance", namespace: ns }
      const tARenew = tAWindow + dayMs
      yield* sql`UPDATE push_subscriptions SET seen_at = ${tARenew}, lapse_noticed_at = ${tAWindow} WHERE registration_id = ${regAId}`
      yield* TestClock.setTime(tARenew + pushSubscriptionIdleMillis - lapseNoticeMillis)
      yield* lapseNotices
      assert.strictEqual(captured.length, 4)

      // Once Ready again, the renewed seen_at window gets its own single lapse alert.
      fenceRef.current = { _tag: "Ready", namespace: ns, launchGeneration: lg }
      yield* lapseNotices
      assert.strictEqual(captured.length, 5)
      yield* lapseNotices
      assert.strictEqual(captured.length, 5)

      // Verify a mock Notifier lacking sendSignedAlert never falls back to unsigned v0 notifyDevice.
      let v0Called = false
      const mockNotifier = Notifier.of({
        notify: () => Effect.void,
        notifyDevice: () => Effect.sync(() => { v0Called = true }),
      })
      yield* sql`UPDATE push_subscriptions SET lapse_noticed_at = NULL WHERE registration_id = ${regAId}`
      yield* lapseNotices.pipe(Effect.provideService(Notifier, mockNotifier))
      assert.isFalse(v0Called)
    }).pipe(
      Effect.provide(
        makeAppLayer({
          fenceRef,
          captured,
          relayResponder: () =>
            failNext
              ? new Response(JSON.stringify({ error: "internal" }), { status: 500 })
              : new Response(JSON.stringify({ status: "sent" }), { status: 200 }),
        }),
      ),
    )
  })

  it.effect("in enforced mode, caps inactivity lapse deadline at created_at + 30d and enforces revocation and epoch guards", () => {
    const ns = b32(0xc5)
    const lg = b16(0xc6)
    const vaultId = "e".repeat(64)
    const seamSecret = "test-seam-secret-enforced-lapse-01"
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      const t0 = 1_800_000_000_000
      yield* TestClock.setTime(t0)
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore

      yield* sql`
        UPDATE gate_meta
        SET enforcement_mode = 'enforced', enforcement_generation = 1, global_signout_epoch = 1, vault_id = ${vaultId}
        WHERE id = 1
      `
      yield* store.ensureSigningKey
      const keyOpt = yield* store.loadActiveKey
      assert.isTrue(Option.isSome(keyOpt))
      if (Option.isNone(keyOpt)) return
      const activeKey = keyOpt.value

      const sess = yield* seedSession(b32(0xf1), "pk-enf-l", t0, {
        enforced: true,
        deviceId: b32(0xf2),
        bindingByte: 0xf1,
      })
      const rec = makeP384Recipient()
      const res = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0xf3),
          namespace: ns,
          pairing_id: b16(0xf4),
          recipient_public_key: rec.publicKeyB97,
          relay_token: relayTok("enflapse"),
          relay_expires_at_s: String(Math.floor((t0 + 60 * dayMs) / 1000)),
          capabilities: { settlement: false },
        },
        sess,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(res))
      if (Result.isFailure(res)) return
      const regId = res.success.registration.registration_id

      // Move seen_at forward to t0 + 10d while created_at stays t0.
      // At t0 + 23d, seen_at + 30d is 17d away, but created_at + 30d is 7d away!
      yield* sql`UPDATE push_subscriptions SET seen_at = ${t0 + 10 * dayMs} WHERE registration_id = ${regId}`
      yield* TestClock.setTime(t0 + pushSubscriptionIdleMillis - lapseNoticeMillis)

      // Revoked device receives zero lapse alerts.
      yield* sql`INSERT INTO revoked_devices (device_id, revoked_at_rev_seq, revoked_at_fence_seq)
                 VALUES (${sess.deviceId}, 1, 1)`
      yield* lapseNotices
      assert.strictEqual(captured.length, 0)
      yield* sql`DELETE FROM revoked_devices WHERE device_id = ${sess.deviceId}`

      // Epoch mismatch receives zero lapse alerts.
      yield* sql`UPDATE gate_meta SET global_signout_epoch = 2 WHERE id = 1`
      yield* lapseNotices
      assert.strictEqual(captured.length, 0)
      yield* sql`UPDATE gate_meta SET global_signout_epoch = 1 WHERE id = 1`

      // Live enforced registration receives 1 signed v1 lapse alert via OrdinaryNotifyProxySeam
      // with copy matching the fixed created_at + 30d deadline (opening scro does not extend it).
      yield* lapseNotices
      assert.strictEqual(captured.length, 1)
      const body = Schema.decodeUnknownSync(SendBodySchema)(JSON.parse(captured[0]?.body ?? "{}"))
      assert.strictEqual(body.relay_token, relayTok("enflapse"))
      const opened = yield* Effect.promise(() => openAlert(body.notice, activeKey.publicKeyB97, rec))
      assert.strictEqual(opened.parsed?.title, signedV1LapseTitle)
      assert.strictEqual(opened.parsed?.body, signedV1EnforcedInactivityLapseBody)
      assert.deepStrictEqual(opened.parsed?.waits, [])

      // Second run in the same seen_at window does not re-send.
      yield* lapseNotices
      assert.strictEqual(captured.length, 1)

      // Opening scro on days 24–29 bumps seen_at past lapse_noticed_at without extending
      // created_at + 30d, so it must NOT re-trigger the inactivity lapse notice.
      const tDay25 = t0 + 25 * dayMs
      yield* TestClock.setTime(tDay25)
      yield* sql`UPDATE push_subscriptions SET seen_at = ${tDay25} WHERE registration_id = ${regId}`
      yield* lapseNotices
      assert.strictEqual(captured.length, 1)

      const tDay29 = t0 + 29 * dayMs
      yield* TestClock.setTime(tDay29)
      yield* sql`UPDATE push_subscriptions SET seen_at = ${tDay29} WHERE registration_id = ${regId}`
      yield* lapseNotices
      assert.strictEqual(captured.length, 1)

      // If seen_at advances between listV1LapseRecipients and markV1LapseNoticed in enforced mode,
      // the notice is still recorded so the next run does not repeat it.
      const sessRace = yield* seedSession(b32(0xf5), "pk-enf-race", tDay29, {
        enforced: true,
        deviceId: b32(0xf6),
        bindingByte: 0xf5,
      })
      const recRace = makeP384Recipient()
      const resRace = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0xf7),
          namespace: ns,
          pairing_id: b16(0xf8),
          recipient_public_key: recRace.publicKeyB97,
          relay_token: relayTok("enfrace"),
          relay_expires_at_s: String(Math.floor((tDay29 + 60 * dayMs) / 1000)),
          capabilities: { settlement: false },
        },
        sessRace,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(resRace))
      if (Result.isFailure(resRace)) return
      const regRaceId = resRace.success.registration.registration_id
      const tRaceWindow = tDay29 + pushSubscriptionIdleMillis - lapseNoticeMillis
      yield* TestClock.setTime(tRaceWindow)
      yield* sql`UPDATE push_subscriptions SET seen_at = ${tRaceWindow + hourMs} WHERE registration_id = ${regRaceId}`
      yield* store.markV1LapseNoticed({
        registrationId: regRaceId,
        sessionHash: sessRace.tokenHash,
        seenAt: tDay29,
        relayExpiresAtS: Math.floor((tDay29 + 60 * dayMs) / 1000),
        reason: "inactivity",
        nowMs: tRaceWindow,
      })
      yield* lapseNotices
      assert.strictEqual(captured.length, 1)

      // Enforced relay-only lapse still uses the open-scro copy and fires once per relay_expires_at.
      const relayExpS = Math.floor((tRaceWindow + 12 * hourMs) / 1000)
      const sessRelay = yield* seedSession(b32(0xe5), "pk-enf-rel", tRaceWindow, {
        enforced: true,
        deviceId: b32(0xe6),
        bindingByte: 0xe5,
      })
      const recRelay = makeP384Recipient()
      const resRelay = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0xe7),
          namespace: ns,
          pairing_id: b16(0xe8),
          recipient_public_key: recRelay.publicKeyB97,
          relay_token: relayTok("enfrelay"),
          relay_expires_at_s: String(relayExpS),
          capabilities: { settlement: false },
        },
        sessRelay,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(resRelay))
      if (Result.isFailure(resRelay)) return
      yield* lapseNotices
      assert.strictEqual(captured.length, 2)
      const relBody = Schema.decodeUnknownSync(SendBodySchema)(JSON.parse(captured[1]?.body ?? "{}"))
      assert.strictEqual(relBody.relay_token, relayTok("enfrelay"))
      const openedRel = yield* Effect.promise(() => openAlert(relBody.notice, activeKey.publicKeyB97, recRelay))
      assert.strictEqual(openedRel.parsed?.body, signedV1LapseBody)
      yield* lapseNotices
      assert.strictEqual(captured.length, 2)

      // Enforced registration nearing both inactivity and relay expiry sends sign-in-again copy once.
      const bothRelayExpS = Math.floor((tRaceWindow + 24 * dayMs) / 1000)
      const sessBoth = yield* seedSession(b32(0xd5), "pk-enf-both", tRaceWindow, {
        enforced: true,
        deviceId: b32(0xd6),
        bindingByte: 0xd5,
      })
      const recBoth = makeP384Recipient()
      const resBoth = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0xd7),
          namespace: ns,
          pairing_id: b16(0xd8),
          recipient_public_key: recBoth.publicKeyB97,
          relay_token: relayTok("enfboth"),
          relay_expires_at_s: String(bothRelayExpS),
          capabilities: { settlement: false },
        },
        sessBoth,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(resBoth))
      if (Result.isFailure(resBoth)) return
      const regBothId = resBoth.success.registration.registration_id
      const tBothWindow = tRaceWindow + pushSubscriptionIdleMillis - lapseNoticeMillis
      yield* TestClock.setTime(tBothWindow)
      yield* lapseNotices
      assert.strictEqual(captured.length, 3)
      const bothBody = Schema.decodeUnknownSync(SendBodySchema)(JSON.parse(captured[2]?.body ?? "{}"))
      assert.strictEqual(bothBody.relay_token, relayTok("enfboth"))
      const openedBoth = yield* Effect.promise(() => openAlert(bothBody.notice, activeKey.publicKeyB97, recBoth))
      assert.strictEqual(openedBoth.parsed?.body, signedV1EnforcedInactivityLapseBody)
      // Bumping seen_at does not repeat either notice.
      yield* TestClock.setTime(tBothWindow + 2 * hourMs)
      yield* sql`UPDATE push_subscriptions SET seen_at = ${tBothWindow + 2 * hourMs} WHERE registration_id = ${regBothId}`
      yield* lapseNotices
      assert.strictEqual(captured.length, 3)

      // A renewed registration (new pairing session/row) gets its own lapse alert on its own day 23.
      const tRenew = tBothWindow + 2 * hourMs
      const sessRenew = yield* seedSession(b32(0xc9), "pk-enf-l", tRenew, {
        enforced: true,
        deviceId: sess.deviceId ?? b32(0xf2),
        bindingByte: 0xc9,
      })
      const recRenew = makeP384Recipient()
      const resRenew = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0xc9),
          namespace: ns,
          pairing_id: b16(0xf4),
          recipient_public_key: recRenew.publicKeyB97,
          relay_token: relayTok("enfrenew"),
          relay_expires_at_s: String(Math.floor((tRenew + 60 * dayMs) / 1000)),
          capabilities: { settlement: false },
        },
        sessRenew,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(resRenew))
      if (Result.isFailure(resRenew)) return
      yield* TestClock.setTime(tRenew + pushSubscriptionIdleMillis - lapseNoticeMillis)
      yield* lapseNotices
      assert.strictEqual(captured.length, 4)
      const renewBody = Schema.decodeUnknownSync(SendBodySchema)(JSON.parse(captured[3]?.body ?? "{}"))
      assert.strictEqual(renewBody.relay_token, relayTok("enfrenew"))
      const openedRenew = yield* Effect.promise(() => openAlert(renewBody.notice, activeKey.publicKeyB97, recRenew))
      assert.strictEqual(openedRenew.parsed?.body, signedV1EnforcedInactivityLapseBody)
    }).pipe(Effect.provide(makeAppLayer({ fenceRef, captured, seamSecret, enforced: true })))
  })
})

describe("same-pairing mute carry-over and enforced cross-pairing superseding", () => {
  it.effect("carries over muted kinds on same-pairing create (!stagedMode) and skips muted alerts while delivering security and lapse notices", () => {
    const ns = b32(0x11)
    const lg = b16(0x12)
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      const t0 = 1_800_000_000_000
      yield* TestClock.setTime(t0)
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore
      const notifier = yield* Notifier

      yield* store.ensureSigningKey
      const keyOpt = yield* store.loadActiveKey
      assert.isTrue(Option.isSome(keyOpt))
      if (Option.isNone(keyOpt)) return
      const activeKey = keyOpt.value

      const pairing = b16(0x15)
      const relayExpS = String(Math.floor((t0 + 40 * dayMs) / 1000))
      const s1 = yield* seedSession(b32(0x16), "pk-mute", t0)
      const r1 = makeP384Recipient()
      const res1 = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x17),
          namespace: ns,
          pairing_id: pairing,
          recipient_public_key: r1.publicKeyB97,
          relay_token: relayTok("m1old"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s1,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(res1))
      if (Result.isFailure(res1)) return
      const reg1 = res1.success.registration.registration_id

      // Mute "approval" on the first registration.
      const muteRes = yield* store.setMuted(
        {
          operation_id: b16(0x18),
          namespace: ns,
          pairing_id: pairing,
          registration_id: reg1,
          recipient_fingerprint: r1.fingerprint,
          expected_registration_revision: "1",
          muted: ["approval"],
        },
        s1,
      )
      assert.isTrue(Result.isSuccess(muteRes))

      // Re-register same pairing_id under a new session (!stagedMode).
      const t1 = t0 + hourMs
      yield* TestClock.setTime(t1)
      const s2 = yield* seedSession(b32(0x19), "pk-mute", t1)
      const r2 = makeP384Recipient()
      const res2 = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x1a),
          namespace: ns,
          pairing_id: pairing,
          recipient_public_key: r2.publicKeyB97,
          relay_token: relayTok("m1new"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s2,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(res2))
      if (Result.isFailure(res2)) return
      assert.deepStrictEqual(res2.success.registration.muted, ["approval"])
      const reg2 = res2.success.registration.registration_id

      const dbRows = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ muted: Schema.String }),
        execute: () => sql`SELECT muted FROM push_subscriptions WHERE registration_id = ${reg2}`,
      })()
      assert.strictEqual(dbRows[0]?.muted, '["approval"]')

      // Ordinary muted approval alert is skipped.
      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: "Should be muted",
        url: `https://gate.example.test/approvals/${aprId(0x21)}`,
        waits: [`approval:${aprId(0x21)}`],
      })
      assert.strictEqual(captured.length, 0)

      // Legacy everyDevice security notice still bypasses muted.
      const legacyKey = makeP256PublicKeyB65()
      const sLegacy = yield* seedSession(b32(0x1b), "pk-leg", t1)
      yield* sql`
        INSERT INTO push_subscriptions (
          device_key, relay_token, relay_expires_at,
          session_hash, passkey_id, created_at, seen_at, status, notice_version, muted
        ) VALUES (
          ${legacyKey}, ${relayTok("legsec")}, ${Number(relayExpS)},
          ${sLegacy.tokenHash}, ${sLegacy.passkeyId}, ${t1}, ${t1}, 'active', 0, '["approval","lock"]'
        )
      `
      yield* notifier.notify({
        kind: "lock",
        title: "Passkey change pending",
        body: "Security notice",
        url: "https://gate.example.test/passkeys",
        everyDevice: true,
      })
      assert.strictEqual(captured.length, 1)

      // Signed v1 lapse notice still bypasses muted (keep legacy row fresh so only v1 fires).
      const tLapse = t1 + pushSubscriptionIdleMillis - lapseNoticeMillis
      yield* TestClock.setTime(tLapse)
      yield* sql`UPDATE push_subscriptions SET seen_at = ${tLapse} WHERE device_key = ${legacyKey}`
      yield* sql`UPDATE push_subscriptions SET relay_expires_at = ${Math.floor((tLapse + 10 * dayMs) / 1000)} WHERE registration_id = ${reg2}`
      yield* lapseNotices
      assert.strictEqual(captured.length, 2)
      const lapseBody = Schema.decodeUnknownSync(SendBodySchema)(JSON.parse(captured[1]?.body ?? "{}"))
      assert.strictEqual(lapseBody.relay_token, relayTok("m1new"))
      const opened = yield* Effect.promise(() => openAlert(lapseBody.notice, activeKey.publicKeyB97, r2))
      assert.strictEqual(opened.parsed?.title, signedV1LapseTitle)
    }).pipe(Effect.provide(makeAppLayer({ fenceRef, captured })))
  })

  it.effect("carries over muted kinds in enforced staged mode (Tx #2 receipt and row) and preserves them after activation (Tx #3a)", () => {
    const ns = b32(0x23)
    const lg = b16(0x24)
    const vaultId = "f".repeat(64)
    const seamSecret = "test-seam-secret-staged-mute-01234"
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      const t0 = 1_800_000_000_000
      yield* TestClock.setTime(t0)
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore

      yield* sql`
        UPDATE gate_meta
        SET enforcement_mode = 'enforced', enforcement_generation = 1, global_signout_epoch = 1, vault_id = ${vaultId}
        WHERE id = 1
      `
      yield* store.ensureSigningKey
      const pairing = b16(0x25)
      const devPhone = b32(0x26)
      const relayExpS = String(Math.floor((t0 + 40 * dayMs) / 1000))

      const s1 = yield* seedSession(b32(0x27), "pk-sm", t0, { enforced: true, deviceId: devPhone, bindingByte: 0x27 })
      const r1 = makeP384Recipient()
      const res1 = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x28),
          namespace: ns,
          pairing_id: pairing,
          recipient_public_key: r1.publicKeyB97,
          relay_token: relayTok("sm1"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s1,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(res1))
      if (Result.isFailure(res1)) return
      const reg1 = res1.success.registration.registration_id
      const muteRes = yield* store.setMuted(
        {
          operation_id: b16(0x29),
          namespace: ns,
          pairing_id: pairing,
          registration_id: reg1,
          recipient_fingerprint: r1.fingerprint,
          expected_registration_revision: "1",
          muted: ["approval"],
        },
        s1,
      )
      assert.isTrue(Result.isSuccess(muteRes))

      // Staged create (Tx #2) on same device + same pairing_id under new session.
      const s2 = yield* seedSession(b32(0x2a), "pk-sm", t0 + hourMs, {
        enforced: true,
        deviceId: devPhone,
        bindingByte: 0x2a,
      })
      const r2 = makeP384Recipient()
      const stagedRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x2b),
          namespace: ns,
          pairing_id: pairing,
          recipient_public_key: r2.publicKeyB97,
          relay_token: relayTok("sm2"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s2,
        "scro-ios",
        { stagedMode: true },
      )
      assert.isTrue(Result.isSuccess(stagedRes))
      if (Result.isFailure(stagedRes)) return
      assert.deepStrictEqual(stagedRes.success.registration.muted, ["approval"])
      const reg2 = stagedRes.success.registration.registration_id

      // Staged row already stores carried muted list before activation.
      const stagedRow = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ muted: Schema.String, ordinary_eligible: Schema.Number }),
        execute: () => sql`SELECT muted, ordinary_eligible FROM push_subscriptions WHERE registration_id = ${reg2}`,
      })()
      assert.deepStrictEqual(stagedRow, [{ muted: '["approval"]', ordinary_eligible: 0 }])

      // Activation (Tx #3a) retires reg1 and keeps muted on reg2.
      assert.isTrue(yield* store.setOrdinaryEligible(reg2, s2.tokenHash, true))
      const afterRow = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ muted: Schema.String, ordinary_eligible: Schema.Number, status: Schema.String }),
        execute: () => sql`SELECT muted, ordinary_eligible, status FROM push_subscriptions WHERE registration_id = ${reg2}`,
      })()
      assert.deepStrictEqual(afterRow, [{ muted: '["approval"]', ordinary_eligible: 1, status: "active" }])
      const oldRow = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ status: Schema.String, ordinary_eligible: Schema.Number }),
        execute: () => sql`SELECT status, ordinary_eligible FROM push_subscriptions WHERE registration_id = ${reg1}`,
      })()
      assert.deepStrictEqual(oldRow, [{ status: "ended", ordinary_eligible: 0 }])
    }).pipe(Effect.provide(makeAppLayer({ fenceRef, captured, seamSecret, enforced: true })))
  })

  it.effect("falls back to empty muted on corrupt JSON or unknown notice kind without throwing", () => {
    const ns = b32(0x35)
    const lg = b16(0x36)
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      const t0 = 1_800_000_000_000
      yield* TestClock.setTime(t0)
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore
      yield* store.ensureSigningKey
      const relayExpS = String(Math.floor((t0 + 40 * dayMs) / 1000))

      const checkFallback = (rawMuted: string, pairingByte: number, sessBase: number) =>
        Effect.gen(function* () {
          const pairing = b16(pairingByte)
          const s1 = yield* seedSession(b32(sessBase), "pk-bad", t0)
          const res1 = yield* store.register(
            {
              operation: "create",
              operation_id: b16(sessBase),
              namespace: ns,
              pairing_id: pairing,
              recipient_public_key: makeP384Recipient().publicKeyB97,
              relay_token: relayTok(`bad${sessBase}`),
              relay_expires_at_s: relayExpS,
              capabilities: { settlement: false },
            },
            s1,
            "scro-ios",
          )
          assert.isTrue(Result.isSuccess(res1))
          if (Result.isFailure(res1)) return
          yield* sql`UPDATE push_subscriptions SET muted = ${rawMuted} WHERE registration_id = ${res1.success.registration.registration_id}`

          const s2 = yield* seedSession(b32(sessBase + 1), "pk-bad", t0 + hourMs)
          const res2 = yield* store.register(
            {
              operation: "create",
              operation_id: b16(sessBase + 1),
              namespace: ns,
              pairing_id: pairing,
              recipient_public_key: makeP384Recipient().publicKeyB97,
              relay_token: relayTok(`new${sessBase}`),
              relay_expires_at_s: relayExpS,
              capabilities: { settlement: false },
            },
            s2,
            "scro-ios",
          )
          assert.isTrue(Result.isSuccess(res2))
          if (Result.isFailure(res2)) return
          assert.deepStrictEqual(res2.success.registration.muted, [])
          const rows = yield* SqlSchema.findAll({
            Request: Schema.Void,
            Result: Schema.Struct({ muted: Schema.String }),
            execute: () => sql`SELECT muted FROM push_subscriptions WHERE registration_id = ${res2.success.registration.registration_id}`,
          })()
          assert.strictEqual(rows[0]?.muted, "[]")
        })

      yield* checkFallback("{not-json", 0x37, 0x38)
      yield* checkFallback('["approvals"]', 0x3a, 0x3b)
    }).pipe(Effect.provide(makeAppLayer({ fenceRef, captured })))
  })

  it.effect("carries over muted from the newest active same-pairing row ordered by seen_at DESC, created_at DESC", () => {
    const ns = b32(0x43)
    const lg = b16(0x44)
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      const t0 = 1_800_000_000_000
      yield* TestClock.setTime(t0)
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore
      yield* store.ensureSigningKey
      const pairing = b16(0x45)
      const relayExpS = String(Math.floor((t0 + 40 * dayMs) / 1000))

      // Insert two active same-pairing rows directly so we control seen_at and created_at independently.
      const sOlder = yield* seedSession(b32(0x46), "pk-ord", t0)
      const sNewer = yield* seedSession(b32(0x47), "pk-ord", t0)
      const sNext = yield* seedSession(b32(0x48), "pk-ord", t0 + 3 * hourMs)
      const insertRow = (regId: string, sessHash: string, createdAt: number, seenAt: number, muted: string) =>
        sql`INSERT INTO push_subscriptions (
              subscription_id, device_key, relay_token, relay_expires_at,
              session_hash, passkey_id, created_at, seen_at, muted,
              ordinary_eligible, subscription_revision, destination_sha256, status,
              registration_id, notice_namespace, pairing_id, recipient_public_key, recipient_fingerprint,
              registration_revision, send_sequence, settlement_capable, notice_version
            ) VALUES (
              ${regId}, ${`v1:${regId}`}, ${relayTok(regId.slice(0, 6))}, ${Number(relayExpS)},
              ${sessHash}, 'pk-ord', ${createdAt}, ${seenAt}, ${muted},
              0, 1, ${"a".repeat(64)}, 'active',
              ${regId}, ${ns}, ${pairing}, ${makeP384Recipient().publicKeyB97}, ${b32(0x49)},
              1, 0, 0, 1
            )`
      // Higher seen_at wins over higher created_at.
      yield* insertRow(b32(0x4a), sOlder.tokenHash, t0, t0 + 2 * hourMs, '["proposal"]')
      yield* insertRow(b32(0x4b), sNewer.tokenHash, t0 + hourMs, t0 + hourMs, '["approval"]')

      // Retired newer row must be ignored in favor of the active unretired row.
      const sRetired = yield* seedSession(b32(0x4c), "pk-ord", t0)
      const retiredReg = b32(0x4d)
      yield* insertRow(retiredReg, sRetired.tokenHash, t0 + 3 * hourMs, t0 + 3 * hourMs, '["scan"]')
      yield* sql`INSERT INTO notice_retired_bindings (
                   registration_id, namespace, pairing_id, recipient_fingerprint,
                   owner_session_hash, passkey_id, enrollment_operation_id, retired_by_operation_id,
                   legacy_device_key_digest, retired_at_ms, expires_at_ms
                 ) VALUES (
                   ${retiredReg}, ${ns}, ${pairing}, ${b32(0x49)},
                   ${sRetired.tokenHash}, 'pk-ord', NULL, NULL,
                   NULL, ${t0}, ${t0 + sessionMaxMillis}
                 )`

      const res = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x4e),
          namespace: ns,
          pairing_id: pairing,
          recipient_public_key: makeP384Recipient().publicKeyB97,
          relay_token: relayTok("ordnew"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        sNext,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(res))
      if (Result.isFailure(res)) return
      assert.deepStrictEqual(res.success.registration.muted, ["proposal"])

      // Tie on seen_at breaks deterministically by created_at DESC.
      const pairingTie = b16(0x4f)
      const sTie1 = yield* seedSession(b32(0x61), "pk-tie", t0)
      const sTie2 = yield* seedSession(b32(0x62), "pk-tie", t0)
      const sTie3 = yield* seedSession(b32(0x63), "pk-tie", t0 + 2 * hourMs)
      const insertTie = (regId: string, sessHash: string, createdAt: number, seenAt: number, muted: string) =>
        sql`INSERT INTO push_subscriptions (
              subscription_id, device_key, relay_token, relay_expires_at,
              session_hash, passkey_id, created_at, seen_at, muted,
              ordinary_eligible, subscription_revision, destination_sha256, status,
              registration_id, notice_namespace, pairing_id, recipient_public_key, recipient_fingerprint,
              registration_revision, send_sequence, settlement_capable, notice_version
            ) VALUES (
              ${regId}, ${`v1:${regId}`}, ${relayTok(regId.slice(0, 6))}, ${Number(relayExpS)},
              ${sessHash}, 'pk-tie', ${createdAt}, ${seenAt}, ${muted},
              0, 1, ${"b".repeat(64)}, 'active',
              ${regId}, ${ns}, ${pairingTie}, ${makeP384Recipient().publicKeyB97}, ${b32(0x64)},
              1, 0, 0, 1
            )`
      yield* insertTie(b32(0x65), sTie1.tokenHash, t0, t0 + hourMs, '["token"]')
      yield* insertTie(b32(0x66), sTie2.tokenHash, t0 + 1000, t0 + hourMs, '["key"]')
      const resTie = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x67),
          namespace: ns,
          pairing_id: pairingTie,
          recipient_public_key: makeP384Recipient().publicKeyB97,
          relay_token: relayTok("tienew"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        sTie3,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(resTie))
      if (Result.isFailure(resTie)) return
      assert.deepStrictEqual(resTie.success.registration.muted, ["key"])
    }).pipe(Effect.provide(makeAppLayer({ fenceRef, captured })))
  })

  it.effect("in enforced mode, retires older active enforced rows on the same device across a different pairing_id (direct and staged) with fresh muted []", () => {
    const ns = b32(0x73)
    const lg = b16(0x74)
    const vaultId = "a".repeat(64)
    const seamSecret = "test-seam-secret-cross-pair-01234"
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      const t0 = 1_800_000_000_000
      yield* TestClock.setTime(t0)
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore

      yield* sql`
        UPDATE gate_meta
        SET enforcement_mode = 'enforced', enforcement_generation = 1, global_signout_epoch = 1, vault_id = ${vaultId}
        WHERE id = 1
      `
      yield* store.ensureSigningKey
      const devPhone = b32(0x75)
      const devOther = b32(0x76)
      const pairing1 = b16(0x77)
      const pairing2 = b16(0x78)
      const pairing3 = b16(0x79)
      const relayExpS = String(Math.floor((t0 + 40 * dayMs) / 1000))

      const s1 = yield* seedSession(b32(0x7a), "pk-xf", t0, { enforced: true, deviceId: devPhone, bindingByte: 0x7a })
      const r1 = makeP384Recipient()
      const res1 = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x7b),
          namespace: ns,
          pairing_id: pairing1,
          recipient_public_key: r1.publicKeyB97,
          relay_token: relayTok("xf1"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s1,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(res1))
      if (Result.isFailure(res1)) return
      const reg1 = res1.success.registration.registration_id
      assert.isTrue(
        Result.isSuccess(
          yield* store.setMuted(
            {
              operation_id: b16(0x7c),
              namespace: ns,
              pairing_id: pairing1,
              registration_id: reg1,
              recipient_fingerprint: r1.fingerprint,
              expected_registration_revision: "1",
              muted: ["approval"],
            },
            s1,
          ),
        ),
      )

      // Different device with synced passkey and different pairing_id must stay untouched.
      const sOther = yield* seedSession(b32(0x7d), "pk-xf", t0, {
        enforced: true,
        deviceId: devOther,
        bindingByte: 0x7d,
      })
      const rOther = makeP384Recipient()
      const resOther = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x7e),
          namespace: ns,
          pairing_id: b16(0x7f),
          recipient_public_key: rOther.publicKeyB97,
          relay_token: relayTok("xfoth"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        sOther,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(resOther))
      if (Result.isFailure(resOther)) return
      const regOther = resOther.success.registration.registration_id

      // Missing/empty device_id in enforced mode neither retires reg1 nor copies its mutes.
      const sNoDev = yield* seedSession(b32(0x82), "pk-xf", t0, { enforced: true, deviceId: "", bindingByte: 0x82 })
      const resNoDev = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x83),
          namespace: ns,
          pairing_id: pairing1,
          recipient_public_key: makeP384Recipient().publicKeyB97,
          relay_token: relayTok("xfnod"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        sNoDev,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(resNoDev))
      if (Result.isFailure(resNoDev)) return
      assert.deepStrictEqual(resNoDev.success.registration.muted, [])
      const regNoDev = resNoDev.success.registration.registration_id
      assert.isTrue((yield* store.listAlertRecipients(ns, t0)).some((r) => r.registrationId === reg1))

      // Different device with SAME pairing_id neither retires reg1 nor copies its mutes.
      const sSamePairOtherDev = yield* seedSession(b32(0x84), "pk-xf", t0, {
        enforced: true,
        deviceId: b32(0x70),
        bindingByte: 0x84,
      })
      const resSamePairOtherDev = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x85),
          namespace: ns,
          pairing_id: pairing1,
          recipient_public_key: makeP384Recipient().publicKeyB97,
          relay_token: relayTok("xfspod"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        sSamePairOtherDev,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(resSamePairOtherDev))
      if (Result.isFailure(resSamePairOtherDev)) return
      assert.deepStrictEqual(resSamePairOtherDev.success.registration.muted, [])
      const regSamePairOtherDev = resSamePairOtherDev.success.registration.registration_id
      assert.isTrue((yield* store.listAlertRecipients(ns, t0)).some((r) => r.registrationId === reg1))

      // Older row on same device with enforcement_generation = 0 and different pairing_id must NOT be retired.
      const sGen0 = yield* seedSession(b32(0x86), "pk-xf", t0, { enforced: false, deviceId: devPhone })
      const regGen0 = b32(0x87)
      yield* sql`
        INSERT INTO push_subscriptions (
          subscription_id, device_key, relay_token, relay_expires_at,
          session_hash, passkey_id, created_at, seen_at, muted,
          device_id, enforcement_generation, ordinary_eligible, subscription_revision,
          destination_sha256, status, registration_id, notice_namespace, pairing_id,
          recipient_public_key, recipient_fingerprint, registration_revision, send_sequence,
          settlement_capable, notice_version
        ) VALUES (
          ${regGen0}, ${`v1:${regGen0}`}, ${relayTok("xfgen0")}, ${Number(relayExpS)},
          ${sGen0.tokenHash}, 'pk-xf', ${t0}, ${t0}, '[]',
          ${devPhone}, 0, 1, 1,
          ${"c".repeat(64)}, 'active', ${regGen0}, ${ns}, ${b16(0x88)},
          ${makeP384Recipient().publicKeyB97}, ${b32(0x89)}, 1, 0,
          0, 1
        )
      `

      const oldRecipientBefore = (yield* store.listAlertRecipients(ns, t0)).find((r) => r.registrationId === reg1)
      assert.isDefined(oldRecipientBefore)
      if (oldRecipientBefore === undefined) return

      // Direct (!stagedMode) offline forget + re-pair with NEW pairing2 on same physical device.
      const s2 = yield* seedSession(b32(0x8a), "pk-xf", t0 + hourMs, {
        enforced: true,
        deviceId: devPhone,
        bindingByte: 0x8a,
      })
      const r2 = makeP384Recipient()
      const res2 = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x8b),
          namespace: ns,
          pairing_id: pairing2,
          recipient_public_key: r2.publicKeyB97,
          relay_token: relayTok("xf2"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s2,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(res2))
      if (Result.isFailure(res2)) return
      const reg2 = res2.success.registration.registration_id
      assert.deepStrictEqual(res2.success.registration.muted, [])

      // Verify old row retired under old.pairing_id and old.session_hash, not pairing2/s2.
      const retired1 = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({
          registration_id: Schema.NullOr(Schema.String),
          pairing_id: Schema.String,
          owner_session_hash: Schema.String,
        }),
        execute: () => sql`SELECT registration_id, pairing_id, owner_session_hash FROM notice_retired_bindings`,
      })()
      assert.deepStrictEqual(retired1, [
        { registration_id: reg1, pairing_id: pairing1, owner_session_hash: s1.tokenHash },
      ])

      const oldState = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ status: Schema.String, ordinary_eligible: Schema.Number }),
        execute: () => sql`SELECT status, ordinary_eligible FROM push_subscriptions WHERE registration_id = ${reg1}`,
      })()
      assert.deepStrictEqual(oldState, [{ status: "ended", ordinary_eligible: 0 }])
      assert.strictEqual(yield* store.recheckAlertRecipientBeforeTransmit(oldRecipientBefore, t0 + hourMs), "retired")

      const oldOps = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ state: Schema.String, receipt_json: Schema.NullOr(Schema.String) }),
        execute: () =>
          sql`SELECT state, receipt_json FROM notice_enrollment_operations
              WHERE namespace = ${ns} AND owner_session_hash = ${s1.tokenHash} AND pairing_id = ${pairing1}`,
      })()
      assert.isTrue(oldOps.length > 0)
      assert.isTrue(oldOps.every((op) => op.state === "retired" && op.receipt_json === null))

      // New row muted is fresh []; regOther, regSamePairOtherDev, regNoDev, and regGen0 remain active.
      const reg2Row = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ muted: Schema.String }),
        execute: () => sql`SELECT muted FROM push_subscriptions WHERE registration_id = ${reg2}`,
      })()
      assert.strictEqual(reg2Row[0]?.muted, "[]")
      const gen0Still = yield* sql`SELECT 1 FROM push_subscriptions WHERE registration_id = ${regGen0} AND status = 'active'`
      assert.strictEqual(gen0Still.length, 1)
      assert.sameMembers(
        (yield* store.listAlertRecipients(ns, t0 + hourMs)).map((r) => r.registrationId),
        [reg2, regOther, regSamePairOtherDev, regNoDev],
      )

      // Mute reg2, then perform a STAGED cross-pairing re-pair (pairing3) and activate via setOrdinaryEligible.
      assert.isTrue(
        Result.isSuccess(
          yield* store.setMuted(
            {
              operation_id: b16(0x8c),
              namespace: ns,
              pairing_id: pairing2,
              registration_id: reg2,
              recipient_fingerprint: r2.fingerprint,
              expected_registration_revision: "1",
              muted: ["approval"],
            },
            s2,
          ),
        ),
      )
      const s3 = yield* seedSession(b32(0x8d), "pk-xf", t0 + 2 * hourMs, {
        enforced: true,
        deviceId: devPhone,
        bindingByte: 0x8d,
      })
      const staged3 = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x8e),
          namespace: ns,
          pairing_id: pairing3,
          recipient_public_key: makeP384Recipient().publicKeyB97,
          relay_token: relayTok("xf3"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s3,
        "scro-ios",
        { stagedMode: true },
      )
      assert.isTrue(Result.isSuccess(staged3))
      if (Result.isFailure(staged3)) return
      assert.deepStrictEqual(staged3.success.registration.muted, [])
      const reg3 = staged3.success.registration.registration_id
      // Before activation, reg2 is still active.
      assert.isTrue((yield* store.listAlertRecipients(ns, t0 + 2 * hourMs)).some((r) => r.registrationId === reg2))
      // Activation retires reg2 under pairing2/s2 and keeps reg3 fresh with [].
      assert.isTrue(yield* store.setOrdinaryEligible(reg3, s3.tokenHash, true))
      assert.sameMembers(
        (yield* store.listAlertRecipients(ns, t0 + 2 * hourMs)).map((r) => r.registrationId),
        [reg3, regOther, regSamePairOtherDev, regNoDev],
      )
      const reg3Row = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ muted: Schema.String }),
        execute: () => sql`SELECT muted FROM push_subscriptions WHERE registration_id = ${reg3}`,
      })()
      assert.strictEqual(reg3Row[0]?.muted, "[]")
      const retired2 = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({
          registration_id: Schema.NullOr(Schema.String),
          pairing_id: Schema.String,
          owner_session_hash: Schema.String,
        }),
        execute: () =>
          sql`SELECT registration_id, pairing_id, owner_session_hash
              FROM notice_retired_bindings WHERE registration_id = ${reg2}`,
      })()
      assert.deepStrictEqual(retired2, [
        { registration_id: reg2, pairing_id: pairing2, owner_session_hash: s2.tokenHash },
      ])
    }).pipe(Effect.provide(makeAppLayer({ fenceRef, captured, seamSecret, enforced: true })))
  })

  it.effect("in non-enforced mode, different pairing_id does not retire older row and starts fresh with muted []", () => {
    const ns = b32(0x92)
    const lg = b16(0x93)
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      const t0 = 1_800_000_000_000
      yield* TestClock.setTime(t0)
      const store = yield* SignedNoticeStore
      yield* store.ensureSigningKey
      const relayExpS = String(Math.floor((t0 + 40 * dayMs) / 1000))
      const devPhone = b32(0x94)
      const pairing1 = b16(0x95)
      const pairing2 = b16(0x96)

      const s1 = yield* seedSession(b32(0x97), "pk-ne", t0, { enforced: false, deviceId: devPhone })
      const r1 = makeP384Recipient()
      const res1 = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x98),
          namespace: ns,
          pairing_id: pairing1,
          recipient_public_key: r1.publicKeyB97,
          relay_token: relayTok("ne1"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s1,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(res1))
      if (Result.isFailure(res1)) return
      const reg1 = res1.success.registration.registration_id
      assert.isTrue(
        Result.isSuccess(
          yield* store.setMuted(
            {
              operation_id: b16(0x99),
              namespace: ns,
              pairing_id: pairing1,
              registration_id: reg1,
              recipient_fingerprint: r1.fingerprint,
              expected_registration_revision: "1",
              muted: ["approval"],
            },
            s1,
          ),
        ),
      )

      const s2 = yield* seedSession(b32(0x9a), "pk-ne", t0 + hourMs, { enforced: false, deviceId: devPhone })
      const res2 = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x9b),
          namespace: ns,
          pairing_id: pairing2,
          recipient_public_key: makeP384Recipient().publicKeyB97,
          relay_token: relayTok("ne2"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s2,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(res2))
      if (Result.isFailure(res2)) return
      assert.deepStrictEqual(res2.success.registration.muted, [])
      const reg2 = res2.success.registration.registration_id
      assert.sameMembers(
        (yield* store.listAlertRecipients(ns, t0 + hourMs)).map((r) => r.registrationId),
        [reg1, reg2],
      )
    }).pipe(Effect.provide(makeAppLayer({ fenceRef, captured })))
  })
})
