import { generateKeyPairSync } from "node:crypto"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Effect, Layer, Option, Redacted, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { TestClock } from "effect/testing"
import { appLayer } from "../app-layer"
import { sessionMaxMillis, WebConfig } from "../config"
import { Sessions } from "../sessions"
import { openBaseP384 } from "./hpke-p384"
import { lapseNoticeMillis, lapseNotices, relayLapseNoticeMillis, signedV1LapseBody, signedV1LapseTitle } from "./lapse-notices"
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
        : { brokerFetchUrl: "http://127.0.0.1:9999", seamSecret: Redacted.make(opts.seamSecret) }),
      pushRelayUrl: "https://relay.example.test",
      secureCookies: true,
      sessionIdleMillis: dayMs,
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

      // 6. Sessions.endAll kills immediately
      yield* sessions.endAll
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

      // Different pairing_id on same device and passkey under a new session: untouched!
      const sOtherPair = yield* seedSession(b32(0xa4), "pk-sync", t0, {
        enforced: true,
        deviceId: devPhone,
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

      // Live enforced registration receives 1 signed v1 lapse alert via OrdinaryNotifyProxySeam.
      yield* lapseNotices
      assert.strictEqual(captured.length, 1)
      const body = Schema.decodeUnknownSync(SendBodySchema)(JSON.parse(captured[0]?.body ?? "{}"))
      assert.strictEqual(body.relay_token, relayTok("enflapse"))
      const opened = yield* Effect.promise(() => openAlert(body.notice, activeKey.publicKeyB97, rec))
      assert.strictEqual(opened.parsed?.title, signedV1LapseTitle)
      assert.deepStrictEqual(opened.parsed?.waits, [])

      // Second run in the same seen_at window does not re-send.
      yield* lapseNotices
      assert.strictEqual(captured.length, 1)
    }).pipe(Effect.provide(makeAppLayer({ fenceRef, captured, seamSecret, enforced: true })))
  })
})
