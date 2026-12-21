import { createHash, generateKeyPairSync } from "node:crypto"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Effect, Layer, Option, Redacted, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { TestClock } from "effect/testing"
import { appLayer } from "../app-layer"
import { WebConfig } from "../config"
import { openBaseP384 } from "./hpke-p384"
import {
  Notifier,
  OrdinaryNotifyPolicy,
  OrdinaryNotifyProxySeam,
  OutboundFetch,
  signOrdinaryDispatchAllow,
} from "./notifier"
import { PushSubscriptions } from "./push-subscriptions"
import {
  apnsV1DestinationSha256,
  checkNoticeFrameFreshness,
  decodeSignedNoticeFrame,
  maxNoticeLifetimeS,
  noticeHpkeInfo,
  p384PointFingerprintB32,
  parseSignedAlertPlaintext,
  verifyNoticeFrameSignature,
} from "./signed-notice"
import { type ExternalNoticeFenceState, NoticeFence, SignedNoticeStore } from "./signed-notice-store"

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
      ...(opts.seamSecret === undefined ? {} : { brokerFetchUrl: "http://127.0.0.1:9999", seamSecret: Redacted.make(opts.seamSecret) }),
      pushRelayUrl: "https://relay.example.test",
      secureCookies: true,
      sessionIdleMillis: 86_400_000,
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

      // Legacy listOrdinaryEligibleFor MUST exclude v1 rows.
      const legacyList = yield* subs.listOrdinaryEligibleFor("approval", now)
      assert.strictEqual(legacyList.length, 0)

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
})
