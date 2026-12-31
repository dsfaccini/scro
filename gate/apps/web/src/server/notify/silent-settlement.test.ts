import { createHash, generateKeyPairSync } from "node:crypto"
import { readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { assert, describe, it } from "@effect/vitest"
import { Clock, Effect, Layer, Option, Redacted, Result, Schema } from "effect"
import { TestClock } from "effect/testing"
import { SqlClient, SqlSchema } from "effect/sql"
import { WebConfig } from "../config"
import { sqliteLayer } from "../db/sqlite"
import { Sessions } from "../sessions"
import { openBaseP384 } from "./hpke-p384"
import {
  OrdinaryNotifyLocalSeam,
  OrdinaryNotifyProxySeam,
  OutboundFetch,
  signOrdinaryDispatchAllow,
} from "./notifier"
import { PushSubscriptions } from "./push-subscriptions"
import {
  apnsV1DestinationSha256,
  buildSettlementPlaintextJson,
  checkNoticeFrameFreshness,
  decodeSignedNoticeFrame,
  maxSettlementDecisionsPerFrame,
  noticeHpkeInfo,
  p384PointFingerprintB32,
  parseSignedAlertPlaintext,
  parseSignedSettlementPlaintext,
  verifyNoticeFrameSignature,
} from "./signed-notice"
import { type ExternalNoticeFenceState, NoticeFence, SignedNoticeStore } from "./signed-notice-store"
import {
  settlementBurstCap,
  settlementEnvelopeLifetimeS,
  SilentSettlementEmitter,
} from "./silent-settlement"

const here = dirname(fileURLToPath(import.meta.url))
const fixturePath = join(here, "vectors", "signed-settlement-v1.json")
const fixtureRaw = readFileSync(fixturePath, "utf8")
const expectedFixtureSha = "05ca6ac184059fa8a477bf002c558b358d147c1e3158ffb685b3f50a1610b0f2"

const SettlementVectorSchema = Schema.Struct({
  context: Schema.Struct({
    last_sequence: Schema.String,
    last_waiting_revision: Schema.String,
    now_s: Schema.String,
  }),
  pin: Schema.Struct({
    epoch: Schema.String,
    key_id: Schema.String,
    namespace: Schema.String,
    public_key: Schema.String,
  }),
  recipient: Schema.Struct({
    fingerprint: Schema.String,
    private_scalar: Schema.String,
    public_key: Schema.String,
  }),
  positive: Schema.Struct({
    notice: Schema.String,
    apns_background: Schema.Struct({
      aps: Schema.Struct({ "content-available": Schema.Literal(1) }),
      n: Schema.String,
    }),
    expected: Schema.Struct({
      advances_last_sequence_to: Schema.String,
      leaves_last_waiting_revision_at: Schema.String,
      epoch: Schema.String,
      sequence: Schema.String,
      revision: Schema.String,
      issued_at_s: Schema.String,
      expires_at_s: Schema.String,
      key_id: Schema.String,
      namespace: Schema.String,
      recipient_fingerprint: Schema.String,
      plaintext_utf8: Schema.String,
      purpose: Schema.Literal("settlement"),
    }),
  }),
  negative: Schema.Array(
    Schema.Struct({
      name: Schema.String,
      notice: Schema.optionalKey(Schema.String),
      reject_at: Schema.String,
      context: Schema.optionalKey(
        Schema.Struct({
          now_s: Schema.optionalKey(Schema.String),
          last_sequence: Schema.optionalKey(Schema.String),
        }),
      ),
    }),
  ),
})
const fixture = Schema.decodeUnknownSync(SettlementVectorSchema)(JSON.parse(fixtureRaw))

const makeP256PublicKeyB65 = (): string => {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" })
  const jwk = publicKey.export({ format: "jwk" })
  if (jwk.kty !== "EC" || typeof jwk.x !== "string" || typeof jwk.y !== "string") throw new Error("not EC")
  return Buffer.concat([Buffer.from([0x04]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]).toString(
    "base64url",
  )
}

const makeP384Recipient = () => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-384" })
  const jwk = publicKey.export({ format: "jwk" })
  const privJwk = privateKey.export({ format: "jwk" })
  if (
    jwk.kty !== "EC" ||
    typeof jwk.x !== "string" ||
    typeof jwk.y !== "string" ||
    typeof privJwk.d !== "string"
  ) {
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
  readonly headers: Record<string, string>
}

const makeTestLayer = (opts: {
  readonly fenceRef: { current: ExternalNoticeFenceState }
  readonly captured: Array<CapturedRequest>
  readonly seamSecret?: string
  readonly proxyCheck?: Layer.Layer<OrdinaryNotifyProxySeam>
  readonly localSeam?: Layer.Layer<OrdinaryNotifyLocalSeam>
  readonly relayResponder?: (url: string, init?: RequestInit) => Response
}) => {
  const db = sqliteLayer(":memory:")
  const cfg = Layer.succeed(
    WebConfig,
    WebConfig.of({
      origin: "https://gate.example.test",
      databasePath: ":memory:",
      vault: new URL("https://vault.example.test"),
      brokerFetch: { _tag: "Tcp", url: "http://127.0.0.1:9999" },
      brokerFetchUrl: "http://127.0.0.1:9999",
      pushRelayUrl: "https://relay.example.test",
      ...(opts.seamSecret === undefined ? {} : { seamSecret: Redacted.make(opts.seamSecret) }),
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
        const hdrs: Record<string, string> = {}
        if (init?.headers !== undefined) {
          new Headers(init.headers).forEach((v, k) => {
            hdrs[k] = v
          })
        }
        opts.captured.push({
          url,
          body: typeof init?.body === "string" ? init.body : "",
          headers: hdrs,
        })
        return Promise.resolve(opts.relayResponder?.(url, init) ?? new Response(JSON.stringify({ status: "sent" }), { status: 200 }))
      },
    }),
  )
  const storeLayer = SignedNoticeStore.layer.pipe(
    Layer.provideMerge(fence),
    Layer.provideMerge(db),
    Layer.provideMerge(cfg),
  )
  const subsLayer = PushSubscriptions.layer.pipe(Layer.provideMerge(db), Layer.provideMerge(cfg))
  const sessionsLayer = Sessions.layer.pipe(Layer.provideMerge(db), Layer.provideMerge(cfg))
  const base = Layer.mergeAll(storeLayer, subsLayer, sessionsLayer, outbound, fence, db, cfg)
  const withLocal = opts.localSeam === undefined ? base : Layer.merge(base, opts.localSeam.pipe(Layer.provide(base)))
  const withProxy = opts.proxyCheck === undefined ? withLocal : Layer.merge(withLocal, opts.proxyCheck)
  return SilentSettlementEmitter.layer.pipe(Layer.provideMerge(withProxy))
}

const seedSession = (tokenHash: string, passkeyId: string, nowMs: number, opts?: { readonly enforced?: boolean; readonly deviceId?: string }) =>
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

describe("signed-settlement-v1 canonical vector & schema", () => {
  it("matches the pinned SHA-256 of signed-settlement-v1.json", () => {
    const actual = createHash("sha256").update(fixtureRaw, "utf8").digest("hex")
    assert.strictEqual(actual, expectedFixtureSha)
  })

  it("verifies positive settlement frame, opens plaintext, and separates replay from waiting revision", async () => {
    const frame = decodeSignedNoticeFrame(fixture.positive.notice)
    assert.isDefined(frame)
    if (frame === undefined) return
    assert.strictEqual(frame.namespace, fixture.pin.namespace)
    assert.strictEqual(frame.keyId, fixture.pin.key_id)
    assert.strictEqual(frame.recipientFingerprint, fixture.recipient.fingerprint)
    assert.strictEqual(String(frame.epoch), fixture.positive.expected.epoch)
    assert.strictEqual(String(frame.sequence), fixture.positive.expected.sequence)
    assert.strictEqual(String(frame.revision), fixture.positive.expected.revision)
    assert.isTrue(verifyNoticeFrameSignature(fixture.pin.public_key, frame))
    assert.isTrue(checkNoticeFrameFreshness(frame, BigInt(fixture.context.now_s)))

    const opened = await openBaseP384({
      recipientPrivateScalar: new Uint8Array(Buffer.from(fixture.recipient.private_scalar, "base64url")),
      recipientPublicKey: new Uint8Array(Buffer.from(fixture.recipient.public_key, "base64url")),
      info: noticeHpkeInfo,
      aad: new Uint8Array(0),
      hpkeBytes: frame.hpkeBytes,
    })
    const pt = Buffer.from(opened).toString("utf8")
    assert.strictEqual(pt, fixture.positive.expected.plaintext_utf8)
    const parsed = parseSignedSettlementPlaintext(pt)
    assert.isDefined(parsed)
    assert.strictEqual(parsed?.purpose, "settlement")
    assert.strictEqual(parsed?.decisions.length, 4)
    // Settlement frame is strictly rejected by alert handler parser.
    assert.isUndefined(parseSignedAlertPlaintext(pt))
    // Replay watermark advances while Waiting revision stays intact.
    assert.isTrue(BigInt(fixture.positive.expected.advances_last_sequence_to) > BigInt(fixture.context.last_sequence))
    assert.strictEqual(fixture.positive.expected.leaves_last_waiting_revision_at, fixture.context.last_waiting_revision)
    assert.deepStrictEqual(fixture.positive.apns_background.aps, { "content-available": 1 })
    assert.strictEqual(fixture.positive.apns_background.n, fixture.positive.notice)
  })

  it("rejects every negative vector at its documented stage", async () => {
    const recPriv = new Uint8Array(Buffer.from(fixture.recipient.private_scalar, "base64url"))
    const recPub = new Uint8Array(Buffer.from(fixture.recipient.public_key, "base64url"))
    for (const neg of fixture.negative) {
      const encoded = neg.notice ?? fixture.positive.notice
      const frame = decodeSignedNoticeFrame(encoded)
      assert.isDefined(frame, neg.name)
      if (frame === undefined) continue
      if (neg.reject_at === "signature") {
        assert.isFalse(verifyNoticeFrameSignature(fixture.pin.public_key, frame), neg.name)
      } else if (neg.reject_at === "hpke") {
        assert.isTrue(verifyNoticeFrameSignature(fixture.pin.public_key, frame), neg.name)
        const failed = await openBaseP384({
          recipientPrivateScalar: recPriv,
          recipientPublicKey: recPub,
          info: noticeHpkeInfo,
          aad: new Uint8Array(0),
          hpkeBytes: frame.hpkeBytes,
        }).then(
          () => false,
          () => true,
        )
        assert.isTrue(failed, neg.name)
      } else if (neg.reject_at === "purpose" || neg.reject_at === "schema") {
        assert.isTrue(verifyNoticeFrameSignature(fixture.pin.public_key, frame), neg.name)
        const pt = Buffer.from(
          await openBaseP384({
            recipientPrivateScalar: recPriv,
            recipientPublicKey: recPub,
            info: noticeHpkeInfo,
            aad: new Uint8Array(0),
            hpkeBytes: frame.hpkeBytes,
          }),
        ).toString("utf8")
        assert.isUndefined(parseSignedSettlementPlaintext(pt), neg.name)
      } else if (neg.reject_at === "handler_purpose") {
        assert.isTrue(verifyNoticeFrameSignature(fixture.pin.public_key, frame), neg.name)
        const pt = Buffer.from(
          await openBaseP384({
            recipientPrivateScalar: recPriv,
            recipientPublicKey: recPub,
            info: noticeHpkeInfo,
            aad: new Uint8Array(0),
            hpkeBytes: frame.hpkeBytes,
          }),
        ).toString("utf8")
        assert.isUndefined(parseSignedAlertPlaintext(pt), neg.name)
      } else if (neg.reject_at === "freshness") {
        assert.isFalse(checkNoticeFrameFreshness(frame, BigInt(neg.context?.now_s ?? fixture.context.now_s)), neg.name)
      } else if (neg.reject_at === "sequence") {
        assert.isFalse(frame.sequence > BigInt(neg.context?.last_sequence ?? fixture.context.last_sequence), neg.name)
      }
    }
  })

  it("deduplicates, sorts, and caps settlement plaintext within byte budget", () => {
    const many = Array.from({ length: 40 }, (_, i) => ({
      approval_id: aprId(i),
      state: "settled_policy" as const,
      decided_at_ms: "1800000000000",
    }))
    // Include duplicate ID.
    const dup = many[0]
    assert.isDefined(dup)
    if (dup === undefined) return
    const packed = buildSettlementPlaintextJson([dup, ...many])
    assert.isDefined(packed)
    assert.strictEqual(packed?.includedIds.length, maxSettlementDecisionsPerFrame)
    const parsed = parseSignedSettlementPlaintext(packed?.json ?? "")
    assert.isDefined(parsed)
    assert.strictEqual(parsed?.decisions.length, maxSettlementDecisionsPerFrame)
  })
})

describe("silent settlement capability negotiation & delivery", () => {
  it.effect("negotiates settlement_capable per v1 registration, never flips legacy, and posts strict /v1/send-background", () => {
    const ns = b32(0x11)
    const lg = b16(0x22)
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      yield* TestClock.setTime(1_800_000_000_000)
      const store = yield* SignedNoticeStore
      const emitter = yield* SilentSettlementEmitter
      const subs = yield* PushSubscriptions
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const relayExpS = String(Math.floor(now / 1000) + 3600)

      yield* store.ensureSigningKey
      const keyOpt = yield* store.loadActiveKey
      assert.isTrue(Option.isSome(keyOpt))
      if (Option.isNone(keyOpt)) return
      const activeKey = keyOpt.value

      const s1 = yield* seedSession(b32(0xa1), "pk-1", now)
      const s2 = yield* seedSession(b32(0xa2), "pk-2", now)
      const sLegacy = yield* seedSession(b32(0xa3), "pk-3", now)

      // Legacy P-256 APNs row must never receive settlement.
      const legacyKey = makeP256PublicKeyB65()
      yield* subs.addApns(
        { device_key: legacyKey, relay_token: relayTok("leg"), relay_expires_at: Number(relayExpS) },
        sLegacy,
        "scro-ios",
      )

      // v1 registration opted OUT (settlement: false).
      const rOff = makeP384Recipient()
      const offRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x01),
          namespace: ns,
          pairing_id: b16(0x11),
          recipient_public_key: rOff.publicKeyB97,
          relay_token: relayTok("off"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s1,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(offRes))
      if (Result.isFailure(offRes)) return
      assert.strictEqual(offRes.success.registration.capabilities.settlement, false)
      assert.notInclude(JSON.stringify(offRes.success), "offrrrr")

      // v1 registration opted IN (settlement: true).
      const rOn = makeP384Recipient()
      const onRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x02),
          namespace: ns,
          pairing_id: b16(0x12),
          recipient_public_key: rOn.publicKeyB97,
          relay_token: relayTok("on"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: true },
        },
        s2,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(onRes))
      if (Result.isFailure(onRes)) return
      assert.strictEqual(onRes.success.registration.capabilities.settlement, true)
      assert.notInclude(JSON.stringify(onRes.success), "onrrrr")
      const onRegId = onRes.success.registration.registration_id

      // setMuted preserves capabilities.settlement = true.
      const muteRes = yield* store.setMuted(
        {
          operation_id: b16(0x03),
          namespace: ns,
          pairing_id: b16(0x12),
          registration_id: onRegId,
          recipient_fingerprint: rOn.fingerprint,
          expected_registration_revision: "1",
          muted: ["token"],
        },
        s2,
      )
      assert.isTrue(Result.isSuccess(muteRes))
      if (Result.isFailure(muteRes)) return
      assert.strictEqual(muteRes.success.registration.capabilities.settlement, true)

      // Check SQLite: legacy row stays settlement_capable = 0.
      const legacyCap = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ settlement_capable: Schema.Number }),
        execute: () => sql`SELECT settlement_capable FROM push_subscriptions WHERE device_key = ${legacyKey}`,
      })()
      assert.strictEqual(legacyCap[0]?.settlement_capable, 0)

      // Emit all 4 positive decision evidence types + invalid IDs (ignored).
      yield* emitter.emitDecisions([
        { approval_id: aprId(1), state: "approved", decided_at_ms: String(now) },
        { approval_id: aprId(2), state: "denied", decided_at_ms: String(now + 1) },
        { approval_id: aprId(3), state: "settled_grant", decided_at_ms: String(now + 2) },
        { approval_id: aprId(4), state: "settled_policy", decided_at_ms: String(now + 3) },
        { approval_id: "apr_bad", state: "approved", decided_at_ms: String(now) },
      ])
      const summary = yield* emitter.flushNow({ ignoreCoalesceWindow: true })
      assert.strictEqual(summary.attempted, 1)
      assert.strictEqual(summary.sent, 1)
      assert.strictEqual(captured.length, 1)

      const req = captured[0]
      assert.strictEqual(req?.url, "https://relay.example.test/v1/send-background")
      const parsedBody = Schema.decodeUnknownSync(
        Schema.Struct({
          relay_token: Schema.String,
          notice: Schema.String,
          ttl: Schema.Number,
        }),
        { onExcessProperty: "error" },
      )(JSON.parse(req?.body ?? "{}"))
      assert.strictEqual(parsedBody.relay_token, relayTok("on"))
      assert.isTrue(parsedBody.ttl > 0 && parsedBody.ttl <= 300)

      // Decrypt and verify frame carries all 4 decisions with purpose "settlement".
      const frame = decodeSignedNoticeFrame(parsedBody.notice)
      assert.isDefined(frame)
      if (frame === undefined) return
      assert.isTrue(verifyNoticeFrameSignature(activeKey.publicKeyB97, frame))
      assert.strictEqual(frame.recipientFingerprint, rOn.fingerprint)
      assert.strictEqual(frame.sequence, 1n)
      const ptBytes = yield* Effect.promise(() =>
        openBaseP384({
          recipientPrivateScalar: rOn.privateScalar,
          recipientPublicKey: rOn.publicRaw,
          info: noticeHpkeInfo,
          aad: new Uint8Array(0),
          hpkeBytes: frame.hpkeBytes,
        }),
      )
      const parsedPt = parseSignedSettlementPlaintext(Buffer.from(ptBytes).toString("utf8"))
      assert.isDefined(parsedPt)
      assert.strictEqual(parsedPt?.decisions.length, 4)
      assert.deepStrictEqual(
        parsedPt?.decisions.map((d) => d.state),
        ["approved", "denied", "settled_grant", "settled_policy"],
      )

      // Refresh with capabilities.settlement = false turns off settlement delivery.
      const refOff = yield* store.register(
        {
          operation: "refresh",
          operation_id: b16(0x04),
          registration_id: onRegId,
          namespace: ns,
          pairing_id: b16(0x12),
          recipient_fingerprint: rOn.fingerprint,
          expected_registration_revision: "2",
          relay_token: relayTok("on2"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: false },
        },
        s2,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(refOff))
      if (Result.isFailure(refOff)) return
      assert.strictEqual(refOff.success.registration.capabilities.settlement, false)

      yield* emitter.emitDecisions([{ approval_id: aprId(5), state: "approved", decided_at_ms: String(now) }])
      const afterOff = yield* emitter.flushNow({ ignoreCoalesceWindow: true })
      assert.strictEqual(afterOff.sent, 0)
      assert.strictEqual(captured.length, 1)
    }).pipe(Effect.provide(makeTestLayer({ fenceRef, captured })))
  })

  it.effect("coalesces bursts, enforces per-device burst cap, and prunes on launch_generation change or retirement", () => {
    const ns = b32(0x21)
    const lg1 = b16(0x31)
    const lg2 = b16(0x32)
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg1 },
    }
    const captured: Array<CapturedRequest> = []
    return Effect.gen(function* () {
      yield* TestClock.setTime(1_800_000_000_000)
      const store = yield* SignedNoticeStore
      const emitter = yield* SilentSettlementEmitter
      const now = yield* Clock.currentTimeMillis
      const relayExpS = String(Math.floor(now / 1000) + 3600)

      yield* store.ensureSigningKey
      const s1 = yield* seedSession(b32(0xb1), "pk-b1", now)
      const r1 = makeP384Recipient()
      const regRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x51),
          namespace: ns,
          pairing_id: b16(0x61),
          recipient_public_key: r1.publicKeyB97,
          relay_token: relayTok("burst"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: true },
        },
        s1,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(regRes))

      // Exhaust burst cap (4 sends), 5th is throttled to protect /v1/send alert budget.
      for (let i = 1; i <= settlementBurstCap; i++) {
        yield* emitter.emitDecisions([{ approval_id: aprId(10 + i), state: "denied", decided_at_ms: String(now + i) }])
        const res = yield* emitter.flushNow({ ignoreCoalesceWindow: true })
        assert.strictEqual(res.sent, 1)
      }
      yield* emitter.emitDecisions([{ approval_id: aprId(20), state: "denied", decided_at_ms: String(now + 20) }])
      const throttled = yield* emitter.flushNow({ ignoreCoalesceWindow: true })
      assert.strictEqual(throttled.sent, 0)
      assert.strictEqual(throttled.throttled, 1)

      // Advance clock past envelope expiry -> expired row pruned without sending.
      yield* TestClock.adjust(`${Number(settlementEnvelopeLifetimeS) + 5} seconds`)
      const pruned = yield* emitter.flushNow({ ignoreCoalesceWindow: true })
      assert.strictEqual(pruned.sent, 0)
      assert.isTrue(pruned.pruned >= 1)

      // Enqueue under lg1, switch launch_generation to lg2 -> pruned without sending!
      const now2 = yield* Clock.currentTimeMillis
      yield* emitter.emitDecisions([{ approval_id: aprId(21), state: "approved", decided_at_ms: String(now2) }])
      fenceRef.current = { _tag: "Ready", namespace: ns, launchGeneration: lg2 }
      const mismatched = yield* emitter.flushNow({ ignoreCoalesceWindow: true })
      assert.strictEqual(mismatched.sent, 0)
      assert.strictEqual(mismatched.pruned, 1)
    }).pipe(Effect.provide(makeTestLayer({ fenceRef, captured })))
  })

  it.effect("enforces R21 OrdinaryDispatchAllow over canonical settlement plaintext JSON and v1 destination digest", () => {
    const ns = b32(0x41)
    const lg = b16(0x42)
    const vaultId = "a".repeat(64)
    const seamSecret = "test-seam-secret-0123456789abcdef"
    const fenceRef: { current: ExternalNoticeFenceState } = {
      current: { _tag: "Ready", namespace: ns, launchGeneration: lg },
    }
    const captured: Array<CapturedRequest> = []
    const observedChecks: Array<{ readonly payloadSha256: string; readonly destSha256: string }> = []

    const localSeam = Layer.succeed(
      OrdinaryNotifyLocalSeam,
      OrdinaryNotifyLocalSeam.of({
        authorityMode: Effect.succeed({ _tag: "Enforced", vaultId, enforcementGeneration: "1" }),
        listEligibleOrdinary: () => Effect.succeed([]),
        findEligibleOrdinaryByDevice: () => Effect.succeed(Option.none()),
        recheckBeforeTransmit: () => Effect.succeed("ok"),
        deactivateStaleOrdinary: () => Effect.void,
        removeGoneGuarded: () => Effect.void,
        listSecurityRecipients: () => Effect.succeed([]),
        removeGoneSecurityWebPush: () => Effect.void,
      }),
    )

    const proxyCheck = Layer.succeed(
      OrdinaryNotifyProxySeam,
      OrdinaryNotifyProxySeam.of({
        checkOrdinaryNotify: (req) =>
          Effect.gen(function* () {
            const nowS = Math.floor((yield* Clock.currentTimeMillis) / 1000)
            const rec = req.recipients[0]
            if (rec === undefined) return Option.none()
            observedChecks.push({
              payloadSha256: req.payload_sha256,
              destSha256: rec.destination_sha256,
            })
            const payload = {
              authorized_recipients: [
                {
                  destination_sha256: rec.destination_sha256,
                  device_id: rec.device_id,
                  device_revocation_version: rec.device_revocation_version,
                  passkey_id: rec.passkey_id,
                  session_binding_id: rec.session_binding_id,
                  session_hash: rec.session_hash,
                  subscription_id: rec.subscription_id,
                  subscription_revision: rec.subscription_revision,
                },
              ],
              dispatch_batch_id: req.dispatch_batch_id,
              enforcement_generation: req.enforcement_generation,
              expires_at_s: String(nowS + 10),
              fence_seq: "1",
              global_signout_epoch: rec.global_signout_epoch,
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

    return Effect.gen(function* () {
      yield* TestClock.setTime(1_800_000_000_000)
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore
      const emitter = yield* SilentSettlementEmitter
      const now = yield* Clock.currentTimeMillis
      const relayExpS = String(Math.floor(now / 1000) + 3600)

      yield* sql`
        UPDATE gate_meta
        SET enforcement_mode = 'enforced', enforcement_generation = 1, global_signout_epoch = 1, vault_id = ${vaultId}
        WHERE id = 1
      `
      yield* store.ensureSigningKey
      const s = yield* seedSession(b32(0xc1), "pk-c1", now, { enforced: true, deviceId: b32(0xd1) })
      const r = makeP384Recipient()
      const regRes = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x71),
          namespace: ns,
          pairing_id: b16(0x72),
          recipient_public_key: r.publicKeyB97,
          relay_token: relayTok("enf"),
          relay_expires_at_s: relayExpS,
          capabilities: { settlement: true },
        },
        s,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(regRes))

      const fact = { approval_id: aprId(30), state: "settled_grant" as const, decided_at_ms: String(now) }
      const expectedPt = buildSettlementPlaintextJson([fact])
      assert.isDefined(expectedPt)
      const expectedPayloadSha = createHash("sha256").update(expectedPt?.json ?? "", "utf8").digest("hex")
      const expectedDestSha = apnsV1DestinationSha256({
        recipientPublicKey: r.publicKeyB97,
        relayToken: relayTok("enf"),
        pairingId: b16(0x72),
        namespace: ns,
      })

      yield* emitter.emitDecisions([fact])
      const res = yield* emitter.flushNow({ ignoreCoalesceWindow: true })
      assert.strictEqual(res.sent, 1)
      assert.strictEqual(observedChecks.length, 1)
      assert.strictEqual(observedChecks[0]?.payloadSha256, expectedPayloadSha)
      assert.strictEqual(observedChecks[0]?.destSha256, expectedDestSha)
      assert.strictEqual(captured.length, 1)
      assert.strictEqual(captured[0]?.url, "https://relay.example.test/v1/send-background")
      // Unregistered / retired rows receive nothing.
      const unregRes = yield* store.unregister(
        {
          operation_id: b16(0x79),
          namespace: ns,
          pairing_id: b16(0x72),
          target: {
            kind: "registered",
            registration_id: Result.isSuccess(regRes) ? regRes.success.registration.registration_id : "",
            recipient_fingerprint: r.fingerprint,
          },
        },
        s,
      )
      assert.isTrue(Result.isSuccess(unregRes))
      yield* emitter.emitDecisions([{ approval_id: aprId(31), state: "denied", decided_at_ms: String(now + 1) }])
      const afterRetire = yield* emitter.flushNow({ ignoreCoalesceWindow: true })
      assert.strictEqual(afterRetire.sent, 0)
      assert.strictEqual(captured.length, 1)

      // Negative decision evidence check: buildSettlementPlaintextJson rejects non-D+ decided_at_ms and bad IDs.
      assert.isUndefined(
        buildSettlementPlaintextJson([{ approval_id: aprId(32), state: "approved", decided_at_ms: "0" }]),
      )
      assert.isUndefined(
        buildSettlementPlaintextJson([{ approval_id: "apr_short", state: "approved", decided_at_ms: String(now) }]),
      )
    }).pipe(Effect.provide(makeTestLayer({ fenceRef, captured, seamSecret, localSeam, proxyCheck })))
  })
})
