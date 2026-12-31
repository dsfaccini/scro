import { createHash, generateKeyPairSync } from "node:crypto"
import { readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { assert, describe, it } from "@effect/vitest"
import { canonicalJson, decodeRenderModel } from "@scro/core"
import { Effect, Layer, Option, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { gateProofPurpose } from "../../lib/device-proof"
import { WebConfig } from "../config"
import { sqliteLayer } from "../db/sqlite"
import { Sessions } from "../sessions"
import { openBaseP384 } from "./hpke-p384"
import { PushSubscriptions } from "./push-subscriptions"
import {
  apnsV1DestinationSha256,
  buildAlertPlaintextJson,
  buildAllowlistedReceipt,
  checkNoticeFrameFreshness,
  decodeSignedNoticeFrame,
  generateP384SigningKey,
  isB32,
  legacyDeviceIdOf,
  loadValidatedP384PrivateKey,
  noticeHpkeInfo,
  p384PointFingerprintB32,
  sealSignedAlertFrame,
  signRotation,
  verifyNoticeFrameSignature,
  verifyRotation,
} from "./signed-notice"
import { type ExternalNoticeFenceState, NoticeFence, SignedNoticeStore } from "./signed-notice-store"

const here = dirname(fileURLToPath(import.meta.url))
const fixturePath = join(here, "vectors", "signed-notice-v1.json")
const fixtureRaw = readFileSync(fixturePath, "utf8")
const expectedFixtureSha = "bf590f34910c8cf5c12c3df7bf72067d589b9cdeb3b6a3f556099951a99cddcf"

const SharedVectorSchema = Schema.Struct({
  context: Schema.Struct({
    last_sequence: Schema.String,
    last_waiting_revision: Schema.String,
    now_s: Schema.String,
  }),
  lapse_alert: Schema.Struct({
    notice: Schema.String,
    expected: Schema.Struct({
      epoch: Schema.String,
      sequence: Schema.String,
      revision: Schema.String,
      issued_at_s: Schema.String,
      expires_at_s: Schema.String,
      key_id: Schema.String,
      namespace: Schema.String,
      recipient_fingerprint: Schema.String,
      plaintext_utf8: Schema.String,
      alert: Schema.Struct({
        purpose: Schema.Literal("alert"),
        title: Schema.String,
        body: Schema.String,
        url: Schema.String,
        waits: Schema.Array(Schema.String),
      }),
    }),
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
    expected: Schema.Struct({
      epoch: Schema.String,
      sequence: Schema.String,
      revision: Schema.String,
      issued_at_s: Schema.String,
      expires_at_s: Schema.String,
      key_id: Schema.String,
      namespace: Schema.String,
      recipient_fingerprint: Schema.String,
      plaintext_utf8: Schema.String,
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
          last_waiting_revision: Schema.optionalKey(Schema.String),
        }),
      ),
    }),
  ),
})
const fixture = Schema.decodeUnknownSync(SharedVectorSchema)(JSON.parse(fixtureRaw))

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
  const scalar = Buffer.from(privJwk.d, "base64url")
  return {
    publicKeyB97: pubRaw.toString("base64url"),
    publicRaw: new Uint8Array(pubRaw),
    privateScalar: new Uint8Array(scalar),
    fingerprint: p384PointFingerprintB32(pubRaw.toString("base64url")) ?? "",
  }
}

const relayTok = (tag: string): string => `${tag}${"r".repeat(120 - tag.length)}`
const b16 = (byte: number): string => Buffer.alloc(16, byte).toString("base64url")
const b32 = (byte: number): string => Buffer.alloc(32, byte).toString("base64url")

describe("signed-notice-v1 canonical vector & crypto", () => {
  it("matches the pinned SHA-256 of signed-notice-v1.json", () => {
    const actual = createHash("sha256").update(fixtureRaw, "utf8").digest("hex")
    assert.strictEqual(actual, expectedFixtureSha)
  })

  it("verifies the positive frame and opens HPKE plaintext identically", async () => {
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
    assert.strictEqual(Buffer.from(opened).toString("utf8"), fixture.positive.expected.plaintext_utf8)
  })

  it("verifies the lapse_alert vector and opens exact 5-key iOS 1.0 alert plaintext", async () => {
    const frame = decodeSignedNoticeFrame(fixture.lapse_alert.notice)
    assert.isDefined(frame)
    if (frame === undefined) return
    assert.strictEqual(frame.namespace, fixture.pin.namespace)
    assert.strictEqual(frame.keyId, fixture.pin.key_id)
    assert.strictEqual(frame.recipientFingerprint, fixture.recipient.fingerprint)
    assert.strictEqual(String(frame.epoch), fixture.lapse_alert.expected.epoch)
    assert.strictEqual(String(frame.sequence), fixture.lapse_alert.expected.sequence)
    assert.strictEqual(String(frame.revision), fixture.lapse_alert.expected.revision)
    assert.isTrue(verifyNoticeFrameSignature(fixture.pin.public_key, frame))
    assert.isTrue(checkNoticeFrameFreshness(frame, BigInt(fixture.context.now_s)))

    const opened = await openBaseP384({
      recipientPrivateScalar: new Uint8Array(Buffer.from(fixture.recipient.private_scalar, "base64url")),
      recipientPublicKey: new Uint8Array(Buffer.from(fixture.recipient.public_key, "base64url")),
      info: noticeHpkeInfo,
      aad: new Uint8Array(0),
      hpkeBytes: frame.hpkeBytes,
    })
    const plaintext = Buffer.from(opened).toString("utf8")
    assert.strictEqual(plaintext, fixture.lapse_alert.expected.plaintext_utf8)
    const parsed: unknown = JSON.parse(plaintext)
    assert.deepStrictEqual(parsed, {
      purpose: "alert",
      title: "Notifications will stop soon",
      body: "Open scro to keep getting approval requests on this iPhone.",
      url: "https://gate.example.test/passkeys",
      waits: [],
    })
  })

  it("rejects every negative vector at its documented stage", async () => {
    const recipientPriv = new Uint8Array(Buffer.from(fixture.recipient.private_scalar, "base64url"))
    const recipientPub = new Uint8Array(Buffer.from(fixture.recipient.public_key, "base64url"))

    for (const neg of fixture.negative) {
      const encoded = neg.notice ?? fixture.positive.notice
      const frame = decodeSignedNoticeFrame(encoded)
      if (neg.reject_at === "frame") {
        assert.isUndefined(frame, neg.name)
        continue
      }
      assert.isDefined(frame, neg.name)
      if (frame === undefined) continue
      if (neg.reject_at === "binding") {
        const matches =
          frame.namespace === fixture.pin.namespace &&
          frame.keyId === fixture.pin.key_id &&
          frame.recipientFingerprint === fixture.recipient.fingerprint &&
          String(frame.epoch) === fixture.pin.epoch
        assert.isFalse(matches, neg.name)
      } else if (neg.reject_at === "signature") {
        assert.isFalse(verifyNoticeFrameSignature(fixture.pin.public_key, frame), neg.name)
      } else if (neg.reject_at === "hpke") {
        assert.isTrue(verifyNoticeFrameSignature(fixture.pin.public_key, frame), neg.name)
        const failed = await openBaseP384({
          recipientPrivateScalar: recipientPriv,
          recipientPublicKey: recipientPub,
          info: noticeHpkeInfo,
          aad: new Uint8Array(0),
          hpkeBytes: frame.hpkeBytes,
        }).then(
          () => false,
          () => true,
        )
        assert.isTrue(failed, neg.name)
      } else if (neg.reject_at === "purpose") {
        assert.isTrue(verifyNoticeFrameSignature(fixture.pin.public_key, frame), neg.name)
        const pt = await openBaseP384({
          recipientPrivateScalar: recipientPriv,
          recipientPublicKey: recipientPub,
          info: noticeHpkeInfo,
          aad: new Uint8Array(0),
          hpkeBytes: frame.hpkeBytes,
        })
        const obj: unknown = JSON.parse(Buffer.from(pt).toString("utf8"))
        assert.notStrictEqual(typeof obj === "object" && obj !== null && "purpose" in obj ? obj.purpose : undefined, "alert", neg.name)
      } else if (neg.reject_at === "freshness") {
        const nowS = BigInt(neg.context?.now_s ?? fixture.context.now_s)
        assert.isFalse(checkNoticeFrameFreshness(frame, nowS), neg.name)
      } else if (neg.reject_at === "sequence") {
        const lastSeq = BigInt(neg.context?.last_sequence ?? fixture.context.last_sequence)
        assert.isFalse(frame.sequence > lastSeq, neg.name)
      } else if (neg.reject_at === "revision") {
        const lastRev = BigInt(neg.context?.last_waiting_revision ?? fixture.context.last_waiting_revision)
        assert.isFalse(frame.revision > lastRev, neg.name)
      }
    }
  })

  it("round-trips sealSignedAlertFrame, rotation signatures, and budget truncation", async () => {
    const key1 = generateP384SigningKey()
    const key2 = generateP384SigningKey()
    const priv1 = loadValidatedP384PrivateKey(key1.privateKeyPkcs8, key1.publicKeyB97, key1.keyIdB32)
    assert.isDefined(priv1)
    if (priv1 === undefined) return
    const recipient = makeP384Recipient()
    const ns = b32(0x11)

    const pt = buildAlertPlaintextJson({
      purpose: "alert",
      title: "Review",
      body: "Waiting",
      url: "https://gate.example.test/approvals/apr_AAECAwQFBgcICQoL",
      waits: ["approval:apr_AAECAwQFBgcICQoL"],
      waiting: { count: 1, ids: ["approval:apr_AAECAwQFBgcICQoL"], unread: [], partial: false },
    })
    assert.isDefined(pt)
    const sealed = await sealSignedAlertFrame({
      signingPrivateKey: priv1,
      namespace: ns,
      keyId: key1.keyIdB32,
      recipientPublicKeyB97: recipient.publicKeyB97,
      epoch: 1n,
      sequence: 7n,
      revision: 3n,
      issuedAtS: 1_800_000_000n,
      expiresAtS: 1_800_000_120n,
      plaintextJson: pt ?? "",
    })
    const decoded = decodeSignedNoticeFrame(sealed)
    assert.isDefined(decoded)
    if (decoded === undefined) return
    assert.isTrue(verifyNoticeFrameSignature(key1.publicKeyB97, decoded))
    const opened = await openBaseP384({
      recipientPrivateScalar: recipient.privateScalar,
      recipientPublicKey: recipient.publicRaw,
      info: noticeHpkeInfo,
      aad: new Uint8Array(0),
      hpkeBytes: decoded.hpkeBytes,
    })
    assert.strictEqual(Buffer.from(opened).toString("utf8"), pt)

    // Oversized waiting IDs truncate to ids: [] with partial: true.
    const bigIds = Array.from({ length: 120 }, (_, i) => `approval:apr_${String(i).padStart(16, "0")}`)
    const truncated = buildAlertPlaintextJson({
      purpose: "alert",
      title: "Review",
      body: "Waiting",
      url: "https://gate.example.test",
      waits: [],
      waiting: { count: 120, ids: bigIds, unread: [], partial: false },
    })
    assert.isDefined(truncated)
    const parsedTrunc = Schema.decodeUnknownSync(
      Schema.Struct({ waiting: Schema.Struct({ ids: Schema.Array(Schema.String), partial: Schema.Boolean }) }),
    )(JSON.parse(truncated ?? "{}"))
    assert.deepStrictEqual(parsedTrunc.waiting.ids, [])
    assert.isTrue(parsedTrunc.waiting.partial)

    // Rotation chain proof.
    const rotSig = signRotation(priv1, {
      namespace: ns,
      predecessorKeyId: key1.keyIdB32,
      predecessorEpoch: 1n,
      successorPublicKeyB97: key2.publicKeyB97,
      successorKeyId: key2.keyIdB32,
      successorEpoch: 2n,
    })
    assert.isTrue(
      verifyRotation(
        key1.publicKeyB97,
        {
          namespace: ns,
          predecessorKeyId: key1.keyIdB32,
          predecessorEpoch: 1n,
          successorPublicKeyB97: key2.publicKeyB97,
          successorKeyId: key2.keyIdB32,
          successorEpoch: 2n,
        },
        rotSig,
      ),
    )
    assert.isFalse(
      verifyRotation(
        key2.publicKeyB97,
        {
          namespace: ns,
          predecessorKeyId: key1.keyIdB32,
          predecessorEpoch: 1n,
          successorPublicKeyB97: key2.publicKeyB97,
          successorKeyId: key2.keyIdB32,
          successorEpoch: 2n,
        },
        rotSig,
      ),
    )
  })

  it("rejects wrong-curve or malformed PKCS#8 signing keys on load", () => {
    const p256 = generateKeyPairSync("ec", { namedCurve: "P-256" })
    const p256Der = p256.privateKey.export({ type: "pkcs8", format: "der" })
    assert.isUndefined(loadValidatedP384PrivateKey(new Uint8Array(p256Der)))
    assert.isUndefined(loadValidatedP384PrivateKey(new Uint8Array([1, 2, 3, 4])))
    const valid = generateP384SigningKey()
    assert.isUndefined(loadValidatedP384PrivateKey(valid.privateKeyPkcs8, valid.publicKeyB97, b32(0x99)))
  })

  it("matches Go APNsV1DestinationSHA256 byte-for-byte", () => {
    const got = apnsV1DestinationSha256({
      recipientPublicKey: fixture.recipient.public_key,
      relayToken: "r".repeat(120),
      pairingId: "AQIDBAUGBwgJCgsMDQ4PEA",
      namespace: fixture.pin.namespace,
    })
    assert.strictEqual(got, "36d6c3d50a20373923e7b088e19f472cebef9babef3bd154d1d053c595b2c97b")
  })

  it("never includes relay_token in allowlisted receipts", () => {
    const secretTok = relayTok("supersecret")
    const receipt = buildAllowlistedReceipt({
      operationId: b16(1),
      registrationId: "reg_test_000000000001",
      registrationRevision: "1",
      namespace: b32(2),
      pairingId: b16(3),
      recipientFingerprint: b32(4),
      muted: ["proposal"],
    })
    assert.notInclude(JSON.stringify(receipt), secretTok)
    assert.strictEqual(receipt.registration.capabilities.settlement, false)
  })

  it("classifies R21 Type C purposes for v1 routes explicitly", () => {
    assert.strictEqual(gateProofPurpose("POST", "/api/push/apns/v1/waiting"), "gate.read")
    assert.strictEqual(gateProofPurpose("POST", "/api/push/apns/v1/registration"), "gate.push_write")
    assert.strictEqual(gateProofPurpose("POST", "/api/push/apns/v1/muted"), "gate.push_narrow")
    assert.strictEqual(gateProofPurpose("POST", "/api/push/apns/v1/unregister"), "gate.push_narrow")
    assert.strictEqual(gateProofPurpose("POST", "/api/push/apns/v1/recovery/start"), "gate.session_action")
    assert.strictEqual(gateProofPurpose("POST", "/api/push/apns/v1/recovery/redeem"), "gate.session_action")
    assert.strictEqual(gateProofPurpose("GET", "/api/push/apns/v1/keys"), "gate.read")
    assert.strictEqual(gateProofPurpose("GET", "/api/push/apns/v1/registration?operation_id=x"), "gate.read")
    assert.strictEqual(gateProofPurpose("GET", "/api/push/apns/v1/recovery/status?recovery_id=x"), "gate.read")
    // Unrelated POST stays gate.session_action (no generic POST -> gate.read mapping).
    assert.strictEqual(gateProofPurpose("POST", "/api/waiting/seen"), "gate.session_action")
  })

  it("validates notice.recover render model shape", () => {
    const key = generateP384SigningKey()
    const nonce = b16(0x42)
    const change = Result.getOrThrow(
      canonicalJson({
        kind: "notice.recover",
        nonce,
        recovery_id: b16(0x01),
        namespace: b32(0x02),
        registration_id: "reg_test_000000000001",
        pairing_id: b16(0x03),
        recipient_fingerprint: b32(0x04),
        registration_revision: "1",
        launch_generation: b16(0x05),
        pinned_key_id: b32(0x06),
        retained_epoch_floor: "1",
        expected_gate_epoch: "1",
        successor: { epoch: "2", key_id: key.keyIdB32, public_key: key.publicKeyB97 },
      }),
    )
    const ok = decodeRenderModel({
      v: 1,
      gate: null,
      ceremony: "notice.recover",
      signed: { change, nonce },
      view: [{ title: "Recover", items: [{ label: "New key", ref: "/successor/key_id", style: "code" }] }],
      context: [{ label: "Impact", text: "Replaces entire namespace signing key.", tone: "warning" }],
    })
    assert.isTrue(Result.isSuccess(ok))
    const badGate = decodeRenderModel({
      v: 1,
      gate: "github",
      ceremony: "notice.recover",
      signed: { change, nonce },
      view: [{ title: "Recover", items: [{ label: "New key", ref: "/successor/key_id", style: "code" }] }],
      context: [],
    })
    assert.isTrue(Result.isFailure(badGate))
  })
})

describe("SignedNoticeStore integration over SQLite 0044", () => {
  const makeTestLayer = (initialFence: ExternalNoticeFenceState) => {
    let cur = initialFence
    const fenceLayer = Layer.succeed(
      NoticeFence,
      NoticeFence.of({ current: Effect.sync(() => cur) }),
    )
    const configLayer = Layer.effect(
      WebConfig,
      WebConfig.make({ origin: "https://gate.example.test", databasePath: ":memory:" }),
    )
    const layer = Layer.mergeAll(
      Sessions.layer,
      PushSubscriptions.layer,
      SignedNoticeStore.layer.pipe(Layer.provideMerge(fenceLayer)),
    ).pipe(Layer.provideMerge(sqliteLayer(":memory:")), Layer.provideMerge(configLayer))
    return {
      layer,
      setFence: (next: ExternalNoticeFenceState) => {
        cur = next
      },
    }
  }

  it.live("handles lifecycle: fence, rotation chain, upgrade/refresh/replay, reservations, legacy barrier, Stop, and held-redeem C3 recovery", () => {
    const ns = b32(0xaa)
    const gen1 = b16(0x01)
    const { layer, setFence } = makeTestLayer({ _tag: "Fenced", reason: "initial", namespace: ns })
    return Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const store = yield* SignedNoticeStore
      const subs = yield* PushSubscriptions
      const sessions = yield* Sessions
      const now = Date.now()
      const expS = String(Math.floor(now / 1000) + 3600)

      // 1. Fenced startup exposes no signing key.
      const fencedDisc = yield* store.discovery()
      assert.isTrue(Result.isSuccess(fencedDisc))
      if (Result.isSuccess(fencedDisc)) assert.strictEqual(fencedDisc.success.state, "fenced")

      // Lift fence to Ready.
      setFence({ _tag: "Ready", namespace: ns, launchGeneration: gen1 })
      const k1Opt = yield* store.ensureSigningKey
      assert.isTrue(Option.isSome(k1Opt))
      if (Option.isNone(k1Opt)) return
      const k1 = k1Opt.value

      // Rotate once -> verify chain returned to pinned k1.
      const rot = yield* store.rotateSigningKey
      assert.isTrue(Result.isSuccess(rot))
      if (Result.isFailure(rot)) return
      const chainDisc = yield* store.discovery({ epoch: k1.epoch, keyId: k1.key_id })
      assert.isTrue(Result.isSuccess(chainDisc))
      if (Result.isSuccess(chainDisc)) {
        assert.strictEqual(chainDisc.success.state, "ready")
        if (chainDisc.success.state === "ready") {
          assert.strictEqual(chainDisc.success.rotations.length, 1)
          assert.strictEqual(chainDisc.success.current.key_id, rot.success.successor.key_id)
        }
      }
      // Unknown pin gets recovery_required with no key.
      const unknownPinDisc = yield* store.discovery({ epoch: "99", keyId: b32(0xfe) })
      assert.isTrue(Result.isSuccess(unknownPinDisc))
      if (Result.isSuccess(unknownPinDisc)) assert.strictEqual(unknownPinDisc.success.state, "recovery_required")

      // Seed two sessions sharing one passkey.
      yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, published, enforcement_generation)
                 VALUES ('sessA', 'pk1', ${now}, ${now + 86_400_000}, 1, 0),
                        ('sessB', 'pk1', ${now}, ${now + 86_400_000}, 1, 0),
                        ('sessC', 'pk2', ${now}, ${now + 86_400_000}, 1, 0)`
      const sessA = { tokenHash: "sessA", passkeyId: "pk1", expiresAt: now + 86_400_000 }
      const sessB = { tokenHash: "sessB", passkeyId: "pk1", expiresAt: now + 86_400_000 }
      const sessC = { tokenHash: "sessC", passkeyId: "pk2", expiresAt: now + 86_400_000 }

      // 2. Legacy registration -> Stop -> same-key legacy re-register blocks stale upgrade!
      const barrierLegacyKey = makeP256PublicKeyB65()
      assert.isTrue(
        Option.isSome(
          yield* subs.addApns(
            { device_key: barrierLegacyKey, relay_token: relayTok("bar1"), relay_expires_at: Number(expS) },
            sessA,
            "scro-ios",
          ),
        ),
      )
      const stoppedLegacy = yield* subs.stop(legacyDeviceIdOf(barrierLegacyKey), sessA.tokenHash)
      assert.strictEqual(stoppedLegacy._tag, "Stopped")
      assert.isTrue(
        Option.isSome(
          yield* subs.addApns(
            { device_key: barrierLegacyKey, relay_token: relayTok("bar2"), relay_expires_at: Number(expS) },
            sessA,
            "scro-ios",
          ),
        ),
      )
      const staleRec = makeP384Recipient()
      const blockedUpgrade = yield* store.register(
        {
          operation: "upgrade",
          operation_id: b16(0x21),
          registration_id: legacyDeviceIdOf(barrierLegacyKey),
          namespace: ns,
          pairing_id: b16(0x22),
          previous_device_key: barrierLegacyKey,
          expected_registration_revision: "0",
          recipient_public_key: staleRec.publicKeyB97,
          relay_token: relayTok("bar3"),
          relay_expires_at_s: expS,
          capabilities: { settlement: false },
        },
        sessA,
        "scro-ios",
      )
      assert.isTrue(Result.isFailure(blockedUpgrade))
      if (Result.isFailure(blockedUpgrade)) assert.strictEqual(blockedUpgrade.failure._tag, "Conflict")

      // 3. Legacy -> v1 upgrade preserves displayed ID, mutes, and send_sequence; cross-session reservation blocks addApns!
      const legacyKey = makeP256PublicKeyB65()
      const legacyId = legacyDeviceIdOf(legacyKey)
      assert.isTrue(
        Option.isSome(
          yield* subs.addApns(
            { device_key: legacyKey, relay_token: relayTok("leg1"), relay_expires_at: Number(expS) },
            sessA,
            "scro-ios",
          ),
        ),
      )
      yield* subs.setMuted({ deviceKey: legacyKey }, sessA.tokenHash, ["proposal"])
      const recA = makeP384Recipient()
      const upOpId = b16(0x31)
      const pairA = b16(0x32)
      const upTok = relayTok("upA1")
      const upgraded = yield* store.register(
        {
          operation: "upgrade",
          operation_id: upOpId,
          registration_id: legacyId,
          namespace: ns,
          pairing_id: pairA,
          previous_device_key: legacyKey,
          expected_registration_revision: "0",
          recipient_public_key: recA.publicKeyB97,
          relay_token: upTok,
          relay_expires_at_s: expS,
          capabilities: { settlement: false },
        },
        sessA,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(upgraded))
      if (Result.isFailure(upgraded)) return
      assert.strictEqual(upgraded.success.registration.registration_id, legacyId)
      assert.deepStrictEqual(upgraded.success.registration.muted, ["proposal"])
      assert.notInclude(JSON.stringify(upgraded.success), upTok)

      // Cross-session addApns with reserved legacy key MUST refuse!
      assert.isTrue(
        Option.isNone(
          yield* subs.addApns(
            { device_key: legacyKey, relay_token: relayTok("hij"), relay_expires_at: Number(expS) },
            sessC,
            "evil",
          ),
        ),
      )

      // Device list shows notice_registration ONLY to owning session, NOT same-passkey sessB.
      const listA = yield* subs.devices(sessA.tokenHash)
      const listB = yield* subs.devices(sessB.tokenHash)
      assert.isDefined(listA.find((d) => d.id === legacyId)?.noticeRegistration)
      assert.isUndefined(listB.find((d) => d.id === legacyId)?.noticeRegistration)

      // ID-only Stop on v1 row refuses with SignedV1 (409).
      const stopV1 = yield* subs.stop(legacyId, sessA.tokenHash)
      assert.strictEqual(stopV1._tag, "SignedV1")

      // Sequence increments and survives refresh.
      const seq1 = yield* store.allocateSendSequence(legacyId, sessA.tokenHash)
      assert.strictEqual(Option.getOrUndefined(seq1), 1n)
      const refRes = yield* store.register(
        {
          operation: "refresh",
          operation_id: b16(0x33),
          registration_id: legacyId,
          namespace: ns,
          pairing_id: pairA,
          recipient_fingerprint: recA.fingerprint,
          expected_registration_revision: "1",
          relay_token: relayTok("refA2"),
          relay_expires_at_s: expS,
        },
        sessA,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(refRes))
      const seq2 = yield* store.allocateSendSequence(legacyId, sessA.tokenHash)
      assert.strictEqual(Option.getOrUndefined(seq2), 2n)
      // Superseded upgrade operation ID returns 409 Conflict (never creates another row).
      const replaySuperseded = yield* store.getRegistrationReceipt(upOpId, sessA)
      assert.isTrue(Result.isFailure(replaySuperseded))
      if (Result.isFailure(replaySuperseded)) assert.strictEqual(replaySuperseded.failure._tag, "Conflict")

      // 4. Waiting binding: same epoch + different key -> browse; older capture rejected.
      const activeKey = rot.success.successor
      const mismatchWait = yield* store.checkWaitingBinding({
        namespace: ns,
        registrationId: legacyId,
        pairingId: pairA,
        recipientFingerprint: recA.fingerprint,
        session: sessA,
        knownEpoch: activeKey.epoch,
        knownKeyId: b32(0x77),
      })
      assert.isTrue(Result.isSuccess(mismatchWait) && mismatchWait.success.mode === "browse")
      const snap1 = yield* store.commitWaitingCapture({
        count: 1,
        items: [],
        unread: [],
        holding: [],
        partial: false,
        capturedAtMs: now + 1000,
      })
      assert.isTrue(Option.isSome(snap1))
      const olderSnap = yield* store.commitWaitingCapture({
        count: 0,
        items: [],
        unread: [],
        holding: [],
        partial: false,
        capturedAtMs: now + 500,
      })
      assert.isTrue(Option.isNone(olderSnap))

      // Decision evidence checks: Approved survives Consumed; Denied requires denied_by_person=1; Settled Grant/Policy.
      yield* sql`INSERT INTO approvals (id, agent_id, fingerprint, subject, intent, request_id, status, state, created_at, approved_at, denied_by_person, gate) VALUES
        ('apr_0000000000000001', 'a', 'fp1', 's', '{}', 'req1', 'consumed', ${JSON.stringify({ _tag: "Consumed", createdAt: 1, approvedAt: 100, consumedAt: 200, grant: null })}, 1, 100, NULL, 'github'),
        ('apr_0000000000000002', 'a', 'fp2', 's', '{}', 'req2', 'denied', ${JSON.stringify({ _tag: "Denied", createdAt: 1, deniedAt: 150 })}, 1, NULL, 1, 'github'),
        ('apr_0000000000000003', 'a', 'fp3', 's', '{}', 'req3', 'denied', ${JSON.stringify({ _tag: "Denied", createdAt: 1, deniedAt: 160 })}, 1, NULL, NULL, 'github'),
        ('apr_0000000000000004', 'a', 'fp4', 's', '{}', 'req4', 'settled', ${JSON.stringify({ _tag: "Settled", createdAt: 1, settledAt: 170, by: { _tag: "Grant", grantId: "g1" } })}, 1, NULL, NULL, 'github'),
        ('apr_0000000000000005', 'a', 'fp5', 's', '{}', 'req5', 'settled', ${JSON.stringify({ _tag: "Settled", createdAt: 1, settledAt: 180, by: { _tag: "Version", version: 2 } })}, 1, NULL, NULL, 'github'),
        ('apr_0000000000000006', 'a', 'fp6', 's', '{}', 'req6', 'pending', ${JSON.stringify({ _tag: "Pending", createdAt: 1 })}, 1, NULL, NULL, 'github')`
      const decisions = yield* store.readDecisions([
        "apr_0000000000000001",
        "apr_0000000000000002",
        "apr_0000000000000003",
        "apr_0000000000000004",
        "apr_0000000000000005",
        "apr_0000000000000006",
        "apr_0000000000000099",
      ])
      assert.deepStrictEqual(
        decisions.map((d) => d.state),
        ["approved", "denied", "unknown", "settled_grant", "settled_policy", "pending", "unknown"],
      )

      // 5. Two-device C3 recovery with held redeem response A superseded by B under SAME launch_generation!
      const recC = makeP384Recipient()
      const pairC = b16(0x41)
      const regC = yield* store.register(
        {
          operation: "create",
          operation_id: b16(0x42),
          namespace: ns,
          pairing_id: pairC,
          recipient_public_key: recC.publicKeyB97,
          relay_token: relayTok("crtC1"),
          relay_expires_at_s: expS,
          capabilities: { settlement: false },
        },
        sessC,
        "scro-ios",
      )
      assert.isTrue(Result.isSuccess(regC))
      if (Result.isFailure(regC)) return
      const regCId = regC.success.registration.registration_id
      assert.isTrue(isB32(regCId))

      const startA = yield* store.startRecovery(
        {
          namespace: ns,
          registration_id: legacyId,
          pairing_id: pairA,
          recipient_fingerprint: recA.fingerprint,
          registration_revision: "2",
          pinned_key_id: activeKey.key_id,
          retained_epoch_floor: activeKey.epoch,
        },
        sessA,
        "https://vault.example.test",
      )
      assert.isTrue(Result.isSuccess(startA))
      if (Result.isFailure(startA)) return
      const cerA = b16(0x51)
      assert.isTrue(Result.isSuccess(yield* store.loadRecoveryForVaultBegin(startA.success.recovery_id, cerA, b16(0x52))))
      assert.isTrue(
        Result.isSuccess(
          yield* store.authorizeRecoveryAfterAssertion({
            ceremonyId: cerA,
            nowS: BigInt(Math.floor(now / 1000)),
          }),
        ),
      )

      // Hold A's redeem right after commit while B recovers and supersedes A under same launch_generation!
      const heldRedeemA = yield* store.redeemRecovery(
        {
          recovery_id: startA.success.recovery_id,
          namespace: ns,
          registration_id: legacyId,
          pairing_id: pairA,
          recipient_fingerprint: recA.fingerprint,
          registration_revision: "2",
          proposed_key_id: startA.success.successor.key_id,
          proposed_epoch: startA.success.successor.epoch,
        },
        sessA,
        () =>
          Effect.gen(function* () {
            const startB = yield* store.startRecovery(
              {
                namespace: ns,
                registration_id: regCId,
                pairing_id: pairC,
                recipient_fingerprint: recC.fingerprint,
                registration_revision: "1",
                pinned_key_id: startA.success.successor.key_id,
                retained_epoch_floor: startA.success.successor.epoch,
              },
              sessC,
              "https://vault.example.test",
            )
            assert.isTrue(Result.isSuccess(startB))
            if (Result.isFailure(startB)) return
            const cerB = b16(0x61)
            assert.isTrue(
              Result.isSuccess(yield* store.loadRecoveryForVaultBegin(startB.success.recovery_id, cerB, b16(0x62))),
            )
            assert.isTrue(
              Result.isSuccess(
                yield* store.authorizeRecoveryAfterAssertion({
                  ceremonyId: cerB,
                  nowS: BigInt(Math.floor(now / 1000)),
                }),
              ),
            )
            const redeemB = yield* store.redeemRecovery(
              {
                recovery_id: startB.success.recovery_id,
                namespace: ns,
                registration_id: regCId,
                pairing_id: pairC,
                recipient_fingerprint: recC.fingerprint,
                registration_revision: "1",
                proposed_key_id: startB.success.successor.key_id,
                proposed_epoch: startB.success.successor.epoch,
              },
              sessC,
            )
            assert.isTrue(Result.isSuccess(redeemB))
          }),
      )
      assert.isTrue(Result.isFailure(heldRedeemA))
      if (Result.isFailure(heldRedeemA)) assert.strictEqual(heldRedeemA.failure._tag, "Conflict")

      // A's committed status MUST also refuse (no retired key disclosed!).
      const statusA = yield* store.getRecoveryStatus(startA.success.recovery_id, sessA)
      assert.isTrue(Result.isFailure(statusA))
      if (Result.isFailure(statusA)) assert.strictEqual(statusA.failure._tag, "Conflict")

      // Proposal private key MUST be wiped after commit!
      const leakedKeys = yield* sql`SELECT recovery_id FROM notice_recovery_proposals WHERE successor_private_key_pkcs8 IS NOT NULL`
      assert.strictEqual(leakedKeys.length, 0)

      // 6. Enforced Sessions.end retains row (ended, ordinary_eligible=0) AND writes retirement + replay barrier!
      yield* sql`UPDATE gate_meta SET enforcement_generation = 1 WHERE id = 1`
      yield* sessions.end(sessA.tokenHash)
      const endedRows = yield* SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ status: Schema.String, ordinary_eligible: Schema.Number }),
        execute: () => sql`SELECT status, ordinary_eligible FROM push_subscriptions WHERE registration_id = ${legacyId}`,
      })()
      assert.deepStrictEqual(endedRows, [{ status: "ended", ordinary_eligible: 0 }])
      const retiredCount = yield* sql`SELECT 1 FROM notice_retired_bindings WHERE registration_id = ${legacyId}`
      assert.strictEqual(retiredCount.length, 1)
      // Re-reading enrollment op after session end refuses!
      const afterEnd = yield* store.getRegistrationReceipt(upOpId, sessA)
      assert.isTrue(Result.isFailure(afterEnd))
      if (Result.isFailure(afterEnd)) assert.strictEqual(afterEnd.failure._tag, "Gone")
    }).pipe(Effect.provide(layer))
  })
})
