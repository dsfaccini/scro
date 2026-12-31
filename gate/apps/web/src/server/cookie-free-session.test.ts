import { generateKeyPairSync, sign as signData } from "node:crypto"
import { assert, describe, it } from "@effect/vitest"
import { canonicalJson } from "@scro/core"
import { Clock, type Context, Effect, Layer, Redacted, Result, Schema } from "effect"
import {
  clearCookieFreeSessionToken,
  loadCookieFreeSessionToken,
  saveCookieFreeSessionToken,
} from "../lib/device-proof"
import { SoftwareAuthenticator } from "../../test/software-authenticator"
import { appLayer } from "./app-layer"
import { WebConfig } from "./config"
import { randomBase64Url, sha256Base64Url } from "./crypto"
import {
  buildMessage2,
  buildMessage3,
  decodeCanonicalB64u,
  deriveSeamSubkey,
  type DeviceKeyAlg,
  deviceIdFromPublicKey,
  emptyBodySha256,
  handoffBindingId,
  httpRequestDigest,
  type HttpV1Purpose,
  macPrefixes,
  rawPathAndQuery,
  seamSubkeyLabels,
  sha256Hex,
  signCanonicalMac,
} from "./device-proof"
import {
  type Class2PublishAllowPayload,
  type CommitAuthorizeReceiptPayload,
  DeviceAuthority,
  DeviceAuthorityError,
  GateFence,
  GateSessionKey,
  type PublicationAllowPayload,
  RelayAuthContext,
  type VaultDeviceDecisionPayload,
} from "./fence"
import { getSettings } from "./person-settings"
import { ProxyPasskeys } from "./proxy-passkeys"
import { ProxyVaultState } from "./proxy-vault-state"
import { logout, sessionStatus } from "./session-routes"
import { finishSignIn, signInBegin, signInFinish, startSignIn } from "./signin"

const seamSecret = "scro-fixture-seam-secret-do-not-use-in-prod-0001"
const vaultOrigin = "https://vault.fixture.invalid"
const uiOrigin = "http://scro-gate.localhost:8444"
const vaultId = "1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216"
const witnessHash = "24747878377318387a174dbf0214e92ceeed5f3f27bebf408280caa7f7f090ce"
const gateSessionKeyBytes = decodeCanonicalB64u("UVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3A", 32)
if (gateSessionKeyBytes === undefined) throw new Error("invalid test session key")

const makePasskey = async (origin: string, rpId: string) => {
  const auth = new SoftwareAuthenticator({ origin })
  const reg = await auth.create({
    rp: { name: "scro", id: rpId },
    user: { id: "dXNlci0x", name: "owner", displayName: "owner" },
    challenge: "Y2hhbGxlbmdl",
    pubKeyCredParams: [{ alg: -7, type: "public-key" }],
  })
  const publicKeyB64u = reg.response.publicKey
  if (publicKeyB64u === undefined) throw new Error("missing publicKey")
  return {
    credentialId: reg.id,
    publicKeyB64u,
    signChange: (change: string) => auth.get({ challenge: sha256Base64Url(change), rpId }),
  }
}

const makeEcDeviceKey = (alg: DeviceKeyAlg) => {
  const namedCurve = alg === "ES384" ? "secp384r1" : "prime256v1"
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve })
  const jwk = publicKey.export({ format: "jwk" })
  if (typeof jwk.x !== "string" || typeof jwk.y !== "string") throw new Error("missing ec coords")
  const raw = Buffer.concat([Buffer.from([0x04]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")])
  const pubB64u = raw.toString("base64url")
  const id = deviceIdFromPublicKey(alg, pubB64u)
  if (id === undefined) throw new Error("failed to derive device id")
  const sign = (msg: Uint8Array) =>
    signData(alg === "ES384" ? "sha384" : "sha256", msg, { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url")
  return { alg, pubB64u, id, sign }
}

const makeHttpV1Header = (input: {
  readonly signer: ReturnType<typeof makeEcDeviceKey>
  readonly purpose: HttpV1Purpose
  readonly method: string
  readonly url: string
  readonly rawBody?: string
  readonly deviceId: string | null
  readonly enforcementGeneration: string
  readonly deviceRevocationVersion: string
  readonly globalSignoutEpoch: string
  readonly sessionBindingId: string
  readonly timestampS: string
  readonly requestNonce: string
}) => {
  const bodySha = input.rawBody === undefined || input.rawBody === "" ? emptyBodySha256 : sha256Hex(input.rawBody)
  const reqDigest = httpRequestDigest(input.method, rawPathAndQuery(input.url), bodySha)
  const msg = buildMessage2({
    alg: input.signer.alg,
    purpose: input.purpose,
    origin: uiOrigin,
    peerOrigin: vaultOrigin,
    vaultId,
    enforcementGeneration: input.enforcementGeneration,
    deviceRevocationVersion: input.deviceRevocationVersion,
    globalSignoutEpoch: input.globalSignoutEpoch,
    sessionBindingId: input.sessionBindingId,
    requestDigest: reqDigest,
    keyId: input.signer.id,
    timestampS: input.timestampS,
    requestNonce: input.requestNonce,
  })
  const signature = input.signer.sign(msg)
  const envelope = {
    alg: input.signer.alg,
    device_id: input.deviceId,
    device_revocation_version: input.deviceRevocationVersion,
    enforcement_generation: input.enforcementGeneration,
    format: "http_v1",
    global_signout_epoch: input.globalSignoutEpoch,
    key_id: input.signer.id,
    purpose: input.purpose,
    request_nonce: input.requestNonce,
    session_binding_id: input.sessionBindingId,
    signature,
    timestamp_s: input.timestampS,
    v: 1,
  }
  return Buffer.from(Result.getOrThrow(canonicalJson(envelope)), "utf8").toString("base64url")
}

const signDecision = (payload: VaultDeviceDecisionPayload) => {
  const key = deriveSeamSubkey(seamSecret, seamSubkeyLabels.deviceDecision)
  return { ...payload, mac: signCanonicalMac(key, macPrefixes.deviceDecision, payload) ?? "" }
}

const signPubAllow = (payload: PublicationAllowPayload) => {
  const key = deriveSeamSubkey(seamSecret, seamSubkeyLabels.deviceDecision)
  return { ...payload, mac: signCanonicalMac(key, macPrefixes.publicationAllow, payload) ?? "" }
}

const signCommitReceipt = (payload: CommitAuthorizeReceiptPayload) => {
  const key = deriveSeamSubkey(seamSecret, seamSubkeyLabels.commitReceipt)
  return { ...payload, mac: signCanonicalMac(key, macPrefixes.commitReceipt, payload) ?? "" }
}

const signClass2Allow = (payload: Class2PublishAllowPayload) => {
  const key = deriveSeamSubkey(seamSecret, seamSubkeyLabels.deviceDecision)
  return { ...payload, mac: signCanonicalMac(key, macPrefixes.class2PublishAllow, payload) ?? "" }
}

const makeCookieFreeHarness = (passkey: Awaited<ReturnType<typeof makePasskey>>) => {
  let seq = 0
  const nowS = () => Math.floor(Date.now() / 1000)
  const authority: Context.Service.Shape<typeof DeviceAuthority> = {
    authorizeRequest: (req) =>
      Effect.succeed(
        signDecision({
          v: 1,
          decision: "allow",
          decision_id: "ZGVjLWNvb2tpZS1mcmVlMQ",
          device_id: req.device_id ?? "",
          device_revocation_version: req.device_revocation_version,
          enforcement_generation: req.enforcement_generation,
          expires_at_s: String(nowS() + 15),
          fence_seq: "10",
          global_signout_epoch: req.global_signout_epoch,
          passkey_id: req.passkey_id,
          purpose: req.purpose,
          request_digest: req.request_digest,
          session_binding_id: req.session_binding_id,
          session_hash: req.session_hash,
          ui_origin: uiOrigin,
          vault_id: req.vault_id,
          vault_origin: vaultOrigin,
        }),
      ),
    checkLive: (req) =>
      Effect.succeed(
        signPubAllow({
          v: 1,
          status: "allow_publish",
          decision_id: req.decision_id,
          device_id: req.device_id,
          device_revocation_version: req.device_revocation_version,
          enforcement_generation: req.enforcement_generation,
          fence_seq: "10",
          global_signout_epoch: req.global_signout_epoch,
          method: req.method,
          passkey_id: req.passkey_id,
          path_and_query: req.path_and_query,
          session_binding_id: req.session_binding_id,
          session_hash: req.session_hash,
          snapshot_sha256: req.snapshot_sha256,
          vault_id: req.vault_id,
        }),
      ),
    commitAuthorize: (req) =>
      Effect.succeed(
        signCommitReceipt({
          v: 1,
          status: "authorized",
          auth_id: req.auth_id,
          body_sha256: req.body_sha256,
          ceremony_id: req.ceremony_id,
          commit_class: req.commit_class,
          commit_id: req.commit_id,
          commit_seq: String(++seq),
          committed_fence_seq: "11",
          current_witness_hash: witnessHash,
          device_id: req.device_id,
          device_revocation_version: req.device_revocation_version,
          enforcement_generation: req.enforcement_generation,
          global_signout_epoch: req.global_signout_epoch,
          passkey_id: req.passkey_id,
          payload_sha256: req.payload_sha256,
          purpose: req.purpose,
          relay_name: req.relay_name,
          ui_origin: uiOrigin,
          vault_id: req.vault_id,
          vault_origin: vaultOrigin,
          ...(req.session_binding_id === undefined ? {} : { session_binding_id: req.session_binding_id }),
          ...(req.session_hash === undefined ? {} : { session_hash: req.session_hash }),
        }),
      ),
    commitAuthorizeScopedDeny: () =>
      Effect.fail(new DeviceAuthorityError({ status: 500, code: "not_stubbed", message: "deny", transient: true })),
    checkLiveCommit: (req) =>
      Effect.succeed(
        signClass2Allow({
          v: 1,
          status: "allow_class2_publish",
          purpose: "class2.publish",
          commit_class: "live_publication",
          commit_id: req.commit_id,
          commit_seq: req.commit_seq,
          device_id: req.device_id,
          device_revocation_version: req.device_revocation_version,
          effect_digest: req.effect_digest,
          enforcement_generation: req.enforcement_generation,
          expires_at_s: String(nowS() + 15),
          fence_seq: "11",
          global_signout_epoch: req.global_signout_epoch,
          issued_at_s: String(nowS()),
          op_kind: req.op_kind,
          passkey_id: req.passkey_id,
          result_sha256: req.result_sha256,
          session_binding_id: req.session_binding_id,
          session_hash: req.session_hash,
          staged_row_id: req.staged_row_id,
          staged_row_version: req.staged_row_version,
          vault_id: req.vault_id,
        }),
      ),
    commitAcked: (req) =>
      Effect.succeed({ ok: true as const, contiguous_acked_commit_seq: req.commit_seq, gc_floor_commit_seq: "0" }),
    commitAbortIfAbsent: () =>
      Effect.fail(new DeviceAuthorityError({ status: 500, code: "not_stubbed", message: "abort", transient: true })),
    commitReconcile: () =>
      Effect.fail(new DeviceAuthorityError({ status: 500, code: "not_stubbed", message: "reconcile", transient: true })),
    sessionEnd: () => Effect.succeed({ ok: true as const }),
    signoutEverywhere: () => Effect.succeed({ ok: true as const, global_signout_epoch: "2" }),
    revocations: () =>
      Effect.succeed({ vault_id: vaultId, enforcement_generation: "1", global_signout_epoch: "1", revocations: [] }),
  }

  const configLayer = Layer.effect(
    WebConfig,
    WebConfig.make({
      origin: uiOrigin,
      databasePath: ":memory:",
      seamSecret: Redacted.make(seamSecret),
      vaultUrl: vaultOrigin,
      pushRelayUrl: "https://push.fixture.invalid",
    }),
  )
  const app = appLayer(configLayer, {
    passkeys: Layer.succeed(ProxyPasskeys, {
      list: Effect.succeed([
        {
          credential_id: passkey.credentialId,
          name: "Test Phone",
          kind: "unlocks" as const,
          public_key: passkey.publicKeyB64u,
          alg: -7 as const,
          created_at: "2026-12-14T00:00:00Z",
          backup_eligible: false,
        },
      ]),
    }),
    vaultState: Layer.succeed(ProxyVaultState, {
      read: Effect.succeed({
        vault: "unlocked" as const,
        since: "2026-12-14T00:00:00Z",
        window_ends_at: "2026-12-15T00:00:00Z",
        locked_by: null,
        state_seq: 1,
        audit_records: 1,
        vault_id: vaultId,
        blocks: [],
      }),
    }),
    deviceAuthority: Layer.succeed(DeviceAuthority, authority),
  })
  return Layer.mergeAll(app, Layer.succeed(GateSessionKey, gateSessionKeyBytes))
}

describe("cookie-free MagicDNS session transport (http://scro-gate.localhost)", () => {
  it.live("runs full R21 enforced lifecycle over X-Scro-SignIn / X-Scro-Session with zero Set-Cookie and ignores Cookie", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserVaultKey = makeEcDeviceKey("ES384")
      const browserUiKey = makeEcDeviceKey("ES384")
      const layer = makeCookieFreeHarness(passkey)

      return yield* Effect.gen(function* () {
        const fence = yield* GateFence
        yield* fence.setMeta({
          vaultId,
          enforcementMode: "enforced",
          enforcementGeneration: 1,
          globalSignoutEpoch: 1,
          lastFenceSeq: 10,
          lastRevSeq: 0,
        })

        const nowS = String(Math.floor((yield* Clock.currentTimeMillis) / 1000))
        const ceremonyId = yield* randomBase64Url(16)
        const txBindingId = yield* randomBase64Url(16)
        const clientNonce = yield* randomBase64Url(16)
        const uiBindNonceHash = sha256Base64Url("dWliaW5kLW5vbmNlLTAwMQ")

        // 1. POST /api/signin/start emits zero Set-Cookie and returns signinToken.
        const msg3 = buildMessage3({
          alg: "ES384",
          uiOrigin,
          vaultOrigin,
          ceremonyId,
          signinTxBindingId: txBindingId,
          uiBindNonceHash,
          uiDeviceId: browserUiKey.id,
          timestampS: nowS,
          clientNonce,
        })
        const startRes = yield* startSignIn(
          new Request(`${uiOrigin}/api/signin/start`, {
            method: "POST",
            headers: { origin: uiOrigin, "content-type": "application/json" },
            body: JSON.stringify({
              alg: "ES384",
              ceremony_id: ceremonyId,
              signin_tx_binding_id: txBindingId,
              ui_bind_nonce_hash: uiBindNonceHash,
              ui_device_public_key: browserUiKey.pubB64u,
              ui_key_proof: browserUiKey.sign(msg3),
              timestamp_s: nowS,
              client_nonce: clientNonce,
            }),
          }),
        )
        assert.strictEqual(startRes.status, 200)
        assert.deepStrictEqual(startRes.headers.getSetCookie(), [])
        const startJson = Schema.decodeUnknownSync(
          Schema.Struct({
            ceremony_id: Schema.String,
            nonce: Schema.String,
            signinToken: Schema.String,
          }),
        )(yield* Effect.promise(() => startRes.json()))
        assert.isAbove(startJson.signinToken.length, 20)

        // 2. Vault relay signin.begin + signin.finish.
        const beginOut = Schema.decodeUnknownSync(
          Schema.Struct({
            ceremony_id: Schema.String,
            model: Schema.Struct({ signed: Schema.Struct({ change: Schema.String }) }),
          }),
        )(yield* signInBegin.run({ nonce: startJson.nonce }))
        const assertion = yield* Effect.promise(() => passkey.signChange(beginOut.model.signed.change))
        const finishRelayAuthId = yield* randomBase64Url(16)
        const relayOut = Schema.decodeUnknownSync(Schema.Struct({ code: Schema.String }))(
          yield* signInFinish.run({ ceremony_id: beginOut.ceremony_id, assertion }).pipe(
            Effect.provideService(RelayAuthContext, {
              kind: "device_auth",
              rawBodySha256: sha256Hex("{}"),
              payload: {
                v: 1,
                auth_id: finishRelayAuthId,
                body_sha256: sha256Hex("{}"),
                ceremony_id: beginOut.ceremony_id,
                challenge_digest: sha256Base64Url(beginOut.model.signed.change),
                device_id: browserVaultKey.id,
                device_revocation_version: "1",
                enforcement_generation: "1",
                expires_at_s: String(Number(nowS) + 15),
                global_signout_epoch: "1",
                issued_at_s: nowS,
                passkey_id: passkey.credentialId,
                purpose: "relay.finish:signin.finish",
                relay_name: "signin.finish",
                ui_origin: uiOrigin,
                vault_binding_id: null,
                vault_id: vaultId,
                vault_origin: vaultOrigin,
              },
            }),
          ),
        )

        // 3. POST /api/signin/finish uses X-Scro-SignIn (ignoring forged Cookie), emits zero Set-Cookie, returns sessionToken.
        const finishBody = JSON.stringify({ ceremony_id: ceremonyId, code: relayOut.code })
        const handoff = handoffBindingId(ceremonyId, sha256Base64Url(relayOut.code), txBindingId)
        const finishProof = makeHttpV1Header({
          signer: browserUiKey,
          purpose: "gate.signin_finish",
          method: "POST",
          url: `${uiOrigin}/api/signin/finish`,
          rawBody: finishBody,
          deviceId: null,
          enforcementGeneration: "1",
          deviceRevocationVersion: "0",
          globalSignoutEpoch: "0",
          sessionBindingId: handoff,
          timestampS: nowS,
          requestNonce: yield* randomBase64Url(16),
        })
        const finishRes = yield* finishSignIn(
          new Request(`${uiOrigin}/api/signin/finish`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: "scro-signin=forged.wrong",
              "x-scro-signin": startJson.signinToken,
              "x-scro-device-proof": finishProof,
            },
            body: finishBody,
          }),
        )
        assert.strictEqual(finishRes.status, 200)
        assert.deepStrictEqual(finishRes.headers.getSetCookie(), [])
        const finishJson = Schema.decodeUnknownSync(
          Schema.Struct({
            ok: Schema.Literal(true),
            sessionToken: Schema.String,
            sessionBinding: Schema.Struct({
              gate_binding_id: Schema.String,
              device_id: Schema.String,
              enforcement_generation: Schema.String,
              device_revocation_version: Schema.String,
              global_signout_epoch: Schema.String,
            }),
          }),
        )(yield* Effect.promise(() => finishRes.json()))
        assert.isTrue(finishJson.sessionToken.startsWith("v2."))

        // 4. GET /api/session with X-Scro-Session reports signedIn: true, sessionTransport: "header", Vary: X-Scro-Session.
        const statusRes = yield* sessionStatus(
          new Request(`${uiOrigin}/api/session`, {
            headers: { "x-scro-session": finishJson.sessionToken },
          }),
        )
        assert.strictEqual(statusRes.status, 200)
        assert.strictEqual(statusRes.headers.get("vary"), "X-Scro-Session")
        const statusJson = Schema.decodeUnknownSync(
          Schema.Struct({
            signedIn: Schema.Boolean,
            sessionTransport: Schema.Literal("header"),
          }),
        )(yield* Effect.promise(() => statusRes.json()))
        assert.deepStrictEqual(statusJson, { signedIn: true, sessionTransport: "header" })

        // Forged/real token carried only in Cookie is completely ignored.
        const cookieOnlyStatus = yield* sessionStatus(
          new Request(`${uiOrigin}/api/session`, {
            headers: { cookie: `scro-session=${finishJson.sessionToken}` },
          }),
        )
        assert.strictEqual(cookieOnlyStatus.headers.get("vary"), "X-Scro-Session")
        assert.strictEqual(
          Schema.decodeUnknownSync(Schema.Struct({ signedIn: Schema.Boolean }))(
            yield* Effect.promise(() => cookieOnlyStatus.json()),
          ).signedIn,
          false,
        )

        // 5. Protected read succeeds with X-Scro-Session + X-Scro-Device-Proof, fails without proof, fails with Cookie only.
        const makeReadProof = (nonce: string) =>
          makeHttpV1Header({
            signer: browserUiKey,
            purpose: "gate.read",
            method: "GET",
            url: `${uiOrigin}/api/settings`,
            deviceId: finishJson.sessionBinding.device_id,
            enforcementGeneration: finishJson.sessionBinding.enforcement_generation,
            deviceRevocationVersion: finishJson.sessionBinding.device_revocation_version,
            globalSignoutEpoch: finishJson.sessionBinding.global_signout_epoch,
            sessionBindingId: finishJson.sessionBinding.gate_binding_id,
            timestampS: nowS,
            requestNonce: nonce,
          })

        const noProofRes = yield* getSettings(
          new Request(`${uiOrigin}/api/settings`, {
            headers: { "x-scro-session": finishJson.sessionToken },
          }),
        )
        assert.strictEqual(noProofRes.status, 401)

        const cookieAuthRes = yield* getSettings(
          new Request(`${uiOrigin}/api/settings`, {
            headers: {
              cookie: `scro-session=${finishJson.sessionToken}`,
              "x-scro-device-proof": makeReadProof(yield* randomBase64Url(16)),
            },
          }),
        )
        assert.strictEqual(cookieAuthRes.status, 401)

        const okReadRes = yield* getSettings(
          new Request(`${uiOrigin}/api/settings`, {
            headers: {
              "x-scro-session": finishJson.sessionToken,
              "x-scro-device-proof": makeReadProof(yield* randomBase64Url(16)),
            },
          }),
        )
        assert.strictEqual(okReadRes.status, 200)

        // 6. POST /api/logout with X-Scro-Session ends session with zero Set-Cookie.
        const logoutRes = yield* logout(
          new Request(`${uiOrigin}/api/logout`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              "x-scro-session": finishJson.sessionToken,
            },
            body: "{}",
          }),
        )
        assert.strictEqual(logoutRes.status, 200)
        assert.deepStrictEqual(logoutRes.headers.getSetCookie(), [])

        const afterLogout = yield* sessionStatus(
          new Request(`${uiOrigin}/api/session`, {
            headers: { "x-scro-session": finishJson.sessionToken },
          }),
        )
        assert.strictEqual(
          Schema.decodeUnknownSync(Schema.Struct({ signedIn: Schema.Boolean }))(
            yield* Effect.promise(() => afterLogout.json()),
          ).signedIn,
          false,
        )
      }).pipe(Effect.provide(layer))
    }),
  )

  it.live("refuses staged gen-0 sign-in and protected reads when cookieFreeSession is enabled", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const layer = makeCookieFreeHarness(passkey)
      return yield* Effect.gen(function* () {
        const startRes = yield* startSignIn(
          new Request(`${uiOrigin}/api/signin/start`, {
            method: "POST",
            headers: { origin: uiOrigin, "content-type": "application/json" },
            body: "{}",
          }),
        )
        assert.strictEqual(startRes.status, 403)
        assert.deepStrictEqual(startRes.headers.getSetCookie(), [])

        const finishRes = yield* finishSignIn(
          new Request(`${uiOrigin}/api/signin/finish`, {
            method: "POST",
            headers: { origin: uiOrigin, "content-type": "application/json" },
            body: JSON.stringify({ code: "AAAAAAAAAAAAAAAAAAAAAA" }),
          }),
        )
        assert.strictEqual(finishRes.status, 403)

        const readRes = yield* getSettings(new Request(`${uiOrigin}/api/settings`))
        assert.strictEqual(readRes.status, 403)

        const statusRes = yield* sessionStatus(new Request(`${uiOrigin}/api/session`))
        assert.strictEqual(statusRes.status, 200)
        assert.strictEqual(statusRes.headers.get("vary"), "X-Scro-Session")
        const statusJson = Schema.decodeUnknownSync(
          Schema.Struct({ signedIn: Schema.Boolean, sessionTransport: Schema.Literal("header") }),
        )(yield* Effect.promise(() => statusRes.json()))
        assert.deepStrictEqual(statusJson, { signedIn: false, sessionTransport: "header" })
      }).pipe(Effect.provide(layer))
    }),
  )

  it("falls back cleanly in memory for cookie-free session token storage outside IndexedDB", async () => {
    await clearCookieFreeSessionToken()
    assert.strictEqual(await loadCookieFreeSessionToken(), null)
    await saveCookieFreeSessionToken("v2.tok.dev.1.1.1.bind.mac")
    assert.strictEqual(await loadCookieFreeSessionToken(), "v2.tok.dev.1.1.1.bind.mac")
    await clearCookieFreeSessionToken()
    assert.strictEqual(await loadCookieFreeSessionToken(), null)
  })
})
