import { generateKeyPairSync, sign as signData } from "node:crypto"
import { assert, describe, it } from "@effect/vitest"
import { canonicalJson } from "@scro/core"
import { Clock, type Context, Effect, Layer, Redacted, Result, Schema } from "effect"
import { vi } from "vitest"
import {
  clearCookieFreeSessionToken,
  clearCookieFreeSessionTokenIfMatches,
  loadCookieFreeSessionToken,
  saveCookieFreeSessionToken,
  SESSION_TOKEN_RECORD_ID,
} from "../lib/device-proof"
import { Ok, SessionStatus } from "../lib/api"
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
    assert.strictEqual(await clearCookieFreeSessionTokenIfMatches(null), false)
    assert.strictEqual(await clearCookieFreeSessionTokenIfMatches(""), false)
    assert.strictEqual(await clearCookieFreeSessionTokenIfMatches("v2.other"), false)
    assert.strictEqual(await loadCookieFreeSessionToken(), "v2.tok.dev.1.1.1.bind.mac")
    assert.strictEqual(await clearCookieFreeSessionTokenIfMatches("v2.tok.dev.1.1.1.bind.mac"), true)
    assert.strictEqual(await loadCookieFreeSessionToken(), null)
  })

  it("uses compare-and-delete across tabs so stale tokenless or old-token responses never retire a newer token", async () => {
    const records = new Map<string, unknown>()
    const fakeIdb = makeFakeIndexedDb(records)
    const storageA = makeMemoryStorage()
    const storageB = makeMemoryStorage()
    const local = makeMemoryStorage()
    const uiKey = await makeFullTestUiKeyRecord()
    records.set("primary", uiKey)

    const bindingB = {
      gate_binding_id: Buffer.from("gbind-tab-b-0001").toString("base64url"),
      vault_id: vaultId,
      device_id: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
      ui_device_id: uiKey.uiDeviceId,
      enforcement_generation: "1",
      device_revocation_version: "1",
      global_signout_epoch: "1",
    }

    vi.resetModules()
    const tabA = await import("../lib/client")
    vi.resetModules()
    const tabB = await import("../lib/client")

    let releaseTabASession: (() => void) | null = null
    let tabASessionStarted: (() => void) | null = null
    const tabAReady = new Promise<void>((resolve) => {
      tabASessionStarted = resolve
    })
    let releaseTabA401: (() => void) | null = null
    let tabA401Started: (() => void) | null = null
    const tabA401Ready = new Promise<void>((resolve) => {
      tabA401Started = resolve
    })
    const seenAuthHeaders: Array<string | null> = []

    const activeStorage = { current: storageA }
    const fakeFetch = async (input: unknown, init?: RequestInit): Promise<Response> => {
      const path = String(input)
      const hdrs = init?.headers
      const sessionHdr =
        hdrs !== undefined &&
        typeof hdrs === "object" &&
        !(hdrs instanceof Headers) &&
        !Array.isArray(hdrs) &&
        typeof hdrs["X-Scro-Session"] === "string"
          ? hdrs["X-Scro-Session"]
          : null
      seenAuthHeaders.push(sessionHdr)

      if (path === "/api/session" && sessionHdr === null) {
        tabASessionStarted?.()
        await new Promise<void>((resolve) => {
          releaseTabASession = resolve
        })
        return new Response(
          JSON.stringify({
            setupRequired: false,
            passkeysAvailable: true,
            vault: "unlocked",
            signedIn: false,
            vaultUrl: `${vaultOrigin}/`,
            sessionTransport: "header",
            vaultId,
            enforcementMode: "enforced",
            enforcementGeneration: "1",
            sessionBinding: null,
          }),
          { status: 200 },
        )
      }
      if (path === "/api/session" && (sessionHdr === "v2.tok_A" || sessionHdr === "v2.tok_B")) {
        return new Response(
          JSON.stringify({
            setupRequired: false,
            passkeysAvailable: true,
            vault: "unlocked",
            signedIn: true,
            vaultUrl: `${vaultOrigin}/`,
            sessionTransport: "header",
            vaultId,
            enforcementMode: "enforced",
            enforcementGeneration: "1",
            sessionBinding: bindingB,
          }),
          { status: 200 },
        )
      }
      if (path === "/api/signin/finish") {
        return new Response(
          JSON.stringify({ ok: true, sessionToken: "v2.tok_B", sessionBinding: bindingB }),
          { status: 200 },
        )
      }
      if (path === "/api/waiting" && sessionHdr === "v2.tok_A") {
        tabA401Started?.()
        await new Promise<void>((resolve) => {
          releaseTabA401 = resolve
        })
        return new Response(JSON.stringify({ error: "device_revoked" }), { status: 401 })
      }
      if (path === "/api/waiting" && sessionHdr === "v2.tok_B") {
        return new Response(JSON.stringify({ ok: true }), { status: 200 })
      }
      if (path === "/api/session" && sessionHdr === "v2.tok_B_revoked") {
        return new Response(
          JSON.stringify({
            setupRequired: false,
            passkeysAvailable: true,
            vault: "unlocked",
            signedIn: false,
            vaultUrl: `${vaultOrigin}/`,
            sessionTransport: "header",
            vaultId,
            enforcementMode: "enforced",
            enforcementGeneration: "1",
            sessionBinding: null,
          }),
          { status: 200 },
        )
      }
      return new Response(JSON.stringify({ error: "unexpected" }), { status: 500 })
    }

    await withPatchedGlobals(
      {
        window: { location: { origin: uiOrigin } },
        indexedDB: fakeIdb,
        localStorage: local,
        get sessionStorage() {
          return activeStorage.current
        },
        fetch: fakeFetch,
      },
      async () => {
        // 1. Tab A starts a tokenless GET /api/session (held at barrier).
        tabA.clearSessionBinding()
        const tabAPending = tabA.getJson("/api/session", SessionStatus)
        await tabAReady

        // 2. Tab B signs in, persists tok_B in shared IDB, and completes a protected read.
        const tabBCeremonyId = Buffer.from("ceremony-tab-b01").toString("base64url")
        const tabBTxBindingId = Buffer.from("tx-binding-tab-b").toString("base64url")
        activeStorage.current = storageB
        storageB.setItem(
          `scro.r21.signin.${tabBCeremonyId}`,
          JSON.stringify({
            ceremony_id: tabBCeremonyId,
            signin_tx_binding_id: tabBTxBindingId,
            ui_bind_nonce_hash: "",
            vault_id: vaultId,
            enforcement_generation: "1",
            vault_origin: vaultOrigin,
            signinToken: "signin.tok.b",
          }),
        )
        await tabB.finishBoundSignIn(tabBCeremonyId, "signin-code-b")
        assert.strictEqual(records.get(SESSION_TOKEN_RECORD_ID), "v2.tok_B")
        assert.strictEqual((await tabB.getJson("/api/waiting", Ok)).ok, true)

        // 3. Release Tab A's older signedIn: false response -> tok_B MUST remain in IDB and Tab B's next read succeeds.
        activeStorage.current = storageA
        releaseTabASession?.()
        const tabAResult = await tabAPending
        assert.strictEqual(tabAResult.signedIn, false)
        assert.strictEqual(records.get(SESSION_TOKEN_RECORD_ID), "v2.tok_B")
        assert.strictEqual((await tabB.getJson("/api/waiting", Ok)).ok, true)

        // 4. Old-token 401 control: a request that sent tok_A receiving 401 after tok_B replaced it MUST NOT retire tok_B.
        records.set(SESSION_TOKEN_RECORD_ID, "v2.tok_A")
        vi.resetModules()
        const tabA2 = await import("../lib/client")
        const tabA2Read = tabA2.getJson("/api/waiting", Ok)
        await tabA401Ready
        records.set(SESSION_TOKEN_RECORD_ID, "v2.tok_B")
        releaseTabA401?.()
        await tabA2Read.catch(() => undefined)
        assert.strictEqual(records.get(SESSION_TOKEN_RECORD_ID), "v2.tok_B")

        // 5. Same-token cleanup control: a request that actually sent tok_B_revoked receiving signedIn: false DOES retire tok_B_revoked.
        records.set(SESSION_TOKEN_RECORD_ID, "v2.tok_B_revoked")
        vi.resetModules()
        const tabC = await import("../lib/client")
        const revokedStatus = await tabC.getJson("/api/session", SessionStatus)
        assert.strictEqual(revokedStatus.signedIn, false)
        assert.strictEqual(records.get(SESSION_TOKEN_RECORD_ID), undefined)

        // 6. Verify startBoundSignIn never wipes another tab's cookie-free token in IDB.
        records.set(SESSION_TOKEN_RECORD_ID, "v2.tok_keep")
        tabA.clearSessionBinding()
        assert.strictEqual(records.get(SESSION_TOKEN_RECORD_ID), "v2.tok_keep")
      },
    )
    assert.include(seenAuthHeaders, "v2.tok_B")
  })

  it.live("pairs K_ui binding with the exact IDB token across a held tokenless bootstrap and never deletes the token on device_proof_required", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserVaultKey = makeEcDeviceKey("ES384")
      const uiKey = yield* Effect.promise(() => makeFullTestUiKeyRecord())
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

        // Sign in Tab B through the real enforced handlers using uiKey (shared IDB installation key).
        const nowS = String(Math.floor((yield* Clock.currentTimeMillis) / 1000))
        const ceremonyId = yield* randomBase64Url(16)
        const txBindingId = yield* randomBase64Url(16)
        const clientNonce = yield* randomBase64Url(16)
        const uiBindNonceHash = sha256Base64Url("dWliaW5kLW5vbmNlLTAwMg")
        const signWithUiKey = async (msg: Uint8Array) => {
          const copy = new Uint8Array(msg.byteLength)
          copy.set(msg)
          const sig = new Uint8Array(
            await globalThis.crypto.subtle.sign({ name: "ECDSA", hash: "SHA-384" }, uiKey.privateKey, copy),
          )
          return Buffer.from(sig).toString("base64url")
        }

        const msg3 = buildMessage3({
          alg: "ES384",
          uiOrigin,
          vaultOrigin,
          ceremonyId,
          signinTxBindingId: txBindingId,
          uiBindNonceHash,
          uiDeviceId: uiKey.uiDeviceId,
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
              ui_device_public_key: uiKey.publicKeyB97,
              ui_key_proof: yield* Effect.promise(() => signWithUiKey(msg3)),
              timestamp_s: nowS,
              client_nonce: clientNonce,
            }),
          }),
        )
        assert.strictEqual(startRes.status, 200)
        const startJson = Schema.decodeUnknownSync(
          Schema.Struct({ ceremony_id: Schema.String, nonce: Schema.String, signinToken: Schema.String }),
        )(yield* Effect.promise(() => startRes.json()))

        const beginOut = Schema.decodeUnknownSync(
          Schema.Struct({
            ceremony_id: Schema.String,
            model: Schema.Struct({ signed: Schema.Struct({ change: Schema.String }) }),
          }),
        )(yield* signInBegin.run({ nonce: startJson.nonce }))
        const assertion = yield* Effect.promise(() => passkey.signChange(beginOut.model.signed.change))
        const relayOut = Schema.decodeUnknownSync(Schema.Struct({ code: Schema.String }))(
          yield* signInFinish.run({ ceremony_id: beginOut.ceremony_id, assertion }).pipe(
            Effect.provideService(RelayAuthContext, {
              kind: "device_auth",
              rawBodySha256: sha256Hex("{}"),
              payload: {
                v: 1,
                auth_id: yield* randomBase64Url(16),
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

        const finishBody = JSON.stringify({ ceremony_id: ceremonyId, code: relayOut.code })
        const handoff = handoffBindingId(ceremonyId, sha256Base64Url(relayOut.code), txBindingId)
        const finishDigest = httpRequestDigest("POST", "/api/signin/finish", sha256Hex(finishBody))
        const finishNonce = yield* randomBase64Url(16)
        const finishMsg2 = buildMessage2({
          alg: "ES384",
          purpose: "gate.signin_finish",
          origin: uiOrigin,
          peerOrigin: vaultOrigin,
          vaultId,
          enforcementGeneration: "1",
          deviceRevocationVersion: "0",
          globalSignoutEpoch: "0",
          sessionBindingId: handoff,
          requestDigest: finishDigest,
          keyId: uiKey.uiDeviceId,
          timestampS: nowS,
          requestNonce: finishNonce,
        })
        const finishEnv = {
          alg: "ES384",
          device_id: null,
          device_revocation_version: "0",
          enforcement_generation: "1",
          format: "http_v1",
          global_signout_epoch: "0",
          key_id: uiKey.uiDeviceId,
          purpose: "gate.signin_finish",
          request_nonce: finishNonce,
          session_binding_id: handoff,
          signature: yield* Effect.promise(() => signWithUiKey(finishMsg2)),
          timestamp_s: nowS,
          v: 1,
        }
        const finishProof = Buffer.from(Result.getOrThrow(canonicalJson(finishEnv)), "utf8").toString("base64url")
        const finishRes = yield* finishSignIn(
          new Request(`${uiOrigin}/api/signin/finish`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              "x-scro-signin": startJson.signinToken,
              "x-scro-device-proof": finishProof,
            },
            body: finishBody,
          }),
        )
        assert.strictEqual(finishRes.status, 200)
        const finishJson = Schema.decodeUnknownSync(
          Schema.Struct({
            ok: Schema.Literal(true),
            sessionToken: Schema.String,
            sessionBinding: Schema.Struct({
              gate_binding_id: Schema.String,
              vault_id: Schema.String,
              device_id: Schema.String,
              ui_device_id: Schema.String,
              enforcement_generation: Schema.String,
              device_revocation_version: Schema.String,
              global_signout_epoch: Schema.String,
            }),
          }),
        )(yield* Effect.promise(() => finishRes.json()))

        // Capture runtime to dispatch real in-process sessionStatus + getSettings handlers.
        const rt = yield* Effect.context<
          | Effect.Services<ReturnType<typeof sessionStatus>>
          | Effect.Services<ReturnType<typeof getSettings>>
        >()
        const runHandler = (req: Request): Promise<Response> => {
          const url = new URL(req.url)
          if (url.pathname === "/api/session") {
            return Effect.runPromise(sessionStatus(req).pipe(Effect.provideContext(rt)))
          }
          if (url.pathname === "/api/settings") {
            return Effect.runPromise(getSettings(req).pipe(Effect.provideContext(rt)))
          }
          return Promise.resolve(new Response(JSON.stringify({ error: "not_found" }), { status: 404 }))
        }

        const records = new Map<string, unknown>([["primary", uiKey]])
        const fakeIdb = makeFakeIndexedDb(records)
        const storageA = makeMemoryStorage()
        const local = makeMemoryStorage()
        const SettingsShape = Schema.Struct({ afterDecision: Schema.String, skipApprovalDone: Schema.Boolean })

        let tabABootstrapStarted: (() => void) | null = null
        let releaseTabABootstrap: (() => void) | null = null
        const tabABootstrapReady = new Promise<void>((resolve) => {
          tabABootstrapStarted = resolve
        })
        let heldFirstTokenlessSession = true
        let settingsCallsWithMissingProof = 0

        yield* Effect.promise(async () => {
          vi.resetModules()
          const tabA = await import("../lib/client")
          vi.resetModules()
          const tabB = await import("../lib/client")

          await withPatchedGlobals(
            {
              window: { location: { origin: uiOrigin } },
              indexedDB: fakeIdb,
              sessionStorage: storageA,
              localStorage: local,
              fetch: async (input: unknown, init?: RequestInit): Promise<Response> => {
                const path = String(input)
                const headers = new Headers(init?.headers)
                if (path === "/api/session" && !headers.has("X-Scro-Session") && heldFirstTokenlessSession) {
                  heldFirstTokenlessSession = false
                  tabABootstrapStarted?.()
                  await new Promise<void>((resolve) => {
                    releaseTabABootstrap = resolve
                  })
                }
                if (path === "/api/settings" && headers.has("X-Scro-Session") && !headers.has("X-Scro-Device-Proof")) {
                  settingsCallsWithMissingProof += 1
                }
                return runHandler(
                  new Request(`${uiOrigin}${path}`, {
                    method: init?.method ?? "GET",
                    headers,
                    ...(init?.body === undefined ? {} : { body: init.body }),
                  }),
                )
              },
            },
            async () => {
              // 1. Tab A starts a protected read while IDB has no token; its tokenless /api/session is held.
              const tabASettings = tabA.getJson("/api/settings", SettingsShape)
              await tabABootstrapReady

              // 2. While Tab A is held, Tab B finishes sign-in (stores real tok_B in shared IDB) and reads /api/settings.
              records.set(SESSION_TOKEN_RECORD_ID, finishJson.sessionToken)
              const tabBSettings1 = await tabB.getJson("/api/settings", SettingsShape)
              assert.strictEqual(typeof tabBSettings1.skipApprovalDone, "boolean")

              // 3. Release Tab A's held tokenless bootstrap. Tab A MUST re-bootstrap for tok_B, attach proof, succeed, and keep tok_B intact.
              releaseTabABootstrap?.()
              const tabARes = await tabASettings
              assert.strictEqual(typeof tabARes.skipApprovalDone, "boolean")
              assert.strictEqual(settingsCallsWithMissingProof, 0)
              assert.strictEqual(records.get(SESSION_TOKEN_RECORD_ID), finishJson.sessionToken)

              // 4. Tab B's subsequent real /api/settings read still succeeds.
              const tabBSettings2 = await tabB.getJson("/api/settings", SettingsShape)
              assert.strictEqual(typeof tabBSettings2.skipApprovalDone, "boolean")
              assert.strictEqual(records.get(SESSION_TOKEN_RECORD_ID), finishJson.sessionToken)

              // 5. Direct negative control: a 401 device_proof_required response MUST NOT delete tok_B from IDB.
              vi.resetModules()
              const tabD = await import("../lib/client")
              await withPatchedGlobals(
                {
                  fetch: async (input: unknown): Promise<Response> => {
                    const path = String(input)
                    if (path === "/api/session") {
                      return new Response(
                        JSON.stringify({
                          setupRequired: false,
                          passkeysAvailable: true,
                          vault: "unlocked",
                          signedIn: true,
                          vaultUrl: `${vaultOrigin}/`,
                          sessionTransport: "header",
                          vaultId,
                          enforcementMode: "enforced",
                          enforcementGeneration: "1",
                          sessionBinding: finishJson.sessionBinding,
                        }),
                        { status: 200 },
                      )
                    }
                    return new Response(
                      JSON.stringify({ error: "device_proof_required: installation proof header is missing." }),
                      { status: 401 },
                    )
                  },
                },
                async () => {
                  let err: unknown = null
                  try {
                    await tabD.getJson("/api/settings", SettingsShape)
                  } catch (cause) {
                    err = cause
                  }
                  assert.isNotNull(err)
                  assert.strictEqual(records.get(SESSION_TOKEN_RECORD_ID), finishJson.sessionToken)
                },
              )
            },
          )
        })
      }).pipe(Effect.provide(layer))
    }),
  )

  it("uses compare-and-delete on /api/logout-everywhere, awaits deletion before resolving, and retires orphaned tokens on superseded finishBoundSignIn", async () => {
    const uiKey = await makeFullTestUiKeyRecord()
    const records = new Map<string, unknown>([
      ["primary", uiKey],
      [SESSION_TOKEN_RECORD_ID, "v2.tok_A"],
    ])
    const fakeIdb = makeFakeIndexedDb(records)
    const storage = makeMemoryStorage()
    const local = makeMemoryStorage()
    const binding = {
      gate_binding_id: Buffer.from("gbind-logout-001").toString("base64url"),
      vault_id: vaultId,
      device_id: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
      ui_device_id: uiKey.uiDeviceId,
      enforcement_generation: "1",
      device_revocation_version: "1",
      global_signout_epoch: "1",
    }

    let releaseLogoutEverywhere: (() => void) | null = null
    let logoutEverywhereStarted: (() => void) | null = null
    const logoutEverywhereReady = new Promise<void>((resolve) => {
      logoutEverywhereStarted = resolve
    })
    let holdLogoutEverywhere = true

    vi.resetModules()
    const client = await import("../lib/client")
    const proofMod = await import("../lib/device-proof")

    await withPatchedGlobals(
      {
        window: { location: { origin: uiOrigin } },
        indexedDB: fakeIdb,
        sessionStorage: storage,
        localStorage: local,
        fetch: async (input: unknown): Promise<Response> => {
          const path = String(input)
          if (path === "/api/session") {
            return new Response(
              JSON.stringify({
                setupRequired: false,
                passkeysAvailable: true,
                vault: "unlocked",
                signedIn: true,
                vaultUrl: `${vaultOrigin}/`,
                sessionTransport: "header",
                vaultId,
                enforcementMode: "enforced",
                enforcementGeneration: "1",
                sessionBinding: binding,
              }),
              { status: 200 },
            )
          }
          if (path === "/api/logout-everywhere") {
            if (holdLogoutEverywhere) {
              holdLogoutEverywhere = false
              logoutEverywhereStarted?.()
              await new Promise<void>((resolve) => {
                releaseLogoutEverywhere = resolve
              })
            }
            return new Response(JSON.stringify({ ok: true }), { status: 200 })
          }
          if (path === "/api/signin/finish") {
            return new Response(
              JSON.stringify({ ok: true, sessionToken: "v2.tok_orphan", sessionBinding: binding }),
              { status: 200 },
            )
          }
          return new Response(JSON.stringify({ ok: true }), { status: 200 })
        },
      },
      async () => {
        // 1. Delayed /api/logout-everywhere carrying tok_A MUST NOT wipe Tab B's replacement tok_B.
        const delayedLogout = client.postJson("/api/logout-everywhere", {}, Ok)
        await logoutEverywhereReady
        records.set(SESSION_TOKEN_RECORD_ID, "v2.tok_B")
        releaseLogoutEverywhere?.()
        await delayedLogout
        assert.strictEqual(records.get(SESSION_TOKEN_RECORD_ID), "v2.tok_B")

        // 2. Same-token /api/logout-everywhere awaits IDB delete before postJson resolves.
        await client.postJson("/api/logout-everywhere", {}, Ok)
        assert.strictEqual(records.get(SESSION_TOKEN_RECORD_ID), undefined)

        // 3. Superseded finishBoundSignIn retires its orphaned token after IDB write commits.
        const ceremonyId = Buffer.from("ceremony-orphan1").toString("base64url")
        const txBindingId = Buffer.from("tx-binding-orph1").toString("base64url")
        let putStartedResolve: (() => void) | null = null
        let releasePutResolve: (() => void) | null = null
        const putStarted = new Promise<void>((resolve) => {
          putStartedResolve = resolve
        })
        const holdIdb = makeFakeIndexedDb(records, {
          onPutStarted: () => {
            putStartedResolve?.()
            return new Promise<void>((resolve) => {
              releasePutResolve = resolve
            })
          },
        })
        await withPatchedGlobals({ indexedDB: holdIdb }, async () => {
          proofMod.saveSignInTx({
            ceremony_id: ceremonyId,
            signin_tx_binding_id: txBindingId,
            ui_bind_nonce_hash: "",
            vault_id: vaultId,
            enforcement_generation: "1",
            vault_origin: vaultOrigin,
            signinToken: "signin.tok.orphan",
          })
          const finishPending = client.finishBoundSignIn(ceremonyId, "code-orphan")
          await putStarted
          client.clearSessionBinding()
          releasePutResolve?.()
          let err: unknown = null
          try {
            await finishPending
          } catch (cause) {
            err = cause
          }
          assert.isNotNull(err)
          assert.strictEqual(await proofMod.loadCookieFreeSessionToken(), null)
          assert.strictEqual(records.get(SESSION_TOKEN_RECORD_ID), undefined)
        })
      },
    )
  })

  it("rejects finishBoundSignIn before publishing session or clearing SignInTx when IDB put fails or transaction aborts", async () => {
    const uiKey = await makeFullTestUiKeyRecord()
    const ceremonyId = Buffer.from("ceremony-fail-01").toString("base64url")
    const txBindingId = Buffer.from("tx-binding-fail1").toString("base64url")
    const binding = {
      gate_binding_id: Buffer.from("gbind-fail-00001").toString("base64url"),
      vault_id: vaultId,
      device_id: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
      ui_device_id: uiKey.uiDeviceId,
      enforcement_generation: "1",
      device_revocation_version: "1",
      global_signout_epoch: "1",
    }

    for (const mode of ["quota", "abort"] as const) {
      const records = new Map<string, unknown>([["primary", uiKey]])
      const fakeIdb = makeFakeIndexedDb(
        records,
        mode === "quota"
          ? { failPut: () => new DOMException("Storage quota exceeded", "QuotaExceededError") }
          : { abortTxOnPut: true },
      )
      const storage = makeMemoryStorage()
      const local = makeMemoryStorage()

      vi.resetModules()
      const client = await import("../lib/client")
      const proofMod = await import("../lib/device-proof")

      await withPatchedGlobals(
        {
          window: { location: { origin: uiOrigin } },
          indexedDB: fakeIdb,
          sessionStorage: storage,
          localStorage: local,
          fetch: async (input: unknown): Promise<Response> => {
            const path = String(input)
            if (path === "/api/signin/finish") {
              return new Response(
                JSON.stringify({ ok: true, sessionToken: `v2.unsaved.${mode}`, sessionBinding: binding }),
                { status: 200 },
              )
            }
            if (path === "/api/session") {
              return new Response(
                JSON.stringify({
                  setupRequired: false,
                  passkeysAvailable: true,
                  vault: "unlocked",
                  signedIn: false,
                  vaultUrl: `${vaultOrigin}/`,
                  sessionTransport: "header",
                  vaultId,
                  enforcementMode: "enforced",
                  enforcementGeneration: "1",
                  sessionBinding: null,
                }),
                { status: 200 },
              )
            }
            return new Response(JSON.stringify({ ok: true }), { status: 200 })
          },
        },
        async () => {
          proofMod.saveSignInTx({
            ceremony_id: ceremonyId,
            signin_tx_binding_id: txBindingId,
            ui_bind_nonce_hash: "",
            vault_id: vaultId,
            enforcement_generation: "1",
            vault_origin: vaultOrigin,
            signinToken: "signin.tok.fail",
          })
          let err: unknown = null
          try {
            await client.finishBoundSignIn(ceremonyId, `code-${mode}`)
          } catch (cause) {
            err = cause
          }
          assert.isNotNull(err, `expected finishBoundSignIn to reject on ${mode}`)
          assert.isNotNull(proofMod.loadSignInTx(ceremonyId), `SignInTx must remain on ${mode}`)
          assert.strictEqual(await proofMod.loadCookieFreeSessionToken(), null, `unsaved token must not be returned on ${mode}`)
          // Verify session was not marked signed-in (subsequent /api/session read returns signedIn: false).
          const status = await client.getJson("/api/session", SessionStatus)
          assert.strictEqual(status.signedIn, false, `session must not be marked signed-in on ${mode}`)
        },
      )
    }
  })
})

const makeMemoryStorage = (): Storage => {
  const store = new Map<string, string>()
  return {
    get length() {
      return store.size
    },
    clear: () => store.clear(),
    getItem: (key: string) => store.get(key) ?? null,
    key: (index: number) => Array.from(store.keys())[index] ?? null,
    removeItem: (key: string) => void store.delete(key),
    setItem: (key: string, value: string) => void store.set(key, String(value)),
  }
}

const withPatchedGlobals = async (
  patches: Readonly<Record<string, unknown>>,
  body: () => Promise<void>,
): Promise<void> => {
  const saved = new Map<string, PropertyDescriptor | undefined>()
  for (const key of Object.keys(patches)) {
    saved.set(key, Object.getOwnPropertyDescriptor(globalThis, key))
    const desc = Object.getOwnPropertyDescriptor(patches, key)
    if (desc !== undefined) {
      Object.defineProperty(globalThis, key, { ...desc, configurable: true })
    }
  }
  try {
    await body()
  } finally {
    for (const [key, desc] of saved) {
      if (desc === undefined) {
        Reflect.deleteProperty(globalThis, key)
      } else {
        Object.defineProperty(globalThis, key, desc)
      }
    }
  }
}

const makeFullTestUiKeyRecord = async () => {
  const pair = await globalThis.crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, ["sign", "verify"])
  const publicKeyRaw = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", pair.publicKey))
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", publicKeyRaw))
  const enc = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url")
  return {
    version: 1 as const,
    alg: "ES384" as const,
    uiDeviceId: enc(digest),
    publicKeyB97: enc(publicKeyRaw),
    publicKeyRaw,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    createdAt: "2026-12-14T00:00:00Z",
  }
}

const makeFakeIndexedDb = (
  records: Map<string, unknown>,
  options?: {
    readonly failPut?: () => Error
    readonly abortTxOnPut?: boolean
    readonly onPutStarted?: () => Promise<void>
  },
) => ({
  open: () => {
    const req: {
      result: unknown
      error: Error | null
      onsuccess: (() => void) | null
      onerror: (() => void) | null
      onupgradeneeded: (() => void) | null
    } = { result: null, error: null, onsuccess: null, onerror: null, onupgradeneeded: null }
    queueMicrotask(() => {
      req.result = {
        objectStoreNames: { contains: () => true },
        createObjectStore: () => undefined,
        close: () => undefined,
        transaction: () => {
          const tx: {
            error: Error | null
            oncomplete: (() => void) | null
            onerror: (() => void) | null
            onabort: (() => void) | null
            objectStore: () => unknown
          } = {
            error: null,
            oncomplete: null,
            onerror: null,
            onabort: null,
            objectStore: () => ({}),
          }
          let pendingOps = 0
          let aborted = false
          const scheduleComplete = () => {
            queueMicrotask(() => {
              if (pendingOps === 0 && !aborted) tx.oncomplete?.()
            })
          }
          tx.objectStore = () => ({
            get: (key: string) => {
              pendingOps += 1
              const getReq: { result: unknown; error: Error | null; onsuccess: (() => void) | null; onerror: (() => void) | null } = {
                result: undefined,
                error: null,
                onsuccess: null,
                onerror: null,
              }
              queueMicrotask(() => {
                getReq.result = records.get(key)
                getReq.onsuccess?.()
                pendingOps -= 1
                scheduleComplete()
              })
              return getReq
            },
            put: (value: unknown, key: string) => {
              pendingOps += 1
              const putReq: { result: unknown; error: Error | null; onsuccess: (() => void) | null; onerror: (() => void) | null } = {
                result: undefined,
                error: null,
                onsuccess: null,
                onerror: null,
              }
              queueMicrotask(() => {
                void (async () => {
                  if (options?.onPutStarted !== undefined) {
                    await options.onPutStarted()
                  }
                  if (options?.failPut !== undefined) {
                    const err = options.failPut()
                    putReq.error = err
                    tx.error = err
                    aborted = true
                    putReq.onerror?.()
                    tx.onabort?.()
                    pendingOps -= 1
                    return
                  }
                  if (options?.abortTxOnPut === true) {
                    putReq.onsuccess?.()
                    pendingOps -= 1
                    aborted = true
                    tx.error = new Error("Transaction aborted")
                    tx.onabort?.()
                    return
                  }
                  records.set(key, value)
                  putReq.onsuccess?.()
                  pendingOps -= 1
                  scheduleComplete()
                })()
              })
              return putReq
            },
            delete: (key: string) => {
              pendingOps += 1
              const delReq: { result: unknown; error: Error | null; onsuccess: (() => void) | null; onerror: (() => void) | null } = {
                result: undefined,
                error: null,
                onsuccess: null,
                onerror: null,
              }
              queueMicrotask(() => {
                records.delete(key)
                delReq.onsuccess?.()
                pendingOps -= 1
                scheduleComplete()
              })
              return delReq
            },
          })
          return tx
        },
      }
      req.onsuccess?.()
    })
    return req
  },
})
