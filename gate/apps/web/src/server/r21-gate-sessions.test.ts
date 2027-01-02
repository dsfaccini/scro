import { generateKeyPairSync, sign as signData } from "node:crypto"
import { assert, describe, it } from "@effect/vitest"
import { canonicalJson, challengeDigest } from "@scro/core"
import { buildIntent, defaultPolicy, evaluate } from "@scro/core/github"
import { Clock, type Context, Deferred, Effect, Fiber, Layer, Option, Redacted, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { SqlClient } from "effect/sql"
import { denyApprovalRoute } from "./approvals/handlers"
import { ApprovalStore } from "./approvals/store"
import { appLayer } from "./app-layer"
import { WebConfig } from "./config"
import { randomBase64Url, sha256Base64Url } from "./crypto"
import {
  buildMessage2,
  buildMessage3,
  commitChainGenesis,
  decodeCanonicalB64u,
  deriveSeamSubkey,
  type DeviceKeyAlg,
  deviceIdFromPublicKey,
  emptyBodySha256,
  formatGateSessionCookieV2,
  handoffBindingId,
  httpRequestDigest,
  type HttpV1Purpose,
  macPrefixes,
  rawPathAndQuery,
  seamSubkeyLabels,
  sha256Hex,
  signCanonicalMac,
  signinFinishResultSha256,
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
import { listPushDevices, pushApnsRegister, pushKey, pushMute, pushSubscribe } from "./notify/handlers"
import { PushSubscriptions } from "./notify/push-subscriptions"
import { getSettings, settingsRoute } from "./person-settings"
import { PasskeysUnavailable, ProxyPasskeys } from "./proxy-passkeys"
import { ProxyVaultState } from "./proxy-vault-state"
import { RevocationPoller } from "./revocation-poller"
import { createGateStartupCallbacks, listPasskeys, logout, logoutEverywhere, logoutEverywhereVaultWide, sessionStatus } from "./session-routes"
import { authenticatedPostRoute, protectedRead, readAuthenticatedJson, Sessions } from "./sessions"
import { finishSignIn, signInBegin, signInFinish, SignIns, startSignIn } from "./signin"
import { postUpdateCheck, UpdateCheck } from "./update-check"
import { approvalBegin, approvalFinish } from "./vault/approval"
import { approvalDenyScopedBegin, approvalDenyScopedFinish } from "./vault/deny-scoped"
import { SoftwareAuthenticator } from "../../test/software-authenticator"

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
    signRawChallenge: (challenge: string) => auth.get({ challenge, rpId }),
  }
}

type TestPasskey = Awaited<ReturnType<typeof makePasskey>>

const seamSecret = "scro-fixture-seam-secret-do-not-use-in-prod-0001"
const vaultOrigin = "https://vault.fixture.invalid"
const uiOrigin = "https://gate.fixture.invalid"
const vaultId = "1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216"
const witnessHash = "24747878377318387a174dbf0214e92ceeed5f3f27bebf408280caa7f7f090ce"
const gateSessionKeyBytes = decodeCanonicalB64u("UVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3A", 32)
if (gateSessionKeyBytes === undefined) throw new Error("invalid test session key")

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

const extractCookie = (res: Response, name: string): string | undefined => {
  for (const header of res.headers.getSetCookie()) {
    const first = header.split(";")[0] ?? ""
    const eq = first.indexOf("=")
    if (eq > 0 && first.slice(0, eq) === name) return first.slice(eq + 1)
  }
  return undefined
}

const nowS = () => Math.floor(Date.now() / 1000)

const makeStartBody = (input: {
  readonly signer: ReturnType<typeof makeEcDeviceKey>
  readonly ceremonyId: string
  readonly signinTxBindingId: string
  readonly uiBindNonceHash: string
  readonly timestampS: string
  readonly clientNonce: string
}) => {
  const msg3 = buildMessage3({
    alg: input.signer.alg,
    uiOrigin,
    vaultOrigin,
    ceremonyId: input.ceremonyId,
    signinTxBindingId: input.signinTxBindingId,
    uiBindNonceHash: input.uiBindNonceHash,
    uiDeviceId: input.signer.id,
    timestampS: input.timestampS,
    clientNonce: input.clientNonce,
  })
  return JSON.stringify({
    alg: input.signer.alg,
    ceremony_id: input.ceremonyId,
    signin_tx_binding_id: input.signinTxBindingId,
    ui_bind_nonce_hash: input.uiBindNonceHash,
    ui_device_public_key: input.signer.pubB64u,
    ui_key_proof: input.signer.sign(msg3),
    timestamp_s: input.timestampS,
    client_nonce: input.clientNonce,
  })
}

const makeHarness = (
  passkey: TestPasskey,
  overrides: Partial<Context.Service.Shape<typeof DeviceAuthority>> = {},
) => {
  let seq = 0
  let globalEpoch = 1
  const nowS = () => Math.floor(Date.now() / 1000)

  const defaultAuthority: Context.Service.Shape<typeof DeviceAuthority> = {
    authorizeRequest: (req) =>
      Effect.succeed(
        signDecision({
          v: 1,
          decision: "allow",
          decision_id: "ZGVjLXdhaXRpbmctMDAwMQ",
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
    commitAuthorizeScopedDeny: (req) =>
      Effect.succeed(
        signCommitReceipt({
          v: 1,
          status: "authorized",
          approval_id: req.approval_id,
          auth_id: req.auth_id,
          body_sha256: req.body_sha256,
          ceremony_id: req.ceremony_id,
          commit_class: "historic_decision",
          commit_id: req.commit_id,
          commit_seq: String(++seq),
          committed_fence_seq: "11",
          current_witness_hash: witnessHash,
          device_id: null,
          enforcement_generation: req.enforcement_generation,
          passkey_id: req.passkey_id,
          payload_sha256: req.payload_sha256,
          purpose: "relay.finish:approval.deny_scoped",
          relay_name: "approval.deny_scoped",
          ui_origin: uiOrigin,
          vault_id: req.vault_id,
          vault_origin: vaultOrigin,
        }),
      ),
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
    signoutEverywhere: () =>
      Effect.sync(() => ({ ok: true as const, global_signout_epoch: String(++globalEpoch) })),
    revocations: () =>
      Effect.succeed({ vault_id: vaultId, enforcement_generation: "1", global_signout_epoch: String(globalEpoch), revocations: [] }),
    ...overrides,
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
  const authLayer = Layer.succeed(DeviceAuthority, defaultAuthority)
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
    deviceAuthority: authLayer,
  })
  const sessionKeyLayer = Layer.succeed(GateSessionKey, gateSessionKeyBytes)
  return Layer.mergeAll(app, sessionKeyLayer)
}

const seedEnforced = Effect.gen(function* () {
  const fence = yield* GateFence
  yield* fence.setMeta({
    vaultId,
    enforcementMode: "enforced",
    enforcementGeneration: 1,
    globalSignoutEpoch: 1,
    lastFenceSeq: 10,
    lastRevSeq: 0,
  })
})

describe("R21 Gate sessions & proof enforcement", () => {
  it.live("completes enforced ES384 sign-in, enforces protected reads, rejects copied/replayed/wrong-purpose/stale proofs, and blocks held reads on Forget", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserVaultKey = makeEcDeviceKey("ES384")
      const browserUiKey = makeEcDeviceKey("ES384")
      let checkLiveFailRevoked = false

      const layer = makeHarness(passkey, {
        checkLive: (req) =>
          checkLiveFailRevoked
            ? Effect.fail(new DeviceAuthorityError({ status: 409, code: "device_revoked", message: "device forgotten", transient: false }))
            : Effect.succeed(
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
      })

      return yield* Effect.gen(function* () {
      yield* seedEnforced
      const nowS = String(Math.floor((yield* Clock.currentTimeMillis) / 1000))
      const ceremonyId = yield* randomBase64Url(16)
      const txBindingId = yield* randomBase64Url(16)
      const clientNonce = yield* randomBase64Url(16)
      const uiBindNonceHash = sha256Base64Url("dWliaW5kLW5vbmNlLTAwMQ")

      // 1. POST /api/signin/start with valid ES384 Type D proof.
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
      const setCookies = startRes.headers.getSetCookie()
      assert.isTrue(setCookies.some((c) => c.includes("__Host-scro-signin=") && c.includes("SameSite=Lax")))
      const signInCookieVal = extractCookie(startRes, "__Host-scro-signin")
      assert.isDefined(signInCookieVal)
      const startJson = Schema.decodeUnknownSync(
        Schema.Struct({
          ceremony_id: Schema.String,
          nonce: Schema.String,
          gate_ceremony_mac: Schema.String,
          vault_id: Schema.String,
          enforcement_generation: Schema.String,
        }),
      )(yield* Effect.promise(() => startRes.json()))
      assert.strictEqual(startJson.ceremony_id, ceremonyId)
      assert.strictEqual(startJson.enforcement_generation, "1")

      // 2. signin.begin emits R21 ui.session change with ceremonyId, uiDeviceId, uiBindNonceHash, enforcementGeneration.
      const beginOut = Schema.decodeUnknownSync(
        Schema.Struct({
          ceremony_id: Schema.String,
          model: Schema.Struct({ signed: Schema.Struct({ change: Schema.String }) }),
        }),
      )(yield* signInBegin.run({ nonce: startJson.nonce }))
      const parsedChange = Schema.decodeUnknownSync(
        Schema.Struct({
          kind: Schema.Literal("ui.session"),
          ceremonyId: Schema.String,
          uiDeviceId: Schema.String,
          uiBindNonceHash: Schema.String,
          enforcementGeneration: Schema.String,
        }),
      )(JSON.parse(beginOut.model.signed.change))
      assert.strictEqual(parsedChange.ceremonyId, ceremonyId)
      assert.strictEqual(parsedChange.uiDeviceId, browserUiKey.id)
      assert.strictEqual(parsedChange.uiBindNonceHash, uiBindNonceHash)

      // 3. signin.finish with verified RelayAuthContext issues sign-in code.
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

      // 4. POST /api/signin/finish with Type C http_v1 handoff_binding_id publishes v2 session atomically.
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
            cookie: `__Host-scro-signin=${signInCookieVal}`,
            "x-scro-device-proof": finishProof,
          },
          body: finishBody,
        }),
      )
      assert.strictEqual(finishRes.status, 200)
      const sessionCookieVal = extractCookie(finishRes, "__Host-scro-session")
      assert.isDefined(sessionCookieVal)
      assert.isTrue(sessionCookieVal.startsWith("v2."))
      const finishJson = Schema.decodeUnknownSync(
        Schema.Struct({
          ok: Schema.Literal(true),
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
      const binding = finishJson.sessionBinding
      assert.strictEqual(binding.device_id, browserVaultKey.id)
      assert.strictEqual(binding.ui_device_id, browserUiKey.id)

      // 5. GET /api/session returns camelCase sessionBinding with Cache-Control: no-store & Vary: Cookie.
      const sessRes = yield* sessionStatus(
        new Request(`${uiOrigin}/api/session`, { headers: { cookie: `__Host-scro-session=${sessionCookieVal}` } }),
      )
      assert.strictEqual(sessRes.status, 200)
      assert.strictEqual(sessRes.headers.get("cache-control"), "no-store")
      assert.strictEqual(sessRes.headers.get("vary"), "Cookie")
      const sessJson = Schema.decodeUnknownSync(
        Schema.Struct({ signedIn: Schema.Boolean, sessionBinding: Schema.NullOr(Schema.Unknown) }),
      )(yield* Effect.promise(() => sessRes.json()))
      assert.isTrue(sessJson.signedIn)
      assert.deepStrictEqual(sessJson.sessionBinding, binding)

      // 6. Copied cookie WITHOUT X-Scro-Device-Proof is rejected 401!
      const copiedRes = yield* getSettings(
        new Request(`${uiOrigin}/api/settings`, { headers: { cookie: `__Host-scro-session=${sessionCookieVal}` } }),
      )
      assert.strictEqual(copiedRes.status, 401)

      // 7. Legacy v1 cookie is rejected 401 in enforced mode!
      const legacyRes = yield* getSettings(
        new Request(`${uiOrigin}/api/settings`, { headers: { cookie: `__Host-scro-session=legacy_v1_token` } }),
      )
      assert.strictEqual(legacyRes.status, 401)

      // 8. Wrong purpose (gate.push_write on GET /api/settings) is rejected 403!
      const wrongPurposeProof = makeHttpV1Header({
        signer: browserUiKey,
        purpose: "gate.push_write",
        method: "GET",
        url: `${uiOrigin}/api/settings`,
        deviceId: binding.device_id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        sessionBindingId: binding.gate_binding_id,
        timestampS: nowS,
        requestNonce: yield* randomBase64Url(16),
      })
      const wrongPurposeRes = yield* getSettings(
        new Request(`${uiOrigin}/api/settings`, {
          headers: { cookie: `__Host-scro-session=${sessionCookieVal}`, "x-scro-device-proof": wrongPurposeProof },
        }),
      )
      assert.strictEqual(wrongPurposeRes.status, 403)

      // 9. Valid protected read succeeds, and replaying the exact same request_nonce fails 401!
      const readNonce = yield* randomBase64Url(16)
      const validReadProof = makeHttpV1Header({
        signer: browserUiKey,
        purpose: "gate.read",
        method: "GET",
        url: `${uiOrigin}/api/settings`,
        deviceId: binding.device_id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        sessionBindingId: binding.gate_binding_id,
        timestampS: nowS,
        requestNonce: readNonce,
      })
      const okRead = yield* getSettings(
        new Request(`${uiOrigin}/api/settings`, {
          headers: { cookie: `__Host-scro-session=${sessionCookieVal}`, "x-scro-device-proof": validReadProof },
        }),
      )
      assert.strictEqual(okRead.status, 200)
      assert.strictEqual(okRead.headers.get("cache-control"), "no-store")
      const replayedRead = yield* getSettings(
        new Request(`${uiOrigin}/api/settings`, {
          headers: { cookie: `__Host-scro-session=${sessionCookieVal}`, "x-scro-device-proof": validReadProof },
        }),
      )
      assert.strictEqual(replayedRead.status, 401)

      // 10. Held read across Forget: check-live returns 409 device_revoked -> response withheld (ZERO protected data)!
      checkLiveFailRevoked = true
      const heldProof = makeHttpV1Header({
        signer: browserUiKey,
        purpose: "gate.read",
        method: "GET",
        url: `${uiOrigin}/api/passkeys`,
        deviceId: binding.device_id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        sessionBindingId: binding.gate_binding_id,
        timestampS: nowS,
        requestNonce: yield* randomBase64Url(16),
      })
      const withheldRes = yield* listPasskeys(
        new Request(`${uiOrigin}/api/passkeys`, {
          headers: { cookie: `__Host-scro-session=${sessionCookieVal}`, "x-scro-device-proof": heldProof },
        }),
      )
      assert.strictEqual(withheldRes.status, 409)
      const withheldBody = yield* Effect.promise(() => withheldRes.text())
      assert.notInclude(withheldBody, "Test Phone")

      // 10b. Authenticated POST /api/settings verifies gate.session_action with exact body_sha256!
      const settingsBody = JSON.stringify({ afterDecision: "list" })
      const settingsProof = makeHttpV1Header({
        signer: browserUiKey,
        purpose: "gate.session_action",
        method: "POST",
        url: `${uiOrigin}/api/settings`,
        rawBody: settingsBody,
        deviceId: binding.device_id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        sessionBindingId: binding.gate_binding_id,
        timestampS: nowS,
        requestNonce: yield* randomBase64Url(16),
      })
      assert.strictEqual(
        (
          yield* settingsRoute(
            new Request(`${uiOrigin}/api/settings`, {
              method: "POST",
              headers: {
                origin: uiOrigin,
                "content-type": "application/json",
                cookie: `__Host-scro-session=${sessionCookieVal}`,
                "x-scro-device-proof": settingsProof,
              },
              body: settingsBody,
            }),
          )
        ).status,
        200,
      )

      // 11. Defensive POST /api/logout works with copied cookie alone (no proof header)!
      const logoutRes = yield* logout(
        new Request(`${uiOrigin}/api/logout`, {
          method: "POST",
          headers: { origin: uiOrigin, "content-type": "application/json", cookie: `__Host-scro-session=${sessionCookieVal}` },
          body: "{}",
        }),
      )
      assert.strictEqual(logoutRes.status, 200)
    }).pipe(Effect.provide(layer))
    }),
  )

  it.live("enforces push Class 2 staging without clobbering active row, guarded 410 Gone, boundary-3 ordinary reread seam, and logout-everywhere", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserKey = makeEcDeviceKey("ES384")
      const iosKey = makeEcDeviceKey("ES256")
      let failNextClass2 = false
      const nowS = () => Math.floor(Date.now() / 1000)

      const layer = makeHarness(passkey, {
        checkLiveCommit: (req) =>
          failNextClass2
            ? Effect.fail(new DeviceAuthorityError({ status: 401, code: "session_ended", message: "ended", transient: false }))
            : Effect.succeed(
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
        sessionEnd: () =>
          Effect.fail(new DeviceAuthorityError({ status: 503, code: "unavailable", message: "offline", transient: true })),
      })

      return yield* Effect.gen(function* () {
      yield* seedEnforced
      const sql = yield* SqlClient.SqlClient
      const sessions = yield* Sessions
      const subs = yield* PushSubscriptions

      // Seed a live published enforced session for browserKey.
      const token = yield* randomBase64Url(32)
      const tokenHash = sha256Base64Url(token)
      const bindingId = yield* randomBase64Url(16)
      yield* sessions.stageEnforced({
        tokenHash,
        passkeyId: passkey.credentialId,
        deviceId: browserKey.id,
        uiDeviceId: browserKey.id,
        bindingId,
        enforcementGeneration: 1,
        deviceRevocationVersion: 1,
        globalSignoutEpoch: 1,
        stagedRowId: "staged_sess_push_1",
      })
      assert.isTrue(yield* sessions.activateStaged("staged_sess_push_1"))
      const cookieVal = formatGateSessionCookieV2(gateSessionKeyBytes, {
        token,
        deviceId: browserKey.id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        gateBindingId: bindingId,
      })
      assert.isDefined(cookieVal)

      // Seed a legacy unbound subscription row — MUST be permanently excluded from listOrdinaryEligibleFor!
      yield* sql`
        INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, ordinary_eligible, status)
        VALUES ('https://push.invalid/legacy', ${"A".repeat(87)}, ${"B".repeat(22)}, ${tokenHash}, ${passkey.credentialId}, 1, 9999999999999, 0, 'active')
      `

      // 1. Register Web Push subscription (rev 1) via POST /api/push/subscribe.
      const sub1Body = JSON.stringify({
        endpoint: "https://push.invalid/v1/sub-1",
        keys: {
          p256dh: "BEHhUiGcz5kso69pAFCFTJmnP9Bv-wBKg9Kfs31ygYdTECVhc8Yl2Cznl7PIfcNpx6YLIZSbZEG75OKA1yj3S9w",
          auth: "cXFxcXFxcXFxcXFxcXFxcQ",
        },
      })
      const ts = String(nowS())
      const sub1Proof = makeHttpV1Header({
        signer: browserKey,
        purpose: "gate.push_write",
        method: "POST",
        url: `${uiOrigin}/api/push/subscribe`,
        rawBody: sub1Body,
        deviceId: browserKey.id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        sessionBindingId: bindingId,
        timestampS: ts,
        requestNonce: yield* randomBase64Url(16),
      })
      const sub1Res = yield* pushSubscribe(
        new Request(`${uiOrigin}/api/push/subscribe`, {
          method: "POST",
          headers: {
            origin: uiOrigin,
            "content-type": "application/json",
            cookie: `__Host-scro-session=${cookieVal}`,
            "x-scro-device-proof": sub1Proof,
          },
          body: sub1Body,
        }),
      )
      assert.strictEqual(sub1Res.status, 200)
      const eligible1 = yield* subs.listOrdinaryEligibleFor("approval")
      assert.lengthOf(eligible1, 1) // Legacy unbound row excluded!
      const rec1 = eligible1[0]
      assert.isDefined(rec1)
      assert.strictEqual(rec1.subscriptionRevision, "1")

      // 2. Failed Class 2 key rotation on SAME endpoint MUST NOT clobber rev 1! (V8-N1)
      failNextClass2 = true
      const sub2Body = JSON.stringify({
        endpoint: "https://push.invalid/v1/sub-1",
        keys: {
          p256dh: iosKey.pubB64u,
          auth: "cm1ybXJtcjEyMzQ1Njc4OQ",
        },
      })
      const sub2FailProof = makeHttpV1Header({
        signer: browserKey,
        purpose: "gate.push_write",
        method: "POST",
        url: `${uiOrigin}/api/push/subscribe`,
        rawBody: sub2Body,
        deviceId: browserKey.id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        sessionBindingId: bindingId,
        timestampS: ts,
        requestNonce: yield* randomBase64Url(16),
      })
      const sub2FailRes = yield* pushSubscribe(
        new Request(`${uiOrigin}/api/push/subscribe`, {
          method: "POST",
          headers: {
            origin: uiOrigin,
            "content-type": "application/json",
            cookie: `__Host-scro-session=${cookieVal}`,
            "x-scro-device-proof": sub2FailProof,
          },
          body: sub2Body,
        }),
      )
      assert.strictEqual(sub2FailRes.status, 401)
      // Rev 1 is STILL intact and active!
      const afterFail = yield* subs.listOrdinaryEligibleFor("approval")
      assert.lengthOf(afterFail, 1)
      assert.strictEqual(afterFail[0]?.destinationSha256, rec1.destinationSha256)

      // 3. Succeeding key rotation bumps revision to 2, and guarded 410 Gone / guarded stale deactivation with rev 1 leave rev 2 untouched!
      failNextClass2 = false
      const sub2OkProof = makeHttpV1Header({
        signer: browserKey,
        purpose: "gate.push_write",
        method: "POST",
        url: `${uiOrigin}/api/push/subscribe`,
        rawBody: sub2Body,
        deviceId: browserKey.id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        sessionBindingId: bindingId,
        timestampS: ts,
        requestNonce: yield* randomBase64Url(16),
      })
      const sub2OkRes = yield* pushSubscribe(
        new Request(`${uiOrigin}/api/push/subscribe`, {
          method: "POST",
          headers: {
            origin: uiOrigin,
            "content-type": "application/json",
            cookie: `__Host-scro-session=${cookieVal}`,
            "x-scro-device-proof": sub2OkProof,
          },
          body: sub2Body,
        }),
      )
      assert.strictEqual(sub2OkRes.status, 200)
      const eligible2 = yield* subs.listOrdinaryEligibleFor("approval")
      assert.lengthOf(eligible2, 1)
      const rec2 = eligible2[0]
      assert.isDefined(rec2)
      assert.strictEqual(rec2.subscriptionRevision, "2")
      assert.notStrictEqual(rec2.destinationSha256, rec1.destinationSha256)

      // Guarded 410 Gone for rev 1 leaves rev 2 alive!
      yield* subs.remove({
        endpoint: "https://push.invalid/v1/sub-1",
        sessionHash: tokenHash,
        subscriptionRevision: 1,
        destinationSha256: rec1.destinationSha256,
      })
      // Guarded stale deactivation for rev 1 leaves rev 2 ordinary_eligible = 1!
      yield* subs.deactivateStaleOrdinary({
        subscriptionId: rec2.subscriptionId,
        sessionHash: tokenHash,
        subscriptionRevision: 1,
      })
      assert.isTrue(
        yield* subs.verifyOrdinaryRecipientLive({
          subscriptionId: rec2.subscriptionId,
          subscriptionRevision: 2,
          destinationSha256: rec2.destinationSha256,
          sessionHash: tokenHash,
        }),
      )

      // 4. POST /api/push/muted uses gate.push_narrow, and GET /api/push/key + /api/push/devices use gate.read!
      const muteBody = JSON.stringify({ endpoint: "https://push.invalid/v1/sub-1", muted: ["proposal"] })
      const muteProof = makeHttpV1Header({
        signer: browserKey,
        purpose: "gate.push_narrow",
        method: "POST",
        url: `${uiOrigin}/api/push/muted`,
        rawBody: muteBody,
        deviceId: browserKey.id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        sessionBindingId: bindingId,
        timestampS: ts,
        requestNonce: yield* randomBase64Url(16),
      })
      assert.strictEqual(
        (
          yield* pushMute(
            new Request(`${uiOrigin}/api/push/muted`, {
              method: "POST",
              headers: {
                origin: uiOrigin,
                "content-type": "application/json",
                cookie: `__Host-scro-session=${cookieVal}`,
                "x-scro-device-proof": muteProof,
              },
              body: muteBody,
            }),
          )
        ).status,
        200,
      )
      const keyProof = makeHttpV1Header({
        signer: browserKey,
        purpose: "gate.read",
        method: "GET",
        url: `${uiOrigin}/api/push/key`,
        deviceId: browserKey.id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        sessionBindingId: bindingId,
        timestampS: ts,
        requestNonce: yield* randomBase64Url(16),
      })
      assert.strictEqual(
        (
          yield* pushKey(
            new Request(`${uiOrigin}/api/push/key`, {
              headers: { cookie: `__Host-scro-session=${cookieVal}`, "x-scro-device-proof": keyProof },
            }),
          )
        ).status,
        200,
      )
      const devListProof = makeHttpV1Header({
        signer: browserKey,
        purpose: "gate.read",
        method: "GET",
        url: `${uiOrigin}/api/push/devices`,
        deviceId: browserKey.id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        sessionBindingId: bindingId,
        timestampS: ts,
        requestNonce: yield* randomBase64Url(16),
      })
      assert.strictEqual(
        (
          yield* listPushDevices(
            new Request(`${uiOrigin}/api/push/devices`, {
              headers: { cookie: `__Host-scro-session=${cookieVal}`, "x-scro-device-proof": devListProof },
            }),
          )
        ).status,
        200,
      )

      // 5. POST /api/push/apns (ES256 / Class 2) registers with integer relay_expires_at normalized cleanly!
      const apnsBody = JSON.stringify({
        device_key: iosKey.pubB64u,
        relay_token: "a".repeat(128),
        relay_expires_at: nowS() + 86400,
      })
      const apnsProof = makeHttpV1Header({
        signer: browserKey,
        purpose: "gate.push_write",
        method: "POST",
        url: `${uiOrigin}/api/push/apns`,
        rawBody: apnsBody,
        deviceId: browserKey.id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        sessionBindingId: bindingId,
        timestampS: ts,
        requestNonce: yield* randomBase64Url(16),
      })
      assert.strictEqual(
        (
          yield* pushApnsRegister(
            new Request(`${uiOrigin}/api/push/apns`, {
              method: "POST",
              headers: {
                origin: uiOrigin,
                "content-type": "application/json",
                cookie: `__Host-scro-session=${cookieVal}`,
                "x-scro-device-proof": apnsProof,
              },
              body: apnsBody,
            }),
          )
        ).status,
        200,
      )

      // 6. POST /api/logout immediately drops local ordinary eligibility even when Proxy session-end fails,
      // while retaining subscriptions in PushSubscriptions.list for security notices!
      const logoutRes = yield* logout(
        new Request(`${uiOrigin}/api/logout`, {
          method: "POST",
          headers: { origin: uiOrigin, "content-type": "application/json", cookie: `__Host-scro-session=${cookieVal}` },
          body: "{}",
        }),
      )
      assert.strictEqual(logoutRes.status, 200)
      assert.lengthOf(yield* subs.listOrdinaryEligibleFor("approval"), 0)
      assert.isFalse(
        yield* subs.verifyOrdinaryRecipientLive({
          subscriptionId: rec2.subscriptionId,
          subscriptionRevision: 2,
          destinationSha256: rec2.destinationSha256,
          sessionHash: tokenHash,
        }),
      )
      // Retained subscriptions stay available for security notices!
      assert.isAtLeast((yield* subs.list).length, 2)
    }).pipe(Effect.provide(layer))
    }),
  )

  it.live("allows passkey-only approval.deny_scoped without device proof and bumps global_signout_epoch on logout-everywhere", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserKey = makeEcDeviceKey("ES384")
      const layer = makeHarness(passkey)

      return yield* Effect.gen(function* () {
      yield* seedEnforced
      const sql = yield* SqlClient.SqlClient
      const nowMs = yield* Clock.currentTimeMillis
      const nowS = String(Math.floor(nowMs / 1000))

      // Seed a pending GitHub approval with a valid v3 intent.
      const approvalId = "apr_ScopedDenyTest12"
      const policy = defaultPolicy(["o"])
      const decision = evaluate(policy, {
        agentId: "laptop",
        actions: [{ action: "pr.merge", targets: { repo: "o/r", pr: 1 }, unresolved: [] }],
      })
      const intentText = Result.getOrThrow(
        canonicalJson(
          buildIntent({
            agentId: "laptop",
            request: {
              method: "PUT",
              url: "https://api.github.com/repos/o/r/pulls/1/merge",
              sentUrl: "https://api.github.com/repos/o/r/pulls/1/merge",
              bodyHmac: "a".repeat(64),
              bodyTruncated: false,
            },
            decision,
            facts: [],
            agentText: [],
            credential: { id: "github-o", owner: "o" },
          }),
        ),
      )
      yield* sql`
        INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at)
        VALUES (${approvalId}, 'github', 'laptop', 'fp1', 's1', ${intentText}, 'req1', 'pending',
                ${JSON.stringify({ _tag: "Pending", createdAt: nowMs, deadline: nowMs + 3600_000 })},
                ${nowMs + 3600_000}, ${nowMs})
      `

      // 1. approval.deny_scoped.begin returns minimal model (zero ordinary approval details).
      const beginRes = Schema.decodeUnknownSync(
        Schema.Struct({
          ceremony_id: Schema.String,
          model: Schema.Struct({
            approvalId: Schema.String,
            kind: Schema.Literal("approval.deny_scoped"),
            nonce: Schema.String,
            origin: Schema.String,
          }),
        }),
      )(yield* approvalDenyScopedBegin.run({ approval_id: approvalId }))
      assert.strictEqual(beginRes.model.approvalId, approvalId)

      // 2. approval.deny_scoped.finish succeeds with X-Scro-Scoped-Deny-Auth (device_id: null, ZERO device_proof!).
      const change = Result.getOrThrow(canonicalJson(beginRes.model))
      const assertion = yield* Effect.promise(() => passkey.signChange(change))
      const authId = yield* randomBase64Url(16)
      const finishRes = yield* approvalDenyScopedFinish
        .run({ approval_id: approvalId, ceremony_id: beginRes.ceremony_id, assertion })
        .pipe(
          Effect.provideService(RelayAuthContext, {
            kind: "scoped_deny_auth",
            rawBodySha256: sha256Hex("{}"),
            payload: {
              v: 1,
              approval_id: approvalId,
              auth_id: authId,
              body_sha256: sha256Hex("{}"),
              ceremony_id: beginRes.ceremony_id,
              challenge_digest: sha256Base64Url(change),
              device_id: null,
              enforcement_generation: "1",
              expires_at_s: String(Number(nowS) + 15),
              issued_at_s: nowS,
              passkey_id: passkey.credentialId,
              purpose: "relay.finish:approval.deny_scoped",
              ui_origin: uiOrigin,
              vault_id: vaultId,
              vault_origin: vaultOrigin,
            },
          }),
        )
      assert.deepStrictEqual(finishRes, { ok: true })
      const stored = yield* (yield* ApprovalStore).find(approvalId)
      assert.isTrue(Option.isSome(stored) && stored.value.state._tag === "Denied")

      // Settled approval returns generic 404 on begin (revealing zero ordinary details).
      const afterSettled = yield* Effect.flip(approvalDenyScopedBegin.run({ approval_id: approvalId }))
      assert.strictEqual(afterSettled.code, "not_found")

      // 3. POST /api/logout-everywhere bumps global_signout_epoch and ends all sessions.
      const sessions = yield* Sessions
      const tok = yield* randomBase64Url(32)
      const tokHash = sha256Base64Url(tok)
      const bindId = yield* randomBase64Url(16)
      yield* sessions.stageEnforced({
        tokenHash: tokHash,
        passkeyId: passkey.credentialId,
        deviceId: browserKey.id,
        uiDeviceId: browserKey.id,
        bindingId: bindId,
        enforcementGeneration: 1,
        deviceRevocationVersion: 1,
        globalSignoutEpoch: 1,
        stagedRowId: "staged_sess_loe_1",
      })
      assert.isTrue(yield* sessions.activateStaged("staged_sess_loe_1"))
      const cookieVal = formatGateSessionCookieV2(gateSessionKeyBytes, {
        token: tok,
        deviceId: browserKey.id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        gateBindingId: bindId,
      })
      const loeProof = makeHttpV1Header({
        signer: browserKey,
        purpose: "gate.session_action",
        method: "POST",
        url: `${uiOrigin}/api/logout-everywhere`,
        rawBody: "{}",
        deviceId: browserKey.id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        sessionBindingId: bindId,
        timestampS: nowS,
        requestNonce: yield* randomBase64Url(16),
      })
      const loeRes = yield* logoutEverywhereVaultWide(
        new Request(`${uiOrigin}/api/logout-everywhere`, {
          method: "POST",
          headers: {
            origin: uiOrigin,
            "content-type": "application/json",
            cookie: `__Host-scro-session=${cookieVal}`,
            "x-scro-device-proof": loeProof,
          },
          body: "{}",
        }),
      )
      assert.strictEqual(loeRes.status, 200)
      assert.strictEqual((yield* (yield* GateFence).meta).globalSignoutEpoch, 2)
      assert.lengthOf(yield* sql`SELECT * FROM sessions`, 0)
    }).pipe(Effect.provide(layer))
    }),
  )

  it.live("rejects interrupted sign-in activation, stolen code, stale generation, fenced/reset_pending modes, and relay unavailability, while supporting native ES256 sign-in", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const iosKey = makeEcDeviceKey("ES256")
      let checkLiveCommitMode: "allow" | "transient_503" | "revoked_409" = "transient_503"
      let authorizeRelayDown = false
      const nowS = () => Math.floor(Date.now() / 1000)

      const layer = makeHarness(passkey, {
        authorizeRequest: (req) =>
          authorizeRelayDown
            ? Effect.fail(new DeviceAuthorityError({ status: 503, code: "relay_unavailable", message: "proxy down", transient: true }))
            : Effect.succeed(
                signDecision({
                  v: 1,
                  decision: "allow",
                  decision_id: "ZGVjLWlvcy1yZWFkLTAwMQ",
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
        checkLiveCommit: (req) => {
          if (checkLiveCommitMode === "transient_503") {
            return Effect.fail(
              new DeviceAuthorityError({ status: 503, code: "fence_uncertain", message: "interrupted activation", transient: true }),
            )
          }
          if (checkLiveCommitMode === "revoked_409") {
            return Effect.fail(
              new DeviceAuthorityError({ status: 409, code: "device_revoked", message: "revoked at commit", transient: false }),
            )
          }
          return Effect.succeed(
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
          )
        },
      })

      const runNativeSignIn = (ts: string, wrongCookie = false) =>
        Effect.gen(function* () {
          const ceremonyId = yield* randomBase64Url(16)
          const txBindingId = yield* randomBase64Url(16)
          const clientNonce = yield* randomBase64Url(16)
          const msg3 = buildMessage3({
            alg: "ES256",
            uiOrigin,
            vaultOrigin,
            ceremonyId,
            signinTxBindingId: txBindingId,
            uiBindNonceHash: "",
            uiDeviceId: iosKey.id,
            timestampS: ts,
            clientNonce,
          })
          const startRes = yield* startSignIn(
            new Request(`${uiOrigin}/api/signin/start`, {
              method: "POST",
              headers: { origin: uiOrigin, "content-type": "application/json" },
              body: JSON.stringify({
                alg: "ES256",
                ceremony_id: ceremonyId,
                signin_tx_binding_id: txBindingId,
                ui_bind_nonce_hash: "",
                ui_device_public_key: iosKey.pubB64u,
                ui_key_proof: iosKey.sign(msg3),
                timestamp_s: ts,
                client_nonce: clientNonce,
              }),
            }),
          )
          assert.strictEqual(startRes.status, 200)
          const signInCookieVal = extractCookie(startRes, "__Host-scro-signin") ?? ""
          const startJson = Schema.decodeUnknownSync(Schema.Struct({ nonce: Schema.String }))(
            yield* Effect.promise(() => startRes.json()),
          )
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
                  device_id: iosKey.id,
                  device_revocation_version: "1",
                  enforcement_generation: "1",
                  expires_at_s: String(Number(ts) + 15),
                  global_signout_epoch: "1",
                  issued_at_s: ts,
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
          const finishProof = makeHttpV1Header({
            signer: iosKey,
            purpose: "gate.signin_finish",
            method: "POST",
            url: `${uiOrigin}/api/signin/finish`,
            rawBody: finishBody,
            deviceId: iosKey.id,
            enforcementGeneration: "1",
            deviceRevocationVersion: "1",
            globalSignoutEpoch: "1",
            sessionBindingId: handoff,
            timestampS: ts,
            requestNonce: yield* randomBase64Url(16),
          })
          return yield* finishSignIn(
            new Request(`${uiOrigin}/api/signin/finish`, {
              method: "POST",
              headers: {
                origin: uiOrigin,
                "content-type": "application/json",
                cookie: wrongCookie ? "__Host-scro-signin=stolen.wrong" : `__Host-scro-signin=${signInCookieVal}`,
                "x-scro-device-proof": finishProof,
              },
              body: finishBody,
            }),
          )
        })

      return yield* Effect.gen(function* () {
        yield* seedEnforced
        const sql = yield* SqlClient.SqlClient
        const fence = yield* GateFence
        const ts = String(nowS())

        // 1. Interrupted activation (503 fence_uncertain): emits ZERO Set-Cookie and leaves sessions.published = 0!
        checkLiveCommitMode = "transient_503"
        const interrupted = yield* runNativeSignIn(ts)
        assert.strictEqual(interrupted.status, 503)
        assert.isUndefined(extractCookie(interrupted, "__Host-scro-session"))
        const stagedRows = yield* sql`SELECT published FROM sessions`
        assert.deepStrictEqual(stagedRows, [{ published: 0 }])

        // 2. Stolen code with wrong __Host-scro-signin cookie fails 400 and burns the row!
        checkLiveCommitMode = "allow"
        const stolen = yield* runNativeSignIn(ts, true)
        assert.strictEqual(stolen.status, 400)
        assert.isUndefined(extractCookie(stolen, "__Host-scro-session"))

        // 3. Native iOS ES256 sign-in succeeds, then exercises raw percent-encoded query protected read!
        const okIos = yield* runNativeSignIn(ts)
        assert.strictEqual(okIos.status, 200)
        const iosCookie = extractCookie(okIos, "__Host-scro-session") ?? ""
        const iosJson = Schema.decodeUnknownSync(
          Schema.Struct({
            ok: Schema.Literal(true),
            sessionBinding: Schema.Struct({ gate_binding_id: Schema.String }),
          }),
        )(yield* Effect.promise(() => okIos.json()))
        const iosBind = iosJson.sessionBinding.gate_binding_id

        const queryUrl = `${uiOrigin}/api/settings?filter=pending%20all&limit=20`
        const queryProof = makeHttpV1Header({
          signer: iosKey,
          purpose: "gate.read",
          method: "GET",
          url: queryUrl,
          deviceId: iosKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          sessionBindingId: iosBind,
          timestampS: ts,
          requestNonce: yield* randomBase64Url(16),
        })
        assert.strictEqual(
          (
            yield* getSettings(
              new Request(queryUrl, { headers: { cookie: `__Host-scro-session=${iosCookie}`, "x-scro-device-proof": queryProof } }),
            )
          ).status,
          200,
        )

        // 4. Relay unavailability fails protected reads closed 503!
        authorizeRelayDown = true
        const downProof = makeHttpV1Header({
          signer: iosKey,
          purpose: "gate.read",
          method: "GET",
          url: `${uiOrigin}/api/settings`,
          deviceId: iosKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          sessionBindingId: iosBind,
          timestampS: ts,
          requestNonce: yield* randomBase64Url(16),
        })
        assert.strictEqual(
          (
            yield* getSettings(
              new Request(`${uiOrigin}/api/settings`, {
                headers: { cookie: `__Host-scro-session=${iosCookie}`, "x-scro-device-proof": downProof },
              }),
            )
          ).status,
          503,
        )
        authorizeRelayDown = false

        // 5. Stale generation (active generation advances to 2) rejects gen-1 cookie with 409 enforcement_generation_mismatch!
        yield* fence.setMeta({ enforcementGeneration: 2 })
        const staleGenRes = yield* getSettings(
          new Request(`${uiOrigin}/api/settings`, {
            headers: { cookie: `__Host-scro-session=${iosCookie}`, "x-scro-device-proof": downProof },
          }),
        )
        assert.strictEqual(staleGenRes.status, 409)

        // 6. reset_pending and fenced modes fail protected reads and sign-in closed 503!
        for (const mode of ["reset_pending", "fenced"] as const) {
          yield* fence.setMeta({ enforcementMode: mode })
          assert.strictEqual(
            (
              yield* getSettings(
                new Request(`${uiOrigin}/api/settings`, { headers: { cookie: `__Host-scro-session=${iosCookie}` } }),
              )
            ).status,
            503,
          )
        }

        // 7. Device revoked at Class 2 commit (Tx #3b) upserts revoked_devices and emits ZERO Set-Cookie!
        yield* fence.setMeta({ enforcementMode: "enforced", enforcementGeneration: 1 })
        checkLiveCommitMode = "revoked_409"
        const revokedCommit = yield* runNativeSignIn(ts)
        assert.strictEqual(revokedCommit.status, 409)
        assert.isUndefined(extractCookie(revokedCommit, "__Host-scro-session"))
        assert.isTrue(yield* fence.isDeviceRevoked(iosKey.id))
      }).pipe(Effect.provide(layer))
    }),
  )

  it.live("linearizes enforced approval.finish via RelayAuthContext, blocks concurrent POST /api/approvals/deny during active reservation, and rejects unknown/pending installations", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserKey = makeEcDeviceKey("ES384")
      let authorizeOverride: DeviceAuthorityError | null = null
      let commitAuthorizeCalls = 0
      let seq = 0

      const layer = makeHarness(passkey, {
        authorizeRequest: (req) => {
          if (authorizeOverride !== null) return Effect.fail(authorizeOverride)
          return Effect.succeed(
            signDecision({
              v: 1,
              decision: "allow",
              decision_id: Buffer.alloc(16, (++seq % 250) + 1).toString("base64url"),
              device_id: req.device_id ?? browserKey.id,
              device_revocation_version: req.device_revocation_version,
              enforcement_generation: req.enforcement_generation,
              expires_at_s: String(Math.floor(Date.now() / 1000) + 60),
              fence_seq: "10",
              global_signout_epoch: req.global_signout_epoch,
              passkey_id: req.passkey_id ?? passkey.credentialId,
              purpose: req.purpose,
              request_digest: req.request_digest,
              session_binding_id: req.session_binding_id ?? "",
              session_hash: req.session_hash ?? "",
              ui_origin: uiOrigin,
              vault_id: vaultId,
              vault_origin: vaultOrigin,
            }),
          )
        },
        commitAuthorize: (req) => {
          commitAuthorizeCalls += 1
          return Effect.succeed(
            signCommitReceipt({
              v: 1,
              status: "authorized",
              auth_id: req.auth_id,
              body_sha256: req.body_sha256,
              ceremony_id: req.ceremony_id,
              commit_class: req.commit_class,
              commit_id: req.commit_id,
              commit_seq: String(++seq),
              committed_fence_seq: "12",
              current_witness_hash: witnessHash,
              device_id: req.device_id,
              device_revocation_version: req.device_revocation_version,
              enforcement_generation: req.enforcement_generation,
              global_signout_epoch: req.global_signout_epoch,
              passkey_id: req.passkey_id,
              payload_sha256: req.payload_sha256,
              purpose: req.purpose,
              relay_name: req.relay_name ?? "approval.finish",
              ui_origin: uiOrigin,
              vault_id: vaultId,
              vault_origin: vaultOrigin,
            }),
          )
        },
      })

      return yield* Effect.gen(function* () {
        yield* seedEnforced
        const sql = yield* SqlClient.SqlClient
        const sessions = yield* Sessions
        const store = yield* ApprovalStore
        const nowMs = yield* Clock.currentTimeMillis
        const nowS = String(Math.floor(nowMs / 1000))

        // Seed an enforced session.
        const rawToken = yield* randomBase64Url(32)
        const tokenHash = sha256Base64Url(rawToken)
        const bindingId = yield* randomBase64Url(16)
        const stagedRowId = yield* randomBase64Url(16)
        yield* sessions.stageEnforced({
          tokenHash,
          passkeyId: passkey.credentialId,
          deviceId: browserKey.id,
          uiDeviceId: browserKey.id,
          bindingId,
          enforcementGeneration: 1,
          deviceRevocationVersion: 1,
          globalSignoutEpoch: 1,
          stagedRowId,
        })
        assert.isTrue(yield* sessions.activateStaged(stagedRowId))
        const cookieVal = formatGateSessionCookieV2(gateSessionKeyBytes, {
          token: rawToken,
          deviceId: browserKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          gateBindingId: bindingId,
        })
        assert.isDefined(cookieVal)

        // 1. Unknown and pending installations are refused 403 on protected Gate reads.
        for (const code of ["device_unknown", "device_pending"] as const) {
          authorizeOverride = new DeviceAuthorityError({ status: 403, code, message: code, transient: false })
          const proof = makeHttpV1Header({
            signer: browserKey,
            purpose: "gate.read",
            method: "GET",
            url: `${uiOrigin}/api/settings`,
            deviceId: browserKey.id,
            enforcementGeneration: "1",
            deviceRevocationVersion: "1",
            globalSignoutEpoch: "1",
            sessionBindingId: bindingId,
            timestampS: nowS,
            requestNonce: yield* randomBase64Url(16),
          })
          const res = yield* getSettings(
            new Request(`${uiOrigin}/api/settings`, {
              headers: { cookie: `__Host-scro-session=${cookieVal}`, "x-scro-device-proof": proof },
            }),
          )
          assert.strictEqual(res.status, 403)
        }
        authorizeOverride = null

        // 2. Seed a pending GitHub approval and run approval.begin.
        const approvalId = "apr_Class1LinearTest"
        const policy = defaultPolicy(["o"])
        const decision = evaluate(policy, {
          agentId: "laptop",
          actions: [{ action: "pr.merge", targets: { repo: "o/r", pr: 42 }, unresolved: [] }],
        })
        const builtIntent = buildIntent({
          agentId: "laptop",
          request: {
            method: "PUT",
            url: "https://api.github.com/repos/o/r/pulls/42/merge",
            sentUrl: "https://api.github.com/repos/o/r/pulls/42/merge",
            bodyHmac: "b".repeat(64),
            bodyTruncated: false,
          },
          decision,
          facts: [],
          agentText: [],
          credential: { id: "github-o", owner: "o" },
        })
        const intentText = Result.getOrThrow(canonicalJson(builtIntent))
        yield* sql`
          INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at)
          VALUES (${approvalId}, 'github', 'laptop', 'fp-c1', 's-c1', ${intentText}, 'req_Class1LinearTest000001', 'pending',
                  ${JSON.stringify({ _tag: "Pending", createdAt: nowMs, deadline: nowMs + 3600_000 })},
                  ${nowMs + 3600_000}, ${nowMs})
        `

        // 3. Active pending_commits reservation on approval:<id> blocks concurrent POST /api/approvals/deny with 409!
        yield* sql`
          INSERT INTO pending_commits (
            commit_id, target_scope, commit_class, op_kind, auth_id, payload_json, payload_sha256,
            device_id, passkey_id, enforcement_generation, state, created_at, expires_at
          )
          VALUES (
            'c_busy_1', ${`approval:${approvalId}`}, 'historic_decision', 'approval.finish', 'auth_busy_1',
            '{}', ${sha256Hex("{}")}, ${browserKey.id}, ${passkey.credentialId}, 1, 'prepared', ${nowMs}, ${nowMs + 60_000}
          )
        `
        const denyBody = JSON.stringify({ approvalId })
        const denyProof = makeHttpV1Header({
          signer: browserKey,
          purpose: "gate.session_action",
          method: "POST",
          url: `${uiOrigin}/api/approvals/deny`,
          rawBody: denyBody,
          deviceId: browserKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          sessionBindingId: bindingId,
          timestampS: nowS,
          requestNonce: yield* randomBase64Url(16),
        })
        const busyDenyRes = yield* denyApprovalRoute(
          new Request(`${uiOrigin}/api/approvals/deny`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${cookieVal}`,
              "x-scro-device-proof": denyProof,
            },
            body: denyBody,
          }),
        )
        assert.strictEqual(busyDenyRes.status, 409)
        yield* sql`DELETE FROM pending_commits WHERE commit_id = 'c_busy_1'`

        // 4. Enforced approval.finish without RelayAuthContext fails closed (unauthorized)!
        const begin1 = Schema.decodeUnknownSync(
          Schema.Struct({
            ceremony_id: Schema.String,
            model: Schema.Struct({ signed: Schema.Struct({ nonce: Schema.String }) }),
          }),
        )(yield* approvalBegin.run({ approval_id: approvalId }))
        const digest1 = Base64Url.encode(
          yield* challengeDigest({
            intent: builtIntent,
            grantScope: null,
            nonce: Result.getOrThrow(Base64Url.decode(begin1.model.signed.nonce)),
          }).pipe(Effect.orDie),
        )
        const assertion1 = yield* Effect.promise(() => passkey.signRawChallenge(digest1))
        const noAuthRes = yield* Effect.result(
          approvalFinish.run({ ceremony_id: begin1.ceremony_id, grant: null, assertion: assertion1 }),
        )
        assert.strictEqual(noAuthRes._tag, "Failure")

        // 5. Enforced approval.finish WITH valid RelayAuthContext linearizes through commitAuthorize and approves!
        const begin2 = Schema.decodeUnknownSync(
          Schema.Struct({
            ceremony_id: Schema.String,
            model: Schema.Struct({ signed: Schema.Struct({ nonce: Schema.String }) }),
          }),
        )(yield* approvalBegin.run({ approval_id: approvalId }))
        const digest2 = Base64Url.encode(
          yield* challengeDigest({
            intent: builtIntent,
            grantScope: null,
            nonce: Result.getOrThrow(Base64Url.decode(begin2.model.signed.nonce)),
          }).pipe(Effect.orDie),
        )
        const assertion2 = yield* Effect.promise(() => passkey.signRawChallenge(digest2))
        const authId = yield* randomBase64Url(16)
        const okApprove = yield* approvalFinish
          .run({ ceremony_id: begin2.ceremony_id, grant: null, assertion: assertion2 })
          .pipe(
            Effect.provideService(RelayAuthContext, {
              kind: "device_auth",
              rawBodySha256: sha256Hex("{}"),
              payload: {
                v: 1,
                auth_id: authId,
                body_sha256: sha256Hex("{}"),
                ceremony_id: begin2.ceremony_id,
                challenge_digest: digest2,
                device_id: browserKey.id,
                device_revocation_version: "1",
                enforcement_generation: "1",
                expires_at_s: String(Math.floor(nowMs / 1000) + 60),
                global_signout_epoch: "1",
                issued_at_s: nowS,
                passkey_id: passkey.credentialId,
                purpose: "relay.finish:approval.finish",
                relay_name: "approval.finish",
                ui_origin: uiOrigin,
                vault_binding_id: bindingId,
                vault_id: vaultId,
                vault_origin: vaultOrigin,
              },
            }),
          )
        assert.deepStrictEqual(okApprove, { ok: true })
        assert.strictEqual(commitAuthorizeCalls, 1)

        const settled = yield* store.find(approvalId)
        if (Option.isNone(settled)) assert.fail("expected approval to exist")
        assert.strictEqual(settled.value.state._tag, "Approved")
        const consumed = yield* sql`SELECT auth_id FROM consumed_relay_auths WHERE auth_id = ${authId}`
        assert.lengthOf(consumed, 1)
      }).pipe(Effect.provide(layer))
    }),
  )

  it.live("connects durable signin/push route retries, startup staged recovery, and strict versioned Web Push 410 Gone cleanup", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserUiKey = makeEcDeviceKey("ES384")
      const browserVaultKey = makeEcDeviceKey("ES384")
      let checkLiveCommitMode: "transient_503" | "ok" | "revoked_409" = "transient_503"
      let seq = 0
      const nowSec = () => Math.floor(Date.now() / 1000)

      const layer = makeHarness(passkey, {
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
        checkLiveCommit: (req) => {
          if (checkLiveCommitMode === "transient_503") {
            return Effect.fail(new DeviceAuthorityError({ status: 503, code: "fence_uncertain", message: "uncertain", transient: true }))
          }
          if (checkLiveCommitMode === "revoked_409") {
            return Effect.fail(new DeviceAuthorityError({ status: 409, code: "device_revoked", message: "revoked", transient: false }))
          }
          return Effect.succeed(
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
              expires_at_s: String(nowSec() + 15),
              fence_seq: "12",
              global_signout_epoch: req.global_signout_epoch,
              issued_at_s: String(nowSec()),
              op_kind: req.op_kind,
              passkey_id: req.passkey_id,
              result_sha256: req.result_sha256,
              session_binding_id: req.session_binding_id,
              session_hash: req.session_hash,
              staged_row_id: req.staged_row_id,
              staged_row_version: req.staged_row_version,
              vault_id: req.vault_id,
            }),
          )
        },
        commitReconcile: () =>
          Effect.succeed({
            ok: true as const,
            vault_id: vaultId,
            enforcement_mode: "enforced" as const,
            enforcement_generation: "1",
            global_signout_epoch: "1",
            fence_seq: "12",
            gc_floor_commit_seq: "0",
            gc_floor_digest_chain: commitChainGenesis(vaultId),
            contiguous_acked_commit_seq: "0",
            unacked_class1_redos: [],
            unacked_terminal_gaps: [],
            retired_class2_entries: [],
            generation_boundaries: [],
            pending_acks: [],
            all_acks_recorded: true,
          }),
      })

      return yield* Effect.gen(function* () {
        yield* seedEnforced
        const sql = yield* SqlClient.SqlClient
        const fence = yield* GateFence
        const subs = yield* PushSubscriptions
        const ts = String(nowSec())

        // 1. Durable POST /api/signin/finish retry after transient 503 at staged_unpublished!
        const ceremonyId = yield* randomBase64Url(16)
        const txBindingId = yield* randomBase64Url(16)
        const bindNonceHash = sha256Base64Url("retry-bind-nonce")
        const clientNonce = yield* randomBase64Url(16)
        const msg3Exact = buildMessage3({
          alg: "ES384",
          uiOrigin,
          vaultOrigin,
          ceremonyId,
          signinTxBindingId: txBindingId,
          uiBindNonceHash: bindNonceHash,
          uiDeviceId: browserUiKey.id,
          timestampS: ts,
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
              ui_bind_nonce_hash: bindNonceHash,
              ui_device_public_key: browserUiKey.pubB64u,
              ui_key_proof: browserUiKey.sign(msg3Exact),
              timestamp_s: ts,
              client_nonce: clientNonce,
            }),
          }),
        )
        assert.strictEqual(startRes.status, 200)
        const signInCookieVal = extractCookie(startRes, "__Host-scro-signin") ?? ""
        const startJson = Schema.decodeUnknownSync(Schema.Struct({ nonce: Schema.String }))(
          yield* Effect.promise(() => startRes.json()),
        )
        const beginOut = Schema.decodeUnknownSync(
          Schema.Struct({ ceremony_id: Schema.String, model: Schema.Struct({ signed: Schema.Struct({ change: Schema.String }) }) }),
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
                expires_at_s: String(nowSec() + 15),
                global_signout_epoch: "1",
                issued_at_s: ts,
                passkey_id: passkey.credentialId,
                purpose: "relay.finish:signin.finish",
                relay_name: "signin.finish",
                ui_origin: uiOrigin,
                vault_binding_id: yield* randomBase64Url(16),
                vault_id: vaultId,
                vault_origin: vaultOrigin,
              },
            }),
          ),
        )
        const finishBody = JSON.stringify({ ceremony_id: ceremonyId, code: relayOut.code })
        const handoff = handoffBindingId(ceremonyId, sha256Base64Url(relayOut.code), txBindingId)
        const sendFinish = () =>
          Effect.gen(function* () {
            const proof = makeHttpV1Header({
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
              timestampS: ts,
              requestNonce: yield* randomBase64Url(16),
            })
            return yield* finishSignIn(
              new Request(`${uiOrigin}/api/signin/finish`, {
                method: "POST",
                headers: {
                  origin: uiOrigin,
                  "content-type": "application/json",
                  cookie: `__Host-scro-signin=${signInCookieVal}`,
                  "x-scro-device-proof": proof,
                },
                body: finishBody,
              }),
            )
          })

        // Attempt 1: transient 503 leaves staged_unpublished & ZERO cookie!
        checkLiveCommitMode = "transient_503"
        const attempt1 = yield* sendFinish()
        assert.strictEqual(attempt1.status, 503)
        assert.isUndefined(extractCookie(attempt1, "__Host-scro-session"))
        assert.deepStrictEqual(yield* sql`SELECT published FROM sessions`, [{ published: 0 }])

        // Attempt 2: retry with fresh request_nonce resumes staged_unpublished -> Tx #3a -> emits v2 cookie!
        checkLiveCommitMode = "ok"
        const attempt2 = yield* sendFinish()
        assert.strictEqual(attempt2.status, 200)
        const sessionCookieVal = extractCookie(attempt2, "__Host-scro-session") ?? ""
        assert.isTrue(sessionCookieVal.startsWith("v2."))
        const binding = Schema.decodeUnknownSync(
          Schema.Struct({ ok: Schema.Literal(true), sessionBinding: Schema.Struct({ gate_binding_id: Schema.String, device_id: Schema.String }) }),
        )(yield* Effect.promise(() => attempt2.json())).sessionBinding

        // Attempt 3: lost-reply retry AFTER published runs fresh recheckPublishedClass2 -> succeeds when live!
        const attempt3 = yield* sendFinish()
        assert.strictEqual(attempt3.status, 200)
        assert.strictEqual(extractCookie(attempt3, "__Host-scro-session"), sessionCookieVal)

        // 2. Durable POST /api/push/subscribe retry after transient 503 resumes staged_unpublished without 409 commit_in_flight!
        const subBody = JSON.stringify({
          endpoint: "https://push.invalid/v1/durable-retry",
          keys: {
            p256dh: "BEHhUiGcz5kso69pAFCFTJmnP9Bv-wBKg9Kfs31ygYdTECVhc8Yl2Cznl7PIfcNpx6YLIZSbZEG75OKA1yj3S9w",
            auth: "cXFxcXFxcXFxcXFxcXFxcQ",
          },
        })
        const sendSub = (body: string) =>
          Effect.gen(function* () {
            const proof = makeHttpV1Header({
              signer: browserUiKey,
              purpose: "gate.push_write",
              method: "POST",
              url: `${uiOrigin}/api/push/subscribe`,
              rawBody: body,
              deviceId: binding.device_id,
              enforcementGeneration: "1",
              deviceRevocationVersion: "1",
              globalSignoutEpoch: "1",
              sessionBindingId: binding.gate_binding_id,
              timestampS: ts,
              requestNonce: yield* randomBase64Url(16),
            })
            return yield* pushSubscribe(
              new Request(`${uiOrigin}/api/push/subscribe`, {
                method: "POST",
                headers: {
                  origin: uiOrigin,
                  "content-type": "application/json",
                  cookie: `__Host-scro-session=${sessionCookieVal}`,
                  "x-scro-device-proof": proof,
                },
                body,
              }),
            )
          })
        checkLiveCommitMode = "transient_503"
        assert.strictEqual((yield* sendSub(subBody)).status, 503)
        checkLiveCommitMode = "ok"
        const subOk1 = yield* sendSub(subBody)
        assert.strictEqual(subOk1.status, 200)

        // 3a. Lost-reply retry of identical Web Push subscription rechecks published commit and returns same rev 1 + muted!
        const lostReplySub = yield* sendSub(subBody)
        assert.strictEqual(lostReplySub.status, 200)
        const lostReplyJson = Schema.decodeUnknownSync(
          Schema.Struct({
            ok: Schema.Literal(true),
            subscription_id: Schema.String,
            subscription_revision: Schema.String,
            muted: Schema.Array(Schema.String),
          }),
        )(yield* Effect.promise(() => lostReplySub.json()))
        assert.strictEqual(lostReplyJson.subscription_revision, "1")
        assert.deepStrictEqual(lostReplyJson.muted, [])

        // 3b. Same-endpoint key-rotated Web Push renewal bumps rev 1 -> rev 2; versioned Gone cleanup REQUIRES exact captured tuple!
        const beforeRenewal = yield* subs.listSecurityNoticeRecipients
        assert.lengthOf(beforeRenewal, 1)
        const capRev1 = beforeRenewal[0]
        assert.isDefined(capRev1)
        assert.strictEqual(capRev1.subscriptionRevision, "1")
        assert.strictEqual(capRev1.device._tag, "WebPush")

        const rotatedSubBody = JSON.stringify({
          endpoint: "https://push.invalid/v1/durable-retry",
          keys: {
            p256dh: makeEcDeviceKey("ES256").pubB64u,
            auth: "cXFxcXFxcXFxcXFxcXFxcQ",
          },
        })
        assert.strictEqual((yield* sendSub(rotatedSubBody)).status, 200)
        const afterRenewal = yield* subs.listSecurityNoticeRecipients
        assert.lengthOf(afterRenewal, 1)
        const capRev2 = afterRenewal[0]
        assert.isDefined(capRev2)
        assert.strictEqual(capRev2.subscriptionRevision, "2")
        assert.notStrictEqual(capRev2.destinationSha256, capRev1.destinationSha256)

        if (capRev1.device._tag === "WebPush" && capRev2.device._tag === "WebPush") {
          // Stale rev 1 Gone MUST NOT delete rev 2!
          yield* subs.removeGoneSecurityWebPush({
            subscription: capRev1.device.subscription,
            destinationSha256: capRev1.destinationSha256,
            sessionHash: capRev1.sessionHash,
            subscriptionRevision: capRev1.subscriptionRevision,
          })
          assert.lengthOf(yield* subs.listSecurityNoticeRecipients, 1)

          // Partial Gone (missing subscriptionRevision) MUST NOT delete versioned rev 2!
          yield* subs.removeGoneSecurityWebPush({
            subscription: capRev2.device.subscription,
            destinationSha256: capRev2.destinationSha256,
            sessionHash: capRev2.sessionHash,
            subscriptionRevision: undefined,
          })
          yield* subs.remove({ endpoint: capRev2.device.subscription.endpoint })
          assert.lengthOf(yield* subs.listSecurityNoticeRecipients, 1)

          // Exact captured rev 2 tuple deletes cleanly!
          yield* subs.removeGoneSecurityWebPush({
            subscription: capRev2.device.subscription,
            destinationSha256: capRev2.destinationSha256,
            sessionHash: capRev2.sessionHash,
            subscriptionRevision: capRev2.subscriptionRevision,
          })
          assert.lengthOf(yield* subs.listSecurityNoticeRecipients, 0)
        }

        // 4. Connected startup recovery via createGateStartupCallbacks reconstructs & verifies exact result_json
        //    (never "{}") and activates an interrupted staged session for a distinct device!
        const startupDeviceKey = makeEcDeviceKey("ES384")
        const startupUiKey = makeEcDeviceKey("ES384")
        const startupStagedId = yield* randomBase64Url(16)
        const startupTokenHash = sha256Base64Url("startup-recovered-session")
        const startupBindingId = yield* randomBase64Url(16)
        const startupBinding = {
          device_id: startupDeviceKey.id,
          device_revocation_version: "1",
          enforcement_generation: "1",
          gate_binding_id: startupBindingId,
          global_signout_epoch: "1",
          ui_device_id: startupUiKey.id,
          vault_id: vaultId,
        }
        const startupResultSha = signinFinishResultSha256(startupBinding)
        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published, staged_row_id)
          VALUES (${startupTokenHash}, ${passkey.credentialId}, 1, 9999999999999, ${startupDeviceKey.id}, ${startupUiKey.id}, ${startupBindingId}, 1, 1, 1, 0, ${startupStagedId})
        `
        const startupCommitId = yield* randomBase64Url(16)
        yield* sql`
          INSERT INTO pending_commits (
            commit_id, target_scope, commit_class, op_kind, auth_id, payload_json, payload_sha256,
            device_id, passkey_id, enforcement_generation, state, staged_row_id, staged_row_version,
            effect_digest, result_sha256, commit_seq, published_fence_seq, created_at, expires_at
          ) VALUES (
            ${startupCommitId}, 'signin:startup_recover', 'live_publication', 'signin.finish', 'YXV0aC1zdGFydA',
            ${JSON.stringify({
              device_id: startupDeviceKey.id,
              device_revocation_version: "1",
              gate_binding_id: startupBindingId,
              global_signout_epoch: "1",
              op_kind: "signin.finish",
              passkey_id: passkey.credentialId,
              session_hash: startupTokenHash,
              ui_device_id: startupUiKey.id,
            })},
            ${sha256Hex("startup_eff")}, ${startupDeviceKey.id}, ${passkey.credentialId}, 1, 'staged_unpublished',
            ${startupStagedId}, 1, ${sha256Hex("startup_eff")}, ${startupResultSha}, ${++seq}, 11, 1, 9999999999999
          )
        `
        const callbacks = yield* createGateStartupCallbacks({
          applyHistoricRedo: () => Effect.void,
        })
        yield* fence.reconcileBeforeServe(callbacks)
        assert.deepStrictEqual(
          yield* sql`SELECT published FROM sessions WHERE token_hash = ${startupTokenHash}`,
          [{ published: 1 }],
        )
        const expectedStartupResultJson = Result.getOrThrow(canonicalJson({ ok: true, sessionBinding: startupBinding }))
        assert.deepStrictEqual(
          yield* sql`SELECT state, result_json FROM pending_commits WHERE commit_id = ${startupCommitId}`,
          [{ state: "published", result_json: expectedStartupResultJson }],
        )

        // 5. Lost-reply retry AFTER device revoked deactivates the session and emits ZERO Set-Cookie!
        checkLiveCommitMode = "revoked_409"
        const revokedRetry = yield* sendFinish()
        assert.strictEqual(revokedRetry.status, 409)
        assert.isUndefined(extractCookie(revokedRetry, "__Host-scro-session"))
      }).pipe(Effect.provide(layer))
    }),
  )

  it.live("GS-B1 & GS-B2: keeps GET /api/session & invalid-proof lookups read-only, renews only after valid proof, and fails closed 503 without seamSecret", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserVaultKey = makeEcDeviceKey("ES384")
      const browserUiKey = makeEcDeviceKey("ES384")
      let rejectProof = false
      const layer = makeHarness(passkey, {
        authorizeRequest: (req) =>
          rejectProof
            ? Effect.fail(new DeviceAuthorityError({ status: 403, code: "device_proof_invalid", message: "bad sig", transient: false }))
            : Effect.succeed(
                signDecision({
                  v: 1,
                  decision: "allow",
                  decision_id: "ZGVjLWdzYjEtMDAwMDAwMQ",
                  device_id: req.device_id,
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
                  vault_id: vaultId,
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
              fence_seq: "11",
              global_signout_epoch: req.global_signout_epoch,
              method: req.method,
              passkey_id: req.passkey_id,
              path_and_query: req.path_and_query,
              session_binding_id: req.session_binding_id,
              session_hash: req.session_hash,
              snapshot_sha256: req.snapshot_sha256,
              vault_id: vaultId,
            }),
          ),
      })

      yield* Effect.gen(function* () {
        yield* seedEnforced
        const sql = yield* SqlClient.SqlClient
        const now = yield* Clock.currentTimeMillis
        const token = yield* randomBase64Url(32)
        const tokenHash = sha256Base64Url(token)
        const bindingId = yield* randomBase64Url(16)
        const initialExpiry = now + 60_000
        const initialSeen = now - 60_000
        const p256Key = makeEcDeviceKey("ES256").pubB64u

        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
          VALUES (${tokenHash}, ${passkey.credentialId}, ${now - 60_000}, ${initialExpiry}, ${browserVaultKey.id}, ${browserUiKey.id}, ${bindingId}, 1, 1, 1, 1)
        `
        yield* sql`
          INSERT INTO push_subscriptions (subscription_id, endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, device_id, session_binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, ordinary_eligible, subscription_revision, destination_sha256, status)
          VALUES ('c3ViLWdzYjE', 'https://push.invalid/gsb1', ${p256Key}, 'YWFhYWFhYWFhYWFhYWFhYQ', ${tokenHash}, ${passkey.credentialId}, ${initialSeen}, ${initialSeen}, ${browserVaultKey.id}, ${bindingId}, 1, 1, 1, 1, 1, ${sha256Hex("d")}, 'active')
        `
        const cookieVal = formatGateSessionCookieV2(gateSessionKeyBytes, {
          token,
          deviceId: browserVaultKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          gateBindingId: bindingId,
        })
        if (cookieVal === undefined) {
          assert.fail("expected v2 cookie")
          return
        }

        // 1. Bootstrap GET /api/session MUST NOT renew expires_at or seen_at!
        const statusRes = yield* sessionStatus(
          new Request(`${uiOrigin}/api/session`, { headers: { cookie: `__Host-scro-session=${cookieVal}` } }),
        )
        assert.strictEqual(statusRes.status, 200)
        assert.deepStrictEqual(yield* sql`SELECT expires_at FROM sessions WHERE token_hash = ${tokenHash}`, [
          { expires_at: initialExpiry },
        ])
        assert.deepStrictEqual(yield* sql`SELECT seen_at FROM push_subscriptions WHERE session_hash = ${tokenHash}`, [
          { seen_at: initialSeen },
        ])

        // 2. Invalid proof signature (403) MUST NOT renew expires_at or seen_at!
        rejectProof = true
        const badProof = makeHttpV1Header({
          signer: browserUiKey,
          purpose: "gate.read",
          method: "GET",
          url: `${uiOrigin}/api/passkeys`,
          rawBody: "",
          deviceId: browserVaultKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          sessionBindingId: bindingId,
          timestampS: String(nowS()),
          requestNonce: yield* randomBase64Url(16),
        })
        const badRes = yield* listPasskeys(
          new Request(`${uiOrigin}/api/passkeys`, {
            headers: { cookie: `__Host-scro-session=${cookieVal}`, "x-scro-device-proof": badProof },
          }),
        )
        assert.strictEqual(badRes.status, 403)
        assert.deepStrictEqual(yield* sql`SELECT expires_at FROM sessions WHERE token_hash = ${tokenHash}`, [
          { expires_at: initialExpiry },
        ])
        assert.deepStrictEqual(yield* sql`SELECT seen_at FROM push_subscriptions WHERE session_hash = ${tokenHash}`, [
          { seen_at: initialSeen },
        ])

        // 3. Valid proof & authority (200) renews BOTH expires_at and seen_at!
        rejectProof = false
        const goodProof = makeHttpV1Header({
          signer: browserUiKey,
          purpose: "gate.read",
          method: "GET",
          url: `${uiOrigin}/api/passkeys`,
          rawBody: "",
          deviceId: browserVaultKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          sessionBindingId: bindingId,
          timestampS: String(nowS()),
          requestNonce: yield* randomBase64Url(16),
        })
        const goodRes = yield* listPasskeys(
          new Request(`${uiOrigin}/api/passkeys`, {
            headers: { cookie: `__Host-scro-session=${cookieVal}`, "x-scro-device-proof": goodProof },
          }),
        )
        assert.strictEqual(goodRes.status, 200)
        const renewedSess = yield* Schema.decodeUnknownEffect(
          Schema.Array(Schema.Struct({ expires_at: Schema.Number })),
        )(yield* sql`SELECT expires_at FROM sessions WHERE token_hash = ${tokenHash}`)
        const renewedSub = yield* Schema.decodeUnknownEffect(
          Schema.Array(Schema.Struct({ seen_at: Schema.Number })),
        )(yield* sql`SELECT seen_at FROM push_subscriptions WHERE session_hash = ${tokenHash}`)
        assert.isTrue((renewedSess[0]?.expires_at ?? 0) > initialExpiry)
        assert.isTrue((renewedSub[0]?.seen_at ?? 0) > initialSeen)
      }).pipe(Effect.provide(layer))

      // 4. GS-B2: Missing seamSecret in enforced mode (without GateSessionKey override) fails closed 503!
      const missingKeyConfig = Layer.effect(
        WebConfig,
        WebConfig.make({ origin: uiOrigin, databasePath: ":memory:", vaultUrl: vaultOrigin }),
      )
      const missingKeyApp = appLayer(missingKeyConfig, {
        passkeys: Layer.succeed(ProxyPasskeys, { list: Effect.succeed([]) }),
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
      })
      const failAuth: Context.Service.Shape<typeof DeviceAuthority> = {
        authorizeRequest: () =>
          Effect.fail(new DeviceAuthorityError({ status: 500, code: "unused", message: "unused", transient: true })),
        checkLive: () =>
          Effect.fail(new DeviceAuthorityError({ status: 500, code: "unused", message: "unused", transient: true })),
        commitAuthorize: () =>
          Effect.fail(new DeviceAuthorityError({ status: 500, code: "unused", message: "unused", transient: true })),
        commitAuthorizeScopedDeny: () =>
          Effect.fail(new DeviceAuthorityError({ status: 500, code: "unused", message: "unused", transient: true })),
        checkLiveCommit: () =>
          Effect.fail(new DeviceAuthorityError({ status: 500, code: "unused", message: "unused", transient: true })),
        commitAcked: () =>
          Effect.fail(new DeviceAuthorityError({ status: 500, code: "unused", message: "unused", transient: true })),
        commitAbortIfAbsent: () =>
          Effect.fail(new DeviceAuthorityError({ status: 500, code: "unused", message: "unused", transient: true })),
        commitReconcile: () =>
          Effect.fail(new DeviceAuthorityError({ status: 500, code: "unused", message: "unused", transient: true })),
        sessionEnd: () => Effect.succeed({ ok: true as const }),
        signoutEverywhere: () => Effect.succeed({ ok: true as const, global_signout_epoch: "2" }),
        revocations: () =>
          Effect.succeed({ vault_id: vaultId, enforcement_generation: "1", global_signout_epoch: "1", revocations: [] }),
      }
      const missingKeyFence = GateFence.layer.pipe(
        Layer.provideMerge(Layer.mergeAll(missingKeyApp, Layer.succeed(DeviceAuthority, failAuth))),
      )
      const zeroKey = deriveSeamSubkey("", seamSubkeyLabels.gateSession)
      const forgedEmptyKeyCookie = formatGateSessionCookieV2(zeroKey, {
        token: yield* randomBase64Url(32),
        deviceId: browserVaultKey.id,
        enforcementGeneration: "1",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        gateBindingId: yield* randomBase64Url(16),
      })
      if (forgedEmptyKeyCookie === undefined) {
        assert.fail("expected formatted v2 cookie")
        return
      }
      yield* Effect.gen(function* () {
        yield* seedEnforced
        const sRes = yield* sessionStatus(
          new Request(`${uiOrigin}/api/session`, { headers: { cookie: `__Host-scro-session=${forgedEmptyKeyCookie}` } }),
        )
        assert.strictEqual(sRes.status, 503)
        const pRes = yield* listPasskeys(
          new Request(`${uiOrigin}/api/passkeys`, { headers: { cookie: `__Host-scro-session=${forgedEmptyKeyCookie}` } }),
        )
        assert.strictEqual(pRes.status, 503)
      }).pipe(Effect.provide(missingKeyFence))
    }),
  )

  it.live("GS-B3: withholds held protectedRead & authenticatedPostRoute responses on local logout, generation change, and epoch bump before check-live", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserVaultKey = makeEcDeviceKey("ES384")
      const browserUiKey = makeEcDeviceKey("ES384")
      let checkLiveCalls = 0
      const layer = makeHarness(passkey, {
        authorizeRequest: (req) =>
          Effect.succeed(
            signDecision({
              v: 1,
              decision: "allow",
              decision_id: "ZGVjLWdzYjMtMDAwMDAwMQ",
              device_id: req.device_id,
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
              vault_id: vaultId,
              vault_origin: vaultOrigin,
            }),
          ),
        checkLive: (req) => {
          checkLiveCalls++
          return Effect.succeed(
            signPubAllow({
              v: 1,
              status: "allow_publish",
              decision_id: req.decision_id,
              device_id: req.device_id,
              device_revocation_version: req.device_revocation_version,
              enforcement_generation: req.enforcement_generation,
              fence_seq: "11",
              global_signout_epoch: req.global_signout_epoch,
              method: req.method,
              passkey_id: req.passkey_id,
              path_and_query: req.path_and_query,
              session_binding_id: req.session_binding_id,
              session_hash: req.session_hash,
              snapshot_sha256: req.snapshot_sha256,
              vault_id: vaultId,
            }),
          )
        },
      })

      yield* Effect.gen(function* () {
        yield* seedEnforced
        const sql = yield* SqlClient.SqlClient
        const fence = yield* GateFence
        const sessions = yield* Sessions
        const now = yield* Clock.currentTimeMillis
        const seedSession = () =>
          Effect.gen(function* () {
            const token = yield* randomBase64Url(32)
            const tokenHash = sha256Base64Url(token)
            const bindingId = yield* randomBase64Url(16)
            yield* sql`
              INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
              VALUES (${tokenHash}, ${passkey.credentialId}, ${now}, ${now + 600_000}, ${browserVaultKey.id}, ${browserUiKey.id}, ${bindingId}, 1, 1, 1, 1)
            `
            const cookieVal = formatGateSessionCookieV2(gateSessionKeyBytes, {
              token,
              deviceId: browserVaultKey.id,
              enforcementGeneration: "1",
              deviceRevocationVersion: "1",
              globalSignoutEpoch: "1",
              gateBindingId: bindingId,
            })
            if (cookieVal === undefined) {
              assert.fail("expected v2 cookie")
              return { tokenHash, bindingId, cookieVal: "" }
            }
            return { tokenHash, bindingId, cookieVal }
          })

        // 1. Held protectedRead across local logout (even with no Proxy session-end) -> 401 before check-live!
        const s1 = yield* seedSession()
        const readProof1 = makeHttpV1Header({
          signer: browserUiKey,
          purpose: "gate.read",
          method: "GET",
          url: `${uiOrigin}/api/held`,
          rawBody: "",
          deviceId: browserVaultKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          sessionBindingId: s1.bindingId,
          timestampS: String(nowS()),
          requestNonce: yield* randomBase64Url(16),
        })
        const logoutReadErr = yield* Effect.flip(
          protectedRead(
            new Request(`${uiOrigin}/api/held`, {
              headers: { cookie: `__Host-scro-session=${s1.cookieVal}`, "x-scro-device-proof": readProof1 },
            }),
            () =>
              sessions.end(s1.tokenHash).pipe(Effect.as(Response.json({ secret: "must-not-flush" }))),
          ),
        )
        assert.strictEqual(logoutReadErr.status, 401)
        assert.strictEqual(checkLiveCalls, 0)

        // 2. Held authenticatedPostRoute (protectedResponse: true) across local logout -> 401 before check-live!
        const s2 = yield* seedSession()
        const postBody = JSON.stringify({ repo: "a/b" })
        const postProof1 = makeHttpV1Header({
          signer: browserUiKey,
          purpose: "gate.session_action",
          method: "POST",
          url: `${uiOrigin}/api/policy/discover`,
          rawBody: postBody,
          deviceId: browserVaultKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          sessionBindingId: s2.bindingId,
          timestampS: String(nowS()),
          requestNonce: yield* randomBase64Url(16),
        })
        const heldPostLogout = yield* authenticatedPostRoute(
          () => sessions.end(s2.tokenHash).pipe(Effect.as(Response.json({ discovered: "secret" }))),
          { protectedResponse: true },
        )(
          new Request(`${uiOrigin}/api/policy/discover`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${s2.cookieVal}`,
              "x-scro-device-proof": postProof1,
            },
            body: postBody,
          }),
        )
        assert.strictEqual(heldPostLogout.status, 401)
        assert.strictEqual(checkLiveCalls, 0)

        // 3. Held authenticatedPostRoute across global_signout_epoch bump -> 401 before check-live!
        const s3 = yield* seedSession()
        const postProof2 = makeHttpV1Header({
          signer: browserUiKey,
          purpose: "gate.session_action",
          method: "POST",
          url: `${uiOrigin}/api/policy/discover`,
          rawBody: postBody,
          deviceId: browserVaultKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          sessionBindingId: s3.bindingId,
          timestampS: String(nowS()),
          requestNonce: yield* randomBase64Url(16),
        })
        const heldPostEpoch = yield* authenticatedPostRoute(
          () => fence.setMeta({ globalSignoutEpoch: 2 }).pipe(Effect.as(Response.json({ discovered: "secret" }))),
          { protectedResponse: true },
        )(
          new Request(`${uiOrigin}/api/policy/discover`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${s3.cookieVal}`,
              "x-scro-device-proof": postProof2,
            },
            body: postBody,
          }),
        )
        assert.strictEqual(heldPostEpoch.status, 401)
        assert.strictEqual(checkLiveCalls, 0)

        // 4. Held protectedRead across generation transition -> 409 before check-live!
        yield* fence.setMeta({ enforcementGeneration: 1, globalSignoutEpoch: 1 })
        const s4 = yield* seedSession()
        const readProof2 = makeHttpV1Header({
          signer: browserUiKey,
          purpose: "gate.read",
          method: "GET",
          url: `${uiOrigin}/api/held`,
          rawBody: "",
          deviceId: browserVaultKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          sessionBindingId: s4.bindingId,
          timestampS: String(nowS()),
          requestNonce: yield* randomBase64Url(16),
        })
        const genDriftErr = yield* Effect.flip(
          protectedRead(
            new Request(`${uiOrigin}/api/held`, {
              headers: { cookie: `__Host-scro-session=${s4.cookieVal}`, "x-scro-device-proof": readProof2 },
            }),
            () => fence.setMeta({ enforcementGeneration: 2 }).pipe(Effect.as(Response.json({ secret: "no" }))),
          ),
        )
        assert.strictEqual(genDriftErr.status, 409)
        assert.strictEqual(checkLiveCalls, 0)
      }).pipe(Effect.provide(layer))

      // 5. Local logout or epoch bump occurring DURING awaited check-live STILL withholds response bytes in BOTH wrappers!
      let onCheckLive: (() => Effect.Effect<void>) | undefined = undefined
      const postCheckLayer = makeHarness(passkey, {
        authorizeRequest: (req) =>
          Effect.succeed(
            signDecision({
              v: 1,
              decision: "allow",
              decision_id: "ZGVjLXBvc3QtY2hlY2stMQ",
              device_id: req.device_id,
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
              vault_id: vaultId,
              vault_origin: vaultOrigin,
            }),
          ),
        checkLive: (req) =>
          Effect.gen(function* () {
            if (onCheckLive !== undefined) yield* onCheckLive()
            return signPubAllow({
              v: 1,
              status: "allow_publish",
              decision_id: req.decision_id,
              device_id: req.device_id,
              device_revocation_version: req.device_revocation_version,
              enforcement_generation: req.enforcement_generation,
              fence_seq: "11",
              global_signout_epoch: req.global_signout_epoch,
              method: req.method,
              passkey_id: req.passkey_id,
              path_and_query: req.path_and_query,
              session_binding_id: req.session_binding_id,
              session_hash: req.session_hash,
              snapshot_sha256: req.snapshot_sha256,
              vault_id: vaultId,
            })
          }),
      })
      yield* Effect.gen(function* () {
        yield* seedEnforced
        const sql = yield* SqlClient.SqlClient
        const fence = yield* GateFence
        const sessions = yield* Sessions
        const now = yield* Clock.currentTimeMillis
        const seedSess = () =>
          Effect.gen(function* () {
            const tok = yield* randomBase64Url(32)
            const tokHash = sha256Base64Url(tok)
            const bid = yield* randomBase64Url(16)
            yield* sql`
              INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
              VALUES (${tokHash}, ${passkey.credentialId}, ${now}, ${now + 600_000}, ${browserVaultKey.id}, ${browserUiKey.id}, ${bid}, 1, 1, 1, 1)
            `
            const cv = formatGateSessionCookieV2(gateSessionKeyBytes, {
              token: tok,
              deviceId: browserVaultKey.id,
              enforcementGeneration: "1",
              deviceRevocationVersion: "1",
              globalSignoutEpoch: "1",
              gateBindingId: bid,
            })
            return { tokHash, bid, cv: cv ?? "" }
          })

        // 5a. protectedRead: local logout lands WHILE check-live is awaited -> 401 session_ended!
        const sa = yield* seedSess()
        onCheckLive = () => sessions.end(sa.tokHash)
        const postLogoutReadErr = yield* Effect.flip(
          protectedRead(
            new Request(`${uiOrigin}/api/held-after-cl`, {
              headers: {
                cookie: `__Host-scro-session=${sa.cv}`,
                "x-scro-device-proof": makeHttpV1Header({
                  signer: browserUiKey,
                  purpose: "gate.read",
                  method: "GET",
                  url: `${uiOrigin}/api/held-after-cl`,
                  rawBody: "",
                  deviceId: browserVaultKey.id,
                  enforcementGeneration: "1",
                  deviceRevocationVersion: "1",
                  globalSignoutEpoch: "1",
                  sessionBindingId: sa.bid,
                  timestampS: String(nowS()),
                  requestNonce: yield* randomBase64Url(16),
                }),
              },
            }),
            () => Effect.succeed(Response.json({ secret: "must-not-flush" })),
          ),
        )
        assert.strictEqual(postLogoutReadErr.status, 401)
        assert.isFalse(postLogoutReadErr.message.includes("must-not-flush"))

        // 5b. authenticatedPostRoute (protectedResponse: true): local logout lands WHILE check-live is awaited -> 401 & ZERO protected bytes!
        const sb = yield* seedSess()
        const body = JSON.stringify({ repo: "a/b" })
        onCheckLive = () => sessions.end(sb.tokHash)
        const postLogoutPostRes = yield* authenticatedPostRoute(
          () => Effect.succeed(Response.json({ secret: "must-not-flush" })),
          { protectedResponse: true },
        )(
          new Request(`${uiOrigin}/api/policy/discover`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${sb.cv}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: browserUiKey,
                purpose: "gate.session_action",
                method: "POST",
                url: `${uiOrigin}/api/policy/discover`,
                rawBody: body,
                deviceId: browserVaultKey.id,
                enforcementGeneration: "1",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: sb.bid,
                timestampS: String(nowS()),
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body,
          }),
        )
        assert.strictEqual(postLogoutPostRes.status, 401)
        const postLogoutPostText = yield* Effect.promise(() => postLogoutPostRes.text())
        assert.isFalse(postLogoutPostText.includes("must-not-flush"))

        // 5c. authenticatedPostRoute (protectedResponse: true): epoch bump lands WHILE check-live is awaited -> 401 & ZERO protected bytes!
        const sc = yield* seedSess()
        onCheckLive = () => fence.setMeta({ globalSignoutEpoch: 2 })
        const postEpochPostRes = yield* authenticatedPostRoute(
          () => Effect.succeed(Response.json({ secret: "must-not-flush" })),
          { protectedResponse: true },
        )(
          new Request(`${uiOrigin}/api/policy/discover`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${sc.cv}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: browserUiKey,
                purpose: "gate.session_action",
                method: "POST",
                url: `${uiOrigin}/api/policy/discover`,
                rawBody: body,
                deviceId: browserVaultKey.id,
                enforcementGeneration: "1",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: sc.bid,
                timestampS: String(nowS()),
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body,
          }),
        )
        assert.strictEqual(postEpochPostRes.status, 401)
        const postEpochPostText = yield* Effect.promise(() => postEpochPostRes.text())
        assert.isFalse(postEpochPostText.includes("must-not-flush"))

        // 5d. authenticatedPostRoute(postUpdateCheck) & readAuthenticatedJson honor PreAuthorizedRequest without double-consuming request_nonce!
        yield* fence.setMeta({ enforcementGeneration: 1, globalSignoutEpoch: 1 })
        onCheckLive = () => Effect.void
        const stubStatus = {
          runningVersion: "v0.14.0",
          autoCheck: true,
          lockedByEnv: false,
          checkedAt: null,
          lastError: null,
          dismissedVersion: null,
          latest: null,
          updateAvailable: false,
          noticeVisible: false,
        }
        const sUpdate = yield* seedSess()
        const updateBody = "{}"
        const directUpdateRes = yield* postUpdateCheck(
          new Request(`${uiOrigin}/api/update/check`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${sUpdate.cv}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: browserUiKey,
                purpose: "gate.session_action",
                method: "POST",
                url: `${uiOrigin}/api/update/check`,
                rawBody: updateBody,
                deviceId: browserVaultKey.id,
                enforcementGeneration: "1",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: sUpdate.bid,
                timestampS: String(nowS()),
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body: updateBody,
          }),
        ).pipe(Effect.provide(Layer.succeed(UpdateCheck, UpdateCheck.of({
          status: Effect.succeed(stubStatus),
          waitingNotice: Effect.succeed(null),
          setAutoCheck: () => Effect.succeed(stubStatus),
          checkNow: Effect.succeed(stubStatus),
          dismiss: () => Effect.succeed(stubStatus),
          tick: Effect.void,
        }))))
        assert.strictEqual(directUpdateRes.status, 200)

        const updateRes = yield* authenticatedPostRoute(postUpdateCheck, { protectedResponse: true })(
          new Request(`${uiOrigin}/api/update/check`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${sUpdate.cv}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: browserUiKey,
                purpose: "gate.session_action",
                method: "POST",
                url: `${uiOrigin}/api/update/check`,
                rawBody: updateBody,
                deviceId: browserVaultKey.id,
                enforcementGeneration: "1",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: sUpdate.bid,
                timestampS: String(nowS()),
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body: updateBody,
          }),
        ).pipe(
          Effect.provideService(
            UpdateCheck,
            UpdateCheck.of({
              status: Effect.succeed(stubStatus),
              waitingNotice: Effect.succeed(null),
              setAutoCheck: () => Effect.succeed(stubStatus),
              checkNow: Effect.succeed(stubStatus),
              dismiss: () => Effect.succeed(stubStatus),
              tick: Effect.void,
            }),
          ),
        )
        assert.strictEqual(updateRes.status, 200)

        const sReadAuth = yield* seedSess()
        const readAuthRes = yield* authenticatedPostRoute(
          (req) =>
            readAuthenticatedJson(Schema.Struct({}), req).pipe(
              Effect.as(Response.json({ ok: true })),
              Effect.orDie,
            ),
          { protectedResponse: true },
        )(
          new Request(`${uiOrigin}/api/update/check`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${sReadAuth.cv}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: browserUiKey,
                purpose: "gate.session_action",
                method: "POST",
                url: `${uiOrigin}/api/update/check`,
                rawBody: updateBody,
                deviceId: browserVaultKey.id,
                enforcementGeneration: "1",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: sReadAuth.bid,
                timestampS: String(nowS()),
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body: updateBody,
          }),
        )
        assert.strictEqual(readAuthRes.status, 200)
      }).pipe(Effect.provide(postCheckLayer))
    }),
  )

  it.live("GS-B4: enforces ordinary eligibility/pre-transmit predicates, safe activateStaged, guarded APNs cleanup, and Web Push P-256 curve validation", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserVaultKey = makeEcDeviceKey("ES384")
      const browserUiKey = makeEcDeviceKey("ES384")
      const layer = makeHarness(passkey, {
        authorizeRequest: (req) =>
          Effect.succeed(
            signDecision({
              v: 1,
              decision: "allow",
              decision_id: "ZGVjLWdzYjQtMDAwMDAwMQ",
              device_id: req.device_id,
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
              vault_id: vaultId,
              vault_origin: vaultOrigin,
            }),
          ),
      })

      yield* Effect.gen(function* () {
        yield* seedEnforced
        const sql = yield* SqlClient.SqlClient
        const fence = yield* GateFence
        const subs = yield* PushSubscriptions
        const now = yield* Clock.currentTimeMillis
        const nowSec = Math.floor(now / 1000)

        const token = yield* randomBase64Url(32)
        const tokenHash = sha256Base64Url(token)
        const bindingId = yield* randomBase64Url(16)
        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
          VALUES (${tokenHash}, ${passkey.credentialId}, ${now}, ${now + 600_000}, ${browserVaultKey.id}, ${browserUiKey.id}, ${bindingId}, 1, 1, 1, 1)
        `
        const sessionObj = {
          tokenHash,
          passkeyId: passkey.credentialId,
          expiresAt: now + 600_000,
          deviceId: browserVaultKey.id,
          uiDeviceId: browserUiKey.id,
          bindingId,
          enforcementGeneration: 1,
          deviceRevocationVersion: 1,
          globalSignoutEpoch: 1,
        }

        // 1. Web Push off-curve 87-char p256dh rejected 400 at intake!
        const cookieVal = formatGateSessionCookieV2(gateSessionKeyBytes, {
          token,
          deviceId: browserVaultKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          gateBindingId: bindingId,
        })
        if (cookieVal === undefined) {
          assert.fail("expected v2 cookie")
          return
        }
        const invalidP256Sub = JSON.stringify({
          endpoint: "https://push.invalid/offcurve",
          keys: { p256dh: "A".repeat(87), auth: "YWFhYWFhYWFhYWFhYWFhYQ" },
        })
        const badKeyRes = yield* pushSubscribe(
          new Request(`${uiOrigin}/api/push/subscribe`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${cookieVal}`,
            },
            body: invalidP256Sub,
          }),
        )
        assert.strictEqual(badKeyRes.status, 400)

        // 2. activateStaged after prior live row removed preserves exact non-null subscription_id!
        const validP256 = makeEcDeviceKey("ES256").pubB64u
        const sub1 = { endpoint: "https://push.invalid/gsb4-web", keys: { p256dh: validP256, auth: "YWFhYWFhYWFhYWFhYWFhYQ" } }
        const plan1 = yield* subs.planWebPushStage(sub1, sessionObj)
        assert.isTrue(Option.isSome(plan1))
        if (Option.isNone(plan1)) return
        yield* subs.stageWebPush({ stagedRowId: "stg-web-1", plan: plan1.value, subscription: sub1, session: sessionObj, userAgent: null })
        assert.isTrue(yield* subs.activateStaged("stg-web-1", 1, plan1.value.subscriptionId))

        // Stage rev 2 while rev 1 is live (so staged rev 2 has subscription_id = NULL initially due to UNIQUE constraint)
        const plan2 = yield* subs.planWebPushStage(sub1, sessionObj)
        assert.isTrue(Option.isSome(plan2))
        if (Option.isNone(plan2)) return
        assert.strictEqual(plan2.value.subscriptionRevision, 2)
        yield* subs.stageWebPush({ stagedRowId: "stg-web-2", plan: plan2.value, subscription: sub1, session: sessionObj, userAgent: null })
        // Delete rev 1 BEFORE Tx #3a activates rev 2 -> activateStaged MUST still populate non-null subscription_id!
        yield* subs.removeOwn({ endpoint: sub1.endpoint }, tokenHash)
        assert.isTrue(yield* subs.activateStaged("stg-web-2", 2, plan2.value.subscriptionId))
        const activeRows = yield* subs.listOrdinaryEligibleFor("approval", now)
        assert.lengthOf(activeRows, 1)
        assert.strictEqual(activeRows[0]?.subscriptionId, plan2.value.subscriptionId)

        // 3. Stale rev 1 staged row MUST NOT clobber newer live rev 2!
        yield* subs.stageWebPush({
          stagedRowId: "stg-web-stale",
          plan: { ...plan1.value, subscriptionRevision: 1 },
          subscription: sub1,
          session: sessionObj,
          userAgent: null,
        })
        assert.isFalse(yield* subs.activateStaged("stg-web-stale", 1, plan1.value.subscriptionId))
        assert.deepStrictEqual(
          yield* sql`SELECT subscription_revision FROM push_subscriptions WHERE endpoint = ${sub1.endpoint} AND status != 'staged'`,
          [{ subscription_revision: 2 }],
        )

        // 4. Ordinary eligibility & pre-transmit recheck enforce passkey_gone_at, idle seen_at, APNs relay_expires_at, and generation/epoch!
        yield* sql`UPDATE push_subscriptions SET passkey_gone_at = ${now - 1000} WHERE subscription_id = ${plan2.value.subscriptionId}`
        assert.strictEqual(
          yield* subs.recheckOrdinaryBeforeTransmit(
            {
              subscriptionId: plan2.value.subscriptionId,
              subscriptionRevision: "2",
              destinationSha256: plan2.value.destinationSha256,
              sessionHash: tokenHash,
            },
            now,
            "approval",
          ),
          "subscription_revision_stale",
        )
        assert.strictEqual(
          yield* subs.recheckOrdinaryBeforeTransmit(
            {
              subscriptionId: plan2.value.subscriptionId,
              subscriptionRevision: "2",
              destinationSha256: plan2.value.destinationSha256,
              sessionHash: tokenHash,
            },
            now,
            "lock",
          ),
          "ok",
        )
        // Clear passkey_gone_at, test idle seen_at expiry
        yield* sql`UPDATE push_subscriptions SET passkey_gone_at = NULL, seen_at = ${now - 31 * 24 * 60 * 60 * 1000} WHERE subscription_id = ${plan2.value.subscriptionId}`
        assert.strictEqual(
          yield* subs.recheckOrdinaryBeforeTransmit(
            {
              subscriptionId: plan2.value.subscriptionId,
              subscriptionRevision: "2",
              destinationSha256: plan2.value.destinationSha256,
              sessionHash: tokenHash,
            },
            now,
          ),
          "subscription_revision_stale",
        )
        // Restore seen_at, test generation mismatch against gate_meta
        yield* sql`UPDATE push_subscriptions SET seen_at = ${now} WHERE subscription_id = ${plan2.value.subscriptionId}`
        yield* fence.setMeta({ enforcementGeneration: 2 })
        assert.lengthOf(yield* subs.listOrdinaryEligibleFor("approval", now), 0)
        assert.strictEqual(
          yield* subs.recheckOrdinaryBeforeTransmit(
            {
              subscriptionId: plan2.value.subscriptionId,
              subscriptionRevision: "2",
              destinationSha256: plan2.value.destinationSha256,
              sessionHash: tokenHash,
            },
            now,
          ),
          "subscription_revision_stale",
        )
        yield* fence.setMeta({ enforcementGeneration: 1 })

        // 5. APNs relay_expires_at enforcement + guarded APNs Gone cleanup across refresh!
        const apnsKey = makeEcDeviceKey("ES256").pubB64u
        const relayToken1 = "r".repeat(120)
        const relayToken2 = "s".repeat(120)
        const apnsReg1 = { device_key: apnsKey, relay_token: relayToken1, relay_expires_at: nowSec + 3600 }
        const apnsPlan1 = yield* subs.planApnsStage(apnsReg1, sessionObj)
        assert.isTrue(Option.isSome(apnsPlan1))
        if (Option.isNone(apnsPlan1)) return
        yield* subs.stageApns({ stagedRowId: "stg-apns-1", plan: apnsPlan1.value, registration: apnsReg1, session: sessionObj, userAgent: null })
        assert.isTrue(yield* subs.activateStaged("stg-apns-1", 1, apnsPlan1.value.subscriptionId))

        // Refresh APNs to rev 2 with relayToken2
        const apnsReg2 = { device_key: apnsKey, relay_token: relayToken2, relay_expires_at: nowSec + 7200 }
        const apnsPlan2 = yield* subs.planApnsStage(apnsReg2, sessionObj)
        assert.isTrue(Option.isSome(apnsPlan2))
        if (Option.isNone(apnsPlan2)) return
        assert.strictEqual(apnsPlan2.value.subscriptionRevision, 2)
        yield* subs.stageApns({ stagedRowId: "stg-apns-2", plan: apnsPlan2.value, registration: apnsReg2, session: sessionObj, userAgent: null })
        assert.isTrue(yield* subs.activateStaged("stg-apns-2", 2, apnsPlan2.value.subscriptionId))

        // Unguarded APNs remove and stale rev-1 remove MUST NOT delete enforced rev-2 APNs row!
        yield* subs.remove({ deviceKey: apnsKey, relayToken: relayToken2 })
        yield* subs.removeGoneSecurityApns({
          deviceKey: apnsKey,
          relayToken: relayToken2,
          destinationSha256: apnsPlan2.value.destinationSha256,
          sessionHash: tokenHash,
          subscriptionRevision: 1,
        })
        assert.strictEqual(
          yield* subs.recheckOrdinaryBeforeTransmit(
            {
              subscriptionId: apnsPlan2.value.subscriptionId,
              subscriptionRevision: "2",
              destinationSha256: apnsPlan2.value.destinationSha256,
              sessionHash: tokenHash,
            },
            now,
          ),
          "ok",
        )
        // Expired relay_expires_at fails ordinary eligibility & pre-transmit recheck!
        assert.strictEqual(
          yield* subs.recheckOrdinaryBeforeTransmit(
            {
              subscriptionId: apnsPlan2.value.subscriptionId,
              subscriptionRevision: "2",
              destinationSha256: apnsPlan2.value.destinationSha256,
              sessionHash: tokenHash,
            },
            (nowSec + 8000) * 1000,
          ),
          "subscription_revision_stale",
        )
        // Exact guarded rev-2 tuple deletes cleanly!
        yield* subs.removeGoneSecurityApns({
          deviceKey: apnsKey,
          relayToken: relayToken2,
          destinationSha256: apnsPlan2.value.destinationSha256,
          sessionHash: tokenHash,
          subscriptionRevision: 2,
        })
        assert.lengthOf(yield* sql`SELECT 1 FROM push_subscriptions WHERE device_key = ${apnsKey}`, 0)
      }).pipe(Effect.provide(layer))
    }),
  )

  it.live("GS-B5: preserves sign-in exchange on forged/non-zero proof, refuses duplicate ceremony_id (409) & staged begin under enforcement, preserves ceremony on bad RelayAuthContext, and rejects superseded session cookie", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserVaultKey = makeEcDeviceKey("ES384")
      const browserUiKey = makeEcDeviceKey("ES384")
      const attackerKey = makeEcDeviceKey("ES384")
      let seq = 0
      let activeSessionHash = ""

      const layer = makeHarness(passkey, {
        authorizeRequest: (req) =>
          req.session_hash !== activeSessionHash
            ? Effect.fail(new DeviceAuthorityError({ status: 401, code: "session_ended", message: "superseded", transient: false }))
            : Effect.succeed(
                signDecision({
                  v: 1,
                  decision: "allow",
                  decision_id: "ZGVjLWdzYjUtMDAwMDAwMQ",
                  device_id: req.device_id,
                  device_revocation_version: req.device_revocation_version,
                  enforcement_generation: req.enforcement_generation,
                  expires_at_s: String(nowS() + 15),
                  fence_seq: "12",
                  global_signout_epoch: req.global_signout_epoch,
                  passkey_id: req.passkey_id,
                  purpose: req.purpose,
                  request_digest: req.request_digest,
                  session_binding_id: req.session_binding_id,
                  session_hash: req.session_hash,
                  ui_origin: uiOrigin,
                  vault_id: vaultId,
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
              fence_seq: "13",
              global_signout_epoch: req.global_signout_epoch,
              method: req.method,
              passkey_id: req.passkey_id,
              path_and_query: req.path_and_query,
              session_binding_id: req.session_binding_id,
              session_hash: req.session_hash,
              snapshot_sha256: req.snapshot_sha256,
              vault_id: vaultId,
            }),
          ),
        commitAuthorize: (req) =>
          Effect.sync(() => {
            if (req.op_kind === "signin.finish" && req.session_hash !== undefined) {
              activeSessionHash = req.session_hash
            }
            return signCommitReceipt({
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
              vault_id: vaultId,
              vault_origin: vaultOrigin,
            })
          }),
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
              fence_seq: "12",
              global_signout_epoch: req.global_signout_epoch,
              issued_at_s: String(nowS()),
              op_kind: req.op_kind,
              passkey_id: req.passkey_id,
              result_sha256: req.result_sha256,
              session_binding_id: req.session_binding_id,
              session_hash: req.session_hash,
              staged_row_id: req.staged_row_id,
              staged_row_version: req.staged_row_version,
              vault_id: vaultId,
            }),
          ),
      })

      yield* Effect.gen(function* () {
        yield* seedEnforced
        const signIns = yield* SignIns
        const ts = String(nowS())

        // 1. Pre-enforcement staged signins row refused (not_pending) by signInBegin under enforcement!
        const legacy = yield* signIns.start
        const stagedBeginErr = yield* Effect.flip(signInBegin.run({ nonce: legacy.nonce }))
        assert.strictEqual(stagedBeginErr.code, "not_pending")

        // 2. Duplicate ceremony_id returns 409 (not 500), and startSignIn exposes expires_at_s!
        const ceremonyId = yield* randomBase64Url(16)
        const txBindingId = yield* randomBase64Url(16)
        const start1 = yield* startSignIn(
          new Request(`${uiOrigin}/api/signin/start`, {
            method: "POST",
            headers: { origin: uiOrigin, "content-type": "application/json" },
            body: makeStartBody({
              signer: browserUiKey,
              ceremonyId,
              signinTxBindingId: txBindingId,
              uiBindNonceHash: "",
              timestampS: ts,
              clientNonce: yield* randomBase64Url(16),
            }),
          }),
        )
        assert.strictEqual(start1.status, 200)
        const startJson = Schema.decodeUnknownSync(
          Schema.Struct({ nonce: Schema.String, expires_at_s: Schema.String, gate_ceremony_mac: Schema.String }),
        )(yield* Effect.promise(() => start1.json()))
        assert.isTrue(Number(startJson.expires_at_s) > Number(ts))
        const signInCookieVal = extractCookie(start1, "__Host-scro-signin") ?? ""

        const dupStart = yield* startSignIn(
          new Request(`${uiOrigin}/api/signin/start`, {
            method: "POST",
            headers: { origin: uiOrigin, "content-type": "application/json" },
            body: makeStartBody({
              signer: browserUiKey,
              ceremonyId,
              signinTxBindingId: txBindingId,
              uiBindNonceHash: "",
              timestampS: ts,
              clientNonce: yield* randomBase64Url(16),
            }),
          }),
        )
        assert.strictEqual(dupStart.status, 409)

        // 3. signInFinish: bad RelayAuthContext (wrong body_sha256) refuses WITHOUT burning ceremony!
        const beginOut = Schema.decodeUnknownSync(
          Schema.Struct({ ceremony_id: Schema.String, model: Schema.Struct({ signed: Schema.Struct({ change: Schema.String }) }) }),
        )(yield* signInBegin.run({ nonce: startJson.nonce }))
        const assertion = yield* Effect.promise(() => passkey.signChange(beginOut.model.signed.change))
        const relayBodySha = sha256Hex("{}")

        const badRelayErr = yield* Effect.flip(
          signInFinish.run({ ceremony_id: beginOut.ceremony_id, assertion }).pipe(
            Effect.provideService(RelayAuthContext, {
              kind: "device_auth",
              rawBodySha256: relayBodySha,
              payload: {
                v: 1,
                auth_id: yield* randomBase64Url(16),
                body_sha256: sha256Hex("tampered"),
                ceremony_id: beginOut.ceremony_id,
                challenge_digest: sha256Base64Url(beginOut.model.signed.change),
                device_id: browserVaultKey.id,
                device_revocation_version: "1",
                enforcement_generation: "1",
                expires_at_s: String(Number(ts) + 15),
                global_signout_epoch: "1",
                issued_at_s: ts,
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
        assert.strictEqual(badRelayErr.code, "assertion_refused")

        // Genuine signInFinish still succeeds because the bad relay auth did NOT burn the ceremony!
        const relayOut = Schema.decodeUnknownSync(Schema.Struct({ code: Schema.String }))(
          yield* signInFinish.run({ ceremony_id: beginOut.ceremony_id, assertion }).pipe(
            Effect.provideService(RelayAuthContext, {
              kind: "device_auth",
              rawBodySha256: relayBodySha,
              payload: {
                v: 1,
                auth_id: yield* randomBase64Url(16),
                body_sha256: relayBodySha,
                ceremony_id: beginOut.ceremony_id,
                challenge_digest: sha256Base64Url(beginOut.model.signed.change),
                device_id: browserVaultKey.id,
                device_revocation_version: "1",
                enforcement_generation: "1",
                expires_at_s: String(Number(ts) + 15),
                global_signout_epoch: "1",
                issued_at_s: ts,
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

        // 4. Forged proof signature AND non-zero counters on POST /api/signin/finish fail 403 WITHOUT burning the sign-in row!
        const finishBody = JSON.stringify({ ceremony_id: ceremonyId, code: relayOut.code })
        const handoff = handoffBindingId(ceremonyId, sha256Base64Url(relayOut.code), txBindingId)
        const forgedProof = makeHttpV1Header({
          signer: attackerKey,
          purpose: "gate.signin_finish",
          method: "POST",
          url: `${uiOrigin}/api/signin/finish`,
          rawBody: finishBody,
          deviceId: browserVaultKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "0",
          globalSignoutEpoch: "0",
          sessionBindingId: handoff,
          timestampS: ts,
          requestNonce: yield* randomBase64Url(16),
        })
        const forgedRes = yield* finishSignIn(
          new Request(`${uiOrigin}/api/signin/finish`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-signin=${signInCookieVal}`,
              "x-scro-device-proof": forgedProof,
            },
            body: finishBody,
          }),
        )
        assert.strictEqual(forgedRes.status, 403)

        const nonZeroCounterProof = makeHttpV1Header({
          signer: browserUiKey,
          purpose: "gate.signin_finish",
          method: "POST",
          url: `${uiOrigin}/api/signin/finish`,
          rawBody: finishBody,
          deviceId: browserVaultKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          sessionBindingId: handoff,
          timestampS: ts,
          requestNonce: yield* randomBase64Url(16),
        })
        const nonZeroRes = yield* finishSignIn(
          new Request(`${uiOrigin}/api/signin/finish`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-signin=${signInCookieVal}`,
              "x-scro-device-proof": nonZeroCounterProof,
            },
            body: finishBody,
          }),
        )
        assert.strictEqual(nonZeroRes.status, 403)

        // Genuine sign-in with K_ui + ("0", "0", device_id: null) STILL succeeds 200!
        const genuineProof = makeHttpV1Header({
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
          timestampS: ts,
          requestNonce: yield* randomBase64Url(16),
        })
        const genuineRes = yield* finishSignIn(
          new Request(`${uiOrigin}/api/signin/finish`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-signin=${signInCookieVal}`,
              "x-scro-device-proof": genuineProof,
            },
            body: finishBody,
          }),
        )
        assert.strictEqual(genuineRes.status, 200)
        const sessionCookie1 = extractCookie(genuineRes, "__Host-scro-session") ?? ""
        const binding1 = Schema.decodeUnknownSync(
          Schema.Struct({ ok: Schema.Literal(true), sessionBinding: Schema.Struct({ gate_binding_id: Schema.String }) }),
        )(yield* Effect.promise(() => genuineRes.json())).sessionBinding

        // 5. A newer sign-in for the same (device_id, ui_device_id) supersedes session 1 -> session 1 fails closed 401!
        const ceremonyId2 = yield* randomBase64Url(16)
        const txBindingId2 = yield* randomBase64Url(16)
        const start2 = yield* startSignIn(
          new Request(`${uiOrigin}/api/signin/start`, {
            method: "POST",
            headers: { origin: uiOrigin, "content-type": "application/json" },
            body: makeStartBody({
              signer: browserUiKey,
              ceremonyId: ceremonyId2,
              signinTxBindingId: txBindingId2,
              uiBindNonceHash: "",
              timestampS: ts,
              clientNonce: yield* randomBase64Url(16),
            }),
          }),
        )
        const startJson2 = Schema.decodeUnknownSync(Schema.Struct({ nonce: Schema.String }))(
          yield* Effect.promise(() => start2.json()),
        )
        const signInCookie2 = extractCookie(start2, "__Host-scro-signin") ?? ""
        const beginOut2 = Schema.decodeUnknownSync(
          Schema.Struct({ ceremony_id: Schema.String, model: Schema.Struct({ signed: Schema.Struct({ change: Schema.String }) }) }),
        )(yield* signInBegin.run({ nonce: startJson2.nonce }))
        const assertion2 = yield* Effect.promise(() => passkey.signChange(beginOut2.model.signed.change))
        const relayOut2 = Schema.decodeUnknownSync(Schema.Struct({ code: Schema.String }))(
          yield* signInFinish.run({ ceremony_id: beginOut2.ceremony_id, assertion: assertion2 }).pipe(
            Effect.provideService(RelayAuthContext, {
              kind: "device_auth",
              rawBodySha256: relayBodySha,
              payload: {
                v: 1,
                auth_id: yield* randomBase64Url(16),
                body_sha256: relayBodySha,
                ceremony_id: beginOut2.ceremony_id,
                challenge_digest: sha256Base64Url(beginOut2.model.signed.change),
                device_id: browserVaultKey.id,
                device_revocation_version: "1",
                enforcement_generation: "1",
                expires_at_s: String(Number(ts) + 15),
                global_signout_epoch: "1",
                issued_at_s: ts,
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
        const finishBody2 = JSON.stringify({ ceremony_id: ceremonyId2, code: relayOut2.code })
        const handoff2 = handoffBindingId(ceremonyId2, sha256Base64Url(relayOut2.code), txBindingId2)
        const finishRes2 = yield* finishSignIn(
          new Request(`${uiOrigin}/api/signin/finish`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-signin=${signInCookie2}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: browserUiKey,
                purpose: "gate.signin_finish",
                method: "POST",
                url: `${uiOrigin}/api/signin/finish`,
                rawBody: finishBody2,
                deviceId: null,
                enforcementGeneration: "1",
                deviceRevocationVersion: "0",
                globalSignoutEpoch: "0",
                sessionBindingId: handoff2,
                timestampS: ts,
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body: finishBody2,
          }),
        )
        assert.strictEqual(finishRes2.status, 200)

        // Superseded session 1 cookie fails closed 401!
        const supersededRead = yield* listPasskeys(
          new Request(`${uiOrigin}/api/passkeys`, {
            headers: {
              cookie: `__Host-scro-session=${sessionCookie1}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: browserUiKey,
                purpose: "gate.read",
                method: "GET",
                url: `${uiOrigin}/api/passkeys`,
                rawBody: "",
                deviceId: browserVaultKey.id,
                enforcementGeneration: "1",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: binding1.gate_binding_id,
                timestampS: ts,
                requestNonce: yield* randomBase64Url(16),
              }),
            },
          }),
        )
        assert.strictEqual(supersededRead.status, 401)
      }).pipe(Effect.provide(layer))
    }),
  )

  it.live("Stream 2 addendum: retires superseded session & ordinary push locally (preserving security push), resumes durable prepared tuples on lost replies, and keeps planned subscription_id when prior live row vanishes", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserVaultKey = makeEcDeviceKey("ES384")
      const browserUiKey = makeEcDeviceKey("ES384")
      let seq = 0
      let commitAuthorizeMode: "ok" | "transient_before_commit" | "lost_reply_after_commit" = "ok"
      let checkLiveCommitMode: "allow" | "transient_503" | "revoked_409" = "allow"
      let checkLiveCommitCalls = 0
      const proxyCommitted = new Map<
        string,
        {
          readonly auth_id: string
          readonly body_sha256: string
          readonly ceremony_id: string
          readonly commit_seq: string
          readonly receipt: CommitAuthorizeReceiptPayload & { readonly mac: string }
        }
      >()
      const authorizeCalls: Array<{
        readonly commit_id: string
        readonly auth_id: string
        readonly body_sha256: string
        readonly ceremony_id: string
      }> = []

      const layer = makeHarness(passkey, {
        commitReconcile: () =>
          Effect.succeed({
            ok: true as const,
            vault_id: vaultId,
            enforcement_mode: "enforced" as const,
            enforcement_generation: "1",
            global_signout_epoch: "1",
            fence_seq: "20",
            gc_floor_commit_seq: "0",
            gc_floor_digest_chain: commitChainGenesis(vaultId),
            contiguous_acked_commit_seq: "0",
            unacked_class1_redos: [],
            unacked_terminal_gaps: [],
            retired_class2_entries: [],
            generation_boundaries: [],
            pending_acks: [],
            all_acks_recorded: true,
          }),
        authorizeRequest: (req) =>
          Effect.succeed(
            signDecision({
              v: 1,
              decision: "allow",
              decision_id: Buffer.from(`dec-s2a-${String(++seq).padStart(8, "0")}`).toString("base64url"),
              device_id: req.device_id,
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
              vault_id: vaultId,
              vault_origin: vaultOrigin,
            }),
          ),
        commitAuthorize: (req) => {
          authorizeCalls.push({
            commit_id: req.commit_id,
            auth_id: req.auth_id,
            body_sha256: req.body_sha256,
            ceremony_id: req.ceremony_id,
          })
          if (commitAuthorizeMode === "transient_before_commit") {
            return Effect.fail(
              new DeviceAuthorityError({ status: 503, code: "fence_uncertain", message: "lost before commit", transient: true }),
            )
          }
          const existing = proxyCommitted.get(req.commit_id)
          if (existing !== undefined) {
            if (
              existing.auth_id !== req.auth_id ||
              existing.body_sha256 !== req.body_sha256 ||
              existing.ceremony_id !== req.ceremony_id
            ) {
              return Effect.fail(
                new DeviceAuthorityError({ status: 409, code: "commit_id_conflict", message: "tuple mismatch", transient: false }),
              )
            }
            return Effect.succeed(existing.receipt)
          }
          const commitSeq = String(++seq)
          const receipt = signCommitReceipt({
            v: 1,
            status: "authorized",
            auth_id: req.auth_id,
            body_sha256: req.body_sha256,
            ceremony_id: req.ceremony_id,
            commit_class: req.commit_class,
            commit_id: req.commit_id,
            commit_seq: commitSeq,
            committed_fence_seq: "12",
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
            vault_id: vaultId,
            vault_origin: vaultOrigin,
          })
          proxyCommitted.set(req.commit_id, {
            auth_id: req.auth_id,
            body_sha256: req.body_sha256,
            ceremony_id: req.ceremony_id,
            commit_seq: commitSeq,
            receipt,
          })
          if (commitAuthorizeMode === "lost_reply_after_commit") {
            return Effect.fail(
              new DeviceAuthorityError({ status: 503, code: "fence_uncertain", message: "lost after commit", transient: true }),
            )
          }
          return Effect.succeed(receipt)
        },
        checkLiveCommit: (req) => {
          checkLiveCommitCalls++
          if (checkLiveCommitMode === "transient_503") {
            return Effect.fail(
              new DeviceAuthorityError({ status: 503, code: "fence_uncertain", message: "transient", transient: true }),
            )
          }
          if (checkLiveCommitMode === "revoked_409") {
            return Effect.fail(
              new DeviceAuthorityError({ status: 409, code: "device_revoked", message: "revoked", transient: false }),
            )
          }
          return Effect.succeed(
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
              fence_seq: "13",
              global_signout_epoch: req.global_signout_epoch,
              issued_at_s: String(nowS()),
              op_kind: req.op_kind,
              passkey_id: req.passkey_id,
              result_sha256: req.result_sha256,
              session_binding_id: req.session_binding_id,
              session_hash: req.session_hash,
              staged_row_id: req.staged_row_id,
              staged_row_version: req.staged_row_version,
              vault_id: vaultId,
            }),
          )
        },
      })

      yield* Effect.gen(function* () {
        yield* seedEnforced
        const sql = yield* SqlClient.SqlClient
        const sessions = yield* Sessions
        const subs = yield* PushSubscriptions
        const fence = yield* GateFence
        const ts = String(nowS())

        const makeWebPushKeys = () => ({
          p256dh: makeEcDeviceKey("ES256").pubB64u,
          auth: "YWFhYWFhYWFhYWFhYWFhYQ",
        })
        const relayBodySha = sha256Hex('{"relay":"signin"}')

        // Helper to complete enforced sign-in through startSignIn -> signInBegin -> signInFinish -> finishSignIn.
        const startAndRelaySignIn = (bindNonce: string) =>
          Effect.gen(function* () {
            const ceremonyId = yield* randomBase64Url(16)
            const txBindingId = yield* randomBase64Url(16)
            const startRes = yield* startSignIn(
              new Request(`${uiOrigin}/api/signin/start`, {
                method: "POST",
                headers: { origin: uiOrigin, "content-type": "application/json" },
                body: makeStartBody({
                  signer: browserUiKey,
                  ceremonyId,
                  signinTxBindingId: txBindingId,
                  uiBindNonceHash: sha256Base64Url(bindNonce),
                  timestampS: ts,
                  clientNonce: yield* randomBase64Url(16),
                }),
              }),
            )
            assert.strictEqual(startRes.status, 200)
            const signInCookieVal = extractCookie(startRes, "__Host-scro-signin")
            assert.isDefined(signInCookieVal)
            const startBody = Schema.decodeUnknownSync(Schema.Struct({ nonce: Schema.String }))(
              yield* Effect.promise(() => startRes.json()),
            )
            const beginRes = Schema.decodeUnknownSync(
              Schema.Struct({
                ceremony_id: Schema.String,
                model: Schema.Struct({ signed: Schema.Struct({ change: Schema.String }) }),
              }),
            )(yield* signInBegin.run({ nonce: startBody.nonce }))
            const assertion = yield* Effect.promise(() => passkey.signChange(beginRes.model.signed.change))
            const relayOut = Schema.decodeUnknownSync(Schema.Struct({ code: Schema.String }))(
              yield* signInFinish.run({ ceremony_id: beginRes.ceremony_id, assertion }).pipe(
                Effect.provideService(RelayAuthContext, {
                  kind: "device_auth",
                  rawBodySha256: relayBodySha,
                  payload: {
                    v: 1,
                    auth_id: yield* randomBase64Url(16),
                    body_sha256: relayBodySha,
                    ceremony_id: beginRes.ceremony_id,
                    challenge_digest: sha256Base64Url(beginRes.model.signed.change),
                    device_id: browserVaultKey.id,
                    device_revocation_version: "1",
                    enforcement_generation: "1",
                    expires_at_s: String(Number(ts) + 15),
                    global_signout_epoch: "1",
                    issued_at_s: ts,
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
            return {
              signInCookieVal: signInCookieVal ?? "",
              ceremonyId,
              txBindingId,
              code: relayOut.code,
            }
          })

        // -----------------------------------------------------------------
        // 1. Bullet 1: Replacement sign-in atomically retires superseded session S1 & its ordinary push
        //    while preserving retained security-notice subscription + exact original expiry!
        // -----------------------------------------------------------------
        const si1 = yield* startAndRelaySignIn("bind-s2-1")
        const finishBody1 = JSON.stringify({ ceremony_id: si1.ceremonyId, code: si1.code })
        const handoff1 = handoffBindingId(si1.ceremonyId, sha256Base64Url(si1.code), si1.txBindingId)
        const finishRes1 = yield* finishSignIn(
          new Request(`${uiOrigin}/api/signin/finish`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-signin=${si1.signInCookieVal}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: browserUiKey,
                purpose: "gate.signin_finish",
                method: "POST",
                url: `${uiOrigin}/api/signin/finish`,
                rawBody: finishBody1,
                deviceId: null,
                enforcementGeneration: "1",
                deviceRevocationVersion: "0",
                globalSignoutEpoch: "0",
                sessionBindingId: handoff1,
                timestampS: ts,
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body: finishBody1,
          }),
        )
        assert.strictEqual(finishRes1.status, 200)
        const sessionCookie1 = extractCookie(finishRes1, "__Host-scro-session") ?? ""
        const parsedFinish1: { sessionBinding: { gate_binding_id: string } } = yield* Effect.promise(() => finishRes1.json())
        const s1Rows = yield* sql`SELECT token_hash FROM sessions WHERE binding_id = ${parsedFinish1.sessionBinding.gate_binding_id}`
        assert.lengthOf(s1Rows, 1)
        const s1Hash = String(s1Rows[0]?.token_hash)

        // Register an active Web Push subscription under S1 and record its exact original seen_at.
        const wpKeys1 = makeWebPushKeys()
        const wpBody1 = JSON.stringify({ endpoint: "https://push.example/s2-addendum-wp", keys: wpKeys1 })
        const wpRes1 = yield* pushSubscribe(
          new Request(`${uiOrigin}/api/push/subscribe`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${sessionCookie1}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: browserUiKey,
                purpose: "gate.push_write",
                method: "POST",
                url: `${uiOrigin}/api/push/subscribe`,
                rawBody: wpBody1,
                deviceId: browserVaultKey.id,
                enforcementGeneration: "1",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: parsedFinish1.sessionBinding.gate_binding_id,
                timestampS: ts,
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body: wpBody1,
          }),
        )
        assert.strictEqual(wpRes1.status, 200)
        const wpSeenBefore = yield* sql`SELECT seen_at, ordinary_eligible, status FROM push_subscriptions WHERE endpoint = 'https://push.example/s2-addendum-wp'`
        assert.strictEqual(wpSeenBefore[0]?.ordinary_eligible, 1)
        assert.strictEqual(wpSeenBefore[0]?.status, "active")
        const origSeenAt = wpSeenBefore[0]?.seen_at

        // Seed one-component overlap controls & unrelated device session + active ordinary push subscriptions:
        // (a) same device_id, different ui_device_id; (b) different device_id, same ui_device_id; (c) unrelated pair!
        const overlapNow = yield* Clock.currentTimeMillis
        const otherUiKey = makeEcDeviceKey("ES384")
        const otherDevKey = makeEcDeviceKey("ES384")
        const unrelatedDevKey = makeEcDeviceKey("ES384")
        const unrelatedUiKey = makeEcDeviceKey("ES384")
        const overlapControls = [
          {
            hash: "s_same_dev_diff_ui",
            devId: browserVaultKey.id,
            uiId: otherUiKey.id,
            bindId: "YmluZC1zYW1lLWRldi0wMQ",
            subId: "c3ViLXNhbWUtZGV2LTAwMQ",
            endpoint: "https://push.example/overlap-same-dev",
          },
          {
            hash: "s_diff_dev_same_ui",
            devId: otherDevKey.id,
            uiId: browserUiKey.id,
            bindId: "YmluZC1zYW1lLXVpLTAwMQ",
            subId: "c3ViLXNhbWUtdWktMDAwMQ",
            endpoint: "https://push.example/overlap-same-ui",
          },
          {
            hash: "s_unrelated_pair",
            devId: unrelatedDevKey.id,
            uiId: unrelatedUiKey.id,
            bindId: "YmluZC11bnJlbGF0ZWQtMQ",
            subId: "c3ViLXVucmVsYXRlZC0wMQ",
            endpoint: "https://push.example/unrelated-pair",
          },
          {
            hash: "s_same_dev_null_ui",
            devId: browserVaultKey.id,
            uiId: null,
            bindId: "YmluZC1udWxsLXVpLTAwMQ",
            subId: "c3ViLW51bGwtdWktMDAwMQ",
            endpoint: "https://push.example/overlap-null-ui",
          },
          {
            hash: "s_null_dev_same_ui",
            devId: null,
            uiId: browserUiKey.id,
            bindId: "YmluZC1udWxsLWRldi0wMQ",
            subId: null,
            endpoint: null,
          },
        ] as const
        for (const ctrl of overlapControls) {
          yield* sql`
            INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
            VALUES (${ctrl.hash}, ${passkey.credentialId}, ${overlapNow}, ${overlapNow + 600_000}, ${ctrl.devId}, ${ctrl.uiId}, ${ctrl.bindId}, 1, 1, 1, 1)
          `
          if (ctrl.subId !== null && ctrl.endpoint !== null && ctrl.devId !== null) {
            const k = makeWebPushKeys()
            yield* sql`
              INSERT INTO push_subscriptions (subscription_id, endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, device_id, session_binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, ordinary_eligible, subscription_revision, destination_sha256, status)
              VALUES (${ctrl.subId}, ${ctrl.endpoint}, ${k.p256dh}, ${k.auth}, ${ctrl.hash}, ${passkey.credentialId}, ${overlapNow}, ${overlapNow}, ${ctrl.devId}, ${ctrl.bindId}, 1, 1, 1, 1, 1, ${sha256Hex(ctrl.endpoint)}, 'active')
            `
          }
        }

        // -----------------------------------------------------------------
        // 2. Bullet 2 (sign-in prepared retry + different raw body refusal + exact retry):
        //    Sign-in S2 fails transient 503 BEFORE Proxy commits -> different raw body returns 409
        //    with ZERO Proxy call, then exact raw body succeeds AND atomically retires S1!
        // -----------------------------------------------------------------
        const si2 = yield* startAndRelaySignIn("bind-s2-2")
        const finishBody2 = JSON.stringify({ ceremony_id: si2.ceremonyId, code: si2.code })
        const finishBody2Different = `{ "ceremony_id" : ${JSON.stringify(si2.ceremonyId)} , "code" : ${JSON.stringify(si2.code)} }`
        const handoff2 = handoffBindingId(si2.ceremonyId, sha256Base64Url(si2.code), si2.txBindingId)
        const sendFinish2 = (rawBody: string) =>
          Effect.gen(function* () {
            return yield* finishSignIn(
              new Request(`${uiOrigin}/api/signin/finish`, {
                method: "POST",
                headers: {
                  origin: uiOrigin,
                  "content-type": "application/json",
                  cookie: `__Host-scro-signin=${si2.signInCookieVal}`,
                  "x-scro-device-proof": makeHttpV1Header({
                    signer: browserUiKey,
                    purpose: "gate.signin_finish",
                    method: "POST",
                    url: `${uiOrigin}/api/signin/finish`,
                    rawBody,
                    deviceId: null,
                    enforcementGeneration: "1",
                    deviceRevocationVersion: "0",
                    globalSignoutEpoch: "0",
                    sessionBindingId: handoff2,
                    timestampS: ts,
                    requestNonce: yield* randomBase64Url(16),
                  }),
                },
                body: rawBody,
              }),
            )
          })

        commitAuthorizeMode = "transient_before_commit"
        const s2Fail503 = yield* sendFinish2(finishBody2)
        assert.strictEqual(s2Fail503.status, 503)
        const callsAfterFirstAttempt = authorizeCalls.length
        const firstSignInCall = authorizeCalls[callsAfterFirstAttempt - 1]

        // Different raw sign-in body against existing prepared commit -> explicit 409 refusal, ZERO Proxy call!
        commitAuthorizeMode = "ok"
        const s2BadBody409 = yield* sendFinish2(finishBody2Different)
        assert.strictEqual(s2BadBody409.status, 409)
        assert.strictEqual(authorizeCalls.length, callsAfterFirstAttempt)
        assert.isUndefined(extractCookie(s2BadBody409, "__Host-scro-session"))

        // Exact retry with original raw sign-in body sends exact original (commit_id, auth_id, body_sha256, ceremony_id) and succeeds!
        const s2Ok = yield* sendFinish2(finishBody2)
        assert.strictEqual(s2Ok.status, 200)
        const secondSignInCall = authorizeCalls[authorizeCalls.length - 1]
        assert.deepStrictEqual(secondSignInCall, firstSignInCall)
        const sessionCookie2 = extractCookie(s2Ok, "__Host-scro-session") ?? ""
        const parsedFinish2: { sessionBinding: { gate_binding_id: string } } = yield* Effect.promise(() => s2Ok.json())

        // Verify Bullet 1 + exact-pair supersession locally (ZERO remote refusal mock!):
        // - Old S1 (exact pair) deleted locally; GET /api/session with S1 cookie -> signedIn: false!
        // - S1's ordinary push is ended (ordinary_eligible = 0, status = 'ended'), while retained security-notice
        //   subscription + exact original seen_at are PRESERVED!
        // - One-component overlaps (same device_id/diff ui_device_id, diff device_id/same ui_device_id) AND
        //   unrelated device sessions + their ordinary push subscriptions remain LIVE!
        // - Replacement S2 GET /api/session -> signedIn: true!
        assert.lengthOf(yield* sql`SELECT * FROM sessions WHERE token_hash = ${s1Hash}`, 0)
        const oldStatusRes = yield* sessionStatus(
          new Request(`${uiOrigin}/api/session`, { headers: { cookie: `__Host-scro-session=${sessionCookie1}` } }),
        )
        const oldStatus: { signedIn: boolean; sessionBinding: unknown } = yield* Effect.promise(() => oldStatusRes.json())
        assert.isFalse(oldStatus.signedIn)
        assert.isNull(oldStatus.sessionBinding)
        const newStatusRes = yield* sessionStatus(
          new Request(`${uiOrigin}/api/session`, { headers: { cookie: `__Host-scro-session=${sessionCookie2}` } }),
        )
        const newStatus: { signedIn: boolean; sessionBinding: { gate_binding_id: string } | null } = yield* Effect.promise(
          () => newStatusRes.json(),
        )
        assert.isTrue(newStatus.signedIn)
        assert.strictEqual(newStatus.sessionBinding?.gate_binding_id, parsedFinish2.sessionBinding.gate_binding_id)
        const ordinaryAfterSupersede = yield* subs.listOrdinaryEligibleFor("approval")
        assert.deepStrictEqual(
          ordinaryAfterSupersede.map((r) => r.sessionHash).sort(),
          ["s_diff_dev_same_ui", "s_same_dev_diff_ui", "s_same_dev_null_ui", "s_unrelated_pair"],
        )
        for (const ctrl of overlapControls) {
          assert.deepStrictEqual(
            yield* sql`SELECT published FROM sessions WHERE token_hash = ${ctrl.hash}`,
            [{ published: 1 }],
          )
        }
        // Supported null-identifier staged activations MUST NOT retire any existing published session or ordinary push!
        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published, staged_row_id)
          VALUES ('s_staged_null_ui', ${passkey.credentialId}, ${overlapNow}, ${overlapNow + 600_000}, ${browserVaultKey.id}, NULL, 'YmluZC1zdGctbnVsbC11aQ', 1, 1, 1, 0, 'stg_null_ui_1')
        `
        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published, staged_row_id)
          VALUES ('s_staged_null_dev', ${passkey.credentialId}, ${overlapNow}, ${overlapNow + 600_000}, NULL, ${browserUiKey.id}, 'YmluZC1zdGctbnVsbC1kdg', 1, 1, 1, 0, 'stg_null_dev_1')
        `
        assert.isTrue(yield* sessions.activateStaged("stg_null_ui_1"))
        assert.isTrue(yield* sessions.activateStaged("stg_null_dev_1"))
        // Verify S2, all overlap/null controls, and all their ordinary push rows stay completely untouched!
        const s2StillLiveRes = yield* sessionStatus(
          new Request(`${uiOrigin}/api/session`, { headers: { cookie: `__Host-scro-session=${sessionCookie2}` } }),
        )
        const s2StillLive: { signedIn: boolean } = yield* Effect.promise(() => s2StillLiveRes.json())
        assert.isTrue(s2StillLive.signedIn)
        assert.deepStrictEqual(
          (yield* subs.listOrdinaryEligibleFor("approval")).map((r) => r.sessionHash).sort(),
          ["s_diff_dev_same_ui", "s_same_dev_diff_ui", "s_same_dev_null_ui", "s_unrelated_pair"],
        )
        for (const ctrl of overlapControls) {
          assert.deepStrictEqual(
            yield* sql`SELECT published FROM sessions WHERE token_hash = ${ctrl.hash}`,
            [{ published: 1 }],
          )
        }
        const wpAfterSupersede = yield* sql`SELECT seen_at, ordinary_eligible, status FROM push_subscriptions WHERE endpoint = 'https://push.example/s2-addendum-wp'`
        assert.strictEqual(wpAfterSupersede[0]?.ordinary_eligible, 0)
        assert.strictEqual(wpAfterSupersede[0]?.status, "ended")
        assert.strictEqual(wpAfterSupersede[0]?.seen_at, origSeenAt)
        const secRecipients = yield* subs.listSecurityNoticeRecipients
        assert.isTrue(secRecipients.some((r) => r.device._tag === "WebPush" && r.device.subscription.endpoint === "https://push.example/s2-addendum-wp"))

        // -----------------------------------------------------------------
        // 3. Bullet 2 (lost-reply AFTER Proxy ALREADY committed on BOTH Class 2 and Class 1):
        //    Fresh retry authId/ceremonyId MUST resume persisted durable (auth_id, body_sha256, ceremony_id)!
        // -----------------------------------------------------------------
        const apnsDevKey = makeEcDeviceKey("ES256").pubB64u
        const apnsBody1 = JSON.stringify({
          device_key: apnsDevKey,
          relay_token: "a".repeat(120),
          relay_expires_at: nowS() + 7200,
        })
        const sendApns = (rawBody: string) =>
          Effect.gen(function* () {
            return yield* pushApnsRegister(
              new Request(`${uiOrigin}/api/push/apns`, {
                method: "POST",
                headers: {
                  origin: uiOrigin,
                  "content-type": "application/json",
                  cookie: `__Host-scro-session=${sessionCookie2}`,
                  "x-scro-device-proof": makeHttpV1Header({
                    signer: browserUiKey,
                    purpose: "gate.push_write",
                    method: "POST",
                    url: `${uiOrigin}/api/push/apns`,
                    rawBody,
                    deviceId: browserVaultKey.id,
                    enforcementGeneration: "1",
                    deviceRevocationVersion: "1",
                    globalSignoutEpoch: "1",
                    sessionBindingId: parsedFinish2.sessionBinding.gate_binding_id,
                    timestampS: ts,
                    requestNonce: yield* randomBase64Url(16),
                  }),
                },
                body: rawBody,
              }),
            )
          })
        // First APNs attempt: Proxy commits, reply lost (503) while pending_commits is still `prepared`!
        commitAuthorizeMode = "lost_reply_after_commit"
        const apnsLost1 = yield* sendApns(apnsBody1)
        assert.strictEqual(apnsLost1.status, 503)
        const apnsFirstCall = authorizeCalls[authorizeCalls.length - 1]
        // Exact retry resumes durable (commit_id, auth_id, body_sha256, ceremony_id) -> Proxy idempotent receipt succeeds!
        commitAuthorizeMode = "ok"
        const apnsRetryOk = yield* sendApns(apnsBody1)
        assert.strictEqual(apnsRetryOk.status, 200)
        const apnsSecondCall = authorizeCalls[authorizeCalls.length - 1]
        assert.deepStrictEqual(apnsSecondCall, apnsFirstCall)
        const apnsOut1: { subscription_id: string; subscription_revision: string } = yield* Effect.promise(() =>
          apnsRetryOk.json(),
        )
        assert.strictEqual(apnsOut1.subscription_revision, "1")

        // Also verify Class 1 executeClass1Commit resumes durable prepared (auth_id, body_sha256, ceremony_id) on lost-reply retry!
        const c1CommitId = "Y210LWMxLWxvc3QtMDE"
        const c1BodySha = sha256Hex('{"decision":"approve"}')
        const c1Payload = '{"approval_id":"apr_Lost1","decision":"approve"}'
        const c1PayloadSha = sha256Hex(c1Payload)
        commitAuthorizeMode = "lost_reply_after_commit"
        const c1LostErr = yield* Effect.flip(
          fence.executeClass1Commit({
            commitId: c1CommitId,
            targetScope: "approval:apr_Lost1",
            opKind: "approval.finish",
            purpose: "relay.finish:approval.finish",
            relayName: "approval.finish",
            authId: "YXV0aC1jMS1vcmlnLTAx",
            bodySha256: c1BodySha,
            payloadJson: c1Payload,
            payloadSha256: c1PayloadSha,
            deviceId: browserVaultKey.id,
            deviceRevocationVersion: "1",
            globalSignoutEpoch: "1",
            passkeyId: passkey.credentialId,
            ceremonyId: "Y2VyLWMxLW9yaWctMDE",
            applyEffect: Effect.succeed({ ok: true }),
            serializeResult: JSON.stringify,
            deserializeResult: (raw) => JSON.parse(raw),
          }),
        )
        assert.strictEqual(c1LostErr.status, 503)
        const c1FirstCall = authorizeCalls[authorizeCalls.length - 1]
        commitAuthorizeMode = "ok"
        // Retry with different authId/ceremonyId resumes persisted durable tuple -> Proxy idempotent receipt matches!
        yield* fence.executeClass1Commit({
          commitId: c1CommitId,
          targetScope: "approval:apr_Lost1",
          opKind: "approval.finish",
          purpose: "relay.finish:approval.finish",
          relayName: "approval.finish",
          authId: "YXV0aC1jMS1yZXRyeS0y",
          bodySha256: c1BodySha,
          payloadJson: c1Payload,
          payloadSha256: c1PayloadSha,
          deviceId: browserVaultKey.id,
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          passkeyId: passkey.credentialId,
          ceremonyId: "Y2VyLWMxLXJldHJ5LTAy",
          applyEffect: Effect.succeed({ ok: true }),
          serializeResult: JSON.stringify,
          deserializeResult: (raw) => JSON.parse(raw),
        })
        assert.deepStrictEqual(authorizeCalls[authorizeCalls.length - 1], c1FirstCall)

        // -----------------------------------------------------------------
        // 4. Bullet 3: Renewal left staged retains exact planned subscription_id when prior live row
        //    disappears before retry (tested for BOTH Web Push and APNs, plus terminal refusal path)!
        // -----------------------------------------------------------------
        // 4a. Web Push: register live rev 1 under S2, stage renewal rev 2 (transient 503), delete live rev 1, retry -> exact same subscription_id & rev 2!
        const wp2KeysInit = makeWebPushKeys()
        const wp2Endpoint = "https://push.example/s2-addendum-wp2"
        const sendWp2 = (keys: { readonly p256dh: string; readonly auth: string }) =>
          Effect.gen(function* () {
            const body = JSON.stringify({ endpoint: wp2Endpoint, keys })
            return yield* pushSubscribe(
              new Request(`${uiOrigin}/api/push/subscribe`, {
                method: "POST",
                headers: {
                  origin: uiOrigin,
                  "content-type": "application/json",
                  cookie: `__Host-scro-session=${sessionCookie2}`,
                  "x-scro-device-proof": makeHttpV1Header({
                    signer: browserUiKey,
                    purpose: "gate.push_write",
                    method: "POST",
                    url: `${uiOrigin}/api/push/subscribe`,
                    rawBody: body,
                    deviceId: browserVaultKey.id,
                    enforcementGeneration: "1",
                    deviceRevocationVersion: "1",
                    globalSignoutEpoch: "1",
                    sessionBindingId: parsedFinish2.sessionBinding.gate_binding_id,
                    timestampS: ts,
                    requestNonce: yield* randomBase64Url(16),
                  }),
                },
                body,
              }),
            )
          })
        const wp2LiveRes = yield* sendWp2(wp2KeysInit)
        assert.strictEqual(wp2LiveRes.status, 200)
        const wp2Live: { subscription_id: string; subscription_revision: string } = yield* Effect.promise(() =>
          wp2LiveRes.json(),
        )
        assert.strictEqual(wp2Live.subscription_revision, "1")

        const wp2KeysRenew = makeWebPushKeys()
        checkLiveCommitMode = "transient_503"
        const wp2StagedRes = yield* sendWp2(wp2KeysRenew)
        assert.strictEqual(wp2StagedRes.status, 503)
        // Remove prior live rev 1 row between staging and retry!
        yield* sql`DELETE FROM push_subscriptions WHERE endpoint = ${wp2Endpoint} AND status != 'staged'`
        // Staged row STILL holds exact planned subscription_id!
        assert.deepStrictEqual(
          yield* sql`SELECT subscription_id, subscription_revision, status FROM push_subscriptions WHERE endpoint = ${wp2Endpoint}`,
          [{ subscription_id: wp2Live.subscription_id, subscription_revision: 2, status: "staged" }],
        )
        // Retry succeeds with EXACT same planned subscription_id & rev 2 (ZERO silent re-creation)!
        checkLiveCommitMode = "allow"
        const wp2RetryRes = yield* sendWp2(wp2KeysRenew)
        assert.strictEqual(wp2RetryRes.status, 200)
        const wp2Retry: { subscription_id: string; subscription_revision: string } = yield* Effect.promise(() =>
          wp2RetryRes.json(),
        )
        assert.strictEqual(wp2Retry.subscription_id, wp2Live.subscription_id)
        assert.strictEqual(wp2Retry.subscription_revision, "2")
        assert.deepStrictEqual(
          yield* sql`SELECT subscription_id, subscription_revision, status, ordinary_eligible FROM push_subscriptions WHERE endpoint = ${wp2Endpoint}`,
          [{ subscription_id: wp2Live.subscription_id, subscription_revision: 2, status: "active", ordinary_eligible: 1 }],
        )

        // 4b. APNs: stage renewal rev 2 (transient 503), delete live rev 1, retry -> exact same subscription_id & rev 2!
        const apnsBodyRenew = JSON.stringify({
          device_key: apnsDevKey,
          relay_token: "b".repeat(120),
          relay_expires_at: nowS() + 7200,
        })
        checkLiveCommitMode = "transient_503"
        const apnsStagedRes = yield* sendApns(apnsBodyRenew)
        assert.strictEqual(apnsStagedRes.status, 503)
        yield* sql`DELETE FROM push_subscriptions WHERE device_key = ${apnsDevKey} AND status != 'staged'`
        assert.deepStrictEqual(
          yield* sql`SELECT subscription_id, subscription_revision, status FROM push_subscriptions WHERE device_key = ${apnsDevKey}`,
          [{ subscription_id: apnsOut1.subscription_id, subscription_revision: 2, status: "staged" }],
        )
        checkLiveCommitMode = "allow"
        const apnsRenewOk = yield* sendApns(apnsBodyRenew)
        assert.strictEqual(apnsRenewOk.status, 200)
        const apnsOut2: { subscription_id: string; subscription_revision: string } = yield* Effect.promise(() =>
          apnsRenewOk.json(),
        )
        assert.strictEqual(apnsOut2.subscription_id, apnsOut1.subscription_id)
        assert.strictEqual(apnsOut2.subscription_revision, "2")

        // -----------------------------------------------------------------
        // 5. Repo 4c1c55a1 Item 2: Operation-specific Web Push & APNs startup recovery
        //    reconstructs exact handler result ({ok, subscription_id, subscription_revision, muted}
        //    vs {id, subscription_id, subscription_revision, muted}), returns exact result on matching
        //    retry, and refuses 409 on a changed-result retry under the same result digest!
        // -----------------------------------------------------------------
        const wp3Endpoint = "https://push.example/s2-startup-wp3"
        const wp3Keys = makeWebPushKeys()
        const wp3Body = JSON.stringify({ endpoint: wp3Endpoint, keys: wp3Keys })
        const sendWp3 = () =>
          Effect.gen(function* () {
            return yield* pushSubscribe(
              new Request(`${uiOrigin}/api/push/subscribe`, {
                method: "POST",
                headers: {
                  origin: uiOrigin,
                  "content-type": "application/json",
                  cookie: `__Host-scro-session=${sessionCookie2}`,
                  "x-scro-device-proof": makeHttpV1Header({
                    signer: browserUiKey,
                    purpose: "gate.push_write",
                    method: "POST",
                    url: `${uiOrigin}/api/push/subscribe`,
                    rawBody: wp3Body,
                    deviceId: browserVaultKey.id,
                    enforcementGeneration: "1",
                    deviceRevocationVersion: "1",
                    globalSignoutEpoch: "1",
                    sessionBindingId: parsedFinish2.sessionBinding.gate_binding_id,
                    timestampS: ts,
                    requestNonce: yield* randomBase64Url(16),
                  }),
                },
                body: wp3Body,
              }),
            )
          })
        const apns3DevKey = makeEcDeviceKey("ES256").pubB64u
        const apns3Body = JSON.stringify({
          device_key: apns3DevKey,
          relay_token: "d".repeat(120),
          relay_expires_at: nowS() + 7200,
        })
        const sendApns3 = () =>
          Effect.gen(function* () {
            return yield* pushApnsRegister(
              new Request(`${uiOrigin}/api/push/apns`, {
                method: "POST",
                headers: {
                  origin: uiOrigin,
                  "content-type": "application/json",
                  cookie: `__Host-scro-session=${sessionCookie2}`,
                  "x-scro-device-proof": makeHttpV1Header({
                    signer: browserUiKey,
                    purpose: "gate.push_write",
                    method: "POST",
                    url: `${uiOrigin}/api/push/apns`,
                    rawBody: apns3Body,
                    deviceId: browserVaultKey.id,
                    enforcementGeneration: "1",
                    deviceRevocationVersion: "1",
                    globalSignoutEpoch: "1",
                    sessionBindingId: parsedFinish2.sessionBinding.gate_binding_id,
                    timestampS: ts,
                    requestNonce: yield* randomBase64Url(16),
                  }),
                },
                body: apns3Body,
              }),
            )
          })

        checkLiveCommitMode = "transient_503"
        assert.strictEqual((yield* sendWp3()).status, 503)
        assert.strictEqual((yield* sendApns3()).status, 503)

        // Startup recovery activates BOTH staged push subscriptions and persists exact operation-specific result_json!
        checkLiveCommitMode = "allow"
        const startupCbs = yield* createGateStartupCallbacks({ applyHistoricRedo: () => Effect.void })
        yield* fence.reconcileBeforeServe(startupCbs)

        const wp3SubRows = yield* sql`SELECT subscription_id, subscription_revision, status, ordinary_eligible FROM push_subscriptions WHERE endpoint = ${wp3Endpoint}`
        assert.strictEqual(wp3SubRows[0]?.status, "active")
        assert.strictEqual(wp3SubRows[0]?.ordinary_eligible, 1)
        const wp3SubId = String(wp3SubRows[0]?.subscription_id)
        const expectedWp3Result = Result.getOrThrow(
          canonicalJson({ ok: true, subscription_id: wp3SubId, subscription_revision: "1", muted: [] }),
        )
        const wp3Pending = yield* sql`SELECT state, result_json FROM pending_commits WHERE target_scope = ${`push.web:${sha256Base64Url(wp3Endpoint)}`}`
        assert.deepStrictEqual(wp3Pending, [{ state: "published", result_json: expectedWp3Result }])

        const apns3SubRows = yield* sql`SELECT subscription_id, subscription_revision, status, ordinary_eligible FROM push_subscriptions WHERE device_key = ${apns3DevKey}`
        assert.strictEqual(apns3SubRows[0]?.status, "active")
        assert.strictEqual(apns3SubRows[0]?.ordinary_eligible, 1)
        const apns3SubId = String(apns3SubRows[0]?.subscription_id)
        const expectedApns3Result = Result.getOrThrow(
          canonicalJson({
            id: sha256Base64Url(apns3DevKey),
            subscription_id: apns3SubId,
            subscription_revision: "1",
            muted: [],
          }),
        )
        const apns3Pending = yield* sql`SELECT state, result_json FROM pending_commits WHERE target_scope = ${`push.apns:${sha256Base64Url(apns3DevKey)}`}`
        assert.deepStrictEqual(apns3Pending, [{ state: "published", result_json: expectedApns3Result }])

        // Exact matching lost-reply retries return 200 with exact stored operation results!
        const wp3RetryMatch = yield* sendWp3()
        assert.strictEqual(wp3RetryMatch.status, 200)
        assert.strictEqual(yield* Effect.promise(() => wp3RetryMatch.text()), expectedWp3Result)
        const apns3RetryMatch = yield* sendApns3()
        assert.strictEqual(apns3RetryMatch.status, 200)
        assert.strictEqual(yield* Effect.promise(() => apns3RetryMatch.text()), expectedApns3Result)

        // Changed-result retry (e.g., muted changed under the same signed result_sha256) MUST fail closed 409!
        yield* sql`UPDATE push_subscriptions SET muted = '["approval"]' WHERE endpoint = ${wp3Endpoint}`
        yield* sql`UPDATE push_subscriptions SET muted = '["approval"]' WHERE device_key = ${apns3DevKey}`
        assert.strictEqual((yield* sendWp3()).status, 409)
        assert.strictEqual((yield* sendApns3()).status, 409)

        // Repo e7bc5af9 Item 3: Published push row with NULL `result_json` MUST fail closed 409 with
        // ZERO 200 fallback, ZERO Proxy calls, and ZERO duplicate SQLite rows or revision increments!
        yield* sql`UPDATE push_subscriptions SET muted = '[]' WHERE endpoint = ${wp3Endpoint}`
        yield* sql`UPDATE push_subscriptions SET muted = '[]' WHERE device_key = ${apns3DevKey}`
        yield* sql`UPDATE pending_commits SET result_json = NULL WHERE target_scope = ${`push.web:${sha256Base64Url(wp3Endpoint)}`}`
        yield* sql`UPDATE pending_commits SET result_json = NULL WHERE target_scope = ${`push.apns:${sha256Base64Url(apns3DevKey)}`}`
        const authCallsBeforeNull = authorizeCalls.length
        const checkCallsBeforeNull = checkLiveCommitCalls
        const wp3NullRes = yield* sendWp3()
        const apns3NullRes = yield* sendApns3()
        assert.strictEqual(wp3NullRes.status, 409)
        assert.strictEqual(apns3NullRes.status, 409)
        assert.strictEqual(authorizeCalls.length, authCallsBeforeNull)
        assert.strictEqual(checkLiveCommitCalls, checkCallsBeforeNull)
        assert.deepStrictEqual(
          yield* sql`SELECT subscription_id, subscription_revision, status FROM push_subscriptions WHERE endpoint = ${wp3Endpoint}`,
          [{ subscription_id: wp3SubId, subscription_revision: 1, status: "active" }],
        )
        assert.deepStrictEqual(
          yield* sql`SELECT subscription_id, subscription_revision, status FROM push_subscriptions WHERE device_key = ${apns3DevKey}`,
          [{ subscription_id: apns3SubId, subscription_revision: 1, status: "active" }],
        )
        assert.lengthOf(
          yield* sql`SELECT commit_id FROM pending_commits WHERE target_scope = ${`push.web:${sha256Base64Url(wp3Endpoint)}`}`,
          1,
        )
        assert.lengthOf(
          yield* sql`SELECT commit_id FROM pending_commits WHERE target_scope = ${`push.apns:${sha256Base64Url(apns3DevKey)}`}`,
          1,
        )

        // 4c. Terminal refusal after prior live row removed -> durable publication_refused with ZERO silent re-creation!
        const apnsBodyRenew3 = JSON.stringify({
          device_key: apnsDevKey,
          relay_token: "c".repeat(120),
          relay_expires_at: nowS() + 7200,
        })
        checkLiveCommitMode = "transient_503"
        const apnsStaged3 = yield* sendApns(apnsBodyRenew3)
        assert.strictEqual(apnsStaged3.status, 503)
        yield* sql`DELETE FROM push_subscriptions WHERE device_key = ${apnsDevKey} AND status != 'staged'`
        checkLiveCommitMode = "revoked_409"
        const apnsRefused3 = yield* sendApns(apnsBodyRenew3)
        assert.strictEqual(apnsRefused3.status, 409)
        assert.lengthOf(yield* sql`SELECT * FROM push_subscriptions WHERE device_key = ${apnsDevKey}`, 0)
      }).pipe(Effect.provide(layer))
    }),
  )

  it.live(
    "Security e991ff75: held logoutEverywhere racing reset_pending pause preserves mode, durable floor, fresh-service refusal, and closed protected reads",
    Effect.fnUntraced(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserVaultKey = makeEcDeviceKey("ES384")
      const browserUiKey = makeEcDeviceKey("ES384")
      const genesis = commitChainGenesis(vaultId)
      const signoutEntered = yield* Deferred.make<void>()
      const releaseSignout = yield* Deferred.make<void>()
      let ackCalls = 0
      let readAllowedCalls = 0

      const layer = makeHarness(passkey, {
        authorizeRequest: (req) =>
          Effect.succeed(
            signDecision({
              v: 1,
              decision: "allow",
              decision_id: "ZGVjLWxvZS1yYWNlLTAwMQ",
              device_id: req.device_id,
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
              vault_id: vaultId,
              vault_origin: vaultOrigin,
            }),
          ),
        checkLive: (req) => {
          readAllowedCalls++
          return Effect.succeed(
            signPubAllow({
              v: 1,
              status: "allow_publish",
              decision_id: req.decision_id,
              device_id: req.device_id,
              device_revocation_version: req.device_revocation_version,
              enforcement_generation: req.enforcement_generation,
              fence_seq: "11",
              global_signout_epoch: req.global_signout_epoch,
              method: req.method,
              passkey_id: req.passkey_id,
              path_and_query: req.path_and_query,
              session_binding_id: req.session_binding_id,
              session_hash: req.session_hash,
              snapshot_sha256: req.snapshot_sha256,
              vault_id: vaultId,
            }),
          )
        },
        signoutEverywhere: () =>
          Effect.gen(function* () {
            // Signal that `logoutEverywhere` captured pre-pause `enforced` gen-1 meta and hold before returning!
            yield* Deferred.succeed(signoutEntered, undefined)
            yield* Deferred.await(releaseSignout)
            return { ok: true as const, global_signout_epoch: "2" }
          }),
        revocations: () =>
          Effect.succeed({
            vault_id: vaultId,
            enforcement_generation: "2",
            global_signout_epoch: "2",
            revocations: [],
          }),
        commitReconcile: () =>
          // Lower-than-advertised gen-1 reply while advertised floor is gen 2!
          Effect.succeed({
            ok: true as const,
            vault_id: vaultId,
            enforcement_mode: "enforced" as const,
            enforcement_generation: "1",
            global_signout_epoch: "2",
            fence_seq: "10",
            gc_floor_commit_seq: "0",
            gc_floor_digest_chain: genesis,
            contiguous_acked_commit_seq: "0",
            unacked_class1_redos: [],
            unacked_terminal_gaps: [],
            retired_class2_entries: [],
            generation_boundaries: [],
            pending_acks: [],
            all_acks_recorded: true,
          }),
        commitAcked: () => {
          ackCalls++
          return Effect.succeed({ ok: true as const, contiguous_acked_commit_seq: "0", gc_floor_commit_seq: "0" })
        },
      })

      yield* Effect.gen(function* () {
        yield* seedEnforced
        const sql = yield* SqlClient.SqlClient
        const config = yield* WebConfig
        const authority = yield* DeviceAuthority
        const fence = yield* GateFence
        const poller = yield* RevocationPoller
        const ts = String(nowS())

        // Seed a published gen-1 session S1 for `logoutEverywhere`!
        const s1Token = yield* randomBase64Url(32)
        const s1Hash = sha256Base64Url(s1Token)
        const s1BindId = "YmluZC1sb2UtcmFjZS0wMQ"
        const s1Cookie = formatGateSessionCookieV2(gateSessionKeyBytes, {
          token: s1Token,
          deviceId: browserVaultKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          gateBindingId: s1BindId,
        })
        assert.isDefined(s1Cookie)
        const now = yield* Clock.currentTimeMillis
        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
          VALUES (${s1Hash}, ${passkey.credentialId}, ${now}, ${now + 600_000}, ${browserVaultKey.id}, ${browserUiKey.id}, ${s1BindId}, 1, 1, 1, 1)
        `

        // 1. Start `POST /api/logout-everywhere` (vault-wide) so it reads `enforced` gen-1 meta and pauses inside `signoutEverywhere`.
        const loeBody = "{}"
        const loeFiber = yield* Effect.forkChild(
          logoutEverywhereVaultWide(
            new Request(`${uiOrigin}/api/logout-everywhere`, {
              method: "POST",
              headers: {
                origin: uiOrigin,
                "content-type": "application/json",
                cookie: `__Host-scro-session=${s1Cookie}`,
                "x-scro-device-proof": makeHttpV1Header({
                  signer: browserUiKey,
                  purpose: "gate.session_action",
                  method: "POST",
                  url: `${uiOrigin}/api/logout-everywhere`,
                  rawBody: loeBody,
                  deviceId: browserVaultKey.id,
                  enforcementGeneration: "1",
                  deviceRevocationVersion: "1",
                  globalSignoutEpoch: "1",
                  sessionBindingId: s1BindId,
                  timestampS: ts,
                  requestNonce: yield* randomBase64Url(16),
                }),
              },
              body: loeBody,
            }),
          ),
        )
        yield* Deferred.await(signoutEntered)

        // 2. While `logoutEverywhere` is held after reading `enforced` gen-1 meta, `pollAndReconcile` atomically
        //    pauses Gate in `reset_pending` with durable floor `(vaultId, 2)` and fails on lower gen-1 reconcile!
        //    Also seed BOTH prior-epoch (epoch 1) AND current-epoch (epoch 2) rows at matching gen 1 to prove
        //    scoped local cleanup retires ONLY epoch < 2 while preserving epoch-2 sessions, signins, and push rows!
        const pauseErr = yield* Effect.flip(poller.pollAndReconcile())
        assert.strictEqual(pauseErr.status, 503)
        assert.strictEqual(pauseErr.code, "fence_mismatch")

        const ep1P256dh = makeEcDeviceKey("ES256").pubB64u
        const ep2P256dh = makeEcDeviceKey("ES256").pubB64u
        yield* sql`
          INSERT INTO signins (nonce_hash, cookie_hash, expires_at, ceremony_id, enforcement_generation, device_revocation_version, global_signout_epoch)
          VALUES ('nonce_ep1_retire', 'cookie_ep1_retire', ${now + 600_000}, 'Y2VyLWVwMS1yZXRpcmUtMQ', 1, 1, 1)
        `
        yield* sql`
          INSERT INTO push_subscriptions (subscription_id, endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, device_id, session_binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, ordinary_eligible, subscription_revision, destination_sha256, status)
          VALUES ('c3ViLWVwMS1yZXRpcmUtMQ', 'https://push.example/ep1-retire', ${ep1P256dh}, 'YWFhYWFhYWFhYWFhYWFhYQ', ${s1Hash}, ${passkey.credentialId}, ${now}, ${now}, ${browserVaultKey.id}, ${s1BindId}, 1, 1, 1, 1, 1, ${sha256Hex("https://push.example/ep1-retire")}, 'active')
        `
        yield* sql`
          INSERT INTO push_subscriptions (subscription_id, endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, device_id, session_binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, ordinary_eligible, subscription_revision, destination_sha256, staged_row_id, status)
          VALUES ('c3ViLWVwMS1zdGctMDAwMQ', 'https://push.example/ep1-staged', ${ep1P256dh}, 'YWFhYWFhYWFhYWFhYWFhYQ', ${s1Hash}, ${passkey.credentialId}, ${now}, ${now}, ${browserVaultKey.id}, ${s1BindId}, 1, 1, 1, 0, 1, ${sha256Hex("https://push.example/ep1-staged")}, 'stg_ep1_retire', 'staged')
        `
        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
          VALUES ('s_cur_epoch2_gen1', ${passkey.credentialId}, ${now}, ${now + 600_000}, ${browserVaultKey.id}, ${browserUiKey.id}, 'YmluZC1lcDItZ2VuMS0wMQ', 1, 1, 2, 1)
        `
        yield* sql`
          INSERT INTO signins (nonce_hash, cookie_hash, expires_at, ceremony_id, enforcement_generation, device_revocation_version, global_signout_epoch)
          VALUES ('nonce_ep2_keep', 'cookie_ep2_keep', ${now + 600_000}, 'Y2VyLWVwMi1rZWVwLTAwMQ', 1, 1, 2)
        `
        yield* sql`
          INSERT INTO push_subscriptions (subscription_id, endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, device_id, session_binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, ordinary_eligible, subscription_revision, destination_sha256, status)
          VALUES ('c3ViLWVwMi1rZWVwLTAwMQ', 'https://push.example/ep2-keep', ${ep2P256dh}, 'YWFhYWFhYWFhYWFhYWFhYQ', 's_cur_epoch2_gen1', ${passkey.credentialId}, ${now}, ${now}, ${browserVaultKey.id}, 'YmluZC1lcDItZ2VuMS0wMQ', 1, 1, 2, 1, 1, ${sha256Hex("https://push.example/ep2-keep")}, 'active')
        `
        yield* sql`
          INSERT INTO push_subscriptions (subscription_id, endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, device_id, session_binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, ordinary_eligible, subscription_revision, destination_sha256, staged_row_id, status)
          VALUES ('c3ViLWVwMi1zdGctMDAwMQ', 'https://push.example/ep2-staged', ${ep2P256dh}, 'YWFhYWFhYWFhYWFhYWFhYQ', 's_cur_epoch2_gen1', ${passkey.credentialId}, ${now}, ${now}, ${browserVaultKey.id}, 'YmluZC1lcDItZ2VuMS0wMQ', 1, 1, 2, 0, 1, ${sha256Hex("https://push.example/ep2-staged")}, 'stg_ep2_keep', 'staged')
        `

        // 3. Release held `logoutEverywhere`: its atomic `applyGlobalSignout` completes AFTER the pause,
        //    advances `globalSignoutEpoch` to 2 WITHOUT restoring `enforced` or erasing the durable floor,
        //    retires epoch-1 rows, and preserves current-epoch (epoch 2) rows!
        yield* Deferred.succeed(releaseSignout, undefined)
        const loeRes = yield* Fiber.join(loeFiber)
        assert.strictEqual(loeRes.status, 200)
        assert.isNull(loeRes.headers.get("set-cookie"))

        const metaAfterRace = yield* fence.meta
        assert.strictEqual(metaAfterRace.enforcementMode, "reset_pending")
        assert.strictEqual(metaAfterRace.enforcementGeneration, 1)
        assert.strictEqual(metaAfterRace.pendingReconcileVaultId, vaultId)
        assert.strictEqual(metaAfterRace.pendingReconcileGeneration, 2)
        assert.strictEqual(metaAfterRace.globalSignoutEpoch, 2)
        assert.lengthOf(yield* sql`SELECT token_hash FROM sessions WHERE token_hash = ${s1Hash}`, 0)
        assert.lengthOf(yield* sql`SELECT nonce_hash FROM signins WHERE nonce_hash = 'nonce_ep1_retire'`, 0)
        assert.deepStrictEqual(
          yield* sql`SELECT ordinary_eligible, status FROM push_subscriptions WHERE subscription_id = 'c3ViLWVwMS1yZXRpcmUtMQ'`,
          [{ ordinary_eligible: 0, status: "active" }],
        )
        assert.lengthOf(yield* sql`SELECT subscription_id FROM push_subscriptions WHERE staged_row_id = 'stg_ep1_retire'`, 0)
        assert.deepStrictEqual(
          yield* sql`SELECT published FROM sessions WHERE token_hash = 's_cur_epoch2_gen1'`,
          [{ published: 1 }],
        )
        assert.deepStrictEqual(
          yield* sql`SELECT ceremony_id FROM signins WHERE nonce_hash = 'nonce_ep2_keep'`,
          [{ ceremony_id: "Y2VyLWVwMi1rZWVwLTAwMQ" }],
        )
        assert.deepStrictEqual(
          yield* sql`SELECT ordinary_eligible, status FROM push_subscriptions WHERE subscription_id = 'c3ViLWVwMi1rZWVwLTAwMQ'`,
          [{ ordinary_eligible: 1, status: "active" }],
        )
        assert.deepStrictEqual(
          yield* sql`SELECT status FROM push_subscriptions WHERE staged_row_id = 'stg_ep2_keep'`,
          [{ status: "staged" }],
        )

        // 4. Fresh-service lower-generation refusal on the EXACT SAME SQLite state MUST keep Gate paused with zero acks!
        const freshLayer = Layer.provideMerge(RevocationPoller.layer, GateFence.layer).pipe(
          Layer.provide(
            Layer.mergeAll(
              Layer.succeed(SqlClient.SqlClient, sql),
              Layer.succeed(WebConfig, config),
              Layer.succeed(DeviceAuthority, authority),
            ),
          ),
        )
        yield* Effect.gen(function* () {
          const freshFence = yield* GateFence
          const freshPoller = yield* RevocationPoller
          const freshStartErr = yield* Effect.flip(freshFence.reconcileBeforeServe())
          assert.strictEqual(freshStartErr.status, 503)
          assert.strictEqual(freshStartErr.code, "fence_mismatch")
          const freshPollErr = yield* Effect.flip(freshPoller.pollAndReconcile())
          assert.strictEqual(freshPollErr.status, 503)
          assert.strictEqual(freshPollErr.code, "fence_mismatch")
          assert.strictEqual(ackCalls, 0)
          const stillPaused = yield* freshFence.meta
          assert.strictEqual(stillPaused.enforcementMode, "reset_pending")
          assert.strictEqual(stillPaused.enforcementGeneration, 1)
          assert.strictEqual(stillPaused.pendingReconcileVaultId, vaultId)
          assert.strictEqual(stillPaused.pendingReconcileGeneration, 2)
          assert.strictEqual(stillPaused.globalSignoutEpoch, 2)
        }).pipe(Effect.provide(freshLayer))

        // 5. Protected traffic MUST stay closed (`503`) even if a live epoch-2 gen-1 session exists!
        const s2Token = yield* randomBase64Url(32)
        const s2Hash = sha256Base64Url(s2Token)
        const s2BindId = "YmluZC1sb2UtcmFjZS0wMg"
        const s2Cookie = formatGateSessionCookieV2(gateSessionKeyBytes, {
          token: s2Token,
          deviceId: browserVaultKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "2",
          gateBindingId: s2BindId,
        })
        assert.isDefined(s2Cookie)
        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
          VALUES (${s2Hash}, ${passkey.credentialId}, ${now}, ${now + 600_000}, ${browserVaultKey.id}, ${browserUiKey.id}, ${s2BindId}, 1, 1, 2, 1)
        `
        let gatherCalled = false
        const closedReadErr = yield* Effect.flip(
          protectedRead(
            new Request(`${uiOrigin}/api/waiting`, {
              method: "GET",
              headers: {
                cookie: `__Host-scro-session=${s2Cookie}`,
                "x-scro-device-proof": makeHttpV1Header({
                  signer: browserUiKey,
                  purpose: "gate.read",
                  method: "GET",
                  url: `${uiOrigin}/api/waiting`,
                  rawBody: "",
                  deviceId: browserVaultKey.id,
                  enforcementGeneration: "1",
                  deviceRevocationVersion: "1",
                  globalSignoutEpoch: "2",
                  sessionBindingId: s2BindId,
                  timestampS: ts,
                  requestNonce: yield* randomBase64Url(16),
                }),
              },
            }),
            () => {
              gatherCalled = true
              return Effect.succeed(Response.json({ secret: "must-not-leak" }))
            },
          ),
        )
        assert.strictEqual(closedReadErr.status, 503)
        assert.isFalse(gatherCalled)
        assert.strictEqual(readAllowedCalls, 0)

        // 6. Field-scoped `enterFenced` preserves unrelated authority fields (`vaultId`, `enforcementGeneration`,
        //    `globalSignoutEpoch`, `pendingReconcileVaultId`, `pendingReconcileGeneration`), and a stale-generation
        //    `applyGlobalSignout` call is a no-op!
        yield* fence.enterFenced("overlap fence check")
        const fencedMeta = yield* fence.meta
        assert.strictEqual(fencedMeta.enforcementMode, "fenced")
        assert.strictEqual(fencedMeta.vaultId, vaultId)
        assert.strictEqual(fencedMeta.enforcementGeneration, 1)
        assert.strictEqual(fencedMeta.globalSignoutEpoch, 2)
        assert.strictEqual(fencedMeta.pendingReconcileVaultId, vaultId)
        assert.strictEqual(fencedMeta.pendingReconcileGeneration, 2)

        assert.isFalse(
          yield* fence.applyGlobalSignout({
            vaultId,
            enforcementGeneration: 99,
            globalSignoutEpoch: 50,
          }),
        )
        assert.strictEqual((yield* fence.meta).globalSignoutEpoch, 2)
      }).pipe(Effect.provide(layer))
    }),
  )

  it.live(
    "Repo e991ff75: held prior-generation logoutEverywhere finishing after generation advance preserves successor sessions, signins, and ordinary push",
    Effect.fnUntraced(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const browserVaultKey = makeEcDeviceKey("ES384")
      const browserUiKey = makeEcDeviceKey("ES384")
      const signoutEntered = yield* Deferred.make<void>()
      const releaseSignout = yield* Deferred.make<void>()
      let signoutCall = 0

      const layer = makeHarness(passkey, {
        authorizeRequest: (req) =>
          Effect.succeed(
            signDecision({
              v: 1,
              decision: "allow",
              decision_id: "ZGVjLWxvZS1nZW4tMDAwMQ",
              device_id: req.device_id,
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
              vault_id: vaultId,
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
              fence_seq: "11",
              global_signout_epoch: req.global_signout_epoch,
              method: req.method,
              passkey_id: req.passkey_id,
              path_and_query: req.path_and_query,
              session_binding_id: req.session_binding_id,
              session_hash: req.session_hash,
              snapshot_sha256: req.snapshot_sha256,
              vault_id: vaultId,
            }),
          ),
        signoutEverywhere: () =>
          Effect.gen(function* () {
            signoutCall++
            if (signoutCall === 1) {
              yield* Deferred.succeed(signoutEntered, undefined)
              yield* Deferred.await(releaseSignout)
              return { ok: true as const, global_signout_epoch: "9" }
            }
            return { ok: true as const, global_signout_epoch: "2" }
          }),
      })

      yield* Effect.gen(function* () {
        yield* seedEnforced
        const sql = yield* SqlClient.SqlClient
        const fence = yield* GateFence
        const subs = yield* PushSubscriptions
        const ts = String(nowS())
        const now = yield* Clock.currentTimeMillis

        // Seed a gen-1 session S1 for `logoutEverywhere`.
        const s1Token = yield* randomBase64Url(32)
        const s1Hash = sha256Base64Url(s1Token)
        const s1BindId = "YmluZC1sb2UtZ2VuMS0wMQ"
        const s1Cookie = formatGateSessionCookieV2(gateSessionKeyBytes, {
          token: s1Token,
          deviceId: browserVaultKey.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          gateBindingId: s1BindId,
        })
        assert.isDefined(s1Cookie)
        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
          VALUES (${s1Hash}, ${passkey.credentialId}, ${now}, ${now + 600_000}, ${browserVaultKey.id}, ${browserUiKey.id}, ${s1BindId}, 1, 1, 1, 1)
        `

        // 1. Start gen-1 vault-wide `logoutEverywhereVaultWide` and hold it inside `signoutEverywhere`.
        const loeBody = "{}"
        const loeFiber = yield* Effect.forkChild(
          logoutEverywhereVaultWide(
            new Request(`${uiOrigin}/api/logout-everywhere`, {
              method: "POST",
              headers: {
                origin: uiOrigin,
                "content-type": "application/json",
                cookie: `__Host-scro-session=${s1Cookie}`,
                "x-scro-device-proof": makeHttpV1Header({
                  signer: browserUiKey,
                  purpose: "gate.session_action",
                  method: "POST",
                  url: `${uiOrigin}/api/logout-everywhere`,
                  rawBody: loeBody,
                  deviceId: browserVaultKey.id,
                  enforcementGeneration: "1",
                  deviceRevocationVersion: "1",
                  globalSignoutEpoch: "1",
                  sessionBindingId: s1BindId,
                  timestampS: ts,
                  requestNonce: yield* randomBase64Url(16),
                }),
              },
              body: loeBody,
            }),
          ),
        )
        yield* Deferred.await(signoutEntered)

        // 2. While gen-1 `logoutEverywhere` is held, Gate advances to successor generation 2 (epoch 1)
        //    and establishes a successor gen-2 session, signin, and active ordinary Web Push subscription!
        yield* fence.setMeta({ enforcementMode: "enforced", enforcementGeneration: 2, globalSignoutEpoch: 1 })
        const gen2DevKey = makeEcDeviceKey("ES384")
        const gen2UiKey = makeEcDeviceKey("ES384")
        const gen2Token = yield* randomBase64Url(32)
        const gen2Hash = sha256Base64Url(gen2Token)
        const gen2BindId = "YmluZC1zdWNjLWdlbjItMQ"
        const gen2Cookie = formatGateSessionCookieV2(gateSessionKeyBytes, {
          token: gen2Token,
          deviceId: gen2DevKey.id,
          enforcementGeneration: "2",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          gateBindingId: gen2BindId,
        })
        assert.isDefined(gen2Cookie)
        const gen2SubId = "c3ViLXN1Y2MtZ2VuMi0wMQ"
        const gen2Endpoint = "https://push.example/successor-gen2"
        const gen2P256dh = makeEcDeviceKey("ES256").pubB64u
        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
          VALUES (${gen2Hash}, ${passkey.credentialId}, ${now}, ${now + 600_000}, ${gen2DevKey.id}, ${gen2UiKey.id}, ${gen2BindId}, 2, 1, 1, 1)
        `
        yield* sql`
          INSERT INTO signins (nonce_hash, cookie_hash, expires_at, ceremony_id, enforcement_generation, device_revocation_version, global_signout_epoch)
          VALUES ('nonce_hash_gen2_1', 'cookie_hash_gen2_1', ${now + 600_000}, 'Y2VyLXN1Y2MtZ2VuMi0wMQ', 2, 1, 1)
        `
        yield* sql`
          INSERT INTO push_subscriptions (subscription_id, endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, device_id, session_binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, ordinary_eligible, subscription_revision, destination_sha256, status)
          VALUES (${gen2SubId}, ${gen2Endpoint}, ${gen2P256dh}, 'YWFhYWFhYWFhYWFhYWFhYQ', ${gen2Hash}, ${passkey.credentialId}, ${now}, ${now}, ${gen2DevKey.id}, ${gen2BindId}, 2, 1, 1, 1, 1, ${sha256Hex(gen2Endpoint)}, 'active')
        `

        // 3. Release the held prior-generation `logoutEverywhere` response (`global_signout_epoch: "9"` for gen 1).
        yield* Deferred.succeed(releaseSignout, undefined)
        const loeRes = yield* Fiber.join(loeFiber)
        assert.strictEqual(loeRes.status, 200)
        // Enforced global sign-out MUST omit `Set-Cookie` deletion so a delayed stale reply cannot erase gen2Cookie!
        assert.isNull(loeRes.headers.get("set-cookie"))

        // 4. Verify successor gen-2 authority, session, signin, AND ordinary push eligibility are 100% preserved,
        //    successor cookie still authorizes a protected read (200), and retired gen-1 cookie fails (401)!
        const metaAfter = yield* fence.meta
        assert.strictEqual(metaAfter.enforcementMode, "enforced")
        assert.strictEqual(metaAfter.enforcementGeneration, 2)
        assert.strictEqual(metaAfter.globalSignoutEpoch, 1)
        assert.deepStrictEqual(
          yield* sql`SELECT published, enforcement_generation FROM sessions WHERE token_hash = ${gen2Hash}`,
          [{ published: 1, enforcement_generation: 2 }],
        )
        assert.deepStrictEqual(
          yield* sql`SELECT ceremony_id FROM signins WHERE nonce_hash = 'nonce_hash_gen2_1'`,
          [{ ceremony_id: "Y2VyLXN1Y2MtZ2VuMi0wMQ" }],
        )
        assert.deepStrictEqual(
          yield* sql`SELECT ordinary_eligible, status FROM push_subscriptions WHERE subscription_id = ${gen2SubId}`,
          [{ ordinary_eligible: 1, status: "active" }],
        )
        const eligible = yield* subs.listOrdinaryEligibleFor("approval")
        assert.deepStrictEqual(
          eligible.map((r) => r.sessionHash),
          [gen2Hash],
        )

        const applySetCookieToJar = (jarCookie: string, res: Response): string => {
          const sc = res.headers.get("set-cookie")
          if (sc !== null && /Max-Age=0/i.test(sc)) return ""
          return jarCookie
        }
        const browserJarAfterStale = applySetCookieToJar(gen2Cookie ?? "", loeRes)
        assert.strictEqual(browserJarAfterStale, gen2Cookie)
        const gen2ReadOk = yield* protectedRead(
          new Request(`${uiOrigin}/api/waiting`, {
            method: "GET",
            headers: {
              cookie: `__Host-scro-session=${browserJarAfterStale}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: gen2UiKey,
                purpose: "gate.read",
                method: "GET",
                url: `${uiOrigin}/api/waiting`,
                rawBody: "",
                deviceId: gen2DevKey.id,
                enforcementGeneration: "2",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: gen2BindId,
                timestampS: ts,
                requestNonce: yield* randomBase64Url(16),
              }),
            },
          }),
          () => Effect.succeed(Response.json({ ok: "gen2-live" })),
        )
        assert.strictEqual(gen2ReadOk.status, 200)
        const retiredGen1ReadErr = yield* Effect.flip(
          protectedRead(
            new Request(`${uiOrigin}/api/waiting`, {
              method: "GET",
              headers: {
                cookie: `__Host-scro-session=${s1Cookie}`,
                "x-scro-device-proof": makeHttpV1Header({
                  signer: browserUiKey,
                  purpose: "gate.read",
                  method: "GET",
                  url: `${uiOrigin}/api/waiting`,
                  rawBody: "",
                  deviceId: browserVaultKey.id,
                  enforcementGeneration: "1",
                  deviceRevocationVersion: "1",
                  globalSignoutEpoch: "1",
                  sessionBindingId: s1BindId,
                  timestampS: ts,
                  requestNonce: yield* randomBase64Url(16),
                }),
              },
            }),
            () => Effect.succeed(Response.json({ ok: "should-not-run" })),
          ),
        )
        assert.strictEqual(retiredGen1ReadErr.status, 409)
        assert.include(retiredGen1ReadErr.message, "enforcement_generation_mismatch")

        // 5. Valid matching-generation enforced sign-out (gen 2, epoch 1 -> 2) with delayed HTTP reply
        //    arriving AFTER a replacement epoch-2 cookie is installed at the same origin MUST ALSO omit
        //    `Set-Cookie` deletion: replacement epoch-2 cookie authorizes 200 while retired epoch-1 cookie fails 401!
        const validLoeRes = yield* logoutEverywhereVaultWide(
          new Request(`${uiOrigin}/api/logout-everywhere`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${gen2Cookie}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: gen2UiKey,
                purpose: "gate.session_action",
                method: "POST",
                url: `${uiOrigin}/api/logout-everywhere`,
                rawBody: loeBody,
                deviceId: gen2DevKey.id,
                enforcementGeneration: "2",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: gen2BindId,
                timestampS: ts,
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body: loeBody,
          }),
        )
        assert.strictEqual(validLoeRes.status, 200)
        assert.isNull(validLoeRes.headers.get("set-cookie"))

        // Replacement epoch-2 session installed at the same origin before the delayed `validLoeRes` lands in browser:
        const gen2Ep2Token = yield* randomBase64Url(32)
        const gen2Ep2Hash = sha256Base64Url(gen2Ep2Token)
        const gen2Ep2BindId = "YmluZC1zdWNjLWVwMi0wMQ"
        const gen2Ep2Cookie = formatGateSessionCookieV2(gateSessionKeyBytes, {
          token: gen2Ep2Token,
          deviceId: gen2DevKey.id,
          enforcementGeneration: "2",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "2",
          gateBindingId: gen2Ep2BindId,
        })
        assert.isDefined(gen2Ep2Cookie)
        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
          VALUES (${gen2Ep2Hash}, ${passkey.credentialId}, ${now}, ${now + 600_000}, ${gen2DevKey.id}, ${gen2UiKey.id}, ${gen2Ep2BindId}, 2, 1, 2, 1)
        `
        const browserJarAfterDelayedValid = applySetCookieToJar(gen2Ep2Cookie ?? "", validLoeRes)
        assert.strictEqual(browserJarAfterDelayedValid, gen2Ep2Cookie)

        const replacementReadOk = yield* protectedRead(
          new Request(`${uiOrigin}/api/waiting`, {
            method: "GET",
            headers: {
              cookie: `__Host-scro-session=${browserJarAfterDelayedValid}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: gen2UiKey,
                purpose: "gate.read",
                method: "GET",
                url: `${uiOrigin}/api/waiting`,
                rawBody: "",
                deviceId: gen2DevKey.id,
                enforcementGeneration: "2",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "2",
                sessionBindingId: gen2Ep2BindId,
                timestampS: ts,
                requestNonce: yield* randomBase64Url(16),
              }),
            },
          }),
          () => Effect.succeed(Response.json({ ok: "gen2-epoch2-live" })),
        )
        assert.strictEqual(replacementReadOk.status, 200)

        const retiredEpoch1ReadErr = yield* Effect.flip(
          protectedRead(
            new Request(`${uiOrigin}/api/waiting`, {
              method: "GET",
              headers: {
                cookie: `__Host-scro-session=${gen2Cookie}`,
                "x-scro-device-proof": makeHttpV1Header({
                  signer: gen2UiKey,
                  purpose: "gate.read",
                  method: "GET",
                  url: `${uiOrigin}/api/waiting`,
                  rawBody: "",
                  deviceId: gen2DevKey.id,
                  enforcementGeneration: "2",
                  deviceRevocationVersion: "1",
                  globalSignoutEpoch: "1",
                  sessionBindingId: gen2BindId,
                  timestampS: ts,
                  requestNonce: yield* randomBase64Url(16),
                }),
              },
            }),
            () => Effect.succeed(Response.json({ ok: "should-not-run" })),
          ),
        )
        assert.strictEqual(retiredEpoch1ReadErr.status, 401)
      }).pipe(Effect.provide(layer))
    }),
  )

  it.live("enforced logoutEverywhere calls sessionEnd for non-owner without bumping global_signout_epoch, and calls signoutEverywhere for owner", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const aliceDev = makeEcDeviceKey("ES384")
      const aliceUi = makeEcDeviceKey("ES384")
      const ownerDev = makeEcDeviceKey("ES384")
      const ownerUi = makeEcDeviceKey("ES384")
      let globalSignoutCalls = 0
      const endedSessions: Array<{ readonly session_hash: string; readonly device_id: string }> = []
      const nowS = () => Math.floor(Date.now() / 1000)

      const layer = makeHarness(passkey, {
        sessionEnd: (req) => {
          endedSessions.push({ session_hash: req.session_hash, device_id: req.device_id })
          return Effect.succeed({ ok: true as const })
        },
        signoutEverywhere: () => {
          globalSignoutCalls++
          return Effect.succeed({ ok: true as const, global_signout_epoch: "2" })
        },
      })

      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const fence = yield* GateFence
        yield* fence.setMeta({ vaultId, enforcementMode: "enforced", enforcementGeneration: 1, globalSignoutEpoch: 1 })
        const now = yield* Clock.currentTimeMillis
        const ts = String(nowS())

        const aliceTok = yield* randomBase64Url(32)
        const aliceHash = sha256Base64Url(aliceTok)
        const aliceBind = yield* randomBase64Url(16)
        const aliceCookie = formatGateSessionCookieV2(gateSessionKeyBytes, {
          token: aliceTok,
          deviceId: aliceDev.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          gateBindingId: aliceBind,
        })
        assert.isDefined(aliceCookie)

        const ownerTok = yield* randomBase64Url(32)
        const ownerHash = sha256Base64Url(ownerTok)
        const ownerBind = yield* randomBase64Url(16)
        const ownerCookie = formatGateSessionCookieV2(gateSessionKeyBytes, {
          token: ownerTok,
          deviceId: ownerDev.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          gateBindingId: ownerBind,
        })
        assert.isDefined(ownerCookie)

        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, principal_id, principal_signout_epoch, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
          VALUES (${aliceHash}, ${passkey.credentialId}, 'alice', 0, ${now}, ${now + 600_000}, ${aliceDev.id}, ${aliceUi.id}, ${aliceBind}, 1, 1, 1, 1),
                 (${ownerHash}, ${passkey.credentialId}, 'owner', 0, ${now}, ${now + 600_000}, ${ownerDev.id}, ${ownerUi.id}, ${ownerBind}, 1, 1, 1, 1)
        `

        const loeRes = yield* logoutEverywhere(
          new Request(`${uiOrigin}/api/logout-everywhere`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${aliceCookie}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: aliceUi,
                purpose: "gate.session_action",
                method: "POST",
                url: `${uiOrigin}/api/logout-everywhere`,
                rawBody: "{}",
                deviceId: aliceDev.id,
                enforcementGeneration: "1",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: aliceBind,
                timestampS: ts,
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body: "{}",
          }),
        )
        assert.strictEqual(loeRes.status, 200)
        assert.strictEqual(globalSignoutCalls, 0)
        assert.deepStrictEqual(endedSessions, [{ session_hash: aliceHash, device_id: aliceDev.id }])
        assert.strictEqual((yield* fence.meta).globalSignoutEpoch, 1)
        assert.lengthOf(yield* sql`SELECT token_hash FROM sessions WHERE principal_id = 'alice'`, 0)
        assert.lengthOf(yield* sql`SELECT token_hash FROM sessions WHERE principal_id = 'owner'`, 1)

        // Alice's cookie now fails; owner's cookie continues to pass protectedRead.
        const aliceReadErr = yield* Effect.flip(
          protectedRead(
            new Request(`${uiOrigin}/api/waiting`, {
              method: "GET",
              headers: {
                cookie: `__Host-scro-session=${aliceCookie}`,
                "x-scro-device-proof": makeHttpV1Header({
                  signer: aliceUi,
                  purpose: "gate.read",
                  method: "GET",
                  url: `${uiOrigin}/api/waiting`,
                  rawBody: "",
                  deviceId: aliceDev.id,
                  enforcementGeneration: "1",
                  deviceRevocationVersion: "1",
                  globalSignoutEpoch: "1",
                  sessionBindingId: aliceBind,
                  timestampS: ts,
                  requestNonce: yield* randomBase64Url(16),
                }),
              },
            }),
            () => Effect.succeed(Response.json({ ok: false })),
          ),
        )
        assert.strictEqual(aliceReadErr.status, 401)

        const ownerReadOk = yield* protectedRead(
          new Request(`${uiOrigin}/api/waiting`, {
            method: "GET",
            headers: {
              cookie: `__Host-scro-session=${ownerCookie}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: ownerUi,
                purpose: "gate.read",
                method: "GET",
                url: `${uiOrigin}/api/waiting`,
                rawBody: "",
                deviceId: ownerDev.id,
                enforcementGeneration: "1",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: ownerBind,
                timestampS: ts,
                requestNonce: yield* randomBase64Url(16),
              }),
            },
          }),
          () => Effect.succeed(Response.json({ ok: true })),
        )
        assert.strictEqual(ownerReadOk.status, 200)

        // Owner calling POST /api/logout-everywhere preserves cross-origin global sign-out revocation.
        const ownerLoeRes = yield* logoutEverywhere(
          new Request(`${uiOrigin}/api/logout-everywhere`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${ownerCookie}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: ownerUi,
                purpose: "gate.session_action",
                method: "POST",
                url: `${uiOrigin}/api/logout-everywhere`,
                rawBody: "{}",
                deviceId: ownerDev.id,
                enforcementGeneration: "1",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: ownerBind,
                timestampS: ts,
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body: "{}",
          }),
        )
        assert.strictEqual(ownerLoeRes.status, 200)
        assert.strictEqual(globalSignoutCalls, 1)
        assert.strictEqual((yield* fence.meta).globalSignoutEpoch, 2)
      }).pipe(Effect.provide(layer))
    }),
  )

  it.live("enforced logoutEverywhere never calls signoutEverywhere for approves-only owner or multi-principal vault", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const ownerDev = makeEcDeviceKey("ES384")
      const ownerUi = makeEcDeviceKey("ES384")
      const aliceDev = makeEcDeviceKey("ES384")
      const aliceUi = makeEcDeviceKey("ES384")
      let globalSignoutCalls = 0
      const endedSessions: Array<{ readonly session_hash: string; readonly device_id: string }> = []
      const nowS = () => String(Math.floor(Date.now() / 1000))

      const layer = makeHarness(passkey, {
        sessionEnd: (req) => {
          endedSessions.push({ session_hash: req.session_hash, device_id: req.device_id })
          return Effect.succeed({ ok: true as const })
        },
        signoutEverywhere: () => {
          globalSignoutCalls++
          return Effect.succeed({ ok: true as const, global_signout_epoch: "2" })
        },
      })

      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const fence = yield* GateFence
        yield* fence.setMeta({ vaultId, enforcementMode: "enforced", enforcementGeneration: 1, globalSignoutEpoch: 1 })
        const now = yield* Clock.currentTimeMillis
        const ts = nowS()

        const ownerTok = yield* randomBase64Url(32)
        const ownerHash = sha256Base64Url(ownerTok)
        const ownerBind = yield* randomBase64Url(16)
        const ownerCookie = formatGateSessionCookieV2(gateSessionKeyBytes, {
          token: ownerTok,
          deviceId: ownerDev.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          gateBindingId: ownerBind,
        })
        assert.isDefined(ownerCookie)

        const aliceTok = yield* randomBase64Url(32)
        const aliceHash = sha256Base64Url(aliceTok)
        const aliceBind = yield* randomBase64Url(16)

        // Scenario A: Multi-principal vault (alice has an active session); owner calling logoutEverywhere
        // must revoke only owner's session without calling signoutEverywhere or bumping epoch.
        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, principal_id, principal_signout_epoch, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
          VALUES (${ownerHash}, ${passkey.credentialId}, 'owner', 0, ${now}, ${now + 600_000}, ${ownerDev.id}, ${ownerUi.id}, ${ownerBind}, 1, 1, 1, 1),
                 (${aliceHash}, ${passkey.credentialId}, 'alice', 0, ${now}, ${now + 600_000}, ${aliceDev.id}, ${aliceUi.id}, ${aliceBind}, 1, 1, 1, 1)
        `
        const mpRes = yield* logoutEverywhere(
          new Request(`${uiOrigin}/api/logout-everywhere`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${ownerCookie}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: ownerUi,
                purpose: "gate.session_action",
                method: "POST",
                url: `${uiOrigin}/api/logout-everywhere`,
                rawBody: "{}",
                deviceId: ownerDev.id,
                enforcementGeneration: "1",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: ownerBind,
                timestampS: ts,
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body: "{}",
          }),
        )
        assert.strictEqual(mpRes.status, 200)
        assert.strictEqual(globalSignoutCalls, 0)
        assert.strictEqual((yield* fence.meta).globalSignoutEpoch, 1)
        assert.deepStrictEqual(endedSessions, [{ session_hash: ownerHash, device_id: ownerDev.id }])
        assert.lengthOf(yield* sql`SELECT token_hash FROM sessions WHERE principal_id = 'owner'`, 0)
        assert.lengthOf(yield* sql`SELECT token_hash FROM sessions WHERE principal_id = 'alice'`, 1)

        // Scenario B: approves-only owner passkey calling logoutEverywhere must never escalate to global sign-out.
        yield* sql`DELETE FROM sessions`
        const limitedLayer = Layer.succeed(
          ProxyPasskeys,
          ProxyPasskeys.of({
            list: Effect.succeed([
              {
                credential_id: passkey.credentialId,
                name: "limited owner",
                public_key: passkey.publicKeyB64u,
                alg: -7,
                kind: "approves only",
                created_at: new Date(now).toISOString(),
              },
            ]),
          }),
        )
        const limTok = yield* randomBase64Url(32)
        const limHash = sha256Base64Url(limTok)
        const limBind = yield* randomBase64Url(16)
        const limCookie = formatGateSessionCookieV2(gateSessionKeyBytes, {
          token: limTok,
          deviceId: ownerDev.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          gateBindingId: limBind,
        })
        assert.isDefined(limCookie)
        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, principal_id, principal_signout_epoch, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
          VALUES (${limHash}, ${passkey.credentialId}, 'owner', 1, ${now}, ${now + 600_000}, ${ownerDev.id}, ${ownerUi.id}, ${limBind}, 1, 1, 1, 1)
        `
        const limRes = yield* logoutEverywhere(
          new Request(`${uiOrigin}/api/logout-everywhere`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${limCookie}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: ownerUi,
                purpose: "gate.session_action",
                method: "POST",
                url: `${uiOrigin}/api/logout-everywhere`,
                rawBody: "{}",
                deviceId: ownerDev.id,
                enforcementGeneration: "1",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: limBind,
                timestampS: ts,
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body: "{}",
          }),
        ).pipe(Effect.provide(limitedLayer))
        assert.strictEqual(limRes.status, 200)
        assert.strictEqual(globalSignoutCalls, 0)
        assert.strictEqual((yield* fence.meta).globalSignoutEpoch, 1)
        assert.deepStrictEqual(endedSessions, [
          { session_hash: ownerHash, device_id: ownerDev.id },
          { session_hash: limHash, device_id: ownerDev.id },
        ])

        // Scenario C: unavailable ProxyPasskeys.list during enforced owner logoutEverywhere fails closed with 503.
        const unavailableLayer = Layer.succeed(
          ProxyPasskeys,
          ProxyPasskeys.of({
            list: Effect.fail(new PasskeysUnavailable({ detail: "proxy unreachable" })),
          }),
        )
        const unavTok = yield* randomBase64Url(32)
        const unavHash = sha256Base64Url(unavTok)
        const unavBind = yield* randomBase64Url(16)
        const unavCookie = formatGateSessionCookieV2(gateSessionKeyBytes, {
          token: unavTok,
          deviceId: ownerDev.id,
          enforcementGeneration: "1",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          gateBindingId: unavBind,
        })
        assert.isDefined(unavCookie)
        const [ownerEpochRow] = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ epoch: Schema.Number })))(
          yield* sql`SELECT epoch FROM principal_signout_epochs WHERE principal_id = 'owner'`,
        )
        const ownerEpoch = ownerEpochRow?.epoch ?? 0
        yield* sql`
          INSERT INTO sessions (token_hash, passkey_id, principal_id, principal_signout_epoch, created_at, expires_at, device_id, ui_device_id, binding_id, enforcement_generation, device_revocation_version, global_signout_epoch, published)
          VALUES (${unavHash}, ${passkey.credentialId}, 'owner', ${ownerEpoch}, ${now}, ${now + 600_000}, ${ownerDev.id}, ${ownerUi.id}, ${unavBind}, 1, 1, 1, 1)
        `
        const unavRes = yield* logoutEverywhere(
          new Request(`${uiOrigin}/api/logout-everywhere`, {
            method: "POST",
            headers: {
              origin: uiOrigin,
              "content-type": "application/json",
              cookie: `__Host-scro-session=${unavCookie}`,
              "x-scro-device-proof": makeHttpV1Header({
                signer: ownerUi,
                purpose: "gate.session_action",
                method: "POST",
                url: `${uiOrigin}/api/logout-everywhere`,
                rawBody: "{}",
                deviceId: ownerDev.id,
                enforcementGeneration: "1",
                deviceRevocationVersion: "1",
                globalSignoutEpoch: "1",
                sessionBindingId: unavBind,
                timestampS: ts,
                requestNonce: yield* randomBase64Url(16),
              }),
            },
            body: "{}",
          }),
        ).pipe(Effect.provide(unavailableLayer))
        assert.strictEqual(unavRes.status, 503)
        assert.strictEqual(globalSignoutCalls, 0)
        assert.strictEqual((yield* fence.meta).globalSignoutEpoch, 1)
        assert.strictEqual(endedSessions.length, 2)
      }).pipe(Effect.provide(layer))
    }),
  )

  it.live("persists approval_signatures on recovered approval.deny_scoped and uses changeChallenge(group) on recovered approvals.finish", () =>
    Effect.gen(function* () {
      const passkey = yield* Effect.promise(() => makePasskey(vaultOrigin, "vault.fixture.invalid"))
      const layer = makeHarness(passkey)
      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const callbacks = yield* createGateStartupCallbacks()
        const applyHistoric = callbacks.applyHistoricRedo
        assert.isDefined(applyHistoric)
        const now = yield* Clock.currentTimeMillis
        const pendingState = JSON.stringify({ _tag: "Pending", createdAt: now - 1000 })
        const intentObj = {
          version: 3,
          agentId: "laptop",
          credential: { id: "gh-1" },
          request: {
            method: "POST",
            url: "https://api.github.com/repos/o/r/issues/1/comments",
            sentUrl: "https://api.github.com/repos/o/r/issues/1/comments",
            bodyHmac: "a".repeat(64),
            bodyTruncated: false,
          },
          actions: [{ action: "comment.create", mode: "ask", targets: { repo: "o/r", issue: 1 } }],
          facts: [],
          agentText: [],
        }
        const intentText = Result.getOrThrow(canonicalJson(intentObj))
        const fp = "fp_r2_redo"

        // 1. HOLD-5B: scoped-deny redo persists approval_signatures atomically inside applyRecoveredScopedDeny.
        yield* sql`
          INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at)
          VALUES ('apr_deny_redo_001', 'github', 'laptop', ${fp}, 's', ${intentText}, 'req_d1', 'pending', ${pendingState}, ${now + 60_000}, ${now - 1000})
        `
        const denyChange = JSON.stringify({ approvalId: "apr_deny_redo_001", kind: "approval.deny_scoped", nonce: "n1", origin: uiOrigin })
        const denyPayload = Result.getOrThrow(
          canonicalJson({
            approval_id: "apr_deny_redo_001",
            change: denyChange,
            decided_at: now,
            decision: "deny",
            passkey_id: passkey.credentialId,
            scoped: true,
            signature: '{"sig":"deny"}',
            signer: {
              alg: -7,
              credential_id: passkey.credentialId,
              kind: "approves only",
              principal_id: "alice",
              public_key: passkey.publicKeyB64u,
            },
          }),
        )
        yield* applyHistoric({
          commit_id: "commit_deny_redo_1",
          commit_seq: "1",
          commit_class: "historic_decision",
          committed_fence_seq: "1",
          enforcement_generation: "1",
          op_kind: "approval.deny_scoped",
          passkey_id: passkey.credentialId,
          device_id: null,
          payload_sha256: sha256Hex(denyPayload),
          redo_payload_json: denyPayload,
        })
        const denySigs = yield* sql`
          SELECT target_kind, target_id, principal_id, challenge_digest, signature_json
          FROM approval_signatures WHERE target_id = 'apr_deny_redo_001'
        `
        assert.deepStrictEqual(denySigs, [
          {
            target_kind: "approval",
            target_id: "apr_deny_redo_001",
            principal_id: "alice",
            challenge_digest: sha256Hex(denyChange),
            signature_json: '{"sig":"deny"}',
          },
        ])

        // 2. HOLD-5A: group redo stores challenge_digest = sha256Hex(group), matching live approvalsFinish.
        yield* sql`
          INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at)
          VALUES ('apr_grp_redo_0001', 'github', 'laptop', ${fp}, 's', ${intentText}, 'req_g1', 'pending', ${pendingState}, ${now + 60_000}, ${now - 1000})
        `
        const groupChange = JSON.stringify({ kind: "approvals.group", members: ["apr_grp_redo_0001"] })
        const groupPayload = Result.getOrThrow(
          canonicalJson({
            decided_at: now,
            decision: "approve_group",
            group: groupChange,
            members: [
              {
                approval_id: "apr_grp_redo_0001",
                fingerprint: fp,
                intent_text: intentText,
                nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                policy_version: null,
              },
            ],
            signature: '{"sig":"grp"}',
            signer: {
              alg: -7,
              credential_id: passkey.credentialId,
              kind: "approves only",
              principal_id: "bob",
              public_key: passkey.publicKeyB64u,
            },
          }),
        )
        yield* applyHistoric({
          commit_id: "commit_grp_redo_1",
          commit_seq: "2",
          commit_class: "historic_decision",
          committed_fence_seq: "2",
          enforcement_generation: "1",
          op_kind: "approvals.finish",
          passkey_id: passkey.credentialId,
          device_id: null,
          payload_sha256: sha256Hex(groupPayload),
          redo_payload_json: groupPayload,
        })
        const grpSigs = yield* sql`
          SELECT target_kind, target_id, principal_id, challenge_digest, signature_json
          FROM approval_signatures WHERE target_id = 'apr_grp_redo_0001'
        `
        assert.deepStrictEqual(grpSigs, [
          {
            target_kind: "approval",
            target_id: "apr_grp_redo_0001",
            principal_id: "bob",
            challenge_digest: sha256Hex(groupChange),
            signature_json: '{"sig":"grp"}',
          },
        ])
      }).pipe(Effect.provide(layer))
    }),
  )
})
