import { assert, describe, it } from "@effect/vitest"
import {
  apnsDestinationSha256,
  buildMessage2,
  buildMessage3,
  commitChainGenesis,
  commitChainStep,
  decodeCanonicalB64u,
  deriveSeamSubkey,
  deviceIdFromPublicKey,
  emptyBodySha256,
  formatGateSessionCookieV2,
  handoffBindingId,
  httpRequestDigest,
  isTimestampWithinWindow,
  macPrefixes,
  parseHttpV1ProofHeader,
  parseSignInStartV1Body,
  parseStrictJsonObject,
  ProofReplayCache,
  pushApnsEffectDigest,
  pushSubscribeEffectDigest,
  pushWriteResultSha256,
  rawPathAndQuery,
  seamSubkeyLabels,
  sha256B32,
  sha256Hex,
  signGateCeremonyMac,
  signinFinishEffectDigest,
  signinFinishResultSha256,
  verifyCanonicalMac,
  verifyDeviceSignature,
  verifyGateSessionCookieV2,
  webPushDestinationSha256,
} from "./device-proof"

const seamSecret = "scro-fixture-seam-secret-do-not-use-in-prod-0001"
const vaultOrigin = "https://vault.fixture.invalid"
const uiOrigin = "https://gate.fixture.invalid"
const vaultId = "1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216"
const gateSessionKeyB32 = "UVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3A"

const browserDeviceId = "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo"
const browserUiDeviceId = "hZfWCTTmBCPLYQfsumkNQsOpY59Vftd7e7sHhoDmMBs"
const browserUiPubKey =
  "BN-DbeAiLUqRxttKqxcjDllC-xvcVZd7zNUd36bA_l7NtacPf7WYXviiKEC2RAr-eoJQuC1gALi5hgxddV4qO5-wkQ6JPAwynwoWL5rO4E5aVQUFunB8yBJ-pE0CADLQYw"

const iosDeviceId = "pyltgrZsVAx5gouZ3LnbGX8Gs5NpUQwsevhxYQWptnc"
const iosPubKey = "BDz4Ro0zAXrDd6clByfc-kzCsFdf9bPFNxvgrZvPXWt9PeADN8lEe5cwRhkxthbB2uoTfkCoQx-6brdHcr9Cx7k"

describe("device-proof v12 canonical vectors", () => {
  it("derives exact device_id from P-384 browser and P-256 iOS X9.63 public keys", () => {
    assert.strictEqual(deviceIdFromPublicKey("ES384", browserUiPubKey), browserUiDeviceId)
    assert.strictEqual(deviceIdFromPublicKey("ES256", iosPubKey), iosDeviceId)
    // Wrong alg for key length is rejected.
    assert.isUndefined(deviceIdFromPublicKey("ES256", browserUiPubKey))
    assert.isUndefined(deviceIdFromPublicKey("ES384", iosPubKey))
  })

  it("verifies browser ES384 and native iOS ES256 Type D signin_start_v1 proofs and gate_ceremony_mac", () => {
    const browserBody = JSON.stringify({
      alg: "ES384",
      ceremony_id: "Y2VyLXNpZ25pbi0wMDAwMQ",
      client_nonce: "Ojo6Ojo6Ojo6Ojo6Ojo6Og",
      signin_tx_binding_id: "c3R4LWJyb3dzZXItMDAwMQ",
      timestamp_s: "1797206500",
      ui_bind_nonce_hash: "1f-WKLHZNigCIDVXG_dkT1u5_f3q6bynXAd8zSZNrmM",
      ui_device_public_key: browserUiPubKey,
      ui_key_proof:
        "RWh8nu9e6Avm1bEVXcvVeubur7Itwlm-XTS2y8jzP6x9o64-P-mpjnGW7sZnx0MriNeWIiYpV3uHAJOcReTWE3OoVKUf15JJ5f_6wjE1xKM8XHqAPFeuxCxQcaPeZZrE",
    })
    const parsedBrowser = parseSignInStartV1Body(browserBody)
    assert.isDefined(parsedBrowser)
    const browserMsg = buildMessage3({
      alg: parsedBrowser.alg,
      uiOrigin,
      vaultOrigin,
      ceremonyId: parsedBrowser.ceremony_id,
      signinTxBindingId: parsedBrowser.signin_tx_binding_id,
      uiBindNonceHash: parsedBrowser.ui_bind_nonce_hash,
      uiDeviceId: browserUiDeviceId,
      timestampS: parsedBrowser.timestamp_s,
      clientNonce: parsedBrowser.client_nonce,
    })
    assert.isTrue(verifyDeviceSignature("ES384", parsedBrowser.ui_device_public_key, browserMsg, parsedBrowser.ui_key_proof))

    const ceremonyMac = signGateCeremonyMac(seamSecret, {
      ceremony_id: "Y2VyLXNpZ25pbi0wMDAwMQ",
      expires_at_s: "1797206800",
      gate_origin: uiOrigin,
      ui_bind_nonce_hash: "1f-WKLHZNigCIDVXG_dkT1u5_f3q6bynXAd8zSZNrmM",
      ui_device_id: browserUiDeviceId,
      v: 1,
      vault_origin: vaultOrigin,
    })
    assert.strictEqual(ceremonyMac, "LyLOkw3yRikIx_M4x2MytBcufTqQaCsmubSJu8_X_KE")

    const iosBody = JSON.stringify({
      alg: "ES256",
      ceremony_id: "Y2VyLWlvcy1zaWduaW4wMQ",
      client_nonce: "WFhYWFhYWFhYWFhYWFhYWA",
      signin_tx_binding_id: "c3R4LWlvcy0wMDAwMDAwMQ",
      timestamp_s: "1797206533",
      ui_bind_nonce_hash: "",
      ui_device_public_key: iosPubKey,
      ui_key_proof: "u8qGCWPvT6RMK_wkpaKIRnxVnmMGQvT6XMz0C6dQWPy7jgkWGdFHUu4ZxSrC7hwpqQZuxV_YG6qx1zfHZTEWxw",
    })
    const parsedIos = parseSignInStartV1Body(iosBody)
    assert.isDefined(parsedIos)
    const iosMsg = buildMessage3({
      alg: parsedIos.alg,
      uiOrigin,
      vaultOrigin,
      ceremonyId: parsedIos.ceremony_id,
      signinTxBindingId: parsedIos.signin_tx_binding_id,
      uiBindNonceHash: parsedIos.ui_bind_nonce_hash,
      uiDeviceId: iosDeviceId,
      timestampS: parsedIos.timestamp_s,
      clientNonce: parsedIos.client_nonce,
    })
    assert.isTrue(verifyDeviceSignature("ES256", parsedIos.ui_device_public_key, iosMsg, parsedIos.ui_key_proof))
  })

  it("verifies Type C http_v1 signin_finish proofs for browser ES384 and iOS ES256", () => {
    const browserCodeHash = sha256B32("c2lnbmluLWNvZGUtMDAwMQ")
    assert.strictEqual(browserCodeHash, "DRgUNDpDtw4IWhLwOAmBgPVo5YN4WOJV_CsxftRGWSE")
    const browserHandoff = handoffBindingId("Y2VyLXNpZ25pbi0wMDAwMQ", browserCodeHash, "c3R4LWJyb3dzZXItMDAwMQ")
    assert.strictEqual(browserHandoff, "bfgNH1a4Lj1gOx9F_AmwMyzs6D6VQg4UFs0WNuDEaaI")
    const browserRawBody = '{"ceremony_id":"Y2VyLXNpZ25pbi0wMDAwMQ","code":"c2lnbmluLWNvZGUtMDAwMQ"}'
    const browserReqDigest = httpRequestDigest("POST", "/api/signin/finish", sha256Hex(browserRawBody))
    assert.strictEqual(browserReqDigest, "f70320867c4258690cc38903eae236589cdff15979b7a98ccbb6863bf590e506")

    const browserHeader = parseHttpV1ProofHeader(
      "eyJhbGciOiJFUzM4NCIsImRldmljZV9pZCI6bnVsbCwiZGV2aWNlX3Jldm9jYXRpb25fdmVyc2lvbiI6IjAiLCJlbmZvcmNlbWVudF9nZW5lcmF0aW9uIjoiMSIsImZvcm1hdCI6Imh0dHBfdjEiLCJnbG9iYWxfc2lnbm91dF9lcG9jaCI6IjAiLCJrZXlfaWQiOiJoWmZXQ1RUbUJDUExZUWZzdW1rTlFzT3BZNTlWZnRkN2U3c0hob0RtTUJzIiwicHVycG9zZSI6ImdhdGUuc2lnbmluX2ZpbmlzaCIsInJlcXVlc3Rfbm9uY2UiOiJSa1pHUmtaR1JrWkdSa1pHUmtaR1JnIiwic2Vzc2lvbl9iaW5kaW5nX2lkIjoiYmZnTkgxYTRMajFnT3g5Rl9BbXdNeXpzNkQ2VlFnNFVGczBXTnVERWFhSSIsInNpZ25hdHVyZSI6ImxiRzh1RFF6S2hWbmZUcnAzdE9tdTV5ZUFnQ0xMbklQWkctWnJULVdiT2V6OU90SWpGNzJLS2dzb3ZZdjIyeHFPajNEeVN4NEhweHZDMTBzNy12Y1RPQVFLbGFaaE9CZDBXNHNBaUxEbk1mWGRlSEl6amVNTFpVdGY2WDFsU2pFIiwidGltZXN0YW1wX3MiOiIxNzk3MjA2NTA1IiwidiI6MX0",
    )
    assert.isDefined(browserHeader)
    const browserMsg = buildMessage2({
      alg: browserHeader.alg,
      purpose: browserHeader.purpose,
      origin: uiOrigin,
      peerOrigin: vaultOrigin,
      vaultId,
      enforcementGeneration: browserHeader.enforcement_generation,
      deviceRevocationVersion: browserHeader.device_revocation_version,
      globalSignoutEpoch: browserHeader.global_signout_epoch,
      sessionBindingId: browserHandoff,
      requestDigest: browserReqDigest,
      keyId: browserHeader.key_id,
      timestampS: browserHeader.timestamp_s,
      requestNonce: browserHeader.request_nonce,
    })
    assert.isTrue(verifyDeviceSignature("ES384", browserUiPubKey, browserMsg, browserHeader.signature))

    const iosCodeHash = sha256B32("c2lnbmluLWlvcy0wMDAwMQ")
    assert.strictEqual(iosCodeHash, "18yrDSr77Kk5AO8pBvWTD9kWMagtXj66xj54i54RcG4")
    const iosHandoff = handoffBindingId("Y2VyLWlvcy1zaWduaW4wMQ", iosCodeHash, "c3R4LWlvcy0wMDAwMDAwMQ")
    assert.strictEqual(iosHandoff, "ug8q8dxc0ZPDDx_jl8f7S0PcYjBpOvkSdL7Zjc9ROf8")
    const iosRawBody = '{"ceremony_id":"Y2VyLWlvcy1zaWduaW4wMQ","code":"c2lnbmluLWlvcy0wMDAwMQ"}'
    const iosReqDigest = httpRequestDigest("POST", "/api/signin/finish", sha256Hex(iosRawBody))
    assert.strictEqual(iosReqDigest, "49919d9052314119d41745cbbb9b63543f9e8a1816d6d0e5a30ef54831b530c8")
    const iosHeader = parseHttpV1ProofHeader(
      "eyJhbGciOiJFUzI1NiIsImRldmljZV9pZCI6InB5bHRnclpzVkF4NWdvdVozTG5iR1g4R3M1TnBVUXdzZXZoeFlRV3B0bmMiLCJkZXZpY2VfcmV2b2NhdGlvbl92ZXJzaW9uIjoiMSIsImVuZm9yY2VtZW50X2dlbmVyYXRpb24iOiIxIiwiZm9ybWF0IjoiaHR0cF92MSIsImdsb2JhbF9zaWdub3V0X2Vwb2NoIjoiMSIsImtleV9pZCI6InB5bHRnclpzVkF4NWdvdVozTG5iR1g4R3M1TnBVUXdzZXZoeFlRV3B0bmMiLCJwdXJwb3NlIjoiZ2F0ZS5zaWduaW5fZmluaXNoIiwicmVxdWVzdF9ub25jZSI6IlUxTlRVMU5UVTFOVFUxTlRVMU5UVXciLCJzZXNzaW9uX2JpbmRpbmdfaWQiOiJ1ZzhxOGR4YzBaUEREeF9qbDhmN1MwUGNZakJwT3ZrU2RMN1pqYzlST2Y4Iiwic2lnbmF0dXJlIjoiTDlrU3ptYXk3ZW5iXy1pSnZ0Ml9fRDBjSnBlRU5fS1ZlZTY1akwwMHlGWkRGZGc1TGlaVUFGOTZpLXAyeVFyU1NNbFZ1MDlVVk1SRmdXdmU3ZXl2V0EiLCJ0aW1lc3RhbXBfcyI6IjE3OTcyMDY1MzUiLCJ2IjoxfQ",
    )
    assert.isDefined(iosHeader)
    const iosMsg = buildMessage2({
      alg: iosHeader.alg,
      purpose: iosHeader.purpose,
      origin: uiOrigin,
      peerOrigin: vaultOrigin,
      vaultId,
      enforcementGeneration: iosHeader.enforcement_generation,
      deviceRevocationVersion: iosHeader.device_revocation_version,
      globalSignoutEpoch: iosHeader.global_signout_epoch,
      sessionBindingId: iosHandoff,
      requestDigest: iosReqDigest,
      keyId: iosHeader.key_id,
      timestampS: iosHeader.timestamp_s,
      requestNonce: iosHeader.request_nonce,
    })
    assert.isTrue(verifyDeviceSignature("ES256", iosPubKey, iosMsg, iosHeader.signature))
  })

  it("signs and verifies Gate session cookie v2 MACs for browser and iOS", () => {
    const key = decodeCanonicalB64u(gateSessionKeyB32, 32)
    assert.isDefined(key)

    const browserCookie = formatGateSessionCookieV2(key, {
      token: "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8",
      deviceId: browserDeviceId,
      enforcementGeneration: "1",
      deviceRevocationVersion: "1",
      globalSignoutEpoch: "1",
      gateBindingId: "Z2JpbmQta25vd24tMDAwMQ",
    })
    assert.strictEqual(
      browserCookie,
      "v2.gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8.PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo.1.1.1.Z2JpbmQta25vd24tMDAwMQ.1YjHe-9BeF3fAN_Xl5DyAdwk8y1WyMNEubrPGAdKIrM",
    )
    const verifiedBrowser = verifyGateSessionCookieV2(browserCookie ?? "", key)
    assert.isDefined(verifiedBrowser)
    assert.strictEqual(verifiedBrowser.tokenHash, "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE")

    const iosCookie =
      "v2.kJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq8.pyltgrZsVAx5gouZ3LnbGX8Gs5NpUQwsevhxYQWptnc.1.1.1.Z2JpbmQtaW9zLTAwMDAwMw.K0j-XZxHALiXxEJZDOKbMTWS0BABCvfOVQoSb18uT4k"
    const verifiedIos = verifyGateSessionCookieV2(iosCookie, key)
    assert.isDefined(verifiedIos)
    assert.strictEqual(verifiedIos.tokenHash, "HZk647qp_dDe4gQfqkY7tqLOyhubUJSCaBEC-kRjyZQ")

    // Tampered generation fails MAC verification.
    assert.isUndefined(verifyGateSessionCookieV2(iosCookie.replace(".1.1.1.", ".2.1.1."), key))
  })

  it("verifies Class 2 effect/result digests, Web Push & APNs destination digests, and all seam MACs", () => {
    const decisionKey = deriveSeamSubkey(seamSecret, seamSubkeyLabels.deviceDecision)
    const relayKey = deriveSeamSubkey(seamSecret, seamSubkeyLabels.relayDeviceAuth)
    const scopedDenyKey = deriveSeamSubkey(seamSecret, seamSubkeyLabels.scopedDenyAuth)
    const commitKey = deriveSeamSubkey(seamSecret, seamSubkeyLabels.commitReceipt)

    // Class 2 signin.finish
    const signinEffect = signinFinishEffectDigest({
      device_id: browserDeviceId,
      gate_binding_id: "Z2JpbmQta25vd24tMDAwMQ",
      passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
      session_hash: "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE",
      ui_device_id: browserUiDeviceId,
    })
    assert.strictEqual(signinEffect, "98b9a51863dc48d7bc5f14933c5b32c274517e79e3a7a63f73ea5a32efa829fe")
    const signinResult = signinFinishResultSha256({
      device_id: browserDeviceId,
      device_revocation_version: "1",
      enforcement_generation: "1",
      gate_binding_id: "Z2JpbmQta25vd24tMDAwMQ",
      global_signout_epoch: "1",
      ui_device_id: browserUiDeviceId,
      vault_id: vaultId,
    })
    assert.strictEqual(signinResult, "6e8f1ccb35d71d502a113a85ee0c813f15c6dc36585742c75fa43b737478d57a")
    assert.isTrue(
      verifyCanonicalMac(
        decisionKey,
        macPrefixes.class2PublishAllow,
        JSON.parse(
          '{"commit_class":"live_publication","commit_id":"Y210LXNpZ25pbi1wdWIwMQ","commit_seq":"3","device_id":"PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo","device_revocation_version":"1","effect_digest":"98b9a51863dc48d7bc5f14933c5b32c274517e79e3a7a63f73ea5a32efa829fe","enforcement_generation":"1","expires_at_s":"1797206525","fence_seq":"10","global_signout_epoch":"1","issued_at_s":"1797206510","op_kind":"signin.finish","passkey_id":"cGstcHJpbWFyeS0wMDAwMQ","purpose":"class2.publish","result_sha256":"6e8f1ccb35d71d502a113a85ee0c813f15c6dc36585742c75fa43b737478d57a","session_binding_id":"Z2JpbmQta25vd24tMDAwMQ","session_hash":"rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE","staged_row_id":"cm93LXNlc3Mtc3RhZzAwMQ","staged_row_version":"1","status":"allow_class2_publish","v":1,"vault_id":"1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216"}',
        ),
        "my8P_91uuySpapm0YPjtaIj6fmNorLT8XTwr3shgv5A",
      ),
    )

    // Web Push destination & Class 2 push.subscribe
    const wpDest = webPushDestinationSha256({
      auth: "cXFxcXFxcXFxcXFxcXFxcQ",
      endpoint: "https://push.invalid/v1/sub-browser-cur1-rev2",
      p256dh: "BEHhUiGcz5kso69pAFCFTJmnP9Bv-wBKg9Kfs31ygYdTECVhc8Yl2Cznl7PIfcNpx6YLIZSbZEG75OKA1yj3S9w",
    })
    assert.strictEqual(wpDest, "46b2068d63a33a9ced1489b23c0b43f0aa5e78a34b5dbc4a589adb3ea45a257e")
    assert.strictEqual(
      pushSubscribeEffectDigest({
        destination_sha256: wpDest,
        device_id: browserDeviceId,
        passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
        session_binding_id: "Z2JpbmQta25vd24tMDAwMQ",
        session_hash: "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE",
        subscription_id: "c3ViLWJyb3dzZXItY3VyMQ",
        subscription_revision: "2",
      }),
      "75f7a9916ddbc8d7c1af962720f6d0088cde4797596ab111126bcc955dda9c46",
    )
    assert.strictEqual(
      pushWriteResultSha256({ subscription_id: "c3ViLWJyb3dzZXItY3VyMQ", subscription_revision: "2" }),
      "76eab8c5fb61789d11415bbfec999c5eccee6f473a1efddef2bcff6b83ecad27",
    )

    // APNs destination & Class 2 push.apns (with integer relay_expires_at normalized to decimal string)
    const apnsDest = apnsDestinationSha256({
      deviceKey: "BFKGg48uh5l8IxomjKvTYyZZkVpQXIbGPFSqHDRSslmi5DiGWtl4B8ePx3h9EUPq_c3m3VnCyf1ayFmWubwfn4g",
      relayToken: "a".repeat(128),
    })
    assert.strictEqual(apnsDest, "f47908ef9591736f1a29482adb024c6328e280fad23c81ec306c96cbe69744d8")
    assert.strictEqual(
      pushApnsEffectDigest({
        destination_sha256: apnsDest,
        device_id: iosDeviceId,
        passkey_id: "cGstaW9zLWFwcC0wMDAwMw",
        relay_expires_at: 1799798400,
        session_binding_id: "Z2JpbmQtaW9zLTAwMDAwMw",
        session_hash: "HZk647qp_dDe4gQfqkY7tqLOyhubUJSCaBEC-kRjyZQ",
        subscription_id: "c3ViLWlvcy1hcG5zMDAwMQ",
        subscription_revision: "1",
      }),
      "d5def1131529b4011fe69d15077ffed7be04c13e80f3b8d4ddeefe06d99ee5b1",
    )

    // VaultDeviceDecision, PublicationAllow, OrdinaryDispatchAllow, RelayDeviceAuth, ScopedDenyAuth, CommitAuthorizeReceipt, TerminalGap, GenerationBoundary
    assert.isTrue(
      verifyCanonicalMac(
        decisionKey,
        macPrefixes.deviceDecision,
        JSON.parse(
          '{"decision":"allow","decision_id":"ZGVjLXdhaXRpbmctMDAwMQ","device_id":"PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo","device_revocation_version":"1","enforcement_generation":"1","expires_at_s":"1797206535","fence_seq":"10","global_signout_epoch":"1","passkey_id":"cGstcHJpbWFyeS0wMDAwMQ","purpose":"gate.read","request_digest":"f79441e13bd0c41fe0caa4ab186c4f7c7d945ee2f483157fe5ead82e791ff208","session_binding_id":"Z2JpbmQta25vd24tMDAwMQ","session_hash":"rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE","ui_origin":"https://gate.fixture.invalid","v":1,"vault_id":"1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216","vault_origin":"https://vault.fixture.invalid"}',
        ),
        "PvTrHv6Ofgs-c-JOoANWZZh2qwEp318zDUDDJYG1b-w",
      ),
    )
    assert.isTrue(
      verifyCanonicalMac(
        decisionKey,
        macPrefixes.publicationAllow,
        JSON.parse(
          '{"decision_id":"ZGVjLXdhaXRpbmctMDAwMQ","device_id":"PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo","device_revocation_version":"1","enforcement_generation":"1","fence_seq":"10","global_signout_epoch":"1","method":"GET","passkey_id":"cGstcHJpbWFyeS0wMDAwMQ","path_and_query":"/api/waiting","session_binding_id":"Z2JpbmQta25vd24tMDAwMQ","session_hash":"rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE","snapshot_sha256":"d3df4cb2964d48d901f476bfc8ba369f385e46934d7ed5300e254a436834757f","status":"allow_publish","v":1,"vault_id":"1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216"}',
        ),
        "5x8sKYMaZG9djR_D8xwOHF3Rx63W1EHzvLXyMuwBfBM",
      ),
    )
    // Domain separation: PublicationAllow MAC never verifies under Class2PublishAllow prefix.
    assert.isFalse(
      verifyCanonicalMac(
        decisionKey,
        macPrefixes.class2PublishAllow,
        JSON.parse(
          '{"decision_id":"ZGVjLXdhaXRpbmctMDAwMQ","device_id":"PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo","device_revocation_version":"1","enforcement_generation":"1","fence_seq":"10","global_signout_epoch":"1","method":"GET","passkey_id":"cGstcHJpbWFyeS0wMDAwMQ","path_and_query":"/api/waiting","session_binding_id":"Z2JpbmQta25vd24tMDAwMQ","session_hash":"rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE","snapshot_sha256":"d3df4cb2964d48d901f476bfc8ba369f385e46934d7ed5300e254a436834757f","status":"allow_publish","v":1,"vault_id":"1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216"}',
        ),
        "5x8sKYMaZG9djR_D8xwOHF3Rx63W1EHzvLXyMuwBfBM",
      ),
    )
    assert.isTrue(
      verifyCanonicalMac(
        relayKey,
        macPrefixes.relayDeviceAuth,
        JSON.parse(
          '{"auth_id":"YXV0aC1maW5pc2gtMDAwMQ","body_sha256":"9dfcff1fac48116aa5877dce0f1e365fcc9cd4aac28701d39b58e4812770d7de","ceremony_id":"Y2VyLWFwcHJvdmFsLTAwMQ","challenge_digest":"mc9MVDlLSQOzTidcsjTDV0chyMIlJTACXQEgq0AhDIg","device_id":"PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo","device_revocation_version":"1","enforcement_generation":"1","expires_at_s":"1797206565","global_signout_epoch":"1","issued_at_s":"1797206550","passkey_id":"cGstcHJpbWFyeS0wMDAwMQ","purpose":"relay.finish:approval.finish","relay_name":"approval.finish","ui_origin":"https://gate.fixture.invalid","v":1,"vault_binding_id":"dmJpbmQta25vd24tMDAwMQ","vault_id":"1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216","vault_origin":"https://vault.fixture.invalid"}',
        ),
        "7Uk_LZIdOwUkfaLkVavuOImgVSTP6N3E9tIX75JmXr8",
      ),
    )
    assert.isTrue(
      verifyCanonicalMac(
        scopedDenyKey,
        macPrefixes.scopedDenyAuth,
        JSON.parse(
          '{"approval_id":"apr_FixtureApproval1","auth_id":"YXV0aC1zZGVueS0wMDAwMQ","body_sha256":"190df02f4c58c60cfbb0cd76aa0b4cc8380a1630764171fd33a5205a84b02e50","ceremony_id":"Y2VyLXNkZW55LTAwMDAwMQ","challenge_digest":"oHsrLEdM1pbP6iI1YTJRBcVPr92908kj7XISTl1rJxs","device_id":null,"enforcement_generation":"1","expires_at_s":"1797206585","issued_at_s":"1797206570","passkey_id":"cGstcHJpbWFyeS0wMDAwMQ","purpose":"relay.finish:approval.deny_scoped","ui_origin":"https://gate.fixture.invalid","v":1,"vault_id":"1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216","vault_origin":"https://vault.fixture.invalid"}',
        ),
        "JsJ5WW9hzw_ccLi_G_DTabkn2W-ccJxJSsVS6ViWk2s",
      ),
    )
    assert.isTrue(
      verifyCanonicalMac(
        commitKey,
        macPrefixes.commitReceipt,
        JSON.parse(
          '{"approval_id":"apr_FixtureApproval1","auth_id":"YXV0aC1zZGVueS0wMDAwMQ","body_sha256":"190df02f4c58c60cfbb0cd76aa0b4cc8380a1630764171fd33a5205a84b02e50","ceremony_id":"Y2VyLXNkZW55LTAwMDAwMQ","commit_class":"historic_decision","commit_id":"Y210LXNkZW55LTAwMDAwMQ","commit_seq":"3","committed_fence_seq":"11","current_witness_hash":"24747878377318387a174dbf0214e92ceeed5f3f27bebf408280caa7f7f090ce","device_id":null,"enforcement_generation":"1","passkey_id":"cGstcHJpbWFyeS0wMDAwMQ","payload_sha256":"b48ce4fad6f1e81bb5e17db5bf708c320d0012ac5109f0d7b9870c45559e4f07","purpose":"relay.finish:approval.deny_scoped","relay_name":"approval.deny_scoped","status":"authorized","ui_origin":"https://gate.fixture.invalid","v":1,"vault_id":"1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216","vault_origin":"https://vault.fixture.invalid"}',
        ),
        "vtc-bYsRVTGbg1-oA_ad7TJCgrGYSLUpF0JnIvPfXhQ",
      ),
    )
    assert.isTrue(
      verifyCanonicalMac(
        commitKey,
        macPrefixes.terminalGap,
        JSON.parse(
          '{"commit_class":"historic_decision","commit_id":"Y210LWdhcC1hYm9ydC0wMQ","commit_seq":"1","committed_fence_seq":"11","enforcement_generation":"1","terminal_kind":"terminal_gap_aborted","v":1,"vault_id":"1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216"}',
        ),
        "A3K2YVt2PH8Tgd-NiMkNzHCdTNNB-l28c_23PblP5tY",
      ),
    )
    assert.isTrue(
      verifyCanonicalMac(
        commitKey,
        macPrefixes.generationBoundary,
        JSON.parse(
          '{"boundary_commit_seq":"6","committed_fence_seq":"12","new_generation":"2","prev_generation":"1","prior_gc_floor_commit_seq":"3","prior_gc_floor_digest_chain":"bb6fba7d025540a97d670d550ec23becaba726b332086eea535e0fe435a06532","v":1,"vault_id":"1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216"}',
        ),
        "KewGaYROn_6lPe8Z_cLWii14LzImZKMowjyC57X3vyg",
      ),
    )
  })

  it("recomputes the exact 6-sequence commit chain across GC floor and gen 1 -> gen 2 Schedule A boundary", () => {
    const genesis = commitChainGenesis(vaultId)
    assert.strictEqual(genesis, "3182f61704f6546bb0f81b204904091aa04c6ad53ba2d72a5b0b72441936539a")
    const c1 = commitChainStep(genesis, {
      commit_class: "historic_decision",
      commit_id: "Y210LWdhcC1hYm9ydC0wMQ",
      commit_seq: "1",
      enforcement_generation: "1",
      payload_sha256: null,
      terminal_kind: "terminal_gap_aborted",
    })
    assert.strictEqual(c1, "d4ef248655517020fc8ce3ffa817d42b7aa24f3c79582e7125f82d9f8b58da3d")
    const c2 = commitChainStep(c1, {
      commit_class: "historic_decision",
      commit_id: "Y210LWdhcC1hcHBseS0wMg",
      commit_seq: "2",
      enforcement_generation: "1",
      payload_sha256: "f030a0fa0a287203d9f648ff93f604c3061786691365317dfd7bc15b83c00327",
      terminal_kind: "applied",
    })
    assert.strictEqual(c2, "0bc9466fe4e87055cacbb2014aaf2ab7e9055220a0a471b165f80ea29090e45e")
    // Refused Class 2 normalizes its original payload_sha256 to null!
    const c3 = commitChainStep(c2, {
      commit_class: "live_publication",
      commit_id: "Y210LWNsczItcmVmdS0wMw",
      commit_seq: "3",
      enforcement_generation: "1",
      payload_sha256: "121c69286fe4af3f7d4643adaa91bc0052b4cd51bebc92fe5b37f99f42d1ac27",
      terminal_kind: "publication_refused",
    })
    assert.strictEqual(c3, "bb6fba7d025540a97d670d550ec23becaba726b332086eea535e0fe435a06532")
    const c4 = commitChainStep(c3, {
      commit_class: "historic_decision",
      commit_id: "Y210LWdlbjEtaGlzdC0wNA",
      commit_seq: "4",
      enforcement_generation: "1",
      payload_sha256: "4b07df26bfdff4b6110695fab694954ed8f1d5a7e1e300d4e2124c46d98459d6",
      terminal_kind: "applied",
    })
    assert.strictEqual(c4, "8d0a6ce25dc5dc4a089a9442fdb339ec6fa31359a17159255308d9ccd03d471b")
    const c5 = commitChainStep(c4, {
      commit_class: "live_publication",
      commit_id: "Y210LWdlbjEtY2xzMi0wNQ",
      commit_seq: "5",
      enforcement_generation: "1",
      payload_sha256: "8d796bbc37f057deb4c9bfeda4175026f3c3fe96e94dc734a050d57a25087d6f",
      terminal_kind: "publication_refused",
    })
    assert.strictEqual(c5, "ae219462bfe302d9eb090b4a3851a747665f1e410e622f5aad4dd9fa2256d950")
    const c6 = commitChainStep(c5, {
      commit_class: "generation_boundary",
      commit_id: "Y210LWdlbjItYm5kci0wNg",
      commit_seq: "6",
      enforcement_generation: "2",
      payload_sha256: c3,
      terminal_kind: "generation_reset_boundary",
    })
    assert.strictEqual(c6, "6069232258fa5e8af0f353411fc01befdcdf68a2d3a7aaf096fd5b91453bfb4e")
  })

  it("preserves exact raw path_and_query bytes, strict JSON rules, timestamp window, and replay cache", () => {
    const pq = rawPathAndQuery("https://gate.fixture.invalid/api/waiting?filter=pending%20all&limit=20#ignored")
    assert.strictEqual(pq, "/api/waiting?filter=pending%20all&limit=20")
    assert.strictEqual(
      httpRequestDigest("GET", pq, emptyBodySha256),
      "c4d28b06e09e7345602f2eef99e9a5370c51f9f5d34abfa9d0eb29cec21bd3a1",
    )

    // Duplicate keys, trailing bytes, and lone surrogates are rejected.
    assert.isUndefined(parseStrictJsonObject('{"a":1,"a":2}'))
    assert.isUndefined(parseStrictJsonObject('{"a":1} trailing'))
    assert.isUndefined(parseStrictJsonObject('{"a":"\\uD800"}'))
    assert.deepStrictEqual(parseStrictJsonObject('{"a":1,"b":"ok"}'), { a: 1, b: "ok" })

    assert.isTrue(isTimestampWithinWindow("1797206500", 1797206560 * 1000))
    assert.isFalse(isTimestampWithinWindow("1797206500", 1797206561 * 1000))

    const cache = new ProofReplayCache()
    assert.isFalse(cache.has("k1", "gate.read", "n1", 1000))
    assert.isTrue(cache.consume("k1", "gate.read", "n1", 1000))
    assert.isTrue(cache.has("k1", "gate.read", "n1", 120_999))
    assert.isFalse(cache.consume("k1", "gate.read", "n1", 120_999))
    assert.isFalse(cache.has("k1", "gate.read", "n1", 121_000))
    assert.isTrue(cache.consume("k1", "gate.read", "n1", 121_000))
  })
})
