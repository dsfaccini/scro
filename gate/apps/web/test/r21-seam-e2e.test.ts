import { createServer } from "node:http"
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { Effect, Layer, Redacted, Schema } from "effect"
import { describe, expect, it } from "vitest"
import { WebConfig } from "../src/server/config"
import { computeAdmissionAck, gateBootId, health, registerDurableHealthReader, resetGateHealthStateForTest, setGateHealthState } from "../src/server/health"
import {
  Class2PublishAllowSchema,
  CommitAuthorizeReceiptSchema,
  GenerationBoundarySchema,
  OrdinaryDispatchAllowSchema,
  ProxyDevices,
  PublicationAllowSchema,
  RevocationsResponseSchema,
  SIGNIN_HANDOFF_HEADER,
  SecurityEventSchema,
  TerminalGapSchema,
  VaultDeviceDecisionSchema,
  canonicalJson,
  computeApnsDestinationSha256,
  computeClass2ApnsDigests,
  computeClass2SigninDigests,
  computeClass2WebPushDigests,
  computeCommitChainGenesis,
  computeCommitChainStep,
  computeSigninTxBindingHashB32,
  computeWebPushDestinationSha256,
  deriveSeamSubkey,
  isCanonicalB64u,
  macDomains,
  parseStrictJson,
  sha256Hex,
  signCanonicalMac,
  signSigninHandoffWitness,
  subkeyLabels,
  verifyClass2PublishAllowMac,
  verifyCommitReceiptMac,
  verifyDecisionMac,
  verifyGenerationBoundaryMac,
  verifyOrdinaryDispatchAllowMac,
  verifyPreparedRedoAuthority,
  verifyPublicationAllowMac,
  verifySigninCeremonyMac,
  verifySigninHandoffWitness,
  verifyTerminalGapMac,
} from "../src/server/proxy-devices"
import { verifyRelayDeviceAuthHeader, verifyScopedDenyAuthHeader } from "../src/server/vault/device-auth"
import { vaultCall, vaultRoute } from "../src/server/vault/http"

const fixturePath = resolve(import.meta.dirname, "../../../../proxy/docs/testdata/r21-known-device-v1.json")

const HealthBodySchema = Schema.Struct({
  ok: Schema.Literal(true),
  version: Schema.String,
  r21_device_auth_v1: Schema.Literal(true),
  boot_id: Schema.String,
  vault_id: Schema.NullOr(Schema.String),
  mode: Schema.Literals(["uninitialized", "staged", "enforced", "reset_pending", "fenced"]),
  enforcement_generation: Schema.String,
})

const FixtureSchema = Schema.Struct({
  fixture_version: Schema.Literal(12),
  environment: Schema.Struct({
    vault_id: Schema.String,
    seam_secret: Schema.String,
    admission_key_b32: Schema.String,
    vault_origin: Schema.String,
    ui_origin: Schema.String,
  }),
  vectors: Schema.Struct({
    fence_witness_record: Schema.Struct({
      upstream_admission_ack: Schema.Struct({
        role: Schema.Literals(["proxy", "gate"]),
        boot_id: Schema.String,
        admission_nonce: Schema.String,
        enforcement_generation: Schema.String,
        mode: Schema.String,
        fence_witness_hash: Schema.String,
        ack_mac_b32: Schema.String,
      }),
    }),
    session_and_cookies_browser: Schema.Struct({
      gate_ceremony_mac: Schema.Struct({
        canonical_payload: Schema.String,
        mac_b32: Schema.String,
      }),
      class2_publication_permit: Schema.Struct({
        effect_digest: Schema.String,
        result_sha256: Schema.String,
        class2_publish_allow_canonical: Schema.String,
        class2_publish_allow_mac_b32: Schema.String,
        push_subscribe_permit: Schema.Struct({
          webpush_destination_canonical: Schema.String,
          destination_sha256: Schema.String,
          effect_digest: Schema.String,
          result_sha256: Schema.String,
          class2_publish_allow_canonical: Schema.String,
          class2_publish_allow_mac_b32: Schema.String,
        }),
        push_apns_permit: Schema.Struct({
          apns_recipient_device_key_x963_b65: Schema.String,
          apns_relay_token_synthetic: Schema.String,
          destination_sha256: Schema.String,
          effect_digest: Schema.String,
          result_sha256: Schema.String,
          class2_publish_allow_canonical: Schema.String,
          class2_publish_allow_mac_b32: Schema.String,
        }),
      }),
    }),
    protected_gate_read_browser: Schema.Struct({
      vault_decision: Schema.Struct({
        canonical_payload: Schema.String,
        mac_b32: Schema.String,
      }),
      post_gather_publication_check: Schema.Struct({
        publication_allow_canonical: Schema.String,
        publication_allow_mac_b32: Schema.String,
      }),
      ordinary_notify_dispatch_check: Schema.Struct({
        dispatch_allow_canonical: Schema.String,
        dispatch_allow_mac_b32: Schema.String,
      }),
    }),
    privileged_relay_finish_browser: Schema.Struct({
      relay_name: Schema.String,
      raw_body: Schema.String,
      relay_device_auth: Schema.Struct({
        canonical_payload: Schema.String,
        mac_b32: Schema.String,
      }),
      commit_authorize_receipt: Schema.Struct({
        canonical_payload: Schema.String,
        mac_b32: Schema.String,
      }),
      terminal_gap_and_post_gc_reconciliation: Schema.Struct({
        genesis_digest_chain: Schema.String,
        seq_1_terminal_gap_canonical: Schema.String,
        seq_1_terminal_gap_mac_b32: Schema.String,
        chain_after_seq_1_gap: Schema.String,
        seq_2_applied_commit_id: Schema.String,
        seq_2_applied_payload_sha256: Schema.String,
        chain_after_seq_2_applied: Schema.String,
        seq_3_refused_class2_commit_id: Schema.String,
        gc_floor_digest_chain: Schema.String,
        generation_reset_transition: Schema.Struct({
          seq_6_generation_boundary_canonical: Schema.String,
          seq_6_generation_boundary_mac_b32: Schema.String,
        }),
      }),
    }),
    defensive_actions: Schema.Struct({
      approval_deny_scoped_passkey_only_commit: Schema.Struct({
        raw_body: Schema.String,
        scoped_deny_auth: Schema.Struct({
          canonical_payload: Schema.String,
          mac_b32: Schema.String,
        }),
        commit_authorize_scoped_deny_receipt: Schema.Struct({
          canonical_payload: Schema.String,
          mac_b32: Schema.String,
        }),
      }),
    }),
    security_notices_and_revocations: Schema.Struct({
      security_notice_events: Schema.Array(SecurityEventSchema),
      targeted_revocation_feed: RevocationsResponseSchema,
    }),
  }),
})

const strictOpts: { readonly onExcessProperty: "error" } = { onExcessProperty: "error" }
const decodeJsonWithMac = <A>(schema: Schema.Decoder<A>, canonical: string, macField: string, macValue: string): A => {
  const parsed = parseStrictJson(canonical)
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("expected object in canonical fixture")
  }
  return Schema.decodeUnknownSync(schema, strictOpts)({ ...parsed, [macField]: macValue })
}

describe("R21 Gate-Proxy seam, canonical v12 vectors & health discovery", () => {
  it("verifies every Gate-side signed seam family directly against frozen v12 fixture 87446376", async () => {
    const raw: unknown = parseStrictJson(readFileSync(fixturePath, "utf8"))
    const fixture = Schema.decodeUnknownSync(FixtureSchema)(raw)
    const env = fixture.environment
    const v = fixture.vectors

    // 1. Upstream admission ack
    const adm = v.fence_witness_record.upstream_admission_ack
    const admKey = new Uint8Array(Buffer.from(env.admission_key_b32, "base64url"))
    expect(
      computeAdmissionAck(admKey, adm.role, adm.boot_id, adm.admission_nonce, adm.enforcement_generation, adm.mode, adm.fence_witness_hash),
    ).toBe(adm.ack_mac_b32)

    // 2. Gate ceremony MAC (signin.start -> signin.finish)
    const CeremonySchema = Schema.Struct({
      ceremony_id: Schema.String,
      expires_at_s: Schema.String,
      gate_origin: Schema.String,
      ui_bind_nonce_hash: Schema.String,
      ui_device_id: Schema.String,
      v: Schema.Literal(1),
      vault_origin: Schema.String,
    })
    const ceremonyPayload = Schema.decodeUnknownSync(CeremonySchema, strictOpts)(
      parseStrictJson(v.session_and_cookies_browser.gate_ceremony_mac.canonical_payload),
    )
    expect(verifySigninCeremonyMac(env.seam_secret, ceremonyPayload, v.session_and_cookies_browser.gate_ceremony_mac.mac_b32)).toBe(true)

    // 3. All three Class2PublishAllow vectors (signin.finish, push.subscribe, push.apns) + preimage digests
    const c2 = v.session_and_cookies_browser.class2_publication_permit
    const c2Signin = decodeJsonWithMac(Class2PublishAllowSchema, c2.class2_publish_allow_canonical, "mac", c2.class2_publish_allow_mac_b32)
    expect(verifyClass2PublishAllowMac(env.seam_secret, c2Signin)).toBe(true)
    const signinDigests = computeClass2SigninDigests({
      deviceId: c2Signin.device_id,
      deviceRevocationVersion: c2Signin.device_revocation_version,
      enforcementGeneration: c2Signin.enforcement_generation,
      gateBindingId: c2Signin.session_binding_id,
      globalSignoutEpoch: c2Signin.global_signout_epoch,
      passkeyId: c2Signin.passkey_id,
      sessionHash: c2Signin.session_hash,
      uiDeviceId: "hZfWCTTmBCPLYQfsumkNQsOpY59Vftd7e7sHhoDmMBs",
      vaultId: c2Signin.vault_id,
    })
    expect(signinDigests.effectDigest).toBe(c2.effect_digest)
    expect(signinDigests.resultSha256).toBe(c2.result_sha256)

    const c2WebPush = decodeJsonWithMac(
      Class2PublishAllowSchema,
      c2.push_subscribe_permit.class2_publish_allow_canonical,
      "mac",
      c2.push_subscribe_permit.class2_publish_allow_mac_b32,
    )
    expect(verifyClass2PublishAllowMac(env.seam_secret, c2WebPush)).toBe(true)
    const wpDestObj = Schema.decodeUnknownSync(
      Schema.Struct({ auth: Schema.String, endpoint: Schema.String, p256dh: Schema.String }),
      strictOpts,
    )(parseStrictJson(c2.push_subscribe_permit.webpush_destination_canonical))
    const wpDestHash = computeWebPushDestinationSha256(wpDestObj.endpoint, wpDestObj.p256dh, wpDestObj.auth)
    expect(wpDestHash).toBe(c2.push_subscribe_permit.destination_sha256)
    const wpDigests = computeClass2WebPushDigests({
      destinationSha256: wpDestHash,
      deviceId: c2WebPush.device_id,
      passkeyId: c2WebPush.passkey_id,
      sessionBindingId: c2WebPush.session_binding_id,
      sessionHash: c2WebPush.session_hash,
      subscriptionId: "c3ViLWJyb3dzZXItY3VyMQ",
      subscriptionRevision: "2",
    })
    expect(wpDigests.effectDigest).toBe(c2.push_subscribe_permit.effect_digest)
    expect(wpDigests.resultSha256).toBe(c2.push_subscribe_permit.result_sha256)

    const c2Apns = decodeJsonWithMac(
      Class2PublishAllowSchema,
      c2.push_apns_permit.class2_publish_allow_canonical,
      "mac",
      c2.push_apns_permit.class2_publish_allow_mac_b32,
    )
    expect(verifyClass2PublishAllowMac(env.seam_secret, c2Apns)).toBe(true)
    const apnsDestHash = computeApnsDestinationSha256(
      c2.push_apns_permit.apns_recipient_device_key_x963_b65,
      c2.push_apns_permit.apns_relay_token_synthetic,
    )
    expect(apnsDestHash).toBe(c2.push_apns_permit.destination_sha256)
    const apnsDigests = computeClass2ApnsDigests({
      destinationSha256: apnsDestHash,
      deviceId: c2Apns.device_id,
      passkeyId: c2Apns.passkey_id,
      relayExpiresAt: 1799798400,
      sessionBindingId: c2Apns.session_binding_id,
      sessionHash: c2Apns.session_hash,
      subscriptionId: "c3ViLWlvcy1hcG5zMDAwMQ",
      subscriptionRevision: "1",
    })
    expect(apnsDigests.effectDigest).toBe(c2.push_apns_permit.effect_digest)
    expect(apnsDigests.resultSha256).toBe(c2.push_apns_permit.result_sha256)

    // 4. VaultDeviceDecision + PublicationAllow + OrdinaryDispatchAllow (INCLUDING canonical rejected_recipients!)
    const vd = decodeJsonWithMac(
      VaultDeviceDecisionSchema,
      v.protected_gate_read_browser.vault_decision.canonical_payload,
      "mac",
      v.protected_gate_read_browser.vault_decision.mac_b32,
    )
    expect(verifyDecisionMac(env.seam_secret, vd)).toBe(true)

    const pubAllow = decodeJsonWithMac(
      PublicationAllowSchema,
      v.protected_gate_read_browser.post_gather_publication_check.publication_allow_canonical,
      "mac",
      v.protected_gate_read_browser.post_gather_publication_check.publication_allow_mac_b32,
    )
    expect(verifyPublicationAllowMac(env.seam_secret, pubAllow)).toBe(true)

    // Domain separation negative: Class2PublishAllow MUST reject a MAC computed under PublicationAllow domain!
    const { mac: _dropMac, ...c2SigninUnsigned } = c2Signin
    const crossDomainMac = signCanonicalMac(
      deriveSeamSubkey(env.seam_secret, subkeyLabels.deviceDecision),
      macDomains.publicationAllow,
      c2SigninUnsigned,
    )
    expect(verifyClass2PublishAllowMac(env.seam_secret, { ...c2Signin, mac: crossDomainMac })).toBe(false)

    const ordAllow = decodeJsonWithMac(
      OrdinaryDispatchAllowSchema,
      v.protected_gate_read_browser.ordinary_notify_dispatch_check.dispatch_allow_canonical,
      "mac",
      v.protected_gate_read_browser.ordinary_notify_dispatch_check.dispatch_allow_mac_b32,
    )
    expect(verifyOrdinaryDispatchAllowMac(env.seam_secret, ordAllow)).toBe(true)
    expect(ordAllow.rejected_recipients).toEqual([
      { reason: "signout_epoch_stale", subscription_id: "c3ViLWJyb3dzZXItb2xkMg" },
      { reason: "session_ended", subscription_id: "c3ViLWJyb3dzZXItcmVwMw" },
    ])

    // 5. Ordinary X-Scro-Device-Auth + CommitAuthorizeReceipt (from frozen v12 fixture)
    const priv = v.privileged_relay_finish_browser
    const relayAuthObj = parseStrictJson(priv.relay_device_auth.canonical_payload)
    if (typeof relayAuthObj !== "object" || relayAuthObj === null || Array.isArray(relayAuthObj)) throw new Error("bad fixture")
    const relayAuthHeader = Buffer.from(
      JSON.stringify({ ...relayAuthObj, mac: priv.relay_device_auth.mac_b32 }),
      "utf8",
    ).toString("base64url")
    const verifiedRelay = await Effect.runPromise(
      verifyRelayDeviceAuthHeader({
        headerValue: relayAuthHeader,
        seamSecret: env.seam_secret,
        expectedRelayName: priv.relay_name,
        expectedVaultId: env.vault_id,
        expectedEnforcementGeneration: "1",
        expectedUiOrigin: env.ui_origin,
        expectedVaultOrigin: env.vault_origin,
        rawBodyBytes: Buffer.from(priv.raw_body, "utf8"),
        nowSeconds: 1797206555,
      }),
    )
    expect(verifiedRelay.device_id).toBe("PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo")

    const ordReceipt = decodeJsonWithMac(
      CommitAuthorizeReceiptSchema,
      priv.commit_authorize_receipt.canonical_payload,
      "mac",
      priv.commit_authorize_receipt.mac_b32,
    )
    expect(verifyCommitReceiptMac(env.seam_secret, ordReceipt)).toBe(true)
    expect(ordReceipt.device_id).not.toBeNull()

    // 6. Scoped-deny X-Scro-Scoped-Deny-Auth + CommitAuthorizeReceipt (from frozen v12 fixture)
    const scoped = v.defensive_actions.approval_deny_scoped_passkey_only_commit
    const scopedAuthObj = parseStrictJson(scoped.scoped_deny_auth.canonical_payload)
    if (typeof scopedAuthObj !== "object" || scopedAuthObj === null || Array.isArray(scopedAuthObj)) throw new Error("bad fixture")
    const scopedAuthHeader = Buffer.from(
      JSON.stringify({ ...scopedAuthObj, mac: scoped.scoped_deny_auth.mac_b32 }),
      "utf8",
    ).toString("base64url")
    const verifiedScoped = await Effect.runPromise(
      verifyScopedDenyAuthHeader({
        headerValue: scopedAuthHeader,
        seamSecret: env.seam_secret,
        expectedApprovalId: "apr_FixtureApproval1",
        expectedVaultId: env.vault_id,
        expectedEnforcementGeneration: "1",
        expectedUiOrigin: env.ui_origin,
        expectedVaultOrigin: env.vault_origin,
        rawBodyBytes: Buffer.from(scoped.raw_body, "utf8"),
        nowSeconds: 1797206575,
      }),
    )
    expect(verifiedScoped.device_id).toBeNull()
    expect(verifiedScoped.approval_id).toBe("apr_FixtureApproval1")

    const scopedReceipt = decodeJsonWithMac(
      CommitAuthorizeReceiptSchema,
      scoped.commit_authorize_scoped_deny_receipt.canonical_payload,
      "mac",
      scoped.commit_authorize_scoped_deny_receipt.mac_b32,
    )
    expect(verifyCommitReceiptMac(env.seam_secret, scopedReceipt)).toBe(true)
    expect(scopedReceipt.device_id).toBeNull()
    expect(scopedReceipt.relay_name).toBe("approval.deny_scoped")

    // Cross-header negative: verifyRelayDeviceAuthHeader MUST reject X-Scro-Scoped-Deny-Auth and vice versa!
    const cross1 = await Effect.runPromiseExit(
      verifyRelayDeviceAuthHeader({
        headerValue: scopedAuthHeader,
        seamSecret: env.seam_secret,
        expectedRelayName: "approval.finish",
        expectedVaultId: env.vault_id,
        expectedEnforcementGeneration: "1",
        expectedUiOrigin: env.ui_origin,
        expectedVaultOrigin: env.vault_origin,
        rawBodyBytes: Buffer.from(scoped.raw_body, "utf8"),
        nowSeconds: 1797206575,
      }),
    )
    expect(cross1._tag).toBe("Failure")
    const cross2 = await Effect.runPromiseExit(
      verifyScopedDenyAuthHeader({
        headerValue: relayAuthHeader,
        seamSecret: env.seam_secret,
        expectedApprovalId: "apr_FixtureApproval1",
        expectedVaultId: env.vault_id,
        expectedEnforcementGeneration: "1",
        expectedUiOrigin: env.ui_origin,
        expectedVaultOrigin: env.vault_origin,
        rawBodyBytes: Buffer.from(priv.raw_body, "utf8"),
        nowSeconds: 1797206555,
      }),
    )
    expect(cross2._tag).toBe("Failure")

    // Wrong vault_id, wrong enforcement_generation, non-canonical padded header MUST fail closed!
    const wrongVault = await Effect.runPromiseExit(
      verifyRelayDeviceAuthHeader({
        headerValue: relayAuthHeader,
        seamSecret: env.seam_secret,
        expectedRelayName: priv.relay_name,
        expectedVaultId: sha256Hex("other-vault"),
        expectedEnforcementGeneration: "1",
        expectedUiOrigin: env.ui_origin,
        expectedVaultOrigin: env.vault_origin,
        rawBodyBytes: Buffer.from(priv.raw_body, "utf8"),
        nowSeconds: 1797206555,
      }),
    )
    expect(wrongVault._tag).toBe("Failure")
    const wrongGen = await Effect.runPromiseExit(
      verifyScopedDenyAuthHeader({
        headerValue: scopedAuthHeader,
        seamSecret: env.seam_secret,
        expectedApprovalId: "apr_FixtureApproval1",
        expectedVaultId: env.vault_id,
        expectedEnforcementGeneration: "2",
        expectedUiOrigin: env.ui_origin,
        expectedVaultOrigin: env.vault_origin,
        rawBodyBytes: Buffer.from(scoped.raw_body, "utf8"),
        nowSeconds: 1797206575,
      }),
    )
    expect(wrongGen._tag).toBe("Failure")
    const paddedHeader = await Effect.runPromiseExit(
      verifyRelayDeviceAuthHeader({
        headerValue: `${relayAuthHeader}=`,
        seamSecret: env.seam_secret,
        expectedRelayName: priv.relay_name,
        expectedVaultId: env.vault_id,
        expectedEnforcementGeneration: "1",
        expectedUiOrigin: env.ui_origin,
        expectedVaultOrigin: env.vault_origin,
        rawBodyBytes: Buffer.from(priv.raw_body, "utf8"),
        nowSeconds: 1797206555,
      }),
    )
    expect(paddedHeader._tag).toBe("Failure")

    // End-to-end vaultRoute receiver path for BOTH ordinary finish & scoped-deny finish using exact ctx.rawBodyBytes
    const routeCfg = Layer.effect(
      WebConfig,
      WebConfig.make({
        origin: env.ui_origin,
        databasePath: ":memory:",
        seamSecret: Redacted.make(env.seam_secret),
        vaultUrl: env.vault_origin,
      }),
    )
    const relayHandler = vaultRoute({
      "approval.finish": vaultCall(Schema.Record(Schema.String, Schema.Unknown), (_body, ctx) =>
        verifyRelayDeviceAuthHeader({
          headerValue: ctx.headers.get("x-scro-device-auth"),
          seamSecret: env.seam_secret,
          expectedRelayName: priv.relay_name,
          expectedVaultId: env.vault_id,
          expectedEnforcementGeneration: "1",
          expectedUiOrigin: env.ui_origin,
          expectedVaultOrigin: env.vault_origin,
          rawBodyBytes: ctx.rawBodyBytes,
          nowSeconds: 1797206555,
        }).pipe(Effect.map((auth) => ({ ok: true, device_id: auth.device_id }))),
      ),
      "approval.deny_scoped.finish": vaultCall(Schema.Record(Schema.String, Schema.Unknown), (_body, ctx) =>
        verifyScopedDenyAuthHeader({
          headerValue: ctx.headers.get("x-scro-scoped-deny-auth"),
          seamSecret: env.seam_secret,
          expectedApprovalId: "apr_FixtureApproval1",
          expectedVaultId: env.vault_id,
          expectedEnforcementGeneration: "1",
          expectedUiOrigin: env.ui_origin,
          expectedVaultOrigin: env.vault_origin,
          rawBodyBytes: ctx.rawBodyBytes,
          nowSeconds: 1797206575,
        }).pipe(Effect.map((auth) => ({ ok: true, approval_id: auth.approval_id }))),
      ),
    })
    const ordRouteOk = await Effect.runPromise(
      relayHandler(
        new Request(`${env.ui_origin}/v1/vault/approval.finish`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${env.seam_secret}`,
            "content-type": "application/json",
            "x-scro-vault-origin": env.vault_origin,
            "x-scro-device-auth": relayAuthHeader,
          },
          body: priv.raw_body,
        }),
      ).pipe(Effect.provide(routeCfg)),
    )
    expect(ordRouteOk.status).toBe(200)
    // Equivalent JSON with extra whitespace changes wire bytes and MUST fail closed!
    const ordRouteMutated = await Effect.runPromise(
      relayHandler(
        new Request(`${env.ui_origin}/v1/vault/approval.finish`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${env.seam_secret}`,
            "content-type": "application/json",
            "x-scro-vault-origin": env.vault_origin,
            "x-scro-device-auth": relayAuthHeader,
          },
          body: `${priv.raw_body} `,
        }),
      ).pipe(Effect.provide(routeCfg)),
    )
    expect(ordRouteMutated.status).toBe(403)
    const scopedRouteOk = await Effect.runPromise(
      relayHandler(
        new Request(`${env.ui_origin}/v1/vault/approval.deny_scoped.finish`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${env.seam_secret}`,
            "content-type": "application/json",
            "x-scro-vault-origin": env.vault_origin,
            "x-scro-scoped-deny-auth": scopedAuthHeader,
          },
          body: scoped.raw_body,
        }),
      ).pipe(Effect.provide(routeCfg)),
    )
    expect(scopedRouteOk.status).toBe(200)
    const scopedRouteMutated = await Effect.runPromise(
      relayHandler(
        new Request(`${env.ui_origin}/v1/vault/approval.deny_scoped.finish`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${env.seam_secret}`,
            "content-type": "application/json",
            "x-scro-vault-origin": env.vault_origin,
            "x-scro-scoped-deny-auth": scopedAuthHeader,
          },
          body: `${scoped.raw_body}\n`,
        }),
      ).pipe(Effect.provide(routeCfg)),
    )
    expect(scopedRouteMutated.status).toBe(403)

    // Non-canonical whitespace wire body hashed UNCHANGED through vaultRoute -> ctx.rawBodyBytes (both ordinary & scoped-deny)
    const wsOrdBody = `{\n  "ceremony_id":   "non-canonical-ord",\n  "extra": [1,  2]\n}`
    const wsOrdUnsigned = {
      ...relayAuthObj,
      body_sha256: sha256Hex(Buffer.from(wsOrdBody, "utf8")),
    }
    const wsOrdMac = signCanonicalMac(deriveSeamSubkey(env.seam_secret, subkeyLabels.relayDeviceAuth), macDomains.relayDeviceAuth, wsOrdUnsigned)
    const wsOrdHeader = Buffer.from(JSON.stringify({ ...wsOrdUnsigned, mac: wsOrdMac }), "utf8").toString("base64url")
    const wsOrdResp = await Effect.runPromise(
      relayHandler(
        new Request(`${env.ui_origin}/v1/vault/approval.finish`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${env.seam_secret}`,
            "content-type": "application/json",
            "x-scro-vault-origin": env.vault_origin,
            "x-scro-device-auth": wsOrdHeader,
          },
          body: wsOrdBody,
        }),
      ).pipe(Effect.provide(routeCfg)),
    )
    expect(wsOrdResp.status).toBe(200)

    const wsScopedBody = `{\n  "approval_id":   "apr_FixtureApproval1"\n}`
    const wsScopedUnsigned = {
      ...scopedAuthObj,
      body_sha256: sha256Hex(Buffer.from(wsScopedBody, "utf8")),
    }
    const wsScopedMac = signCanonicalMac(
      deriveSeamSubkey(env.seam_secret, subkeyLabels.scopedDenyAuth),
      macDomains.scopedDenyAuth,
      wsScopedUnsigned,
    )
    const wsScopedHeader = Buffer.from(JSON.stringify({ ...wsScopedUnsigned, mac: wsScopedMac }), "utf8").toString("base64url")
    const wsScopedResp = await Effect.runPromise(
      relayHandler(
        new Request(`${env.ui_origin}/v1/vault/approval.deny_scoped.finish`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${env.seam_secret}`,
            "content-type": "application/json",
            "x-scro-vault-origin": env.vault_origin,
            "x-scro-scoped-deny-auth": wsScopedHeader,
          },
          body: wsScopedBody,
        }),
      ).pipe(Effect.provide(routeCfg)),
    )
    expect(wsScopedResp.status).toBe(200)

    // Leading UTF-8 BOM (0xEF 0xBB 0xBF) MUST NOT be stripped; rejected 400 bad_request
    const bomBytes = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(priv.raw_body, "utf8")])
    const bomResp = await Effect.runPromise(
      relayHandler(
        new Request(`${env.ui_origin}/v1/vault/approval.finish`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${env.seam_secret}`,
            "content-type": "application/json",
            "x-scro-vault-origin": env.vault_origin,
            "x-scro-device-auth": relayAuthHeader,
          },
          body: bomBytes,
        }),
      ).pipe(Effect.provide(routeCfg)),
    )
    expect(bomResp.status).toBe(400)

    // Invalid UTF-8 bytes MUST be rejected 400 bad_request
    const invalidUtf8Resp = await Effect.runPromise(
      relayHandler(
        new Request(`${env.ui_origin}/v1/vault/approval.finish`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${env.seam_secret}`,
            "content-type": "application/json",
            "x-scro-vault-origin": env.vault_origin,
            "x-scro-device-auth": relayAuthHeader,
          },
          body: new Uint8Array([0x7b, 0xff, 0x7d]),
        }),
      ).pipe(Effect.provide(routeCfg)),
    )
    expect(invalidUtf8Resp.status).toBe(400)

    // 7. Terminal gap + 3-step commit chain + generation boundary MAC (from frozen v12 fixture)
    const gc = priv.terminal_gap_and_post_gc_reconciliation
    const genesis = computeCommitChainGenesis(env.vault_id)
    expect(genesis).toBe(gc.genesis_digest_chain)
    const seq1Gap = decodeJsonWithMac(TerminalGapSchema, gc.seq_1_terminal_gap_canonical, "proxy_gap_mac", gc.seq_1_terminal_gap_mac_b32)
    expect(verifyTerminalGapMac(env.seam_secret, seq1Gap)).toBe(true)
    const boundary = decodeJsonWithMac(
      GenerationBoundarySchema,
      gc.generation_reset_transition.seq_6_generation_boundary_canonical,
      "generation_boundary_mac",
      gc.generation_reset_transition.seq_6_generation_boundary_mac_b32,
    )
    expect(verifyGenerationBoundaryMac(env.seam_secret, boundary)).toBe(true)

    const step1 = computeCommitChainStep(genesis, {
      commit_class: seq1Gap.commit_class,
      commit_id: seq1Gap.commit_id,
      commit_seq: seq1Gap.commit_seq,
      enforcement_generation: seq1Gap.enforcement_generation,
      payload_sha256: null,
      terminal_kind: seq1Gap.terminal_kind,
    })
    expect(step1).toBe(gc.chain_after_seq_1_gap)
    const step2 = computeCommitChainStep(step1, {
      commit_class: "historic_decision",
      commit_id: gc.seq_2_applied_commit_id,
      commit_seq: "2",
      enforcement_generation: "1",
      payload_sha256: gc.seq_2_applied_payload_sha256,
      terminal_kind: "applied",
    })
    expect(step2).toBe(gc.chain_after_seq_2_applied)
    const step3 = computeCommitChainStep(step2, {
      commit_class: "live_publication",
      commit_id: gc.seq_3_refused_class2_commit_id,
      commit_seq: "3",
      enforcement_generation: "1",
      payload_sha256: null,
      terminal_kind: "publication_refused",
    })
    expect(step3).toBe(gc.gc_floor_digest_chain)

    // 8. Security notice events & targeted revocation feed decoded cleanly
    expect(v.security_notices_and_revocations.security_notice_events.length).toBe(10)
    expect(v.security_notices_and_revocations.targeted_revocation_feed.revocations.length).toBe(2)

    // 9. Strict JSON & canonical encoding guards (S2-N1 / B3)
    expect(() => parseStrictJson(`{"a":1,"a":2}`)).toThrow()
    expect(isCanonicalB64u("PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo=", 32)).toBe(false)
    expect(isCanonicalB64u("YWRtLW5vbmNlLTAwMDAwMQ", 16)).toBe(true)
    expect(isCanonicalB64u("YWRtLW5vbmNlLTAwMDAwMR", 16)).toBe(false)
  })

  it("answers GET /api/health with r21_device_auth_v1, boot_id, mode, Pragma: no-cache, and valid X-Scro-Admission-Ack", async () => {
    resetGateHealthStateForTest()
    const dir = mkdtempSync(join(tmpdir(), "scro-r21-health-"))
    const prevEnv = process.env.SCRO_GATE_ADMISSION_KEY_FILE
    try {
      const keyBytes = Buffer.alloc(32, 0x42)
      const keyFile = join(dir, "admission.key")
      writeFileSync(keyFile, keyBytes, { mode: 0o600 })
      chmodSync(keyFile, 0o600)
      process.env.SCRO_GATE_ADMISSION_KEY_FILE = keyFile

      const vaultId = sha256Hex("health-vault")
      setGateHealthState({ vaultId, mode: "enforced", enforcementGeneration: "2" })
      const unregisterHealth = registerDurableHealthReader(() => ({
        kind: "ok",
        snapshot: { vaultId, mode: "enforced", enforcementGeneration: "2" },
      }))
      const nonce = "YWRtLW5vbmNlLTAwMDAwMQ"
      const resp = health({ request: new Request("https://gate.example.com/api/health", { headers: { "x-scro-admission-nonce": nonce } }) })
      unregisterHealth()
      expect(resp.status).toBe(200)
      expect(resp.headers.get("cache-control")).toBe("no-store")
      expect(resp.headers.get("pragma")).toBe("no-cache")
      const decoded = Schema.decodeUnknownSync(HealthBodySchema)(await resp.json())
      expect(decoded.r21_device_auth_v1).toBe(true)
      expect(decoded.boot_id).toBe(gateBootId)
      expect(decoded.vault_id).toBe(vaultId)
      expect(decoded.mode).toBe("enforced")
      expect(decoded.enforcement_generation).toBe("2")

      const wantAck = computeAdmissionAck(new Uint8Array(keyBytes), "gate", gateBootId, nonce, "2", "enforced", "")
      expect(resp.headers.get("x-scro-admission-ack")).toBe(wantAck)
    } finally {
      if (prevEnv === undefined) delete process.env.SCRO_GATE_ADMISSION_KEY_FILE
      else process.env.SCRO_GATE_ADMISSION_KEY_FILE = prevEnv
      resetGateHealthStateForTest()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("enforces per-request binding, TTL, ordinary-vs-scoped-deny separation, and canonical rejected_recipients in ProxyDevices.layer", async () => {
    const seamSecret = "r21-seam-secret-at-least-32-bytes-long!!"
    const vaultId = sha256Hex("seam-vault")
    const devId = "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo"
    const sessHash = "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE"
    const bindId = "Z2JpbmQta25vd24tMDAwMQ"
    const nowS = Math.floor(Date.now() / 1000)

    let mode:
      | "ok"
      | "tamper_mac"
      | "expired"
      | "wrong_effect"
      | "scoped_in_ordinary"
      | "ordinary_missing_rev_ver"
      | "ordinary_missing_signout_epoch"
      | "ordinary_extra_session_hash"
      | "ordinary_missing_session_hash"
      | "ordinary_in_scoped"
      | "wrong_approval"
      | "scoped_extra_device_rev_ver"
      | "scoped_extra_session_hash"
      | "abort_missing_gap"
      | "abort_wrong_kind"
      | "abort_wrong_gap_id"
      | "abort_outer_conflict"
      | "abort_existing_class1_ok"
      | "abort_existing_class1_null_redo"
      | "abort_existing_scoped_ok"
      | "abort_existing_class2_push_ok"
      | "abort_existing_class2_signin_ok"
      | "abort_existing_class2_signin_wrong_relay_purpose"
      | "abort_existing_missing_receipt"
      | "abort_existing_tampered_mac"
      | "abort_existing_wrong_id"
      | "abort_existing_wrong_class"
      | "abort_existing_wrong_gen"
      | "abort_existing_wrong_purpose"
      | "abort_existing_scoped_for_ordinary"
      | "abort_existing_bad_redo_digest"
      | "abort_fresh_gen2_gap"
      | "abort_retained_gen1_rejected_at_gen2"
      | "abort_retained_gen1_rejected_unbridged"
      | "abort_retained_gen2_aborted_at_gen3"
      | "abort_retained_gen2_aborted_bad_boundary_seq"
      | "abort_rejected_marked_fresh"
      | "abort_rejected_wrong_gen2_for_gen1"
      | "abort_provenance_missing"
      | "abort_provenance_tampered_mac"
      | "abort_provenance_flip_already_existed"
      | "abort_provenance_stale_current_gen"
      | "abort_provenance_wrong_gap_mac"
      | "abort_stale_same_gen_wrong_nonce"
      | "abort_stale_fence_seq_below_min"
      | "abort_stale_fence_seq_below_gap"
      | "abort_wrong_current_witness"
      | "abort_bridge_skipped_gen"
      | "abort_bridge_ahead_of_fence"
      | "abort_bridge_before_gap_fence"
      | "abort_capture_reply"
      | "abort_replay_captured_reply"
      | "status_wrong_id"
      | "status_wrong_class"
      | "events_leak_fence_seq" = "ok"
    let lastEventPath = ""
    let serverHitCount = 0
    let capturedAbortReply = ""
    const seenAbortNonces: string[] = []

    const server = createServer((req, res) => {
      serverHitCount++
      if (req.headers.authorization !== `Bearer ${seamSecret}`) {
        res.writeHead(401, { "content-type": "application/json" })
        res.end(JSON.stringify({ error: "unauthorized" }))
        return
      }
      const chunks: Buffer[] = []
      req.on("data", (c) => {
        if (Buffer.isBuffer(c)) chunks.push(c)
      })
      req.on("end", () => {
        const path = (req.url ?? "/").split("?")[0] ?? "/"
        res.setHeader("content-type", "application/json")
        if (path === "/v1/devices/check-live-commit") {
          const issued = mode === "expired" ? nowS - 20 : nowS
          const expires = mode === "expired" ? nowS - 5 : nowS + 15
          const unsigned = {
            commit_class: "live_publication",
            commit_id: "commit-c2",
            commit_seq: "1",
            device_id: devId,
            device_revocation_version: "1",
            effect_digest: mode === "wrong_effect" ? sha256Hex("wrong-eff") : sha256Hex("eff"),
            enforcement_generation: "1",
            expires_at_s: String(expires),
            fence_seq: "2",
            global_signout_epoch: "1",
            issued_at_s: String(issued),
            op_kind: "signin.finish",
            passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
            purpose: "class2.publish",
            result_sha256: sha256Hex("res"),
            session_binding_id: bindId,
            session_hash: sessHash,
            staged_row_id: bindId,
            staged_row_version: "1",
            status: "allow_class2_publish",
            v: 1,
            vault_id: vaultId,
          }
          const mac =
            mode === "tamper_mac"
              ? "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo"
              : signCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.deviceDecision), macDomains.class2PublishAllow, unsigned)
          mode = "ok"
          res.writeHead(200)
          res.end(JSON.stringify({ ...unsigned, mac }))
          return
        }
        if (path === "/v1/devices/authorize-request") {
          const unsigned = {
            decision: "allow",
            device_id: devId,
            device_revocation_version: "1",
            enforcement_generation: "1",
            expires_at_s: String(nowS + 15),
            fence_seq: "2",
            global_signout_epoch: "1",
            issued_at_s: String(nowS),
            passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
            purpose: "gate.read",
            request_digest: sha256Hex("req"),
            session_binding_id: bindId,
            session_hash: sessHash,
            ui_origin: "https://gate.example.com",
            v: 1,
            vault_id: vaultId,
            vault_origin: "https://vault.example.com",
          }
          const mac = signCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.deviceDecision), macDomains.deviceDecision, unsigned)
          res.writeHead(200)
          res.end(JSON.stringify({ ...unsigned, mac }))
          return
        }
        if (path === "/v1/devices/check-ordinary-notify") {
          const unsigned = {
            authorized_recipients: [
              {
                destination_sha256: sha256Hex("dest-auth"),
                device_id: devId,
                device_revocation_version: "1",
                passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
                session_binding_id: bindId,
                session_hash: sessHash,
                subscription_id: "c3ViLWJyb3dzZXItY3VyMQ",
                subscription_revision: "2",
              },
            ],
            dispatch_batch_id: bindId,
            enforcement_generation: "1",
            expires_at_s: String(nowS + 15),
            fence_seq: "2",
            global_signout_epoch: "1",
            issued_at_s: String(nowS),
            notification_id: "ntf_FixtureApproval1",
            payload_sha256: sha256Hex("payload"),
            purpose: "ordinary.notify.dispatch",
            rejected_recipients: [{ reason: "session_ended", subscription_id: "c3ViLWJyb3dzZXItcmVwMw" }],
            v: 1,
            vault_id: vaultId,
          }
          const mac = signCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.deviceDecision), macDomains.ordinaryNotifyDispatch, unsigned)
          res.writeHead(200)
          res.end(JSON.stringify({ ...unsigned, mac }))
          return
        }
        if (path === "/v1/devices/commit-authorize") {
          const ordMode = mode
          mode = "ok"
          const unsigned =
            ordMode === "scoped_in_ordinary"
              ? {
                  approval_id: "apr_FixtureApproval1",
                  auth_id: bindId,
                  body_sha256: sha256Hex(""),
                  ceremony_id: bindId,
                  commit_class: "historic_decision",
                  commit_id: "commit-c1",
                  commit_seq: "2",
                  committed_fence_seq: "3",
                  current_witness_hash: sha256Hex("w3"),
                  device_id: null,
                  enforcement_generation: "1",
                  passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
                  payload_sha256: sha256Hex("p2"),
                  purpose: "relay.finish:approval.deny_scoped",
                  relay_name: "approval.deny_scoped",
                  status: "authorized",
                  ui_origin: "https://gate.example.com",
                  v: 1,
                  vault_id: vaultId,
                  vault_origin: "https://vault.example.com",
                }
              : {
                  auth_id: bindId,
                  body_sha256: sha256Hex(""),
                  ceremony_id: bindId,
                  commit_class: "historic_decision",
                  commit_id: "commit-c1",
                  commit_seq: "2",
                  committed_fence_seq: "3",
                  current_witness_hash: sha256Hex("w3"),
                  device_id: devId,
                  ...(ordMode === "ordinary_missing_rev_ver" ? {} : { device_revocation_version: "1" }),
                  enforcement_generation: "1",
                  ...(ordMode === "ordinary_missing_signout_epoch" ? {} : { global_signout_epoch: "1" }),
                  passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
                  payload_sha256: sha256Hex("p2"),
                  purpose: "relay.finish:approval.finish",
                  relay_name: "approval.finish",
                  ...(ordMode === "ordinary_extra_session_hash" ? { session_hash: sessHash } : {}),
                  status: "authorized",
                  ui_origin: "https://gate.example.com",
                  v: 1,
                  vault_id: vaultId,
                  vault_origin: "https://vault.example.com",
                }
          const mac = signCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.commitReceipt), macDomains.commitReceipt, unsigned)
          res.writeHead(200)
          res.end(JSON.stringify({ ...unsigned, mac }))
          return
        }
        if (path === "/v1/devices/commit-authorize-scoped-deny") {
          const sdMode = mode
          mode = "ok"
          const unsigned =
            sdMode === "ordinary_in_scoped"
              ? {
                  auth_id: bindId,
                  body_sha256: sha256Hex(""),
                  ceremony_id: bindId,
                  commit_class: "historic_decision",
                  commit_id: "commit-sd1",
                  commit_seq: "3",
                  committed_fence_seq: "4",
                  current_witness_hash: sha256Hex("w4"),
                  device_id: devId,
                  device_revocation_version: "1",
                  enforcement_generation: "1",
                  global_signout_epoch: "1",
                  passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
                  payload_sha256: sha256Hex("p3"),
                  purpose: "relay.finish:approval.finish",
                  relay_name: "approval.finish",
                  status: "authorized",
                  ui_origin: "https://gate.example.com",
                  v: 1,
                  vault_id: vaultId,
                  vault_origin: "https://vault.example.com",
                }
              : {
                  approval_id: sdMode === "wrong_approval" ? "apr_DifferentAppr123" : "apr_FixtureApproval1",
                  auth_id: bindId,
                  body_sha256: sha256Hex(""),
                  ceremony_id: bindId,
                  commit_class: "historic_decision",
                  commit_id: "commit-sd1",
                  commit_seq: "3",
                  committed_fence_seq: "4",
                  current_witness_hash: sha256Hex("w4"),
                  device_id: null,
                  ...(sdMode === "scoped_extra_device_rev_ver" ? { device_revocation_version: "1" } : {}),
                  enforcement_generation: "1",
                  passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
                  payload_sha256: sha256Hex("p3"),
                  purpose: "relay.finish:approval.deny_scoped",
                  relay_name: "approval.deny_scoped",
                  ...(sdMode === "scoped_extra_session_hash" ? { session_hash: sessHash } : {}),
                  status: "authorized",
                  ui_origin: "https://gate.example.com",
                  v: 1,
                  vault_id: vaultId,
                  vault_origin: "https://vault.example.com",
                }
          const mac = signCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.commitReceipt), macDomains.commitReceipt, unsigned)
          res.writeHead(200)
          res.end(JSON.stringify({ ...unsigned, mac }))
          return
        }
        if (path === "/v1/devices/commit-abort-if-absent") {
          const abortMode = mode
          mode = "ok"
          const reqParsed = parseStrictJson(Buffer.concat(chunks).toString("utf8"))
          if (
            typeof reqParsed !== "object" ||
            reqParsed === null ||
            Array.isArray(reqParsed) ||
            !("expected_current_generation" in reqParsed) ||
            typeof reqParsed.expected_current_generation !== "string" ||
            !/^[1-9][0-9]*$/.test(reqParsed.expected_current_generation)
          ) {
            res.writeHead(400)
            res.end(JSON.stringify({ error: "bad_request", message: "missing expected_current_generation" }))
            return
          }
          const reqNonce =
            "request_nonce" in reqParsed && typeof reqParsed.request_nonce === "string"
              ? reqParsed.request_nonce
              : bindId
          if (abortMode === "abort_missing_gap") {
            res.writeHead(200)
            res.end(JSON.stringify({ status: "aborted_by_recovery" }))
            return
          }
          if (abortMode === "abort_existing_missing_receipt") {
            res.writeHead(200)
            res.end(
              JSON.stringify({
                status: "authorized",
                commit_id: "commit-aborted",
                commit_seq: "3",
                commit_class: "historic_decision",
                committed_fence_seq: "4",
                enforcement_generation: "1",
                payload_sha256: sha256Hex("existing-payload"),
                current_witness_hash: sha256Hex("w4"),
              }),
            )
            return
          }
          if (
            abortMode === "abort_existing_class1_ok" ||
            abortMode === "abort_existing_class1_null_redo" ||
            abortMode === "abort_existing_scoped_ok" ||
            abortMode === "abort_existing_class2_push_ok" ||
            abortMode === "abort_existing_class2_signin_ok" ||
            abortMode === "abort_existing_class2_signin_wrong_relay_purpose" ||
            abortMode === "abort_existing_tampered_mac" ||
            abortMode === "abort_existing_wrong_id" ||
            abortMode === "abort_existing_wrong_class" ||
            abortMode === "abort_existing_wrong_gen" ||
            abortMode === "abort_existing_wrong_purpose" ||
            abortMode === "abort_existing_scoped_for_ordinary" ||
            abortMode === "abort_existing_bad_redo_digest"
          ) {
            const isClass2Push = abortMode === "abort_existing_class2_push_ok"
            const isClass2Signin = abortMode === "abort_existing_class2_signin_ok" || abortMode === "abort_existing_class2_signin_wrong_relay_purpose"
            const isClass2 = isClass2Push || isClass2Signin
            const isScoped = abortMode === "abort_existing_scoped_ok" || abortMode === "abort_existing_scoped_for_ordinary"
            const redoJson = isClass2
              ? null
              : isScoped
                ? `{"approval_id":"apr_FixtureApproval1","decision":"deny"}`
                : `{"approval_id":"apr_FixtureApproval1","decision":"approve","grant":null}`
            const payloadSha = isClass2 ? sha256Hex("class2-effect-digest") : sha256Hex(Buffer.from(redoJson ?? "", "utf8"))
            const unsigned = isScoped
              ? {
                  approval_id: "apr_FixtureApproval1",
                  auth_id: bindId,
                  body_sha256: sha256Hex(""),
                  ceremony_id: bindId,
                  commit_class: "historic_decision",
                  commit_id: abortMode === "abort_existing_scoped_ok" ? "commit-sd-rec" : "commit-aborted",
                  commit_seq: "3",
                  committed_fence_seq: "4",
                  current_witness_hash: sha256Hex("w4"),
                  device_id: null,
                  enforcement_generation: "1",
                  passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
                  payload_sha256: payloadSha,
                  purpose: "relay.finish:approval.deny_scoped",
                  relay_name: "approval.deny_scoped",
                  status: "authorized",
                  ui_origin: "https://gate.example.com",
                  v: 1,
                  vault_id: vaultId,
                  vault_origin: "https://vault.example.com",
                }
              : {
                  auth_id: bindId,
                  body_sha256: sha256Hex(""),
                  ceremony_id: bindId,
                  commit_class:
                    abortMode === "abort_existing_wrong_class" || isClass2 ? "live_publication" : "historic_decision",
                  commit_id:
                    abortMode === "abort_existing_wrong_id"
                      ? "commit-other"
                      : isClass2Push
                        ? "commit-c2-push-rec"
                        : isClass2Signin
                          ? "commit-c2-signin-rec"
                          : "commit-aborted",
                  commit_seq: "3",
                  committed_fence_seq: "4",
                  current_witness_hash: sha256Hex("w4"),
                  device_id: devId,
                  device_revocation_version: "1",
                  enforcement_generation: abortMode === "abort_existing_wrong_gen" ? "2" : "1",
                  global_signout_epoch: "1",
                  passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
                  payload_sha256: payloadSha,
                  purpose:
                    abortMode === "abort_existing_wrong_purpose"
                      ? "relay.finish:policy.finish"
                      : abortMode === "abort_existing_class2_signin_wrong_relay_purpose"
                        ? "relay.finish:signin.finish"
                        : isClass2Signin
                          ? "gate.signin_finish"
                          : isClass2Push
                            ? "gate.push_write"
                            : "relay.finish:approval.finish",
                  relay_name:
                    abortMode === "abort_existing_wrong_purpose"
                      ? "policy.finish"
                      : abortMode === "abort_existing_class2_signin_wrong_relay_purpose"
                        ? "signin.finish"
                        : isClass2
                          ? null
                          : "approval.finish",
                  status: "authorized",
                  ui_origin: "https://gate.example.com",
                  v: 1,
                  vault_id: vaultId,
                  vault_origin: "https://vault.example.com",
                }
            const mac =
              abortMode === "abort_existing_tampered_mac"
                ? "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo"
                : signCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.commitReceipt), macDomains.commitReceipt, unsigned)
            const wireRedo =
              abortMode === "abort_existing_class1_null_redo"
                ? null
                : abortMode === "abort_existing_bad_redo_digest"
                  ? `{"approval_id":"apr_FixtureApproval1","decision":"deny","grant":null}`
                  : redoJson
            res.writeHead(200)
            res.end(
              JSON.stringify({
                status: "authorized",
                receipt: { ...unsigned, mac },
                redo_payload_json: wireRedo,
              }),
            )
            return
          }
          const isRejectedStatus =
            abortMode === "abort_retained_gen1_rejected_at_gen2" ||
            abortMode === "abort_retained_gen1_rejected_unbridged" ||
            abortMode === "abort_rejected_marked_fresh" ||
            abortMode === "abort_rejected_wrong_gen2_for_gen1" ||
            abortMode === "abort_provenance_missing" ||
            abortMode === "abort_provenance_tampered_mac" ||
            abortMode === "abort_provenance_flip_already_existed" ||
            abortMode === "abort_provenance_stale_current_gen" ||
            abortMode === "abort_provenance_wrong_gap_mac" ||
            abortMode === "abort_bridge_skipped_gen" ||
            abortMode === "abort_bridge_ahead_of_fence" ||
            abortMode === "abort_bridge_before_gap_fence"
          const gapGen =
            abortMode === "abort_fresh_gen2_gap" ||
            abortMode === "abort_retained_gen2_aborted_at_gen3" ||
            abortMode === "abort_retained_gen2_aborted_bad_boundary_seq" ||
            abortMode === "abort_rejected_wrong_gen2_for_gen1"
              ? "2"
              : "1"
          const gapKind =
            isRejectedStatus || abortMode === "abort_wrong_kind" ? "terminal_gap_rejected" : "terminal_gap_aborted"
          const alreadyExisted =
            abortMode === "abort_retained_gen1_rejected_at_gen2" ||
            abortMode === "abort_retained_gen1_rejected_unbridged" ||
            abortMode === "abort_retained_gen2_aborted_at_gen3" ||
            abortMode === "abort_retained_gen2_aborted_bad_boundary_seq" ||
            abortMode === "abort_rejected_wrong_gen2_for_gen1" ||
            abortMode === "abort_provenance_missing" ||
            abortMode === "abort_provenance_tampered_mac" ||
            abortMode === "abort_provenance_flip_already_existed" ||
            abortMode === "abort_provenance_stale_current_gen" ||
            abortMode === "abort_provenance_wrong_gap_mac" ||
            abortMode === "abort_stale_same_gen_wrong_nonce" ||
            abortMode === "abort_bridge_skipped_gen" ||
            abortMode === "abort_bridge_ahead_of_fence" ||
            abortMode === "abort_bridge_before_gap_fence"
          const currentGen =
            abortMode === "abort_retained_gen2_aborted_at_gen3" ||
            abortMode === "abort_retained_gen2_aborted_bad_boundary_seq" ||
            abortMode === "abort_bridge_skipped_gen"
              ? "3"
              : abortMode === "abort_fresh_gen2_gap" ||
                  abortMode === "abort_retained_gen1_rejected_at_gen2" ||
                  abortMode === "abort_retained_gen1_rejected_unbridged" ||
                  abortMode === "abort_rejected_marked_fresh" ||
                  abortMode === "abort_rejected_wrong_gen2_for_gen1" ||
                  abortMode === "abort_provenance_missing" ||
                  abortMode === "abort_provenance_tampered_mac" ||
                  abortMode === "abort_provenance_flip_already_existed" ||
                  abortMode === "abort_provenance_wrong_gap_mac" ||
                  abortMode === "abort_bridge_ahead_of_fence" ||
                  abortMode === "abort_bridge_before_gap_fence"
                ? "2"
                : "1"
          const tgUnsigned = {
            commit_class: "historic_decision",
            commit_id: abortMode === "abort_wrong_gap_id" ? "commit-other" : "commit-aborted",
            commit_seq: "3",
            committed_fence_seq: "4",
            enforcement_generation: gapGen,
            terminal_kind: gapKind,
            v: 1,
            vault_id: vaultId,
          }
          const proxyGapMac = signCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.commitReceipt), macDomains.terminalGap, tgUnsigned)
          const gapStatus = isRejectedStatus ? "rejected" : "aborted_by_recovery"
          const provFenceSeq =
            abortMode === "abort_stale_fence_seq_below_gap"
              ? "3"
              : abortMode === "abort_stale_fence_seq_below_min"
                ? "5"
                : "9"
          const provUnsigned = {
            already_existed: abortMode === "abort_provenance_flip_already_existed" ? !alreadyExisted : alreadyExisted,
            commit_class: "historic_decision",
            commit_id: tgUnsigned.commit_id,
            commit_seq: tgUnsigned.commit_seq,
            current_enforcement_generation: abortMode === "abort_provenance_stale_current_gen" ? "1" : currentGen,
            current_fence_seq: provFenceSeq,
            current_witness_hash: abortMode === "abort_wrong_current_witness" ? sha256Hex("wrong-w") : sha256Hex("w9"),
            gap_enforcement_generation: gapGen,
            request_nonce: abortMode === "abort_stale_same_gen_wrong_nonce" ? bindId : reqNonce,
            status: gapStatus,
            terminal_gap_mac:
              abortMode === "abort_provenance_wrong_gap_mac" ? "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo" : proxyGapMac,
            v: 1,
            vault_id: vaultId,
          }
          const provMac =
            abortMode === "abort_provenance_tampered_mac"
              ? "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo"
              : signCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.commitReceipt), macDomains.commitAbortProvenance, provUnsigned)
          const provenance = abortMode === "abort_provenance_missing" ? undefined : { ...provUnsigned, provenance_mac: provMac }
          const mkBoundary = (prevGen: string, newGen: string, seq: string, fenceSeq = "8") => {
            const bUnsigned = {
              boundary_commit_seq: seq,
              committed_fence_seq: fenceSeq,
              new_generation: newGen,
              prev_generation: prevGen,
              prior_gc_floor_commit_seq: "0",
              prior_gc_floor_digest_chain: computeCommitChainGenesis(vaultId),
              v: 1,
              vault_id: vaultId,
            }
            const mac = signCanonicalMac(deriveSeamSubkey(seamSecret, subkeyLabels.commitReceipt), macDomains.generationBoundary, bUnsigned)
            return { ...bUnsigned, generation_boundary_mac: mac }
          }
          const boundaries =
            abortMode === "abort_retained_gen1_rejected_at_gen2" ||
            abortMode === "abort_provenance_missing" ||
            abortMode === "abort_provenance_tampered_mac" ||
            abortMode === "abort_provenance_flip_already_existed" ||
            abortMode === "abort_provenance_stale_current_gen" ||
            abortMode === "abort_provenance_wrong_gap_mac"
              ? [mkBoundary("1", "2", "6", "8")]
              : abortMode === "abort_retained_gen2_aborted_at_gen3"
                ? [mkBoundary("2", "3", "9", "8")]
                : abortMode === "abort_retained_gen2_aborted_bad_boundary_seq"
                  ? [mkBoundary("2", "3", "3", "8")]
                  : abortMode === "abort_bridge_skipped_gen"
                    ? [mkBoundary("1", "3", "6", "8")]
                    : abortMode === "abort_bridge_ahead_of_fence"
                      ? [mkBoundary("1", "2", "6", "12")]
                      : abortMode === "abort_bridge_before_gap_fence"
                        ? [mkBoundary("1", "2", "6", "4")]
                        : undefined
          const body =
            abortMode === "abort_outer_conflict"
              ? {
                  status: gapStatus,
                  already_existed: alreadyExisted,
                  commit_id: "commit-conflicting",
                  terminal_gap: { ...tgUnsigned, proxy_gap_mac: proxyGapMac },
                  provenance,
                }
              : {
                  status: gapStatus,
                  already_existed: alreadyExisted,
                  terminal_gap: { ...tgUnsigned, proxy_gap_mac: proxyGapMac },
                  ...(provenance !== undefined ? { provenance } : {}),
                  ...(boundaries !== undefined ? { generation_boundaries: boundaries } : {}),
                }
          seenAbortNonces.push(reqNonce)
          if (abortMode === "abort_replay_captured_reply") {
            res.writeHead(200)
            res.end(capturedAbortReply)
            return
          }
          const serialized = JSON.stringify(body)
          if (abortMode === "abort_capture_reply") {
            capturedAbortReply = serialized
          }
          res.writeHead(200)
          res.end(serialized)
          return
        }
        if (path === "/v1/devices/commit-status") {
          const statusMode = mode
          mode = "ok"
          res.writeHead(200)
          res.end(
            JSON.stringify({
              status: "authorized",
              commit_id: statusMode === "status_wrong_id" ? "commit-wrong" : "commit-c1",
              commit_seq: "2",
              commit_class: statusMode === "status_wrong_class" ? "live_publication" : "historic_decision",
              committed_fence_seq: "3",
              enforcement_generation: "1",
              authority_retired: false,
              acked: true,
              acked_outcome: "applied",
              payload_sha256: sha256Hex("p2"),
              current_witness_hash: sha256Hex("w3"),
              fence_seq: "3",
            }),
          )
          return
        }
        if (path === "/v1/devices/commit-reconcile") {
          res.writeHead(503)
          res.end(JSON.stringify({ error: "gate_db_rollback_detected", message: "missing acked commit" }))
          return
        }
        if (path === "/v1/security-events") {
          const evMode = mode
          mode = "ok"
          lastEventPath = req.url ?? ""
          res.writeHead(200)
          if (evMode === "events_leak_fence_seq") {
            res.end(
              JSON.stringify({
                vault_id: vaultId,
                enforcement_generation: "1",
                events: [
                  {
                    event_seq: "1",
                    event_id: bindId,
                    vault_id: vaultId,
                    enforcement_generation: "1",
                    kind: "device.enrollment.opened",
                    attempt_id: bindId,
                    occurred_at: "2026-12-16T12:00:00Z",
                    recovery_eligible_at: null,
                    expires_at: null,
                    fence_seq: "2",
                  },
                ],
              }),
            )
            return
          }
          res.end(
            JSON.stringify({
              vault_id: vaultId,
              enforcement_generation: "1",
              events: [
                {
                  event_seq: "1",
                  event_id: bindId,
                  vault_id: vaultId,
                  enforcement_generation: "1",
                  kind: "device.enrollment.opened",
                  attempt_id: bindId,
                  occurred_at: "2026-12-16T12:00:00Z",
                  recovery_eligible_at: "2026-12-16T12:10:00Z",
                  expires_at: "2026-12-16T12:20:00Z",
                },
              ],
            }),
          )
          return
        }
        res.writeHead(404)
        res.end(JSON.stringify({ error: "not_found" }))
      })
    })

    await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", resolveListen))
    const addr = server.address()
    if (addr === null || typeof addr === "string") throw new Error("expected tcp address")

    const cfgLayer = Layer.effect(
      WebConfig,
      WebConfig.make({
        origin: "https://gate.example.com",
        databasePath: ":memory:",
        brokerFetchUrl: `http://127.0.0.1:${addr.port}`,
        seamSecret: Redacted.make(seamSecret),
        vaultUrl: "https://vault.example.com",
      }),
    )
    const testLayer = ProxyDevices.layer.pipe(Layer.provide(cfgLayer))

    const liveCommitInput: {
      readonly vault_id: string
      readonly commit_id: string
      readonly commit_seq: string
      readonly commit_class: "live_publication"
      readonly op_kind: "signin.finish"
      readonly staged_row_id: string
      readonly staged_row_version: string
      readonly effect_digest: string
      readonly result_sha256: string
      readonly session_hash: string
      readonly session_binding_id: string
      readonly passkey_id: string
      readonly device_id: string
      readonly device_revocation_version: string
      readonly global_signout_epoch: string
      readonly enforcement_generation: string
    } = {
      vault_id: vaultId,
      commit_id: "commit-c2",
      commit_seq: "1",
      commit_class: "live_publication",
      op_kind: "signin.finish",
      staged_row_id: bindId,
      staged_row_version: "1",
      effect_digest: sha256Hex("eff"),
      result_sha256: sha256Hex("res"),
      session_hash: sessHash,
      session_binding_id: bindId,
      passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
      device_id: devId,
      device_revocation_version: "1",
      global_signout_epoch: "1",
      enforcement_generation: "1",
    }

    try {
      // Valid Class2PublishAllow
      const permit = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.checkLiveCommit(liveCommitInput)
        }).pipe(Effect.provide(testLayer)),
      )
      expect(verifyClass2PublishAllowMac(seamSecret, permit)).toBe(true)

      // Tampered MAC, expired TTL, and mismatched effect_digest MUST all fail closed!
      const badModes: ReadonlyArray<"tamper_mac" | "expired" | "wrong_effect"> = ["tamper_mac", "expired", "wrong_effect"]
      for (const badMode of badModes) {
        mode = badMode
        const exit = await Effect.runPromiseExit(
          Effect.gen(function* () {
            const pd = yield* ProxyDevices
            return yield* pd.checkLiveCommit(liveCommitInput)
          }).pipe(Effect.provide(testLayer)),
        )
        expect(exit._tag).toBe("Failure")
      }

      // Cross-seam OrdinaryDispatchAllow permit (mac + canonical rejected_recipients aligned with security-notices 5385bc14)
      const ord = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.checkOrdinaryNotify({
            vault_id: vaultId,
            dispatch_batch_id: bindId,
            enforcement_generation: "1",
            notification_id: "ntf_FixtureApproval1",
            payload_sha256: sha256Hex("payload"),
            recipients: [
              {
                subscription_id: "c3ViLWJyb3dzZXItY3VyMQ",
                subscription_revision: "2",
                destination_sha256: sha256Hex("dest-auth"),
                device_id: devId,
                passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
                session_binding_id: bindId,
                session_hash: sessHash,
                device_revocation_version: "1",
                global_signout_epoch: "1",
              },
              {
                subscription_id: "c3ViLWJyb3dzZXItcmVwMw",
                subscription_revision: "1",
                destination_sha256: sha256Hex("dest-rej"),
                device_id: devId,
                passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
                session_binding_id: bindId,
                session_hash: sessHash,
                device_revocation_version: "1",
                global_signout_epoch: "1",
              },
            ],
          })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(ord.rejected_recipients).toEqual([{ reason: "session_ended", subscription_id: "c3ViLWJyb3dzZXItcmVwMw" }])
      // Strict round-trip decode requiring mac + inert authorized-only delivery check (full Notifier-to-provider runs on integrated pin)
      const notifierPermit = Schema.decodeUnknownSync(OrdinaryDispatchAllowSchema, strictOpts)(parseStrictJson(JSON.stringify(ord)))
      expect(verifyOrdinaryDispatchAllowMac(seamSecret, notifierPermit)).toBe(true)
      const deliveredSubscriptions: string[] = []
      for (const rec of notifierPermit.authorized_recipients) {
        deliveredSubscriptions.push(rec.subscription_id)
      }
      expect(deliveredSubscriptions).toEqual(["c3ViLWJyb3dzZXItY3VyMQ"])

      // Ordinary commitAuthorize succeeds on ordinary receipt and REJECTS scoped-deny receipt (device_id: null)!
      const ordInput: {
        readonly vault_id: string
        readonly enforcement_generation: string
        readonly commit_id: string
        readonly commit_class: "historic_decision"
        readonly op_kind: string
        readonly relay_name: string
        readonly auth_id: string
        readonly ceremony_id: string
        readonly device_id: string
        readonly device_revocation_version: string
        readonly global_signout_epoch: string
        readonly passkey_id: string
        readonly purpose: string
        readonly body_sha256: string
        readonly payload_sha256: string
        readonly expires_at: string
      } = {
        vault_id: vaultId,
        enforcement_generation: "1",
        commit_id: "commit-c1",
        commit_class: "historic_decision",
        op_kind: "approval.finish",
        relay_name: "approval.finish",
        auth_id: bindId,
        ceremony_id: bindId,
        device_id: devId,
        device_revocation_version: "1",
        global_signout_epoch: "1",
        passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
        purpose: "relay.finish:approval.finish",
        body_sha256: sha256Hex(""),
        payload_sha256: sha256Hex("p2"),
        expires_at: "2026-12-16T12:00:00Z",
      }
      const receipt = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAuthorize(ordInput)
        }).pipe(Effect.provide(testLayer)),
      )
      expect(receipt.device_id).toBe(devId)

      const badOrdModes: ReadonlyArray<
        "scoped_in_ordinary" | "ordinary_missing_rev_ver" | "ordinary_missing_signout_epoch" | "ordinary_extra_session_hash"
      > = ["scoped_in_ordinary", "ordinary_missing_rev_ver", "ordinary_missing_signout_epoch", "ordinary_extra_session_hash"]
      for (const badOrd of badOrdModes) {
        mode = badOrd
        const badOrdExit = await Effect.runPromiseExit(
          Effect.gen(function* () {
            const pd = yield* ProxyDevices
            return yield* pd.commitAuthorize(ordInput)
          }).pipe(Effect.provide(testLayer)),
        )
        expect(badOrdExit._tag).toBe("Failure")
      }
      // Opposite presence-mismatch direction: request supplies session_hash, valid-MAC receipt omits it -> MUST fail closed!
      mode = "ordinary_missing_session_hash"
      const missingSessionHashExit = await Effect.runPromiseExit(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAuthorize({ ...ordInput, session_hash: sessHash })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(missingSessionHashExit._tag).toBe("Failure")

      // Scoped-deny commitAuthorizeScopedDeny succeeds on scoped receipt and REJECTS ordinary receipt, wrong approval_id, or extra device/session fields!
      const scopedInput = {
        vault_id: vaultId,
        enforcement_generation: "1",
        commit_id: "commit-sd1",
        auth_id: bindId,
        approval_id: "apr_FixtureApproval1",
        ceremony_id: bindId,
        passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
        body_sha256: sha256Hex(""),
        payload_sha256: sha256Hex("p3"),
        expires_at: "2026-12-16T12:00:00Z",
      }
      const sdReceipt = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAuthorizeScopedDeny(scopedInput)
        }).pipe(Effect.provide(testLayer)),
      )
      expect(sdReceipt.device_id).toBeNull()
      expect(sdReceipt.approval_id).toBe("apr_FixtureApproval1")

      const badScopedModes: ReadonlyArray<
        "ordinary_in_scoped" | "wrong_approval" | "scoped_extra_device_rev_ver" | "scoped_extra_session_hash"
      > = ["ordinary_in_scoped", "wrong_approval", "scoped_extra_device_rev_ver", "scoped_extra_session_hash"]
      for (const badScoped of badScopedModes) {
        mode = badScoped
        const badExit = await Effect.runPromiseExit(
          Effect.gen(function* () {
            const pd = yield* ProxyDevices
            return yield* pd.commitAuthorizeScopedDeny(scopedInput)
          }).pipe(Effect.provide(testLayer)),
        )
        expect(badExit._tag).toBe("Failure")
      }

      // Event route hits /v1/security-events, decodes a non-empty exact 9-field public SecurityEvent, and rejects any leaked fence_seq
      const evs = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.securityEvents("0", 50)
        }).pipe(Effect.provide(testLayer)),
      )
      expect(evs.events).toEqual([
        {
          event_seq: "1",
          event_id: bindId,
          vault_id: vaultId,
          enforcement_generation: "1",
          kind: "device.enrollment.opened",
          attempt_id: bindId,
          occurred_at: "2026-12-16T12:00:00Z",
          recovery_eligible_at: "2026-12-16T12:10:00Z",
          expires_at: "2026-12-16T12:20:00Z",
        },
      ])
      expect(lastEventPath).toBe("/v1/security-events?after_seq=0&limit=50")

      mode = "events_leak_fence_seq"
      const leakedEvExit = await Effect.runPromiseExit(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.securityEvents("0", 50)
        }).pipe(Effect.provide(testLayer)),
      )
      expect(leakedEvExit._tag).toBe("Failure")

      // Omitting pinned vaultUrl in WebConfig MUST fail closed BEFORE sending any authority-bearing HTTP request!
      const noVaultLayer = ProxyDevices.layer.pipe(
        Layer.provide(
          Layer.effect(
            WebConfig,
            WebConfig.make({
              origin: "https://gate.example.com",
              databasePath: ":memory:",
              brokerFetchUrl: `http://127.0.0.1:${addr.port}`,
              seamSecret: Redacted.make(seamSecret),
            }),
          ),
        ),
      )
      const hitsBeforeNoVault = serverHitCount
      const noVaultAuth = await Effect.runPromiseExit(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.authorizeRequest({
            vault_id: vaultId,
            enforcement_generation: "1",
            device_id: devId,
            device_revocation_version: "1",
            global_signout_epoch: "1",
            passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
            session_hash: sessHash,
            session_binding_id: bindId,
            purpose: "gate.read",
            request_digest: sha256Hex("req"),
          })
        }).pipe(Effect.provide(noVaultLayer)),
      )
      expect(noVaultAuth._tag).toBe("Failure")
      const noVaultOrdCommit = await Effect.runPromiseExit(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAuthorize(ordInput)
        }).pipe(Effect.provide(noVaultLayer)),
      )
      expect(noVaultOrdCommit._tag).toBe("Failure")
      const noVaultScopedCommit = await Effect.runPromiseExit(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAuthorizeScopedDeny(scopedInput)
        }).pipe(Effect.provide(noVaultLayer)),
      )
      expect(noVaultScopedCommit._tag).toBe("Failure")
      const noVaultAbort = await Effect.runPromiseExit(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAbortIfAbsent({
            vault_id: vaultId,
            commit_id: "commit-aborted",
            commit_class: "historic_decision",
            op_kind: "approval.finish",
            expected_receipt_generation: "1",
            expected_current_generation: "1",
          })
        }).pipe(Effect.provide(noVaultLayer)),
      )
      expect(noVaultAbort._tag).toBe("Failure")
      // Zero HTTP requests reached Proxy before failing closed!
      expect(serverHitCount).toBe(hitsBeforeNoVault)

      // commitStatus binds returned existing record to requested commit_id and optional commit_class
      const statusOk = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitStatus({ vault_id: vaultId, commit_id: "commit-c1", commit_class: "historic_decision" })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(statusOk.status).toBe("authorized")
      mode = "status_wrong_id"
      const statusBadId = await Effect.runPromiseExit(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitStatus({ vault_id: vaultId, commit_id: "commit-c1", commit_class: "historic_decision" })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(statusBadId._tag).toBe("Failure")
      mode = "status_wrong_class"
      const statusBadClass = await Effect.runPromiseExit(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitStatus({ vault_id: vaultId, commit_id: "commit-c1", commit_class: "historic_decision" })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(statusBadClass._tag).toBe("Failure")

      // Terminal gap & signed CommitAuthorizeReceipt existing-record recovery (Class 1, Scoped Deny, Class 2, cross-gen abort, & local redo fallback)
      const class1RedoJson = `{"approval_id":"apr_FixtureApproval1","decision":"approve","grant":null}`
      const class1PayloadSha = sha256Hex(Buffer.from(class1RedoJson, "utf8"))
      const abortInput: {
        readonly vault_id: string
        readonly commit_id: string
        readonly commit_class: "historic_decision"
        readonly op_kind: string
        readonly expected_receipt_generation: string
        readonly expected_current_generation: string
        readonly expected_payload_sha256: string
        readonly expected_device_id: string
        readonly expected_passkey_id: string
      } = {
        vault_id: vaultId,
        commit_id: "commit-aborted",
        commit_class: "historic_decision",
        op_kind: "approval.finish",
        expected_receipt_generation: "1",
        expected_current_generation: "1",
        expected_payload_sha256: class1PayloadSha,
        expected_device_id: devId,
        expected_passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
      }
      const aborted = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAbortIfAbsent(abortInput)
        }).pipe(Effect.provide(testLayer)),
      )
      expect(aborted.status).toBe("aborted_by_recovery")
      if (aborted.status === "aborted_by_recovery") {
        expect(verifyTerminalGapMac(seamSecret, aborted.terminal_gap)).toBe(true)
      }

      // Cross-generation terminal gaps:
      // (a) Fresh gen-2 abort for gen-1 pending commit at gen-2 startup -> PASSES (already_existed: false, gen 2)
      mode = "abort_fresh_gen2_gap"
      const crossGenAborted = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAbortIfAbsent({
            ...abortInput,
            expected_receipt_generation: "1",
            expected_current_generation: "2",
          })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(crossGenAborted.status).toBe("aborted_by_recovery")
      if (crossGenAborted.status === "aborted_by_recovery") {
        expect(crossGenAborted.already_existed).toBe(false)
        expect(crossGenAborted.terminal_gap.enforcement_generation).toBe("2")
      }
      // (b) Retained gen-1 rejected gap replayed during gen-2 startup -> PASSES at original gen 1!
      mode = "abort_retained_gen1_rejected_at_gen2"
      const retainedGen1Rejected = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAbortIfAbsent({
            ...abortInput,
            expected_receipt_generation: "1",
            expected_current_generation: "2",
          })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(retainedGen1Rejected.status).toBe("rejected")
      if (retainedGen1Rejected.status === "rejected") {
        expect(retainedGen1Rejected.already_existed).toBe(true)
        expect(retainedGen1Rejected.terminal_gap.enforcement_generation).toBe("1")
      }
      // (c) Retained gen-2 abort (lost reply) replayed after later reset at gen 3 -> PASSES at original gen 2!
      mode = "abort_retained_gen2_aborted_at_gen3"
      const retainedGen2AbortedAtGen3 = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAbortIfAbsent({
            ...abortInput,
            expected_receipt_generation: "1",
            expected_current_generation: "3",
          })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(retainedGen2AbortedAtGen3.status).toBe("aborted_by_recovery")
      if (retainedGen2AbortedAtGen3.status === "aborted_by_recovery") {
        expect(retainedGen2AbortedAtGen3.already_existed).toBe(true)
        expect(retainedGen2AbortedAtGen3.terminal_gap.enforcement_generation).toBe("2")
      }
      // (d) Negatives: fresh abort claiming stale gen 1 at gen 2, rejected marked fresh, or rejected at wrong gen 2 -> ALL FAIL!
      const staleFreshGap = await Effect.runPromiseExit(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAbortIfAbsent({
            ...abortInput,
            expected_receipt_generation: "1",
            expected_current_generation: "2",
          })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(staleFreshGap._tag).toBe("Failure")
      const badRejModes: ReadonlyArray<
        | "abort_rejected_marked_fresh"
        | "abort_rejected_wrong_gen2_for_gen1"
        | "abort_retained_gen1_rejected_unbridged"
        | "abort_provenance_missing"
        | "abort_provenance_tampered_mac"
        | "abort_provenance_flip_already_existed"
        | "abort_provenance_stale_current_gen"
        | "abort_provenance_wrong_gap_mac"
      > = [
        "abort_rejected_marked_fresh",
        "abort_rejected_wrong_gen2_for_gen1",
        "abort_retained_gen1_rejected_unbridged",
        "abort_provenance_missing",
        "abort_provenance_tampered_mac",
        "abort_provenance_flip_already_existed",
        "abort_provenance_stale_current_gen",
        "abort_provenance_wrong_gap_mac",
      ]
      for (const badRej of badRejModes) {
        mode = badRej
        const badRejExit = await Effect.runPromiseExit(
          Effect.gen(function* () {
            const pd = yield* ProxyDevices
            return yield* pd.commitAbortIfAbsent({
              ...abortInput,
              expected_receipt_generation: "1",
              expected_current_generation: "2",
            })
          }).pipe(Effect.provide(testLayer)),
        )
        expect(badRejExit._tag).toBe("Failure")
      }
      // Retained gen-2 abort with boundary_commit_seq <= gap.commit_seq MUST fail closed!
      mode = "abort_retained_gen2_aborted_bad_boundary_seq"
      const badBoundarySeqExit = await Effect.runPromiseExit(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAbortIfAbsent({
            ...abortInput,
            expected_receipt_generation: "1",
            expected_current_generation: "3",
          })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(badBoundarySeqExit._tag).toBe("Failure")

      // Stale same-gen replay (wrong request_nonce), stale Fence seq (< min / < gap), wrong witness,
      // skipped-generation boundary (1->3), ahead-of-Fence boundary (12 > 9), and before-gap boundary (4 <= 4) MUST all fail closed with zero ledger/ack!
      let ledgerWrites = 0
      const sameGenControls: ReadonlyArray<{
        readonly testMode:
          | "abort_stale_same_gen_wrong_nonce"
          | "abort_stale_fence_seq_below_min"
          | "abort_stale_fence_seq_below_gap"
          | "abort_wrong_current_witness"
          | "abort_bridge_skipped_gen"
          | "abort_bridge_ahead_of_fence"
          | "abort_bridge_before_gap_fence"
        readonly curGen: string
        readonly minFenceSeq?: string
        readonly witnessHash?: string
      }> = [
        { testMode: "abort_stale_same_gen_wrong_nonce", curGen: "1" },
        { testMode: "abort_stale_fence_seq_below_min", curGen: "1", minFenceSeq: "8" },
        { testMode: "abort_stale_fence_seq_below_gap", curGen: "1" },
        { testMode: "abort_wrong_current_witness", curGen: "1", witnessHash: sha256Hex("w9") },
        { testMode: "abort_bridge_skipped_gen", curGen: "3" },
        { testMode: "abort_bridge_ahead_of_fence", curGen: "2" },
        { testMode: "abort_bridge_before_gap_fence", curGen: "2" },
      ]
      for (const ctrl of sameGenControls) {
        mode = ctrl.testMode
        const exit = await Effect.runPromiseExit(
          Effect.gen(function* () {
            const pd = yield* ProxyDevices
            const res = yield* pd.commitAbortIfAbsent({
              ...abortInput,
              expected_receipt_generation: "1",
              expected_current_generation: ctrl.curGen,
              ...(ctrl.minFenceSeq !== undefined ? { min_current_fence_seq: ctrl.minFenceSeq } : {}),
              ...(ctrl.witnessHash !== undefined ? { expected_current_witness_hash: ctrl.witnessHash } : {}),
            })
            ledgerWrites++
            return res
          }).pipe(Effect.provide(testLayer)),
        )
        expect(exit._tag).toBe("Failure")
      }
      expect(ledgerWrites).toBe(0)

      // One constructed commitAbortIfAbsent Effect executed multiple times MUST draw a fresh request_nonce per execution:
      // replaying the first signed reply on the second execution fails closed, while a genuine second signed reply succeeds!
      const reusableAbortEffect = Effect.gen(function* () {
        const pd = yield* ProxyDevices
        const eff = pd.commitAbortIfAbsent({
          ...abortInput,
          expected_receipt_generation: "1",
          expected_current_generation: "1",
        })
        return eff
      }).pipe(Effect.provide(testLayer))
      const singleConstructedAbortEffect = await Effect.runPromise(reusableAbortEffect)
      seenAbortNonces.length = 0
      mode = "abort_capture_reply"
      const firstExec = await Effect.runPromise(singleConstructedAbortEffect)
      expect(firstExec.status).toBe("aborted_by_recovery")
      expect(capturedAbortReply.length).toBeGreaterThan(0)
      mode = "abort_replay_captured_reply"
      let replayEffectWrites = 0
      const secondExecReplayed = await Effect.runPromiseExit(
        singleConstructedAbortEffect.pipe(
          Effect.tap(() =>
            Effect.sync(() => {
              replayEffectWrites++
            }),
          ),
        ),
      )
      expect(secondExecReplayed._tag).toBe("Failure")
      expect(replayEffectWrites).toBe(0)
      mode = "ok"
      const thirdExecGenuine = await Effect.runPromise(singleConstructedAbortEffect)
      expect(thirdExecGenuine.status).toBe("aborted_by_recovery")
      expect(seenAbortNonces.length).toBe(3)
      expect(new Set(seenAbortNonces).size).toBe(3)

      // Prepared Class 1 recovery returns verified CommitAuthorizeReceipt + authenticated redo_payload_json
      mode = "abort_existing_class1_ok"
      const existingClass1 = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAbortIfAbsent({
            ...abortInput,
            expected_auth_id: bindId,
            expected_body_sha256: sha256Hex(""),
            expected_ceremony_id: bindId,
          })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(existingClass1.status).toBe("authorized")
      if (existingClass1.status === "authorized") {
        expect(verifyCommitReceiptMac(seamSecret, existingClass1.receipt)).toBe(true)
        expect(existingClass1.receipt.commit_id).toBe("commit-aborted")
        expect(existingClass1.redo_payload_json).toBe(class1RedoJson)
        const basePending: {
          readonly vault_id: string
          readonly commit_id: string
          readonly commit_class: "historic_decision"
          readonly op_kind: string
          readonly enforcement_generation: string
          readonly auth_id: string
          readonly body_sha256: string
          readonly ceremony_id: string
          readonly payload_sha256: string
          readonly device_id: string
          readonly passkey_id: string
          readonly local_redo_payload_json: string
        } = {
          vault_id: vaultId,
          commit_id: "commit-aborted",
          commit_class: "historic_decision",
          op_kind: "approval.finish",
          enforcement_generation: "1",
          auth_id: bindId,
          body_sha256: sha256Hex(""),
          ceremony_id: bindId,
          payload_sha256: class1PayloadSha,
          device_id: devId,
          passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
          local_redo_payload_json: class1RedoJson,
        }
        const verifiedRedo = await Effect.runPromise(
          verifyPreparedRedoAuthority(seamSecret, "https://gate.example.com", "https://vault.example.com", basePending, existingClass1),
        )
        expect(verifiedRedo.redoPayloadJson).toBe(class1RedoJson)

        // Mismatched auth_id, body_sha256, or ceremony_id MUST fail closed before Phase 4!
        const badAuthId = await Effect.runPromiseExit(
          verifyPreparedRedoAuthority(
            seamSecret,
            "https://gate.example.com",
            "https://vault.example.com",
            { ...basePending, auth_id: "b3RoZXItYXV0aC0wMDAwMQ" },
            existingClass1,
          ),
        )
        expect(badAuthId._tag).toBe("Failure")
        const badBodySha = await Effect.runPromiseExit(
          verifyPreparedRedoAuthority(
            seamSecret,
            "https://gate.example.com",
            "https://vault.example.com",
            { ...basePending, body_sha256: sha256Hex("other-body") },
            existingClass1,
          ),
        )
        expect(badBodySha._tag).toBe("Failure")
        const badCeremonyId = await Effect.runPromiseExit(
          verifyPreparedRedoAuthority(
            seamSecret,
            "https://gate.example.com",
            "https://vault.example.com",
            { ...basePending, ceremony_id: "b3RoZXItY2VyLTAwMDAwMQ" },
            existingClass1,
          ),
        )
        expect(badCeremonyId._tag).toBe("Failure")
      }

      // Row 3 local redo fallback adapter control: Proxy omits redo_payload_json; exact matching local pending bytes pass,
      // while tampered local bytes, missing bytes, or wrong passkey fail closed before Phase 4!
      mode = "abort_existing_class1_null_redo"
      const existingNullRedo = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAbortIfAbsent(abortInput)
        }).pipe(Effect.provide(testLayer)),
      )
      expect(existingNullRedo.status).toBe("authorized")
      if (existingNullRedo.status === "authorized") {
        const localOk = await Effect.runPromise(
          verifyPreparedRedoAuthority(
            seamSecret,
            "https://gate.example.com",
            "https://vault.example.com",
            {
              vault_id: vaultId,
              commit_id: "commit-aborted",
              commit_class: "historic_decision",
              op_kind: "approval.finish",
              enforcement_generation: "1",
              auth_id: bindId,
              body_sha256: sha256Hex(""),
              ceremony_id: bindId,
              payload_sha256: class1PayloadSha,
              device_id: devId,
              passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
              local_redo_payload_json: class1RedoJson,
            },
            existingNullRedo,
          ),
        )
        expect(localOk.redoPayloadJson).toBe(class1RedoJson)

        const localTampered = await Effect.runPromiseExit(
          verifyPreparedRedoAuthority(
            seamSecret,
            "https://gate.example.com",
            "https://vault.example.com",
            {
              vault_id: vaultId,
              commit_id: "commit-aborted",
              commit_class: "historic_decision",
              op_kind: "approval.finish",
              enforcement_generation: "1",
              auth_id: bindId,
              body_sha256: sha256Hex(""),
              ceremony_id: bindId,
              payload_sha256: class1PayloadSha,
              device_id: devId,
              passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
              local_redo_payload_json: `{"approval_id":"apr_FixtureApproval1","decision":"deny","grant":null}`,
            },
            existingNullRedo,
          ),
        )
        expect(localTampered._tag).toBe("Failure")

        const localMissing = await Effect.runPromiseExit(
          verifyPreparedRedoAuthority(
            seamSecret,
            "https://gate.example.com",
            "https://vault.example.com",
            {
              vault_id: vaultId,
              commit_id: "commit-aborted",
              commit_class: "historic_decision",
              op_kind: "approval.finish",
              enforcement_generation: "1",
              auth_id: bindId,
              body_sha256: sha256Hex(""),
              ceremony_id: bindId,
              payload_sha256: class1PayloadSha,
              device_id: devId,
              passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
              local_redo_payload_json: null,
            },
            existingNullRedo,
          ),
        )
        expect(localMissing._tag).toBe("Failure")

        const localWrongPasskey = await Effect.runPromiseExit(
          verifyPreparedRedoAuthority(
            seamSecret,
            "https://gate.example.com",
            "https://vault.example.com",
            {
              vault_id: vaultId,
              commit_id: "commit-aborted",
              commit_class: "historic_decision",
              op_kind: "approval.finish",
              enforcement_generation: "1",
              auth_id: bindId,
              body_sha256: sha256Hex(""),
              ceremony_id: bindId,
              payload_sha256: class1PayloadSha,
              device_id: devId,
              passkey_id: "cGstb3RoZXItMDAwMDAy",
              local_redo_payload_json: class1RedoJson,
            },
            existingNullRedo,
          ),
        )
        expect(localWrongPasskey._tag).toBe("Failure")
      }

      // Prepared Class 1 passkey-only scoped-deny recovery verifies approval_id + null device_id
      const scopedRedoJson = `{"approval_id":"apr_FixtureApproval1","decision":"deny"}`
      mode = "abort_existing_scoped_ok"
      const existingScoped = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAbortIfAbsent({
            vault_id: vaultId,
            commit_id: "commit-sd-rec",
            commit_class: "historic_decision",
            op_kind: "approval.deny_scoped",
            expected_receipt_generation: "1",
            expected_current_generation: "1",
            expected_auth_id: bindId,
            expected_body_sha256: sha256Hex(""),
            expected_ceremony_id: bindId,
            expected_payload_sha256: sha256Hex(Buffer.from(scopedRedoJson, "utf8")),
            expected_device_id: null,
            expected_passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
            expected_approval_id: "apr_FixtureApproval1",
          })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(existingScoped.status).toBe("authorized")
      if (existingScoped.status === "authorized") {
        expect(existingScoped.receipt.device_id).toBeNull()
        const verifiedScopedRedo = await Effect.runPromise(
          verifyPreparedRedoAuthority(
            seamSecret,
            "https://gate.example.com",
            "https://vault.example.com",
            {
              vault_id: vaultId,
              commit_id: "commit-sd-rec",
              commit_class: "historic_decision",
              op_kind: "approval.deny_scoped",
              enforcement_generation: "1",
              auth_id: bindId,
              body_sha256: sha256Hex(""),
              ceremony_id: bindId,
              payload_sha256: sha256Hex(Buffer.from(scopedRedoJson, "utf8")),
              device_id: null,
              passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
              approval_id: "apr_FixtureApproval1",
            },
            existingScoped,
          ),
        )
        expect(verifiedScopedRedo.redoPayloadJson).toBe(scopedRedoJson)
      }

      // Prepared Class 2 recovery: BOTH push.subscribe (gate.push_write, relay_name: null) AND /api/signin/finish (gate.signin_finish, relay_name: null)!
      mode = "abort_existing_class2_push_ok"
      const existingClass2Push = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAbortIfAbsent({
            vault_id: vaultId,
            commit_id: "commit-c2-push-rec",
            commit_class: "live_publication",
            op_kind: "push.subscribe",
            expected_receipt_generation: "1",
            expected_current_generation: "1",
            expected_auth_id: bindId,
            expected_body_sha256: sha256Hex(""),
            expected_ceremony_id: bindId,
            expected_payload_sha256: sha256Hex("class2-effect-digest"),
            expected_device_id: devId,
            expected_passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
          })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(existingClass2Push.status).toBe("authorized")
      if (existingClass2Push.status === "authorized") {
        expect(verifyCommitReceiptMac(seamSecret, existingClass2Push.receipt)).toBe(true)
        expect(existingClass2Push.receipt.relay_name).toBeNull()
        expect(existingClass2Push.receipt.purpose).toBe("gate.push_write")
        const verifiedC2Push = await Effect.runPromise(
          verifyPreparedRedoAuthority(
            seamSecret,
            "https://gate.example.com",
            "https://vault.example.com",
            {
              vault_id: vaultId,
              commit_id: "commit-c2-push-rec",
              commit_class: "live_publication",
              op_kind: "push.subscribe",
              enforcement_generation: "1",
              auth_id: bindId,
              body_sha256: sha256Hex(""),
              ceremony_id: bindId,
              payload_sha256: sha256Hex("class2-effect-digest"),
              device_id: devId,
              passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
            },
            existingClass2Push,
          ),
        )
        expect(verifiedC2Push.redoPayloadJson).toBeNull()
      }

      mode = "abort_existing_class2_signin_ok"
      const existingClass2Signin = await Effect.runPromise(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAbortIfAbsent({
            vault_id: vaultId,
            commit_id: "commit-c2-signin-rec",
            commit_class: "live_publication",
            op_kind: "signin.finish",
            expected_receipt_generation: "1",
            expected_current_generation: "1",
            expected_auth_id: bindId,
            expected_body_sha256: sha256Hex(""),
            expected_ceremony_id: bindId,
            expected_payload_sha256: sha256Hex("class2-effect-digest"),
            expected_device_id: devId,
            expected_passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
          })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(existingClass2Signin.status).toBe("authorized")
      if (existingClass2Signin.status === "authorized") {
        expect(verifyCommitReceiptMac(seamSecret, existingClass2Signin.receipt)).toBe(true)
        expect(existingClass2Signin.receipt.relay_name).toBeNull()
        expect(existingClass2Signin.receipt.purpose).toBe("gate.signin_finish")
        const verifiedC2Signin = await Effect.runPromise(
          verifyPreparedRedoAuthority(
            seamSecret,
            "https://gate.example.com",
            "https://vault.example.com",
            {
              vault_id: vaultId,
              commit_id: "commit-c2-signin-rec",
              commit_class: "live_publication",
              op_kind: "signin.finish",
              enforcement_generation: "1",
              auth_id: bindId,
              body_sha256: sha256Hex(""),
              ceremony_id: bindId,
              payload_sha256: sha256Hex("class2-effect-digest"),
              device_id: devId,
              passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
            },
            existingClass2Signin,
          ),
        )
        expect(verifiedC2Signin.redoPayloadJson).toBeNull()
      }

      // Earlier Type B relay.finish:signin.finish purpose MUST be rejected on Class 2 signin.finish recovery!
      mode = "abort_existing_class2_signin_wrong_relay_purpose"
      const wrongSigninPurposeExit = await Effect.runPromiseExit(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitAbortIfAbsent({
            vault_id: vaultId,
            commit_id: "commit-c2-signin-rec",
            commit_class: "live_publication",
            op_kind: "signin.finish",
            expected_receipt_generation: "1",
            expected_current_generation: "1",
          })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(wrongSigninPurposeExit._tag).toBe("Failure")

      const badAbortModes: ReadonlyArray<
        | "abort_missing_gap"
        | "abort_wrong_kind"
        | "abort_wrong_gap_id"
        | "abort_outer_conflict"
        | "abort_existing_missing_receipt"
        | "abort_existing_tampered_mac"
        | "abort_existing_wrong_id"
        | "abort_existing_wrong_class"
        | "abort_existing_wrong_gen"
        | "abort_existing_wrong_purpose"
        | "abort_existing_scoped_for_ordinary"
        | "abort_existing_bad_redo_digest"
      > = [
        "abort_missing_gap",
        "abort_wrong_kind",
        "abort_wrong_gap_id",
        "abort_outer_conflict",
        "abort_existing_missing_receipt",
        "abort_existing_tampered_mac",
        "abort_existing_wrong_id",
        "abort_existing_wrong_class",
        "abort_existing_wrong_gen",
        "abort_existing_wrong_purpose",
        "abort_existing_scoped_for_ordinary",
        "abort_existing_bad_redo_digest",
      ]
      for (const badAbort of badAbortModes) {
        mode = badAbort
        const badAbortExit = await Effect.runPromiseExit(
          Effect.gen(function* () {
            const pd = yield* ProxyDevices
            return yield* pd.commitAbortIfAbsent(abortInput)
          }).pipe(Effect.provide(testLayer)),
        )
        expect(badAbortExit._tag).toBe("Failure")
      }

      const reconcileExit = await Effect.runPromiseExit(
        Effect.gen(function* () {
          const pd = yield* ProxyDevices
          return yield* pd.commitReconcile({
            vault_id: vaultId,
            gate_enforcement_generation: "1",
            contiguous_terminal_seq: "0",
            ledger_digest_at_contiguous: computeCommitChainGenesis(vaultId),
            known_entries_above_gc_floor: [],
            last_rev_seq: "0",
          })
        }).pipe(Effect.provide(testLayer)),
      )
      expect(reconcileExit._tag).toBe("Failure")
      expect(canonicalJson({ b: 2, a: 1 })).toBe(`{"a":1,"b":2}`)
      expect(SIGNIN_HANDOFF_HEADER).toBe("X-Scro-Signin-Handoff")
      const txHash = computeSigninTxBindingHashB32("c3R4LWJyb3dzZXItMDAwMQ")
      const witnessHdr = signSigninHandoffWitness("r21-seam-test-secret", {
        auth_id: "YXV0aC10ZXN0LTAwMDAwMQ",
        ceremony_id: "Y2VyLXNpZ25pbi0wMDAwMQ",
        code_hash_b32: "DRgUNDpDtw4IWhLwOAmBgPVo5YN4WOJV_CsxftRGWSE",
        gate_origin: "https://gate.fixture.invalid",
        signin_tx_binding_hash_b32: txHash,
        vault_origin: "https://vault.fixture.invalid",
      })
      const verifiedWitness = verifySigninHandoffWitness("r21-seam-test-secret", witnessHdr, {
        auth_id: "YXV0aC10ZXN0LTAwMDAwMQ",
        ceremony_id: "Y2VyLXNpZ25pbi0wMDAwMQ",
        code_hash_b32: "DRgUNDpDtw4IWhLwOAmBgPVo5YN4WOJV_CsxftRGWSE",
        gate_origin: "https://gate.fixture.invalid",
        vault_origin: "https://vault.fixture.invalid",
      })
      expect(verifiedWitness).toEqual({ signin_tx_binding_hash_b32: txHash })
      expect(
        verifySigninHandoffWitness("r21-seam-test-secret", witnessHdr, {
          auth_id: "YXV0aC10ZXN0LTAwMDAwMg",
          ceremony_id: "Y2VyLXNpZ25pbi0wMDAwMQ",
          code_hash_b32: "DRgUNDpDtw4IWhLwOAmBgPVo5YN4WOJV_CsxftRGWSE",
          gate_origin: "https://gate.fixture.invalid",
          vault_origin: "https://vault.fixture.invalid",
        }),
      ).toBeNull()
      expect(
        verifySigninHandoffWitness("wrong-secret", witnessHdr, {
          auth_id: "YXV0aC10ZXN0LTAwMDAwMQ",
          ceremony_id: "Y2VyLXNpZ25pbi0wMDAwMQ",
          code_hash_b32: "DRgUNDpDtw4IWhLwOAmBgPVo5YN4WOJV_CsxftRGWSE",
          gate_origin: "https://gate.fixture.invalid",
          vault_origin: "https://vault.fixture.invalid",
        }),
      ).toBeNull()
    } finally {
      await new Promise<void>((done) => server.close(() => done()))
    }
  })
})
