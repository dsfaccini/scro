#!/usr/bin/env node
// Real-Chromium Vault-origin R21 v12 browser acceptance harness (`proxy/e2e/browser/`).
// Drives the real Vault assets (`proxy/internal/admin/assets/{device-key,app,ui-flows,vault,index,style}`)
// against a synthetic v12 Vault verifier server (`http://localhost:<vaultPort>`) with
// distinct configured `ui_origin` (`http://127.0.0.1:3999`). Paired Gate+Proxy
// two-origin acceptance runs once Gate server routes land.
//
// Exercises:
// - Real non-extractable ES384 (P-384/SHA-384) IndexedDB key custody in Chromium
// - Signed-in POST /v1/devices/attempts/{id}/review -> HELD older response
//   across fenced fallback (explicitly awaiting response settlement) verifying
//   confirmer fields CANNOT be restored
// - Fenced passkey-only device.review.read (exact 6-field external_fence) via
//   natural Tab order -> repeat fenced status refresh preserving bound Stop ->
//   keyboard Cancel path -> keyboard defensive Stop with opaque stop_target_binding
//   -> focus on result heading
// - Fifth-mismatch Option A exhaustion (409 match_attempts_exhausted with
//   omitted event_id) hiding number input while keeping recovery status & Stop
// - Live enrollment flow: unchanged waiting status, live comparison number expiry,
//   and exhausted -> locked-vault recovery eligibility with locked warning + focus
// - Persisted enforced->staged client downgrade refusal across reload preserving
//   local IndexedDB ES384 key
// - 390x844 phone captures + axe + scripts/browser-a11y-checks.mjs under
//   strict self-only CSP (serving axe on a test-only same-origin path)
//
// Usage (on a Chromium-capable host):
//   node proxy/e2e/browser/r21-browser-acceptance.mjs [OUT_DIR]

import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { createServer } from "node:http";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { observeBrowserFailure } from "../../../gate/apps/web/browser/failure-artifacts.mjs";
import {
  checkActiveFocusNotObscured,
  checkInputFontSizes,
  checkNoHorizontalOverflow,
  checkNoNestedInteractive,
  checkTouchTargets,
} from "../../../scripts/browser-a11y-checks.mjs";
import {
  EMPTY_BODY_SHA256,
  buildMessage1,
  buildMessage2,
  deriveDeviceId,
  httpRequestDigest,
  parseAndDigestScopedDenyModel,
  resetAuthDigest,
  verifyES384,
} from "../../internal/admin/assets/device-key.js";
import { b64u, canonicalBytes, challenge, deriveKEK, fromB64u, sha256Hex, wrapVaultKey } from "../../internal/admin/assets/vault.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const assetsDir = path.resolve(here, "../../internal/admin/assets");

const VAULT_ID = "1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216";
const ATTEMPT_ID = "YXR0ZW1wdC1icm93c2VyMQ";
const ATTEMPT_ID_2 = "YXR0ZW1wdC1icm93c2VyMg";
const SCOPED_DENY_APPROVAL_ID = "apr_FixtureApproval1";
const STOP_TARGET_BINDING = "9acfd3529abd5c06eaf610d870990d9f73f4e259950e076c4966b78c59f2346a";
const VAULT_BINDING_ID = "dmJpbmQta25vd24tMDAwMQ";
const VAULT_BINDING_ID_2 = "dmJpbmQta25vd24tMDAwMg";
const VAULT_COOKIE_PAIR = "scro_vault_read=synthetic-vault-cookie";
const TEST_AXE_PATH = "/__test_axe__.js";
// Observers served only by the synthetic Vault. Shared storage is read
// separately with a fresh guard, so observation cannot reconcile the app's mark.
const TEST_REVIEW_OBSERVER = Buffer.from(`
const testSettledReviews = new WeakSet();
const loadReviewForTest = loadScopedReview;
loadScopedReview = (flow) => {
  const result = loadReviewForTest(flow);
  const settled = () => testSettledReviews.add(flow);
  result.then(settled, settled);
  return result;
};
window.__testR21 = {
  status: () => ({
    revision: r21ObservedOriginRev,
    sequence: statusAppliedSeq,
    epoch: r21AuthorityEpoch,
    rejected: r21RejectedAuthorityError !== null,
    binding: status?.session_binding?.vault_binding_id ?? "",
    reviewSettled: testSettledReviews.has(r21Review),
  }),
  readStatus: () => readVaultStatus().catch((error) => { showError(error); return false; }),
  reportUnrelatedError: () => showError(new PageError("fixture_unrelated_error", "Unrelated fixture error")),
};
`);

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; object-src 'none'; worker-src 'none'";

const MIME = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
});

function closeServer(server) {
  return new Promise((resolve) => {
    if (typeof server.closeAllConnections === "function") server.closeAllConnections();
    server.close(() => resolve());
  });
}

function readReqBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-security-policy": STRICT_CSP,
    "cache-control": "no-store",
    "pragma": "no-cache",
    "x-content-type-options": "nosniff",
    connection: "close",
  });
  res.end(JSON.stringify(data));
}

function armMarkReadbackFault() {
  const getItem = Storage.prototype.getItem;
  const setItem = Storage.prototype.setItem;
  const fault = {
    key: null,
    fired: false,
    restore() {
      Storage.prototype.getItem = getItem;
      Storage.prototype.setItem = setItem;
    },
  };
  window.__testMarkReadback = fault;
  Storage.prototype.setItem = function (key, value) {
    setItem.call(this, key, value);
    if (!fault.key && typeof key === "string" && key.startsWith("scro.r21.origin_mark.")) fault.key = key;
  };
  Storage.prototype.getItem = function (key) {
    if (!fault.fired && fault.key !== null && key === fault.key) {
      fault.fired = true;
      throw new DOMException("immediate mark readback fault", "SecurityError");
    }
    return getItem.call(this, key);
  };
}

async function holdTabStatus(page) {
  await page.evaluate(() => {
    const fetch = window.fetch;
    let release;
    const held = new Promise((resolve) => { release = resolve; });
    window.fetch = async (path, ...args) => {
      if (path === "/v1/status") await held;
      return fetch(path, ...args);
    };
    window.__testReleaseStatus = () => {
      window.fetch = fetch;
      release();
    };
  });
  return () => page.evaluate(() => window.__testReleaseStatus());
}

async function createSyntheticVaultServer({ axeSource, uiOrigin }) {
  const resetVaultKey = new Uint8Array(32).fill(0x3a);
  const resetPrfSalt = new Uint8Array(32).fill(0x5b);
  const resetPrfSecret = new Uint8Array(32).fill(0x7c);
  const prfInput = createHash("sha256")
    .update(Buffer.concat([Buffer.from("WebAuthn PRF"), Buffer.from([0]), Buffer.from(resetPrfSalt)]))
    .digest();
  const prfOut = new Uint8Array(createHmac("sha256", Buffer.from(resetPrfSecret)).update(prfInput).digest());
  const resetKek = await deriveKEK(prfOut);
  const resetWrappedBytes = await wrapVaultKey(resetKek, resetVaultKey, new Uint8Array(12).fill(0x11));

  const resetPrfSalt2 = new Uint8Array(32).fill(0x6c);
  const resetPrfSecret2 = new Uint8Array(32).fill(0x8d);
  const prfInput2 = createHash("sha256")
    .update(Buffer.concat([Buffer.from("WebAuthn PRF"), Buffer.from([0]), Buffer.from(resetPrfSalt2)]))
    .digest();
  const prfOut2 = new Uint8Array(createHmac("sha256", Buffer.from(resetPrfSecret2)).update(prfInput2).digest());
  const resetKek2 = await deriveKEK(prfOut2);
  const resetWrappedBytes2 = await wrapVaultKey(resetKek2, resetVaultKey, new Uint8Array(12).fill(0x22));

  const state = {
    vaultState: "unlocked",
    mode: "enforced",
    generation: "1",
    holdNextReview: false,
    releaseHeldReview: null,
    heldReviewRequested: null,
    holdNextPasskeyReview: false,
    releaseHeldPasskeyReview: null,
    heldPasskeyReviewRequested: null,
    knownPublicKeyB97: null,
    knownDeviceId: null,
    passkeyCredentialId: "cGstcHJpbWFyeS0wMDAwMQ",
    passkeyCredentialId2: "cGstc2Vjb25kYXJ5LTAwMg",
    reviewProofsVerified: 0,
    typeAProofsVerified: 0,
    reviewCookiesObserved: 0,
    cookieFreeChallengesVerified: 0,
    fencedReviewReadCount: 0,
    stopAttemptCalls: 0,
    stopVerifiedCount: 0,
    scopedDenyBeginVerified: 0,
    scopedDenyFinishVerified: 0,
    scopedDenyExpectedChallenge: null,
    scopedDenyBadOrigin: false,
    cookieLeaks: [],
    confirmAttemptCalls: 0,
    confirmVerifiedCalls: 0,
    enrollStatusQueue: [],
    enrollStatusCalls: 0,
    enrollStartPayload: null,
    enrollRefreshPayload: null,
    enrollStartCalls: 0,
    enrollRefreshCalls: 0,
    selfStatusResponse: { status: "unknown" },
    signedOutStatus: false,
    includeSessionBinding: true,
    legacyFlatBindingFields: false,
    vaultBindingId: VAULT_BINDING_ID,
    statusVaultIdOverride: null,
    statusGenerationRawOverride: null,
    statusOmitMode: false,
    statusOmitGeneration: false,
    statusOmitGlobalSignoutEpoch: false,
    statusLegacyOnly: false,
    reviewStatusOverride: null,
    holdNextPasskeyOffers: false,
    heldPasskeyOffersStarted: null,
    releaseHeldPasskeyOffers: null,
    holdNextAudit: false,
    heldAuditStarted: null,
    releaseHeldAudit: null,
    sessionBindingDeviceIdOverride: null,
    sessionBindingVaultIdOverride: null,
    sessionBindingGenerationOverride: null,
    sessionBindingEpochOverride: null,
    sessionBindingUiKeyBoundOverride: null,
    statusUiOriginOverride: null,
    deviceRevocationVersion: "1",
    globalSignoutEpoch: "1",
    fenceSeq: 1,
    journalEpoch: 1,
    holdNextStatusSnapshot: false,
    heldStatusStarted: null,
    releaseHeldStatus: null,
    reviewRequestsReceived: 0,
    protectedApiRequestsReceived: 0,
    auditRequestsReceived: 0,
    auditProofsVerified: 0,
    serveVerifiedAudit200: false,
    resetPendingWrappedKeyGetCalls: 0,
    resetChallengeReceivedCalls: 0,
    resetChallengeVerified: 0,
    resetActionReceivedCalls: 0,
    resetEnrollAttemptCalls: 0,
    resetEnrollVerified: 0,
    resetPasskeyRemoved403Count: 0,
    redirectNextResetChallenge: false,
    redirectNextResetAction: false,
    faultNextResetAction: null,
    resetDroppedActionReceived: 0,
    resetTruncatedActionReceived: 0,
    resetInvalid200Received: 0,
    resetCommittedUncertainCalls: 0,
    resetCommittedTailCalls: 0,
    redirectSinkHits: 0,
    shortEnrollExpiryIso: null,
    holdNextResetChallenge: false,
    heldResetChallengeRequested: null,
    releaseHeldResetChallenge: null,
    resetCode: "FIXTURE-ONE-USE-RESET-CODE-0001",
    resetPrfSecretB64u: b64u(resetPrfSecret),
    resetPrfSaltB64u: b64u(resetPrfSalt),
    resetWrappedVaultKeyB64u: b64u(resetWrappedBytes),
    resetPrfSecret2B64u: b64u(resetPrfSecret2),
    resetPrfSalt2B64u: b64u(resetPrfSalt2),
    resetWrappedVaultKey2B64u: b64u(resetWrappedBytes2),
    expectedResetVaultKeyB64u: b64u(resetVaultKey),
    journalRemovedCreds: new Set(),
  };

  let vaultOrigin = "";

  async function verifyTypeAProof(body, { publicKeyB97, deviceId }) {
    const proof = body.device_proof;
    if (!proof || proof.alg !== "ES384" || typeof body.nonce !== "string" || !publicKeyB97 || !deviceId) {
      return { ok: false, status: 400, error: "bad_request", message: "missing ES384 device_proof or nonce" };
    }
    const canon = canonicalBytes(body.action);
    const chBytes = await challenge(canon, fromB64u(body.nonce));
    const bodyHash = await sha256Hex(canon);
    const msg1 = buildMessage1({
      purpose: body.action.kind,
      origin: vaultOrigin,
      peerOrigin: uiOrigin,
      vaultId: VAULT_ID,
      scopeDigestB32: b64u(chBytes),
      bodySha256Hex: bodyHash,
      deviceId,
      timestampS: proof.timestamp_s,
      requestNonce: proof.request_nonce,
    });
    const ok = await verifyES384(publicKeyB97, msg1, proof.signature);
    if (!ok) {
      return { ok: false, status: 401, error: "invalid_device_proof", message: "invalid ES384 Type A device_proof" };
    }
    state.typeAProofsVerified += 1;
    return { ok: true };
  }

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = url.pathname;

    if (req.method === "GET" && pathname === "/") {
      const html = readFileSync(path.join(assetsDir, "index.html"));
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": STRICT_CSP,
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "set-cookie": `${VAULT_COOKIE_PAIR}; Path=/; HttpOnly; SameSite=Strict`,
        connection: "close",
      });
      res.end(html);
      return;
    }

    if (req.method === "GET" && pathname === TEST_AXE_PATH) {
      res.writeHead(200, {
        "content-type": "text/javascript; charset=utf-8",
        "content-security-policy": STRICT_CSP,
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        connection: "close",
      });
      res.end(axeSource);
      return;
    }

    if (req.method === "GET" && pathname.startsWith("/assets/")) {
      const name = path.basename(pathname);
      const ext = path.extname(name);
      try {
        const body = readFileSync(path.join(assetsDir, name));
        res.writeHead(200, {
          "content-type": MIME[ext] ?? "application/octet-stream",
          "content-security-policy": STRICT_CSP,
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
          connection: "close",
        });
        res.end(name === "app.js" ? Buffer.concat([body, TEST_REVIEW_OBSERVER]) : body);
      } catch {
        res.writeHead(404, { connection: "close" });
        res.end("not found");
      }
      return;
    }

    if (req.method === "GET" && pathname === "/v1/status") {
      // Exact Proxy admin.go::status shape: top-level summary carries posture, generation and
      // global_signout_epoch (never top-level vault_binding_id or device_revocation_version);
      // signed-in status nests the active binding under session_binding.
      const baseStatus = state.statusLegacyOnly
        ? {
            vault: state.vaultState,
            setup_needed: false,
            passkeys_verified: true,
            max_window_s: 259200,
            max_token_ttl_s: 604800,
            ui_origin: uiOrigin,
          }
        : {
            vault: state.vaultState,
            setup_needed: false,
            passkeys_verified: true,
            max_window_s: 259200,
            max_token_ttl_s: 604800,
            ui_origin: state.statusUiOriginOverride ?? uiOrigin,
            vault_id: state.statusVaultIdOverride ?? VAULT_ID,
            ...(state.statusOmitMode ? {} : { enforcement_mode: state.mode }),
            ...(state.statusOmitGeneration ? {} : { enforcement_generation: state.statusGenerationRawOverride ?? state.generation }),
            ...(state.statusOmitGlobalSignoutEpoch ? {} : { global_signout_epoch: state.globalSignoutEpoch }),
          };
      const payload = state.signedOutStatus
        ? baseStatus
        : {
            ...baseStatus,
            state_seq: 10,
            passkeys: [
              {
                credential_id: state.passkeyCredentialId,
                name: "Daily Passkey",
                kind: "unlocks",
                alg: -7,
                created_at: "2026-12-10T00:00:00Z",
                backup_eligible: true,
              },
            ],
            gates: [],
            ...(!state.statusLegacyOnly && state.includeSessionBinding && state.knownDeviceId
              ? {
                  ui_key_bound: true,
                  session_binding: {
                    device_id: state.sessionBindingDeviceIdOverride ?? state.knownDeviceId,
                    device_revocation_version: state.deviceRevocationVersion,
                    enforcement_generation: state.sessionBindingGenerationOverride ?? state.generation,
                    global_signout_epoch: state.sessionBindingEpochOverride ?? state.globalSignoutEpoch,
                    ui_key_bound: state.sessionBindingUiKeyBoundOverride ?? true,
                    vault_binding_id: state.vaultBindingId,
                    vault_id: state.sessionBindingVaultIdOverride ?? VAULT_ID,
                  },
                }
              : {}),
            ...(state.legacyFlatBindingFields
              ? {
                  vault_binding_id: state.vaultBindingId,
                  device_revocation_version: state.deviceRevocationVersion,
                }
              : {}),
          };
      if (state.holdNextStatusSnapshot) {
        state.holdNextStatusSnapshot = false;
        if (state.heldStatusStarted) state.heldStatusStarted();
        await new Promise((resolve) => {
          state.releaseHeldStatus = resolve;
        });
      }
      sendJson(res, 200, payload);
      return;
    }

    if (req.method === "GET" && pathname === "/v1/wrapped-vault-keys") {
      if (state.mode === "reset_pending" || state.mode === "fenced") {
        state.resetPendingWrappedKeyGetCalls += 1;
        sendJson(res, 503, {
          error: "fence_admission_blocked",
          message: "ordinary wrapped-vault-keys route is closed in reset_pending and fenced modes",
        });
        return;
      }
      sendJson(res, 200, { wrapped_vault_keys: [] });
      return;
    }

    if (req.method === "POST" && pathname === "/__test/register-known-key") {
      const parsed = JSON.parse(await readReqBody(req));
      state.knownPublicKeyB97 = parsed.publicKeyB97;
      state.knownDeviceId = await deriveDeviceId(fromB64u(parsed.publicKeyB97));
      if (typeof parsed.passkeyCredentialId === "string" && parsed.passkeyCredentialId.length > 0) {
        state.passkeyCredentialId = parsed.passkeyCredentialId;
      }
      if (typeof parsed.passkeyCredentialId2 === "string" && parsed.passkeyCredentialId2.length > 0) {
        state.passkeyCredentialId2 = parsed.passkeyCredentialId2;
      }
      sendJson(res, 200, { ok: true, device_id: state.knownDeviceId });
      return;
    }

    if (pathname === "/__test/redirect-sink") {
      state.redirectSinkHits += 1;
      sendJson(res, 200, { sink: true });
      return;
    }

    if (
      (req.method === "GET" && pathname === "/v1/passkey-offers") ||
      /^\/v1\/(?:credentials|tokens|jwt-trusts|blocks|audit|intakes|credential-offers|credential-requests|requests\/|verify-assertion|check-key)/.test(pathname) ||
      (req.method === "GET" && pathname === "/v1/devices")
    ) {
      state.protectedApiRequestsReceived += 1;
      if (pathname === "/v1/audit") state.auditRequestsReceived += 1;
      if (req.method === "GET" && pathname === "/v1/audit" && state.holdNextAudit) {
        state.holdNextAudit = false;
        if (state.heldAuditStarted) state.heldAuditStarted();
        await new Promise((resolve) => {
          state.releaseHeldAudit = resolve;
        });
        sendJson(res, 200, {
          records: [{ kind: "HELD_STALE_AUDIT_MUST_NOT_PUBLISH", time: "2026-12-14T00:00:00Z" }],
        });
        return;
      }
      if (req.method === "GET" && pathname === "/v1/audit" && state.serveVerifiedAudit200) {
        const hdr = req.headers["x-scro-device-proof"];
        if (typeof hdr !== "string" || !state.knownPublicKeyB97) {
          sendJson(res, 401, { error: "device_proof_required" });
          return;
        }
        const env = JSON.parse(Buffer.from(fromB64u(hdr)).toString("utf8"));
        const pathAndQuery = `${pathname}${url.search}`;
        const reqDigest = await httpRequestDigest("GET", pathAndQuery, EMPTY_BODY_SHA256);
        const msg = buildMessage2({
          alg: env.alg,
          purpose: env.purpose,
          origin: vaultOrigin,
          peerOrigin: uiOrigin,
          vaultId: state.statusVaultIdOverride ?? VAULT_ID,
          enforcementGeneration: env.enforcement_generation,
          deviceRevocationVersion: env.device_revocation_version,
          globalSignoutEpoch: env.global_signout_epoch,
          sessionBindingId: env.session_binding_id,
          requestDigest: reqDigest,
          keyId: env.key_id,
          timestampS: env.timestamp_s,
          requestNonce: env.request_nonce,
        });
        const valid = await verifyES384(state.knownPublicKeyB97, msg, env.signature);
        if (
          !valid ||
          env.purpose !== "vault.read" ||
          env.enforcement_generation !== state.generation ||
          env.device_revocation_version !== state.deviceRevocationVersion ||
          env.global_signout_epoch !== state.globalSignoutEpoch ||
          env.session_binding_id !== state.vaultBindingId ||
          env.key_id !== state.knownDeviceId
        ) {
          sendJson(res, 401, { error: "invalid_device_proof" });
          return;
        }
        state.auditProofsVerified += 1;
        sendJson(res, 200, {
          records: [{ kind: "VERIFIED_FRESH_POST_RESTRICTION_AUDIT", time: "2026-12-14T00:00:00Z" }],
        });
        return;
      }
      if (req.method === "GET" && pathname === "/v1/passkey-offers" && state.holdNextPasskeyOffers) {
        state.holdNextPasskeyOffers = false;
        if (state.heldPasskeyOffersStarted) state.heldPasskeyOffersStarted();
        await new Promise((resolve) => {
          state.releaseHeldPasskeyOffers = resolve;
        });
        sendJson(res, 500, { error: "dashboard_bg_error", message: "simulated background dashboard failure" });
        return;
      }
      sendJson(res, 404, { error: "not_found" });
      return;
    }

    if (req.method === "POST" && pathname === `/v1/devices/attempts/${ATTEMPT_ID}/review`) {
      state.reviewRequestsReceived += 1;
      const rawBody = await readReqBody(req);
      if (rawBody !== "") {
        sendJson(res, 400, { error: "bad_request", message: "review body must be empty" });
        return;
      }
      const hdr = req.headers["x-scro-device-proof"];
      if (typeof hdr !== "string" || !state.knownPublicKeyB97) {
        sendJson(res, 401, { error: "device_proof_required" });
        return;
      }
      const env = JSON.parse(Buffer.from(fromB64u(hdr)).toString("utf8"));
      const reqDigest = await httpRequestDigest("POST", pathname, EMPTY_BODY_SHA256);
      const msg = buildMessage2({
        alg: env.alg,
        purpose: env.purpose,
        origin: vaultOrigin,
        peerOrigin: uiOrigin,
        vaultId: VAULT_ID,
        enforcementGeneration: env.enforcement_generation,
        deviceRevocationVersion: env.device_revocation_version,
        globalSignoutEpoch: env.global_signout_epoch,
        sessionBindingId: env.session_binding_id,
        requestDigest: reqDigest,
        keyId: env.key_id,
        timestampS: env.timestamp_s,
        requestNonce: env.request_nonce,
      });
      const valid = await verifyES384(state.knownPublicKeyB97, msg, env.signature);
      if (
        !valid ||
        env.purpose !== "vault.read" ||
        env.session_binding_id !== state.vaultBindingId ||
        env.enforcement_generation !== state.generation ||
        env.device_revocation_version !== state.deviceRevocationVersion ||
        env.global_signout_epoch !== state.globalSignoutEpoch
      ) {
        sendJson(res, 403, { error: "device_proof_invalid" });
        return;
      }
      state.reviewProofsVerified += 1;
      if (typeof req.headers.cookie === "string" && req.headers.cookie.includes(VAULT_COOKIE_PAIR)) {
        state.reviewCookiesObserved += 1;
      }

      const confirmerPayload = {
        attempt_id: ATTEMPT_ID,
        authority_source: "live_store",
        status: state.reviewStatusOverride ?? "waiting",
        started_at: "2026-12-14T00:00:00Z",
        recovery_eligible_at: "2026-12-15T00:00:00Z",
        expires_at: "2026-12-22T00:00:00Z",
        can_confirm: true,
        match_closed: false,
        recovery_available: true,
        stop_target_binding: STOP_TARGET_BINDING,
        device_kind: "browser",
        label: "HELD_CONFIRMER_LABEL_MUST_NOT_APPEAR",
        target_device_id: "UtLudwht6R0iBQ9mN-zuJQ7ZZGLzX3IxtsQ53pEjL-I",
        target_device_public_key:
          "BIE11g6TfBV2FnIX95AXiflyFIJhm5O--F9lP3p3D7yD88mD-miQbxxZgh7ElSS5LAPOXpeYkoeT0IOD_bShgy_wPDNHAehThEo8v2wEJ8u2vkQDvPsYBuzJEAI-PsrrIg",
        match_generation: "1",
      };

      if (state.holdNextReview) {
        state.holdNextReview = false;
        if (state.heldReviewRequested) state.heldReviewRequested();
        await new Promise((resolve) => {
          state.releaseHeldReview = resolve;
        });
        sendJson(res, 200, confirmerPayload);
        return;
      }
      if (state.mode === "fenced" || state.mode === "reset_pending") {
        sendJson(res, 503, { error: "fence_admission_blocked" });
        return;
      }
      sendJson(res, 200, confirmerPayload);
      return;
    }

    if (req.method === "POST" && pathname === "/v1/challenges") {
      const parsed = JSON.parse(await readReqBody(req));
      const kind = parsed.action?.kind;
      if (state.mode === "reset_pending" && kind === "vault.unlock") {
        sendJson(res, 503, { error: "fence_admission_blocked", message: "vault.unlock is closed in reset_pending" });
        return;
      }
      if (kind !== "vault.reset_enroll" && Object.hasOwn(parsed, "reset_code")) {
        sendJson(res, 400, { error: "bad_request", message: "reset_code is permitted only on vault.reset_enroll" });
        return;
      }
      if (kind === "device.review.read" || kind === "device.enroll.stop" || kind === "vault.reset_enroll") {
        if (req.headers.cookie !== undefined || req.headers["x-scro-device-proof"] !== undefined) {
          state.cookieLeaks.push(`POST /v1/challenges (${kind}) carried cookie=${Boolean(req.headers.cookie)} proof=${Boolean(req.headers["x-scro-device-proof"])}`);
          sendJson(res, 400, { error: "cookie_or_proof_forbidden" });
          return;
        }
        state.cookieFreeChallengesVerified += 1;
      }
      if (kind === "vault.reset_enroll") {
        state.resetChallengeReceivedCalls += 1;
        if (state.redirectNextResetChallenge) {
          state.redirectNextResetChallenge = false;
          res.writeHead(307, {
            location: "/__test/redirect-sink",
            "cache-control": "no-store",
            pragma: "no-cache",
            connection: "close",
          });
          res.end();
          return;
        }
        if (typeof parsed.reset_code !== "string" || parsed.reset_code.length === 0) {
          sendJson(res, 400, { error: "bad_request", message: "vault.reset_enroll challenge requires raw reset_code" });
          return;
        }
        // Validate exact key-length (0x04 uncompressed X9.63) and derived device_id before the browser/ES384-only gate (faithful RC-N21).
        const pkBytes = typeof parsed.action?.device_public_key === "string" ? fromB64u(parsed.action.device_public_key) : new Uint8Array(0);
        const expectedPkLen = parsed.action?.device_key_alg === "ES256" ? 65 : parsed.action?.device_key_alg === "ES384" ? 97 : -1;
        const derivedId = pkBytes.length === expectedPkLen && pkBytes[0] === 0x04
          ? b64u(createHash("sha256").update(pkBytes).digest())
          : "";
        if (derivedId !== parsed.action?.device_id) {
          sendJson(res, 400, { error: "bad_request", message: "device_public_key does not match device_key_alg or device_id" });
          return;
        }
        if (parsed.action?.device_kind !== "browser" || parsed.action?.device_key_alg !== "ES384") {
          sendJson(res, 403, { error: "reset_challenge_browser_only", message: "reset challenge PRF release is browser/ES384 only" });
          return;
        }
        if (state.mode !== "reset_pending") {
          sendJson(res, 409, { error: "not_reset_pending", message: "vault is not in reset_pending mode" });
          return;
        }
        const expectedDigest = await resetAuthDigest(state.resetCode);
        const presentedDigest = await resetAuthDigest(parsed.reset_code);
        if (presentedDigest !== expectedDigest || parsed.action?.reset_auth_digest !== expectedDigest) {
          sendJson(res, 403, { error: "reset_code_invalid", message: "reset code rejected" });
          return;
        }
        const candidates = [
          {
            credential_id: state.passkeyCredentialId,
            prf_salt: state.resetPrfSaltB64u,
            wrapped_vault_key: state.resetWrappedVaultKeyB64u,
          },
          {
            credential_id: state.passkeyCredentialId2,
            prf_salt: state.resetPrfSalt2B64u,
            wrapped_vault_key: state.resetWrappedVaultKey2B64u,
          },
        ]
          .filter((entry) => !state.journalRemovedCreds.has(entry.credential_id))
          .sort((a, b) => (a.credential_id < b.credential_id ? -1 : a.credential_id > b.credential_id ? 1 : 0));
        if (candidates.length === 0) {
          sendJson(res, 409, { error: "no_unlocking_passkey", message: "no surviving PRF-unlocking passkey remains" });
          return;
        }
        if (state.holdNextResetChallenge) {
          state.holdNextResetChallenge = false;
          if (state.heldResetChallengeRequested) state.heldResetChallengeRequested();
          await new Promise((resolve) => {
            state.releaseHeldResetChallenge = resolve;
          });
        }
        const nonceBytes = new Uint8Array(56).fill(2);
        const chBytes = await challenge(canonicalBytes(parsed.action), nonceBytes);
        state.resetChallengeVerified += 1;
        sendJson(res, 200, {
          nonce: b64u(nonceBytes),
          challenge: b64u(chBytes),
          expires_at: "2026-12-14T23:59:59Z",
          wrapped_vault_keys: candidates,
        });
        return;
      }
      const nonceBytes = new Uint8Array(56).fill(1);
      const chBytes = await challenge(canonicalBytes(parsed.action), nonceBytes);
      sendJson(res, 200, { nonce: b64u(nonceBytes), challenge: b64u(chBytes) });
      return;
    }

    if (req.method === "POST" && pathname === "/v1/actions") {
      const body = JSON.parse(await readReqBody(req));
      const kind = body.action?.kind;
      if (kind === "device.review.read") {
        if (req.headers.cookie !== undefined || req.headers["x-scro-device-proof"] !== undefined || body.device_proof !== undefined) {
          state.cookieLeaks.push(`POST /v1/actions (device.review.read) carried cookie=${Boolean(req.headers.cookie)} hdrProof=${Boolean(req.headers["x-scro-device-proof"])} bodyProof=${body.device_proof !== undefined}`);
          sendJson(res, 400, { error: "bad_request", message: "device.review.read must be cookie-free and passkey-only" });
          return;
        }
        if (state.holdNextPasskeyReview) {
          state.holdNextPasskeyReview = false;
          if (state.heldPasskeyReviewRequested) state.heldPasskeyReviewRequested();
          await new Promise((resolve) => {
            state.releaseHeldPasskeyReview = resolve;
          });
        }
        state.fencedReviewReadCount += 1;
        sendJson(res, 200, {
          attempt_id: body.action?.attempt_id ?? ATTEMPT_ID,
          authority_source: "external_fence",
          can_confirm: false,
          started_at: "2026-12-14T00:00:00Z",
          status: "pending_fenced",
          stop_target_binding: STOP_TARGET_BINDING,
        });
        return;
      }
      if (kind === "device.enroll.stop") {
        state.stopAttemptCalls += 1;
        if (req.headers.cookie !== undefined || req.headers["x-scro-device-proof"] !== undefined || body.device_proof !== undefined) {
          state.cookieLeaks.push(`POST /v1/actions (device.enroll.stop) carried cookie=${Boolean(req.headers.cookie)} hdrProof=${Boolean(req.headers["x-scro-device-proof"])} bodyProof=${body.device_proof !== undefined}`);
          sendJson(res, 400, { error: "cookie_or_proof_forbidden" });
          return;
        }
        if (body.action?.stop_target_binding !== STOP_TARGET_BINDING) {
          sendJson(res, 403, { error: "stop_attempt_unverified" });
          return;
        }
        state.stopVerifiedCount += 1;
        sendJson(res, 200, { ok: true, status: "blocked" });
        return;
      }
      if (kind === "vault.reset_enroll") {
        // Count every Step B POST unconditionally at the request boundary before any redirect or fault.
        state.resetActionReceivedCalls += 1;
        if (state.redirectNextResetAction) {
          state.redirectNextResetAction = false;
          res.writeHead(307, {
            location: "/__test/redirect-sink",
            "cache-control": "no-store",
            pragma: "no-cache",
            connection: "close",
          });
          res.end();
          return;
        }
        const pendingPostCasFault =
          state.faultNextResetAction === "committed_fence_uncertain" ||
          state.faultNextResetAction === "committed_unexpected_tail"
            ? state.faultNextResetAction
            : null;
        if (pendingPostCasFault) {
          state.faultNextResetAction = null;
        } else if (state.faultNextResetAction) {
          const fault = state.faultNextResetAction;
          state.faultNextResetAction = null;
          if (fault === "drop_before_headers") {
            state.resetDroppedActionReceived += 1;
            req.socket.destroy();
            return;
          }
          if (fault === "truncated_body") {
            state.resetTruncatedActionReceived += 1;
            res.writeHead(200, {
              "content-type": "application/json",
              "content-length": "120",
              "cache-control": "no-store",
              connection: "close",
            });
            res.flushHeaders();
            res.write('{"ok":tr', () => {
              setTimeout(() => req.socket.destroy(), 20);
            });
            return;
          }
          if (fault === "invalid_200_empty") {
            state.resetInvalid200Received += 1;
            res.writeHead(200, {
              "content-type": "application/json",
              "cache-control": "no-store",
              connection: "close",
            });
            res.end("");
            return;
          }
          if (fault === "invalid_200_malformed") {
            state.resetInvalid200Received += 1;
            res.writeHead(200, {
              "content-type": "application/json",
              "cache-control": "no-store",
              connection: "close",
            });
            res.end("{not-json");
            return;
          }
          if (fault === "invalid_200_missing_ok") {
            state.resetInvalid200Received += 1;
            sendJson(res, 200, {});
            return;
          }
          const validCompleteAck = {
            ok: true,
            vault_id: VAULT_ID,
            device_id: body.action?.device_id,
            vault_binding_id: VAULT_BINDING_ID,
            ui_key_bound: false,
            enforcement_mode: "enforced",
            enforcement_generation: state.generation,
            device_revocation_version: "1",
            global_signout_epoch: state.globalSignoutEpoch,
          };
          if (fault === "invalid_200_bare_ok") {
            state.resetInvalid200Received += 1;
            sendJson(res, 200, { ok: true });
            return;
          }
          if (fault === "invalid_200_wrong_vault") {
            state.resetInvalid200Received += 1;
            sendJson(res, 200, { ...validCompleteAck, vault_id: "0".repeat(64) });
            return;
          }
          if (fault === "invalid_200_wrong_device") {
            state.resetInvalid200Received += 1;
            sendJson(res, 200, { ...validCompleteAck, device_id: "other-device-id" });
            return;
          }
          if (fault === "invalid_200_wrong_generation") {
            state.resetInvalid200Received += 1;
            sendJson(res, 200, { ...validCompleteAck, enforcement_generation: String(BigInt(state.generation) + 1n) });
            return;
          }
          if (fault === "invalid_200_missing_binding") {
            state.resetInvalid200Received += 1;
            const { vault_binding_id: _omitted, ...withoutBinding } = validCompleteAck;
            sendJson(res, 200, withoutBinding);
            return;
          }
          if (fault === "invalid_200_invalid_binding") {
            state.resetInvalid200Received += 1;
            sendJson(res, 200, { ...validCompleteAck, vault_binding_id: "not-a-b16-binding" });
            return;
          }
          if (fault === "invalid_200_wrong_revocation") {
            state.resetInvalid200Received += 1;
            sendJson(res, 200, { ...validCompleteAck, device_revocation_version: "2" });
            return;
          }
          if (fault === "invalid_200_stale_signout_epoch") {
            state.resetInvalid200Received += 1;
            sendJson(res, 200, { ...validCompleteAck, global_signout_epoch: String(BigInt(state.globalSignoutEpoch) - 1n) });
            return;
          }
          if (fault === "invalid_200_advanced_signout_epoch") {
            state.resetInvalid200Received += 1;
            sendJson(res, 200, { ...validCompleteAck, global_signout_epoch: String(BigInt(state.globalSignoutEpoch) + 1n) });
            return;
          }
        }
        state.resetEnrollAttemptCalls += 1;
        if (state.mode !== "reset_pending") {
          sendJson(res, 409, { error: "not_reset_pending", message: "vault is not in reset_pending mode" });
          return;
        }
        if (body.assertion?.credential_id && state.journalRemovedCreds.has(body.assertion.credential_id)) {
          state.resetPasskeyRemoved403Count += 1;
          sendJson(res, 403, { error: "passkey_removed", message: "passkey was removed in the fenced-defense journal" });
          return;
        }
        const actionKeys = Object.keys(body.action ?? {}).sort();
        const expectedKeys = [
          "device_id",
          "device_key_alg",
          "device_kind",
          "device_public_key",
          "kind",
          "reset_auth_digest",
          "vault_id",
        ];
        if (JSON.stringify(actionKeys) !== JSON.stringify(expectedKeys)) {
          sendJson(res, 400, { error: "bad_request", message: `unexpected reset_enroll keys: ${actionKeys.join(",")}` });
          return;
        }
        const expectedDigest = await resetAuthDigest(state.resetCode);
        if (body.reset_code !== state.resetCode || body.action.reset_auth_digest !== expectedDigest) {
          sendJson(res, 403, { error: "bad_reset_code" });
          return;
        }
        if (typeof body.vault_key !== "string" || fromB64u(body.vault_key).length !== 32) {
          sendJson(res, 400, { error: "bad_request", message: "vault_key must be 32 bytes" });
          return;
        }
        if (state.expectedResetVaultKeyB64u !== null && body.vault_key !== state.expectedResetVaultKeyB64u) {
          sendJson(res, 403, { error: "bad_vault_key" });
          return;
        }
        if (!body.assertion?.credential_id) {
          sendJson(res, 400, { error: "bad_request", message: "missing assertion" });
          return;
        }
        const verified = await verifyTypeAProof(body, {
          publicKeyB97: body.action.device_public_key,
          deviceId: body.action.device_id,
        });
        if (!verified.ok) {
          sendJson(res, verified.status, { error: verified.error, message: verified.message });
          return;
        }
        if (pendingPostCasFault === "committed_fence_uncertain") {
          state.resetCommittedUncertainCalls += 1;
          // Match real Proxy vaultResetEnroll post-CAS rollover failure: external Fence CAS
          // committed, runtime sets fenced=true while Vault remains locked and signed-out.
          state.fenceSeq += 1;
          state.journalEpoch += 1;
          state.mode = "fenced";
          state.vaultState = "locked";
          state.signedOutStatus = true;
          sendJson(res, 503, { error: "fence_uncertain", message: "fenced journal rollover failed" });
          return;
        }
        if (pendingPostCasFault === "committed_unexpected_tail") {
          state.resetCommittedTailCalls += 1;
          // Match real Proxy vaultResetEnroll post-CAS unexpected tail: external Fence CAS
          // committed, runtime enters fenced mode while Vault remains locked and signed-out.
          state.fenceSeq += 1;
          state.journalEpoch += 1;
          state.mode = "fenced";
          state.vaultState = "locked";
          state.signedOutStatus = true;
          sendJson(res, 409, {
            error: "fenced_journal_unexpected_tail",
            message: "fenced journal advanced unexpectedly; entering fenced mode",
          });
          return;
        }
        state.resetEnrollVerified += 1;
        state.mode = "enforced";
        // v12 §2.2: Step A advanced G -> G+1 and global_signout_epoch += 1 when entering
        // reset_pending; Step B preserves both while committing enforced and advancing
        // fence_seq / journal_epoch.
        state.fenceSeq += 1;
        state.journalEpoch += 1;
        state.vaultState = "unlocked";
        state.signedOutStatus = false;
        sendJson(res, 200, {
          ok: true,
          vault_id: VAULT_ID,
          device_id: body.action.device_id,
          vault_binding_id: VAULT_BINDING_ID,
          ui_key_bound: false,
          enforcement_mode: "enforced",
          enforcement_generation: state.generation,
          device_revocation_version: "1",
          global_signout_epoch: state.globalSignoutEpoch,
        });
        return;
      }
      if (kind === "device.enroll.start") {
        const verified = await verifyTypeAProof(body, {
          publicKeyB97: body.action?.device_public_key,
          deviceId: body.action?.device_id,
        });
        if (!verified.ok) {
          sendJson(res, verified.status, { error: verified.error, message: verified.message });
          return;
        }
        state.enrollStartCalls += 1;
        const startPayload =
          typeof state.enrollStartPayload === "function" ? state.enrollStartPayload() : state.enrollStartPayload;
        sendJson(res, 200, startPayload ?? {
          attempt_id: ATTEMPT_ID,
          status: "waiting",
          match_number: "482917",
          match_expires_at: new Date(Date.now() + 60_000).toISOString(),
          recovery_eligible_at: "2026-12-15T00:00:00Z",
          expires_at: "2026-12-22T00:00:00Z",
          match_closed: false,
          recovery_available: true,
        });
        return;
      }
      if (kind === "device.attempt.refresh_number") {
        const verified = await verifyTypeAProof(body, {
          publicKeyB97: state.knownPublicKeyB97,
          deviceId: state.knownDeviceId,
        });
        if (!verified.ok) {
          sendJson(res, verified.status, { error: verified.error, message: verified.message });
          return;
        }
        state.enrollRefreshCalls += 1;
        const refreshPayload =
          typeof state.enrollRefreshPayload === "function" ? state.enrollRefreshPayload() : state.enrollRefreshPayload;
        sendJson(res, 200, refreshPayload ?? {
          attempt_id: ATTEMPT_ID,
          match_number: "654321",
          match_expires_at: new Date(Date.now() + 60_000).toISOString(),
        });
        return;
      }
      if (kind === "device.enroll.confirm") {
        state.confirmAttemptCalls += 1;
        const verified = await verifyTypeAProof(body, {
          publicKeyB97: state.knownPublicKeyB97,
          deviceId: state.knownDeviceId,
        });
        if (!verified.ok) {
          sendJson(res, verified.status, { error: verified.error, message: verified.message });
          return;
        }
        state.confirmVerifiedCalls += 1;
        sendJson(res, 409, {
          error: "match_attempts_exhausted",
          attempt_id: ATTEMPT_ID,
          match_closed: true,
          wrong_match_count: 5,
          recovery_eligible_at: "2026-12-15T00:00:00Z",
          expires_at: "2026-12-22T00:00:00Z",
          recovery_available: true,
        });
        return;
      }
      sendJson(res, 200, { ok: true });
      return;
    }

    if (req.method === "POST" && pathname === "/v1/relay/approval.deny_scoped.begin") {
      if (req.headers.cookie !== undefined || req.headers["x-scro-device-proof"] !== undefined) {
        state.cookieLeaks.push(`POST /v1/relay/approval.deny_scoped.begin carried cookie=${Boolean(req.headers.cookie)} proof=${Boolean(req.headers["x-scro-device-proof"])}`);
        sendJson(res, 400, { error: "cookie_or_proof_forbidden" });
        return;
      }
      const parsed = JSON.parse(await readReqBody(req));
      if (new URL(uiOrigin).origin === new URL(vaultOrigin).origin) {
        sendJson(res, 500, { error: "origins_must_be_distinct" });
        return;
      }
      const model = {
        approvalId: parsed.approval_id,
        kind: "approval.deny_scoped",
        nonce: "ZGVueS1ub25jZS0wMDAwMQ",
        origin: state.scopedDenyBadOrigin ? vaultOrigin : uiOrigin,
      };
      if (!state.scopedDenyBadOrigin) {
        const digested = await parseAndDigestScopedDenyModel(model, {
          expectedApprovalId: parsed.approval_id,
          expectedUiOrigin: uiOrigin,
          vaultOrigin,
        });
        state.scopedDenyExpectedChallenge = digested.challengeB32;
        state.scopedDenyBeginVerified += 1;
      }
      sendJson(res, 200, {
        ceremony_id: "Y2VyLXNkZW55LTAwMDAwMQ",
        model,
      });
      return;
    }

    if (req.method === "POST" && pathname === "/v1/relay/approval.deny_scoped.finish") {
      if (req.headers.cookie !== undefined || req.headers["x-scro-device-proof"] !== undefined) {
        state.cookieLeaks.push(`POST /v1/relay/approval.deny_scoped.finish carried cookie=${Boolean(req.headers.cookie)} proof=${Boolean(req.headers["x-scro-device-proof"])}`);
        sendJson(res, 400, { error: "cookie_or_proof_forbidden" });
        return;
      }
      const parsed = JSON.parse(await readReqBody(req));
      if (parsed.approval_id !== SCOPED_DENY_APPROVAL_ID || parsed.ceremony_id !== "Y2VyLXNkZW55LTAwMDAwMQ") {
        sendJson(res, 400, { error: "approval_id_or_ceremony_mismatch" });
        return;
      }
      const clientDataB64u = parsed.assertion?.response?.clientDataJSON;
      if (typeof clientDataB64u !== "string") {
        sendJson(res, 400, { error: "missing_client_data_json" });
        return;
      }
      const clientData = JSON.parse(Buffer.from(fromB64u(clientDataB64u)).toString("utf8"));
      if (
        clientData.type !== "webauthn.get" ||
        clientData.origin !== vaultOrigin ||
        clientData.challenge !== state.scopedDenyExpectedChallenge
      ) {
        sendJson(res, 403, {
          error: "scoped_deny_challenge_mismatch",
          gotChallenge: clientData.challenge,
          expectedChallenge: state.scopedDenyExpectedChallenge,
          gotOrigin: clientData.origin,
          expectedOrigin: vaultOrigin,
        });
        return;
      }
      state.scopedDenyFinishVerified += 1;
      sendJson(res, 200, { ok: true });
      return;
    }

    if (req.method === "POST" && pathname === "/v1/relay/signin.begin") {
      sendJson(res, 403, { error: "device_confirmation_required", message: "confirm this browser on a known device" });
      return;
    }

    if (req.method === "POST" && pathname === "/v1/devices/self") {
      sendJson(res, 200, state.selfStatusResponse);
      return;
    }

    if (req.method === "POST" && pathname === `/v1/devices/attempts/${ATTEMPT_ID}/status`) {
      state.enrollStatusCalls += 1;
      const queued = state.enrollStatusQueue.length > 0 ? state.enrollStatusQueue.shift() : null;
      const nextPayload =
        typeof queued === "function"
          ? queued()
          : (queued ?? {
              attempt_id: ATTEMPT_ID,
              status: "waiting",
              recovery_eligible_at: "2026-12-15T00:00:00Z",
              expires_at: "2026-12-22T00:00:00Z",
              match_closed: false,
              recovery_available: true,
            });
      sendJson(res, 200, nextPayload);
      return;
    }

    if (req.method === "GET" && pathname === "/v1/devices") {
      sendJson(res, 200, {
        known_devices: [
          {
            device_id: state.knownDeviceId ?? "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
            device_kind: "browser",
            label: "Chromium on Linux",
            status: "known",
            enrolled_at: "2026-12-12T00:00:00Z",
          },
        ],
        blocked_devices: [],
        pending_attempts: [],
      });
      return;
    }

    sendJson(res, 404, { error: "not_found" });
  });
  server.keepAliveTimeout = 0;

  return {
    server,
    state,
    start: () =>
      new Promise((resolve, reject) => {
        server.on("error", reject);
        server.listen(0, "127.0.0.1", () => {
          const addr = server.address();
          if (!addr || typeof addr === "string") return reject(new Error("failed to bind vault server"));
          vaultOrigin = `http://localhost:${addr.port}`;
          resolve(vaultOrigin);
        });
      }),
  };
}

async function main() {
  const outDir = path.resolve(process.argv[2] ?? path.join(here, "out-r21-acceptance"));
  const shotsDir = path.join(outDir, "shots");
  mkdirSync(shotsDir, { recursive: true });

  const axeSource = readFileSync(new URL("./node_modules/axe-core/axe.min.js", import.meta.url), "utf8");
  const { chromium } = await import("playwright-core");

  const uiOrigin = "http://127.0.0.1:3999";
  const vault = await createSyntheticVaultServer({ axeSource, uiOrigin });
  const vaultOrigin = await vault.start();

  let browser = null;
  let diagnostics;
  let capturedFailure = false;
  const failures = [];
  const summary = {};
  const captureFailure = async () => {
    if (!diagnostics || capturedFailure) return;
    capturedFailure = true;
    const directory = path.join(process.env.SCRO_BROWSER_FAILURE_DIR ?? outDir, "segment-2");
    await diagnostics.capture(directory).catch((cause) => {
      console.error("Couldn’t capture Segment 2 browser failure", cause);
    });
  };

  try {
    browser = await chromium.launch();
    const context = await browser.newContext({
      viewport: { width: 390, height: 844 },
      isMobile: true,
      hasTouch: true,
      reducedMotion: "reduce",
    });
    diagnostics = observeBrowserFailure(context, (request) => {
      const pathname = new URL(request.url()).pathname;
      if (pathname === "/v1/status" && request.method() === "GET") return "Vault status";
      if (/^\/v1\/devices\/attempts\/[^/]+\/review$/.test(pathname)) return "signed-in device review";
      if (pathname === "/v1/relay/approval.deny_scoped.begin") return "scoped approval review";
      if (pathname === "/v1/actions") {
        try {
          if (request.postDataJSON()?.action?.kind === "device.review.read") return "passkey device review";
        } catch {
          // The browser trace omits malformed bodies.
        }
      }
    });
    const page = await context.newPage();

    // Register a CDP virtual authenticator so WebAuthn assertions run genuinely in Chromium.
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
      },
    });
    void authenticatorId;

    const pageErrors = [];
    page.on("pageerror", (e) => pageErrors.push(e.message));
    page.on("console", (m) => {
      if (/Content Security Policy|Refused to|ui flow /i.test(m.text())) pageErrors.push(m.text());
    });

    // 1. Seed real non-extractable ES384 K_vault in Vault-origin IndexedDB and create a real passkey in the CDP virtual authenticator.
    await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
    const seeded = await page.evaluate(async () => {
      const dk = await import("/assets/device-key.js");
      const v = await import("/assets/vault.js");
      const rec = await dk.ensureDeviceKey();
      const cred = await navigator.credentials.create({
        publicKey: {
          rp: { name: "scro", id: location.hostname },
          user: { id: new Uint8Array([1, 2, 3, 4]), name: "owner", displayName: "Owner" },
          challenge: new Uint8Array(32).fill(7),
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: { residentKey: "required", userVerification: "required" },
        },
      });
      const cred2 = await navigator.credentials.create({
        publicKey: {
          rp: { name: "scro", id: location.hostname },
          user: { id: new Uint8Array([5, 6, 7, 8]), name: "owner-backup", displayName: "Owner Backup" },
          challenge: new Uint8Array(32).fill(8),
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: { residentKey: "required", userVerification: "required" },
        },
      });
      return {
        publicKeyB97: rec.publicKeyB97,
        passkeyCredentialId: v.b64u(new Uint8Array(cred.rawId)),
        passkeyCredentialId2: v.b64u(new Uint8Array(cred2.rawId)),
      };
    });
    await fetch(`${vaultOrigin}/__test/register-known-key`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(seeded),
    });

    const tabTo = async (targetId, maxTabs = 30) => {
      for (let i = 0; i < maxTabs; i += 1) {
        const currentId = await page.evaluate(() => document.activeElement?.id ?? "");
        if (currentId === targetId) return true;
        await page.keyboard.press("Tab");
      }
      const finalId = await page.evaluate(() => document.activeElement?.id ?? "");
      return finalId === targetId;
    };

    // 2. Security v12 required case: hold the older signed-in /review response across fenced fallback,
    //    then release it and explicitly wait for its settlement to verify it CANNOT restore confirmer fields!
    vault.state.mode = "enforced";
    vault.state.holdNextReview = true;
    const reviewRequested = new Promise((resolve) => {
      vault.state.heldReviewRequested = resolve;
    });
    const heldReviewResponse = page.waitForResponse(
      (resp) => resp.url().endsWith(`/v1/devices/attempts/${ATTEMPT_ID}/review`) && resp.status() === 200,
    );

    await page.goto(`${vaultOrigin}/#device-review=${ATTEMPT_ID}`, { waitUntil: "load" });
    await reviewRequested;

    // While the signed-in /review response is STILL HELD IN FLIGHT on the same page,
    // Vault switches to fenced mode and visibilitychange triggers status refresh ->
    // app.js calls triggerReviewFencedFallback() on that live r21Review controller.
    vault.state.mode = "fenced";
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await page.locator("#device-review-read-tap").waitFor();

    // Release the older held signed-in /review response and wait explicitly for it to settle.
    if (vault.state.releaseHeldReview) vault.state.releaseHeldReview();
    await heldReviewResponse;
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));

    const domTextAfterHeld = await page.locator("#device-review").innerText();
    const matchInputCount = await page.locator("#device-match-number").count();
    const confirmBtnCount = await page.locator("#device-confirm-tap").count();
    const reviewState = await page.locator("#device-review").getAttribute("data-state");
    if (
      reviewState !== "fencedPrompt" ||
      domTextAfterHeld.includes("HELD_CONFIRMER_LABEL_MUST_NOT_APPEAR") ||
      matchInputCount !== 0 ||
      confirmBtnCount !== 0
    ) {
      failures.push(`held signed-in /review response corrupted fenced fallback (state=${reviewState}, matchInput=${matchInputCount}, confirmBtn=${confirmBtnCount})`);
    }

    // Check 390px phone accessibility on fenced review prompt.
    await page.addScriptTag({ url: `${vaultOrigin}${TEST_AXE_PATH}` });
    const axeFenced = await page.evaluate(() =>
      window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } }),
    );
    const overflow = await checkNoHorizontalOverflow(page);
    const smallInputs = await checkInputFontSizes(page, 16);
    const nested = await checkNoNestedInteractive(page);
    const targets = await checkTouchTargets(page, { minSize: 43.5, waivers: [] });
    const focusOk = await checkActiveFocusNotObscured(page, [".top-edge"]);
    if (!overflow.ok || smallInputs.length || nested.length || targets.failures.length || !focusOk.ok || axeFenced.violations.length) {
      failures.push(`390px a11y failure on fenced review: ${JSON.stringify({ overflow, smallInputs, nested, targets, focusOk, axe: axeFenced.violations.length })}`);
    }
    await page.screenshot({ path: path.join(shotsDir, "vault-fenced-review-390.png"), fullPage: true });

    // 3. Complete fenced passkey-only device.review.read via natural Tab order ->
    //    trigger repeat fenced status refresh between review and Stop ->
    //    exercise keyboard Cancel path -> then keyboard Stop with opaque stop_target_binding ->
    //    verify focus lands on result heading.
    if (!(await tabTo("device-review-read-tap"))) {
      failures.push("natural Tab order did not reach #device-review-read-tap");
    }
    await page.keyboard.press("Enter");
    await page.locator("#device-stop-request").waitFor();
    const fencedPreviewState = await page.locator("#device-review").getAttribute("data-state");
    if (fencedPreviewState !== "fencedPreview" || vault.state.fencedReviewReadCount !== 1) {
      failures.push(`fenced passkey-only review.read failed (state=${fencedPreviewState}, count=${vault.state.fencedReviewReadCount})`);
    }

    // Repeat fenced status refresh MUST preserve fencedPreview and stop_target_binding!
    const repeatStatusResp = page.waitForResponse((resp) => resp.url().endsWith("/v1/status") && resp.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await repeatStatusResp;
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const stateAfterRepeatFenced = await page.locator("#device-review").getAttribute("data-state");
    if (stateAfterRepeatFenced !== "fencedPreview") {
      failures.push(`repeat fenced refresh disturbed fencedPreview (state=${stateAfterRepeatFenced})`);
    }

    // Keyboard Cancel path from confirmingStop returns to fencedPreview.
    if (!(await tabTo("device-stop-request"))) {
      failures.push("natural Tab order did not reach #device-stop-request");
    }
    await page.keyboard.press("Enter");
    await page.locator("#device-stop-cancel").waitFor();
    if (!(await tabTo("device-stop-cancel"))) {
      failures.push("natural Tab order did not reach #device-stop-cancel");
    }
    await page.keyboard.press("Enter");
    await page.locator("#device-review[data-state='fencedPreview']").waitFor();

    // Now complete keyboard Stop via natural Tab order and verify focus on result heading.
    if (!(await tabTo("device-stop-request"))) {
      failures.push("natural Tab order did not reach #device-stop-request after Cancel");
    }
    await page.keyboard.press("Enter");
    await page.locator("#device-stop-tap").waitFor();
    if (!(await tabTo("device-stop-tap"))) {
      failures.push("natural Tab order did not reach #device-stop-tap");
    }
    await page.keyboard.press("Enter");
    await page.locator("#device-review[data-state='stopped']").waitFor();
    const activeIdAfterStop = await page.evaluate(() => document.activeElement?.id ?? "");
    if (vault.state.stopVerifiedCount !== 1 || activeIdAfterStop !== "device-review-title") {
      failures.push(`fenced keyboard Stop failed (count=${vault.state.stopVerifiedCount}, activeElement=${activeIdAfterStop})`);
    }
    await page.screenshot({ path: path.join(shotsDir, "vault-fenced-stopped-390.png"), fullPage: true });

    // 3b. Deterministically held passkey-only device.review.read reply across selection change:
    //     open ATTEMPT_ID in fenced mode, hold its device.review.read reply, switch selection to
    //     ATTEMPT_ID_2, release ATTEMPT_ID's held reply, and verify ATTEMPT_ID_2 stays on fencedPrompt!
    vault.state.mode = "fenced";
    await page.evaluate(() => history.replaceState(null, "", "/"));
    await page.reload({ waitUntil: "load" });
    vault.state.holdNextPasskeyReview = true;
    const heldPasskeyRequested = new Promise((resolve) => {
      vault.state.heldPasskeyReviewRequested = resolve;
    });
    const heldPasskeyResponse = page.waitForResponse(
      (resp) => resp.url().endsWith("/v1/actions") && resp.status() === 200,
    );
    await page.goto(`${vaultOrigin}/#device-review=${ATTEMPT_ID}`, { waitUntil: "load" });
    await page.locator("#device-review-read-tap").waitFor();
    await page.locator("#device-review-read-tap").click();
    await heldPasskeyRequested;

    // Switch selection to a DIFFERENT attempt while ATTEMPT_ID's device.review.read is still in flight.
    await page.evaluate((id) => {
      location.hash = `#device-review=${id}`;
    }, ATTEMPT_ID_2);
    await page.locator("#device-review[data-state='fencedPrompt']").waitFor();

    // Release ATTEMPT_ID's held passkey reply and wait explicitly for settlement.
    if (vault.state.releaseHeldPasskeyReview) vault.state.releaseHeldPasskeyReview();
    await heldPasskeyResponse;
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const stateAfterSelectionHeld = await page.locator("#device-review").getAttribute("data-state");
    if (stateAfterSelectionHeld !== "fencedPrompt") {
      failures.push(`held passkey device.review.read leaked across selection change (state=${stateAfterSelectionHeld})`);
    }

    // 3c. Post-tap Stop abort: open ATTEMPT_ID_2, read fenced preview, initiate Stop,
    //     hold the real CDP navigator.credentials.get assertion itself across selection switch
    //     back to ATTEMPT_ID, release the assertion, and verify submitDefensiveStop's post-tap
    //     isCurrentStopTarget() aborts cleanly with ZERO stale device.enroll.stop dispatched!
    await page.locator("#device-review-read-tap").click();
    await page.locator("#device-review[data-state='fencedPreview']").waitFor();
    await page.locator("#device-stop-request").click();
    await page.locator("#device-stop-tap").waitFor();
    await page.evaluate(() => {
      const origGet = navigator.credentials.get.bind(navigator.credentials);
      window.__testRestoreGet = () => {
        navigator.credentials.get = origGet;
        delete window.__testGetStarted;
        delete window.__testReleaseGet;
        delete window.__testRestoreGet;
      };
      let markStarted = () => {};
      window.__testGetStarted = new Promise((resolve) => {
        markStarted = resolve;
      });
      const holdPromise = new Promise((resolve) => {
        window.__testReleaseGet = resolve;
      });
      navigator.credentials.get = async (opts) => {
        const cred = await origGet(opts);
        markStarted();
        await holdPromise;
        return cred;
      };
    });
    await page.locator("#device-stop-tap").click();
    await page.evaluate(() => window.__testGetStarted);
    // Switch selection away on the same page while the Stop WebAuthn assertion is held!
    await page.evaluate((id) => {
      location.hash = `#device-review=${id}`;
    }, ATTEMPT_ID);
    await page.locator("#device-review[data-state='fencedPrompt']").waitFor();
    await page.evaluate(() => {
      window.__testReleaseGet?.();
      window.__testRestoreGet?.();
    });
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    if (vault.state.stopAttemptCalls !== 1 || vault.state.stopVerifiedCount !== 1) {
      failures.push(`post-tap stale Stop dispatched after selection change (attempts=${vault.state.stopAttemptCalls}, verified=${vault.state.stopVerifiedCount})`);
    }

    // 4. Enrollment live checks (using wire start/refresh for match_number, zero match_number on /status):
    //    unchanged waiting status, live comparison number expiry, recovery-state refresh & expiry
    //    without losing recovery, and exhausted -> locked-vault recovery eligibility with locked warning + focus.
    // Reset authority_floor for this independent mock scenario (Step 2/3 fenced the same gen-1 fixture).
    await page.evaluate((vid) => localStorage.removeItem(`scro.r21.authority_floor.${vid}`), VAULT_ID);
    vault.state.mode = "enforced";
    vault.state.vaultState = "unlocked";
    vault.state.selfStatusResponse = { status: "unknown" };
    const SIGNIN_NONCE_1 = "enrolltestnonce000001A";
    const SIGNIN_NONCE_2 = "enrolltestnonce000002Q";
    vault.state.enrollStartPayload = () => {
      vault.state.shortEnrollExpiryIso = new Date(Date.now() + 2200).toISOString();
      return {
        attempt_id: ATTEMPT_ID,
        status: "waiting",
        match_number: "482917",
        match_expires_at: vault.state.shortEnrollExpiryIso,
        recovery_eligible_at: "2026-12-15T00:00:00Z",
        expires_at: "2026-12-22T00:00:00Z",
        match_closed: false,
        recovery_available: true,
      };
    };
    vault.state.enrollStatusQueue = [
      // Unchanged waiting poll from clicking Check status (no match_number in /status per v12)
      () => ({
        attempt_id: ATTEMPT_ID,
        status: "waiting",
        match_expires_at: vault.state.shortEnrollExpiryIso,
        recovery_eligible_at: "2026-12-15T00:00:00Z",
        expires_at: "2026-12-22T00:00:00Z",
        match_closed: false,
        recovery_available: true,
      }),
      // Next poll from numberExpired -> recovery_ready with match_closed=false so Show a new number is available!
      {
        attempt_id: ATTEMPT_ID,
        status: "recovery_ready",
        match_closed: false,
        recovery_eligible_at: "2026-12-15T00:00:00Z",
        expires_at: "2026-12-22T00:00:00Z",
        recovery_available: true,
      },
      // Poll after recovery-state refresh expiry -> matchExhausted
      {
        attempt_id: ATTEMPT_ID,
        status: "waiting",
        match_closed: true,
        recovery_eligible_at: "2026-12-15T00:00:00Z",
        expires_at: "2026-12-22T00:00:00Z",
        recovery_available: true,
      },
      // Poll from matchExhausted after Vault locks -> recovery_ready (locked warning!)
      {
        attempt_id: ATTEMPT_ID,
        status: "recovery_ready",
        match_closed: true,
        recovery_eligible_at: "2026-12-15T00:00:00Z",
        expires_at: "2026-12-22T00:00:00Z",
        recovery_available: true,
      },
    ];
    await page.evaluate(() => history.replaceState(null, "", "/"));
    await page.reload({ waitUntil: "load" });
    await page.goto(`${vaultOrigin}/#signin=${SIGNIN_NONCE_1}`, { waitUntil: "load" });
    await page.locator("#device-enroll[data-state='start']").waitFor();
    await page.locator("#device-enroll-start").click();
    await page.locator("#device-enroll[data-state='waiting']").waitFor();
    const initialCodeText = await page.locator("#device-enroll-code").innerText();
    if (initialCodeText !== "482 917" || vault.state.enrollStartCalls !== 1) {
      failures.push(`wire device.enroll.start did not display comparison code (text=${initialCodeText}, calls=${vault.state.enrollStartCalls})`);
    }

    // Unchanged Check status must stay cleanly in waiting with zero error.
    const unchangedPollResp = page.waitForResponse((resp) => resp.url().endsWith(`/v1/devices/attempts/${ATTEMPT_ID}/status`) && resp.status() === 200);
    await page.locator("#device-enroll-check").click();
    await unchangedPollResp;
    const afterUnchangedState = await page.locator("#device-enroll").getAttribute("data-state");
    if (afterUnchangedState !== "waiting") {
      failures.push(`unchanged waiting Check status failed (state=${afterUnchangedState})`);
    }

    // Live comparison number expiry transitions automatically to numberExpired with focus on heading.
    await page.locator("#device-enroll[data-state='numberExpired']").waitFor({ timeout: 5000 });
    const expiredCodeCount = await page.locator("#device-enroll-code").count();
    const activeAfterExpiry = await page.evaluate(() => document.activeElement?.id ?? "");
    if (expiredCodeCount !== 0 || activeAfterExpiry !== "device-enroll-title") {
      failures.push(`numberExpired failed (codeCount=${expiredCodeCount}, active=${activeAfterExpiry})`);
    }

    // 4b. Recovery-state refresh & live expiry: Show a new number displays wire refresh code in recoveryEligible,
    //     and clears the expired code automatically while keeping recoveryEligible & #device-recover-tap intact!
    await page.locator("#device-enroll-check").click();
    await page.locator("#device-enroll[data-state='recoveryEligible']").waitFor();
    vault.state.enrollRefreshPayload = () => ({
      attempt_id: ATTEMPT_ID,
      match_number: "654321",
      match_expires_at: new Date(Date.now() + 1400).toISOString(),
    });
    await page.locator("#device-enroll-refresh").click();
    await page.locator("#device-enroll-code").waitFor();
    const recoveryCodeText = await page.locator("#device-enroll-code").innerText();
    if (recoveryCodeText !== "654 321" || vault.state.enrollRefreshCalls !== 1) {
      failures.push(`recovery-state refresh failed (text=${recoveryCodeText}, calls=${vault.state.enrollRefreshCalls})`);
    }
    // Wait for recovery-state comparison code to expire without leaving recoveryEligible!
    await page.locator("#device-enroll-code").waitFor({ state: "detached", timeout: 5000 });
    const stateAfterRecExpiry = await page.locator("#device-enroll").getAttribute("data-state");
    const recoverBtnStillVisible = await page.locator("#device-recover-tap").isVisible();
    if (stateAfterRecExpiry !== "recoveryEligible" || !recoverBtnStillVisible) {
      failures.push(`recoveryEligible expiry broke recovery availability (state=${stateAfterRecExpiry}, recoverVisible=${recoverBtnStillVisible})`);
    }

    // Exhausted -> locked vault -> visibilitychange -> recoveryEligible with locked warning before recovery tap.
    vault.state.selfStatusResponse = { status: "pending", attempt_id: ATTEMPT_ID };
    await page.goto(`${vaultOrigin}/#signin=${SIGNIN_NONCE_2}`, { waitUntil: "load" });
    await page.locator("#device-enroll[data-state='matchExhausted']").waitFor();
    vault.state.vaultState = "locked";
    const lockedStatusResp = page.waitForResponse((resp) => resp.url().endsWith("/v1/status") && resp.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await lockedStatusResp;
    await page.locator("#device-enroll[data-state='recoveryEligible']").waitFor();
    const lockedWarnVisible = await page.locator("#device-recover-locked-warning").isVisible();
    const activeAfterRecoveryReady = await page.evaluate(() => document.activeElement?.id ?? "");
    if (!lockedWarnVisible || activeAfterRecoveryReady !== "device-enroll-title") {
      failures.push(`locked recoveryEligible failed (lockedWarn=${lockedWarnVisible}, active=${activeAfterRecoveryReady})`);
    }
    await page.screenshot({ path: path.join(shotsDir, "vault-locked-recovery-390.png"), fullPage: true });

    // 5a. Held Confirm tap across fence transition: start Confirm, hold real CDP WebAuthn assertion
    //     while Vault switches to fenced and visibilitychange falls back to fencedPrompt, release assertion,
    //     and verify ZERO device.enroll.confirm is dispatched and ZERO IllegalTransition occurs!
    vault.state.mode = "enforced";
    vault.state.vaultState = "unlocked";
    vault.state.holdNextReview = false;
    await page.evaluate(() => history.replaceState(null, "", "/"));
    await page.reload({ waitUntil: "load" });
    await page.goto(`${vaultOrigin}/#device-review=${ATTEMPT_ID}`, { waitUntil: "load" });
    await page.locator("#device-review[data-state='reviewing']").waitFor();
    await page.locator("#device-match-number").fill("123456");
    await page.evaluate(() => {
      const origGet = navigator.credentials.get.bind(navigator.credentials);
      window.__testRestoreGet = () => {
        navigator.credentials.get = origGet;
        delete window.__testGetStarted;
        delete window.__testReleaseGet;
        delete window.__testRestoreGet;
      };
      let markStarted = () => {};
      window.__testGetStarted = new Promise((resolve) => {
        markStarted = resolve;
      });
      const holdPromise = new Promise((resolve) => {
        window.__testReleaseGet = resolve;
      });
      navigator.credentials.get = async (opts) => {
        const cred = await origGet(opts);
        markStarted();
        await holdPromise;
        return cred;
      };
    });
    await page.locator("#device-confirm-tap").click();
    await page.evaluate(() => window.__testGetStarted);
    // Transition Vault to fenced while Confirm WebAuthn tap is held!
    vault.state.mode = "fenced";
    const fencedConfirmStatusResp = page.waitForResponse((resp) => resp.url().endsWith("/v1/status") && resp.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await fencedConfirmStatusResp;
    await page.locator("#device-review[data-state='fencedPrompt']").waitFor();
    await page.evaluate(() => {
      window.__testReleaseGet?.();
      window.__testRestoreGet?.();
    });
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const stateAfterHeldConfirm = await page.locator("#device-review").getAttribute("data-state");
    if (vault.state.confirmAttemptCalls !== 0 || vault.state.confirmVerifiedCalls !== 0 || stateAfterHeldConfirm !== "fencedPrompt") {
      failures.push(`held Confirm across fence leaked (attempts=${vault.state.confirmAttemptCalls}, verified=${vault.state.confirmVerifiedCalls}, state=${stateAfterHeldConfirm})`);
    }

    // 5. Option A 5th-mismatch exhaustion on signed-in confirmer review:
    //    submitting 6-digit number returns 409 match_attempts_exhausted (no event_id),
    //    hiding number input while keeping recovery status and Stop available.
    // Reset authority_floor for this independent mock scenario (Step 4b fenced the same gen-1 fixture).
    await page.evaluate((vid) => localStorage.removeItem(`scro.r21.authority_floor.${vid}`), VAULT_ID);
    vault.state.mode = "enforced";
    vault.state.vaultState = "unlocked";
    vault.state.holdNextReview = false;
    await page.evaluate(() => history.replaceState(null, "", "/"));
    await page.reload({ waitUntil: "load" });
    await page.goto(`${vaultOrigin}/#device-review=${ATTEMPT_ID}`, { waitUntil: "load" });
    await page.locator("#device-review[data-state='reviewing']").waitFor();
    await page.locator("#device-match-number").fill("000000");
    await page.locator("#device-confirm-tap").click();
    await page.locator("#device-review[data-state='matchExhausted']").waitFor();
    const exhaustedInputs = await page.locator("#device-match-number").count();
    const exhaustedStopVisible = await page.locator("#device-stop-request").isVisible();
    if (vault.state.confirmAttemptCalls !== 1 || vault.state.confirmVerifiedCalls !== 1 || exhaustedInputs !== 0 || !exhaustedStopVisible) {
      failures.push(`Option A exhaustion failed (attempts=${vault.state.confirmAttemptCalls}, verified=${vault.state.confirmVerifiedCalls}, inputs=${exhaustedInputs}, stopVisible=${exhaustedStopVisible})`);
    }
    await page.screenshot({ path: path.join(shotsDir, "vault-review-exhausted-390.png"), fullPage: true });

    // 5b. Cookie-free & proof-free #deny=<approval_id> with existing Vault cookie present:
    //     verifies both begin and finish omit the Vault cookie & device proof and send exact approval_id.
    vault.state.mode = "enforced";
    vault.state.vaultState = "unlocked";
    await page.goto(`${vaultOrigin}/#deny=${SCOPED_DENY_APPROVAL_ID}`, { waitUntil: "load" });
    await page.locator("#tap-approve").waitFor({ state: "visible" });
    await page.locator("#tap-approve").click();
    await page.locator("#notice").waitFor({ state: "visible" });
    if (vault.state.scopedDenyBeginVerified !== 1 || vault.state.scopedDenyFinishVerified !== 1) {
      failures.push(`cookie-free approval.deny_scoped failed (begin=${vault.state.scopedDenyBeginVerified}, finish=${vault.state.scopedDenyFinishVerified})`);
    }

    // 5c. Negative control: wrong-origin (Vault origin instead of Gate UI origin) scoped deny model
    //     MUST fail before passkey tap and dispatch ZERO finish requests!
    vault.state.scopedDenyBadOrigin = true;
    await page.evaluate(() => history.replaceState(null, "", "/"));
    await page.goto(`${vaultOrigin}/#deny=${SCOPED_DENY_APPROVAL_ID}`, { waitUntil: "load" });
    await page.locator("#error").waitFor({ state: "visible" });
    const badOriginErr = await page.locator("#error").innerText();
    vault.state.scopedDenyBadOrigin = false;
    if (!/Gate UI origin/i.test(badOriginErr) || vault.state.scopedDenyFinishVerified !== 1) {
      failures.push(`wrong-origin scoped deny negative control failed (err=${JSON.stringify(badOriginErr)}, finish=${vault.state.scopedDenyFinishVerified})`);
    }

    // 5d. Operator-reset v5 (586c69ee / 31224b82) rendered reset_pending view + ingress/authority controls +
    //     full browser submitFenceResetEnroll (real WebCrypto PRF unwrap + ES384 Type A device_proof):
    //     Step A advances enforcement_generation G -> G+1 when entering reset_pending (1 -> 2, and 2 -> 3 -> 4
    //     on simulated Step A replacements); Step B preserves that exact reset_pending generation (4) while
    //     committing enforced and advancing fence_seq / journal_epoch (v12 §2.2).
    const simulateStepA = () => {
      vault.state.mode = "reset_pending";
      vault.state.generation = String(BigInt(vault.state.generation) + 1n);
      vault.state.globalSignoutEpoch = String(BigInt(vault.state.globalSignoutEpoch) + 1n);
      vault.state.fenceSeq += 1;
      vault.state.vaultState = "locked";
      vault.state.signedOutStatus = true;
    };
    simulateStepA();
    if (vault.state.generation !== "2") {
      failures.push(`Step A G->G+1 simulation expected generation 2, got ${vault.state.generation}`);
    }
    vault.state.journalRemovedCreds.clear();
    await page.evaluate(() => history.replaceState(null, "", "/"));
    await page.reload({ waitUntil: "load" });
    await page.locator("#device-reset-view").waitFor({ state: "visible" });
    const readNeededHiddenInReset = await page.locator("#read-needed").isHidden();
    const resetFormVisible = await page.locator("#device-reset-form").isVisible();
    if (!readNeededHiddenInReset || !resetFormVisible) {
      failures.push(`reset_pending view visibility failed (readNeededHidden=${readNeededHiddenInReset}, formVisible=${resetFormVisible})`);
    }
    if (vault.state.resetPendingWrappedKeyGetCalls !== 0) {
      failures.push(`reset_pending initial load called blocked GET /v1/wrapped-vault-keys (${vault.state.resetPendingWrappedKeyGetCalls})`);
    }
    // Negative controls: ordinary GET /v1/wrapped-vault-keys and vault.unlock closed 503.
    const blockedWrappedResp = await fetch(`${vaultOrigin}/v1/wrapped-vault-keys`);
    const blockedWrappedBody = await blockedWrappedResp.json();
    if (blockedWrappedResp.status !== 503 || blockedWrappedBody.error !== "fence_admission_blocked") {
      failures.push(`ordinary GET /v1/wrapped-vault-keys not blocked 503 in reset_pending (status=${blockedWrappedResp.status}, error=${blockedWrappedBody.error})`);
    }
    vault.state.resetPendingWrappedKeyGetCalls = 0;
    const blockedUnlockResp = await fetch(`${vaultOrigin}/v1/challenges`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ action: { kind: "vault.unlock", duration_s: 3600 } }),
    });
    const blockedUnlockBody = await blockedUnlockResp.json();
    if (blockedUnlockResp.status !== 503 || blockedUnlockBody.error !== "fence_admission_blocked") {
      failures.push(`vault.unlock challenge not blocked 503 in reset_pending (status=${blockedUnlockResp.status}, error=${blockedUnlockBody.error})`);
    }
    const probeResetAction = {
      kind: "vault.reset_enroll",
      vault_id: VAULT_ID,
      device_id: vault.state.knownDeviceId,
      device_key_alg: "ES384",
      device_public_key: vault.state.knownPublicKeyB97,
      device_kind: "browser",
      reset_auth_digest: await resetAuthDigest(vault.state.resetCode),
    };
    // Digest-only (missing raw reset_code) -> 400 bad_request, zero wrapped_vault_keys.
    const digestOnlyResp = await fetch(`${vaultOrigin}/v1/challenges`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ action: probeResetAction }),
    });
    const digestOnlyBody = await digestOnlyResp.json();
    if (digestOnlyResp.status !== 400 || digestOnlyBody.error !== "bad_request" || digestOnlyBody.wrapped_vault_keys !== undefined) {
      failures.push(`digest-only reset challenge not rejected 400 (status=${digestOnlyResp.status}, body=${JSON.stringify(digestOnlyBody)})`);
    }
    // Exact valid P-256 iOS RC-N21 action from cleared operator-reset v5 (31224b82) -> 403 reset_challenge_browser_only.
    const iosResetResp = await fetch(`${vaultOrigin}/v1/challenges`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        action: {
          device_id: "pyltgrZsVAx5gouZ3LnbGX8Gs5NpUQwsevhxYQWptnc",
          device_key_alg: "ES256",
          device_kind: "ios",
          device_public_key: "BDz4Ro0zAXrDd6clByfc-kzCsFdf9bPFNxvgrZvPXWt9PeADN8lEe5cwRhkxthbB2uoTfkCoQx-6brdHcr9Cx7k",
          kind: "vault.reset_enroll",
          reset_auth_digest: await resetAuthDigest(vault.state.resetCode),
          vault_id: VAULT_ID,
        },
        reset_code: vault.state.resetCode,
      }),
    });
    const iosResetBody = await iosResetResp.json();
    if (iosResetResp.status !== 403 || iosResetBody.error !== "reset_challenge_browser_only" || iosResetBody.wrapped_vault_keys !== undefined) {
      failures.push(`iOS/ES256 RC-N21 reset challenge not rejected 403 (status=${iosResetResp.status}, body=${JSON.stringify(iosResetBody)})`);
    }
    // Acknowledged fenced-defense journal removal BEFORE begin (all credentials removed -> 409 no_unlocking_passkey, RC-N13).
    vault.state.journalRemovedCreds.add(vault.state.passkeyCredentialId);
    vault.state.journalRemovedCreds.add(vault.state.passkeyCredentialId2);
    const removedBeforeBeginResp = await fetch(`${vaultOrigin}/v1/challenges`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ action: probeResetAction, reset_code: vault.state.resetCode }),
    });
    const removedBeforeBeginBody = await removedBeforeBeginResp.json();
    vault.state.journalRemovedCreds.clear();
    if (removedBeforeBeginResp.status !== 409 || removedBeforeBeginBody.error !== "no_unlocking_passkey" || removedBeforeBeginBody.wrapped_vault_keys !== undefined) {
      failures.push(`journal-removed-before-begin reset challenge not rejected 409 (status=${removedBeforeBeginResp.status}, body=${JSON.stringify(removedBeforeBeginBody)})`);
    }

    await page.addScriptTag({ url: `${vaultOrigin}${TEST_AXE_PATH}` });
    const axeReset = await page.evaluate(() =>
      window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] } }),
    );
    const resetOverflow = await checkNoHorizontalOverflow(page);
    const resetSmallInputs = await checkInputFontSizes(page, 16);
    const resetNested = await checkNoNestedInteractive(page);
    const resetTargets = await checkTouchTargets(page, { minSize: 43.5, waivers: [] });
    if (!resetOverflow.ok || resetSmallInputs.length || resetNested.length || resetTargets.failures.length || axeReset.violations.length) {
      failures.push(`390px a11y failure on reset_pending view: ${JSON.stringify({ resetOverflow, resetSmallInputs, resetNested, resetTargets, axe: axeReset.violations.length })}`);
    }
    await page.screenshot({ path: path.join(shotsDir, "vault-reset-pending-390.png"), fullPage: true });

    // Bounded D+ overflow refusal BEFORE Step B challenge dispatch:
    // status carrying out-of-range int64 overflow (2^63 = 9223372036854775808) in global_signout_epoch
    // MUST be rejected at status observation and refused before issuing POST /v1/challenges or POST /v1/actions!
    const beforeOverflowEpoch = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.authorityEpoch ?? "");
    vault.state.globalSignoutEpoch = "9223372036854775808";
    const beforeOverflowChEntry = vault.state.resetChallengeReceivedCalls;
    const overflowStatusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await overflowStatusResp;
    await page.waitForFunction(
      (prev) => document.getElementById("device-reset-view")?.dataset.authorityEpoch !== prev,
      beforeOverflowEpoch,
    );
    const epochDatasetAfterOverflow = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.globalSignoutEpoch ?? "");
    const afterOverflowSubmitStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.locator("#device-reset-code").fill(vault.state.resetCode);
    await page.locator("#device-reset-enroll-submit").click();
    await afterOverflowSubmitStatus;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    await page.locator("#error").waitFor({ state: "visible" });
    const tapHiddenAfterOverflow = await page.locator("#tap-approve").isHidden();
    if (
      epochDatasetAfterOverflow !== "2" ||
      !tapHiddenAfterOverflow ||
      vault.state.resetChallengeReceivedCalls !== beforeOverflowChEntry ||
      vault.state.resetChallengeVerified !== 0 ||
      vault.state.resetActionReceivedCalls !== 0
    ) {
      failures.push(`out-of-range signout epoch not refused before Step B begin (epochDataset=${epochDatasetAfterOverflow}, tapHidden=${tapHiddenAfterOverflow}, chEntryDelta=${vault.state.resetChallengeReceivedCalls - beforeOverflowChEntry}, ch=${vault.state.resetChallengeVerified}, actions=${vault.state.resetActionReceivedCalls})`);
    }
    const beforeRestoreEpoch2 = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.authorityEpoch ?? "");
    vault.state.globalSignoutEpoch = "2";
    const restoreEpoch2Resp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await restoreEpoch2Resp;
    await page.waitForFunction(
      (prev) => document.getElementById("device-reset-view")?.dataset.authorityEpoch !== prev && document.getElementById("device-reset-view")?.dataset.globalSignoutEpoch === "2",
      beforeRestoreEpoch2,
    );

    // Redirect refusal on POST /v1/challenges (307 -> /__test/redirect-sink): MUST refuse before following redirect!
    vault.state.redirectNextResetChallenge = true;
    await page.locator("#device-reset-code").fill(vault.state.resetCode);
    await page.locator("#device-reset-enroll-submit").click();
    await page.locator("#error").waitFor({ state: "visible" });
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    const tapHiddenAfterChallengeRedirect = await page.locator("#tap-approve").isHidden();
    if (
      !tapHiddenAfterChallengeRedirect ||
      vault.state.redirectSinkHits !== 0 ||
      vault.state.resetChallengeVerified !== 0 ||
      vault.state.resetEnrollAttemptCalls !== 0
    ) {
      failures.push(`reset challenge redirect not refused (tapHidden=${tapHiddenAfterChallengeRedirect}, sink=${vault.state.redirectSinkHits}, ch=${vault.state.resetChallengeVerified}, attempts=${vault.state.resetEnrollAttemptCalls})`);
    }

    // Held reset challenge across Step A reset generation transition (gen 2 -> gen 3):
    // delayed challenge MUST NOT open the passkey prompt or dispatch Step B!
    vault.state.holdNextResetChallenge = true;
    const heldResetChReq = new Promise((resolve) => {
      vault.state.heldResetChallengeRequested = resolve;
    });
    const heldResetChResp = page.waitForResponse((r) => r.url().endsWith("/v1/challenges") && r.status() === 200);
    await page.locator("#device-reset-code").fill(vault.state.resetCode);
    await page.locator("#device-reset-enroll-submit").click();
    await heldResetChReq;
    simulateStepA();
    const gen3StatusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await gen3StatusResp;
    await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "3");
    if (vault.state.releaseHeldResetChallenge) vault.state.releaseHeldResetChallenge();
    await heldResetChResp;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const tapHiddenAfterGenBump = await page.locator("#tap-approve").isHidden();
    if (!tapHiddenAfterGenBump || vault.state.resetEnrollAttemptCalls !== 0) {
      failures.push(`stale reset challenge after gen 2->3 bump opened prompt or dispatched (tapHidden=${tapHiddenAfterGenBump}, attempts=${vault.state.resetEnrollAttemptCalls})`);
    }

    // Same-tuple presentation retirement: hide and re-show #device-reset-view with the EXACT SAME
    // (vault_id, reset_pending, generation=3, ui_origin) tuple while a reset challenge is held;
    // r21ResetPresentationEpoch MUST retire the stale attempt before opening the tap prompt!
    vault.state.holdNextResetChallenge = true;
    const heldSameTupleReq = new Promise((resolve) => {
      vault.state.heldResetChallengeRequested = resolve;
    });
    const heldSameTupleResp = page.waitForResponse((r) => r.url().endsWith("/v1/challenges") && r.status() === 200);
    await page.locator("#device-reset-code").fill(vault.state.resetCode);
    await page.locator("#device-reset-enroll-submit").click();
    await heldSameTupleReq;
    await page.evaluate((id) => {
      location.hash = `#device-review=${id}`;
    }, ATTEMPT_ID);
    await page.locator("#device-reset-view").waitFor({ state: "hidden" });
    await page.evaluate(() => {
      location.hash = "";
    });
    await page.locator("#device-reset-view").waitFor({ state: "visible" });
    if (vault.state.releaseHeldResetChallenge) vault.state.releaseHeldResetChallenge();
    await heldSameTupleResp;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const tapHiddenAfterSameTupleRetire = await page.locator("#tap-approve").isHidden();
    if (!tapHiddenAfterSameTupleRetire || vault.state.resetEnrollAttemptCalls !== 0 || vault.state.generation !== "3") {
      failures.push(`same-tuple reset presentation retirement failed (tapHidden=${tapHiddenAfterSameTupleRetire}, attempts=${vault.state.resetEnrollAttemptCalls}, gen=${vault.state.generation})`);
    }

    // Independent held epoch-only change control (generation stays 3, ONLY global_signout_epoch advances 3 -> 4):
    // isolates the sign-out epoch guard in readVaultStatus + sameResetAuthority without any generation change!
    vault.state.holdNextResetChallenge = true;
    const heldEpochOnlyReq = new Promise((resolve) => {
      vault.state.heldResetChallengeRequested = resolve;
    });
    const heldEpochOnlyResp = page.waitForResponse((r) => r.url().endsWith("/v1/challenges") && r.status() === 200);
    await page.locator("#device-reset-code").fill(vault.state.resetCode);
    await page.locator("#device-reset-enroll-submit").click();
    await heldEpochOnlyReq;
    vault.state.globalSignoutEpoch = "4";
    const epoch4StatusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await epoch4StatusResp;
    await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.globalSignoutEpoch === "4");
    if (vault.state.releaseHeldResetChallenge) vault.state.releaseHeldResetChallenge();
    await heldEpochOnlyResp;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const tapHiddenAfterEpochOnlyBump = await page.locator("#tap-approve").isHidden();
    if (!tapHiddenAfterEpochOnlyBump || vault.state.resetActionReceivedCalls !== 0 || vault.state.generation !== "3") {
      failures.push(`epoch-only held reset challenge retirement failed (tapHidden=${tapHiddenAfterEpochOnlyBump}, actions=${vault.state.resetActionReceivedCalls}, gen=${vault.state.generation})`);
    }

    // Install CDP WebAuthn PRF extension helper supporting BOTH passkeys (matching browser.mjs:150-165)
    // with optional assertion hold and preferred-credential selection so we can remove cred1 permanently
    // and complete Step B cleanly with undamaged cred2!
    const installPrfHelper = async () => {
      await page.evaluate(({ prfByCred }) => {
        const b64uEnc = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
        const fromB64uDec = (t) => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0));
        const origGet = navigator.credentials.get.bind(navigator.credentials);
        window.__testHoldNextPrfGet = false;
        window.__testPreferCredId = null;
        window.__testRestorePrfGet = () => {
          navigator.credentials.get = origGet;
          delete window.__testHoldNextPrfGet;
          delete window.__testPreferCredId;
          delete window.__testPrfGetStarted;
          delete window.__testReleasePrfGet;
          delete window.__testRestorePrfGet;
        };
        navigator.credentials.get = async (options) => {
          let effectiveOpts = options;
          if (window.__testPreferCredId && options?.publicKey?.allowCredentials) {
            const filtered = options.publicKey.allowCredentials.filter((c) => b64uEnc(c.id) === window.__testPreferCredId);
            if (filtered.length > 0) {
              const nextPublicKey = { ...options.publicKey, allowCredentials: filtered };
              // WebAuthn L3 §10.1.4 rejects evalByCredential entries absent from allowCredentials.
              const prfEval = options.publicKey.extensions?.prf?.evalByCredential;
              if (prfEval && Object.hasOwn(prfEval, window.__testPreferCredId)) {
                nextPublicKey.extensions = {
                  ...options.publicKey.extensions,
                  prf: {
                    ...options.publicKey.extensions.prf,
                    evalByCredential: { [window.__testPreferCredId]: prfEval[window.__testPreferCredId] },
                  },
                };
              }
              effectiveOpts = {
                ...options,
                publicKey: nextPublicKey,
              };
            }
          }
          let cred;
          try {
            cred = await origGet(effectiveOpts);
          } catch (err) {
            if (window.__testHoldNextPrfGet) {
              window.__testHoldNextPrfGet = false;
              window.__testRejectPrfStarted?.(err);
            }
            throw err;
          }
          const cid = b64uEnc(cred.rawId);
          const evalMap = options?.publicKey?.extensions?.prf?.evalByCredential;
          const salt = evalMap && evalMap[cid];
          const secretB64u = prfByCred[cid];
          if (salt && secretB64u) {
            const input = await crypto.subtle.digest("SHA-256", Uint8Array.from([...new TextEncoder().encode("WebAuthn PRF"), 0, ...new Uint8Array(salt.first)]));
            const key = await crypto.subtle.importKey("raw", fromB64uDec(secretB64u), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
            const first = await crypto.subtle.sign("HMAC", key, input);
            const results = cred.getClientExtensionResults();
            cred.getClientExtensionResults = () => ({ ...results, prf: { results: { first } } });
          }
          if (window.__testHoldNextPrfGet) {
            window.__testHoldNextPrfGet = false;
            window.__testMarkPrfStarted?.();
            await window.__testPrfHoldPromise;
          }
          return cred;
        };
      }, {
        prfByCred: {
          [vault.state.passkeyCredentialId]: vault.state.resetPrfSecretB64u,
          [vault.state.passkeyCredentialId2]: vault.state.resetPrfSecret2B64u,
        },
      });
    };
    await installPrfHelper();

    // Held post-tap Type A proof across observed authority change (gen 3 -> gen 4):
    // hold ECDSA signing in attachActionDeviceProof after real tap + PRF unwrap, dispatch visibilitychange
    // so onReturnToView observes gen 4, release signing, and assert ZERO Step B dispatch!
    await page.evaluate(() => {
      const origSign = crypto.subtle.sign.bind(crypto.subtle);
      window.__testHoldNextEcdsaSign = true;
      window.__testSignStarted = new Promise((resolve) => {
        window.__testMarkSignStarted = resolve;
      });
      const holdPromise = new Promise((resolve) => {
        window.__testReleaseSign = resolve;
      });
      window.__testRestoreSign = () => {
        crypto.subtle.sign = origSign;
        delete window.__testHoldNextEcdsaSign;
        delete window.__testSignStarted;
        delete window.__testMarkSignStarted;
        delete window.__testReleaseSign;
        delete window.__testRestoreSign;
      };
      crypto.subtle.sign = async (alg, key, data) => {
        const sig = await origSign(alg, key, data);
        const algName = typeof alg === "string" ? alg : alg?.name;
        if (window.__testHoldNextEcdsaSign && algName === "ECDSA") {
          window.__testHoldNextEcdsaSign = false;
          window.__testMarkSignStarted?.();
          await holdPromise;
        }
        return sig;
      };
    });
    await page.locator("#device-reset-code").fill(vault.state.resetCode);
    await page.locator("#device-reset-enroll-submit").click();
    await page.locator("#tap-approve").waitFor({ state: "visible" });
    await page.locator("#tap-approve").click();
    await page.evaluate(() => window.__testSignStarted);
    simulateStepA();
    const gen4StatusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await gen4StatusResp;
    await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "4");
    await page.evaluate(() => {
      window.__testReleaseSign?.();
      window.__testRestoreSign?.();
    });
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    if (vault.state.resetEnrollAttemptCalls !== 0 || vault.state.mode !== "reset_pending") {
      failures.push(`held post-tap reset proof after gen 3->4 bump dispatched Step B (attempts=${vault.state.resetEnrollAttemptCalls}, mode=${vault.state.mode})`);
    }

    // Redirect refusal on Step B POST /v1/actions (307 -> /__test/redirect-sink): MUST refuse before following redirect!
    vault.state.redirectNextResetAction = true;
    await page.locator("#device-reset-code").fill(vault.state.resetCode);
    await page.locator("#device-reset-enroll-submit").click();
    await page.locator("#tap-approve").waitFor({ state: "visible" });
    await page.locator("#tap-approve").click();
    await page.locator("#error").waitFor({ state: "visible" });
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    if (vault.state.redirectSinkHits !== 0 || vault.state.resetEnrollVerified !== 0 || vault.state.mode !== "reset_pending") {
      failures.push(`reset action redirect not refused (sink=${vault.state.redirectSinkHits}, verified=${vault.state.resetEnrollVerified}, mode=${vault.state.mode})`);
    }

    // Indeterminate Step B response fault controls:
    // transport drop, truncated body after 200 headers, empty/malformed/missing-ok 200,
    // bare {"ok":true}, wrong vault/device/generation, and absent/invalid B16 binding.
    // Every case MUST direct the operator to check vault status, MUST NOT claim "nothing was sent" or "Not done",
    // and MUST NOT display a success notice!
    for (const faultCase of [
      { mode: "drop_before_headers", label: "before-headers drop" },
      { mode: "truncated_body", label: "truncated body after 200 headers" },
      { mode: "invalid_200_empty", label: "empty 200 body" },
      { mode: "invalid_200_malformed", label: "malformed 200 JSON" },
      { mode: "invalid_200_missing_ok", label: "200 JSON missing ok:true" },
      { mode: "invalid_200_bare_ok", label: "bare {ok:true} partial ack" },
      { mode: "invalid_200_wrong_vault", label: "200 ack with wrong vault_id" },
      { mode: "invalid_200_wrong_device", label: "200 ack with wrong device_id" },
      { mode: "invalid_200_wrong_generation", label: "200 ack with wrong generation" },
      { mode: "invalid_200_missing_binding", label: "200 ack missing vault_binding_id" },
      { mode: "invalid_200_invalid_binding", label: "200 ack with invalid B16 vault_binding_id" },
      { mode: "invalid_200_wrong_revocation", label: "200 ack with wrong device_revocation_version 2" },
      { mode: "invalid_200_stale_signout_epoch", label: "200 ack with stale global_signout_epoch" },
      { mode: "invalid_200_advanced_signout_epoch", label: "200 ack with unexpectedly advanced global_signout_epoch" },
    ]) {
      const beforeFaultCalls = vault.state.resetActionReceivedCalls;
      vault.state.faultNextResetAction = faultCase.mode;
      await page.locator("#device-reset-code").fill(vault.state.resetCode);
      await page.locator("#device-reset-enroll-submit").click();
      await page.locator("#tap-approve").waitFor({ state: "visible" });
      await page.locator("#tap-approve").click();
      await page.waitForFunction(() => !document.body.classList.contains("busy"));
      await page.locator("#error").waitFor({ state: "visible" });
      const faultErrText = await page.locator("#error").innerText();
      const noticeHidden = await page.locator("#notice").isHidden();
      const resetStillVisible = await page.locator("#device-reset-view").isVisible();
      if (
        vault.state.resetActionReceivedCalls - beforeFaultCalls !== 1 ||
        !noticeHidden ||
        !resetStillVisible ||
        !/no answer:/i.test(faultErrText) ||
        /nothing was sent|not done/i.test(faultErrText) ||
        !/check the vault status/i.test(faultErrText) ||
        vault.state.redirectSinkHits !== 0 ||
        vault.state.mode !== "reset_pending"
      ) {
        failures.push(`indeterminate Step B ${faultCase.label} failed (callsDelta=${vault.state.resetActionReceivedCalls - beforeFaultCalls}, noticeHidden=${noticeHidden}, resetVisible=${resetStillVisible}, err=${JSON.stringify(faultErrText)}, sink=${vault.state.redirectSinkHits}, mode=${vault.state.mode})`);
        if (!resetStillVisible || vault.state.mode !== "reset_pending") {
          const diag = await page.evaluate(() => ({
            hash: location.hash,
            resetHidden: document.getElementById("device-reset-view")?.hidden ?? null,
            reviewHidden: document.getElementById("device-review")?.hidden ?? null,
            bodyClass: document.body.className,
          }));
          throw new Error(`Step B fault loop lost reset view on ${faultCase.label}: ${JSON.stringify({ diag, failures })}`);
        }
      }
    }
    if (
      vault.state.resetDroppedActionReceived !== 1 ||
      vault.state.resetTruncatedActionReceived !== 1 ||
      vault.state.resetInvalid200Received !== 12
    ) {
      failures.push(`indeterminate Step B fault counts wrong (drop=${vault.state.resetDroppedActionReceived}, trunc=${vault.state.resetTruncatedActionReceived}, invalid200=${vault.state.resetInvalid200Received})`);
    }

    // Acknowledged fenced-defense journal removal BETWEEN challenge issuance and Step B finish (RC-N14):
    // select cred1, hold assertion after POST /v1/challenges 200, permanently add cred1 to journalRemovedCreds,
    // release assertion, and explicitly assert wire 403 { error: "passkey_removed" } with zero commit!
    await page.evaluate((cid) => {
      window.__testPreferCredId = cid;
      window.__testHoldNextPrfGet = true;
      window.__testPrfGetStarted = new Promise((resolve, reject) => {
        window.__testMarkPrfStarted = resolve;
        window.__testRejectPrfStarted = reject;
      });
      window.__testPrfHoldPromise = new Promise((resolve) => {
        window.__testReleasePrfGet = resolve;
      });
    }, vault.state.passkeyCredentialId);
    const removedActionRespPromise = page.waitForResponse((r) => r.url().endsWith("/v1/actions"));
    removedActionRespPromise.catch(() => undefined);
    await page.locator("#device-reset-code").fill(vault.state.resetCode);
    await page.locator("#device-reset-enroll-submit").click();
    await page.locator("#tap-approve").waitFor({ state: "visible" });
    await page.locator("#tap-approve").click();
    await page.evaluate(() => window.__testPrfGetStarted);
    vault.state.journalRemovedCreds.add(vault.state.passkeyCredentialId);
    await page.evaluate(() => window.__testReleasePrfGet?.());
    const removed403Resp = await removedActionRespPromise;
    const removed403Status = removed403Resp.status();
    const removed403Body = await removed403Resp.json().catch(() => null);
    await page.locator("#error").waitFor({ state: "visible" });
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    const removed403ErrText = await page.locator("#error").innerText();
    if (
      removed403Status !== 403 ||
      removed403Body?.error !== "passkey_removed" ||
      !/not done:/i.test(removed403ErrText) ||
      vault.state.resetPasskeyRemoved403Count !== 1 ||
      vault.state.resetEnrollVerified !== 0 ||
      vault.state.mode !== "reset_pending" ||
      vault.state.resetPendingWrappedKeyGetCalls !== 0
    ) {
      failures.push(`journal-removed-between-begin-and-finish failed (status=${removed403Status}, body=${JSON.stringify(removed403Body)}, err=${JSON.stringify(removed403ErrText)}, 403count=${vault.state.resetPasskeyRemoved403Count}, verified=${vault.state.resetEnrollVerified}, mode=${vault.state.mode}, wrappedGets=${vault.state.resetPendingWrappedKeyGetCalls})`);
    }

    // Positive Step B completion WITHOUT clearing cred1's journal removal:
    // POST /v1/challenges returns ONLY the remaining undamaged eligible PRF passkey cred2,
    // browser unwraps vault_key with cred2's PRF and signs ES384 Type A -> enforced preserving
    // reset_pending generation 4 while advancing fence_seq and journal_epoch (v12 §2.2)!
    await page.evaluate(() => {
      window.__testPreferCredId = null;
    });
    const preCommitFenceSeq = vault.state.fenceSeq;
    const preCommitJournalEpoch = vault.state.journalEpoch;
    const resetChallengePositive = page.waitForResponse((r) => r.url().endsWith("/v1/challenges") && r.status() === 200);
    await page.locator("#device-reset-code").fill(vault.state.resetCode);
    await page.locator("#device-reset-enroll-submit").click();
    const posChBody = await (await resetChallengePositive).json();
    if (
      !Array.isArray(posChBody.wrapped_vault_keys) ||
      posChBody.wrapped_vault_keys.length !== 1 ||
      posChBody.wrapped_vault_keys[0]?.credential_id !== vault.state.passkeyCredentialId2
    ) {
      failures.push(`positive reset challenge did not filter to remaining undamaged cred2 (keys=${JSON.stringify(posChBody.wrapped_vault_keys)})`);
    }
    const resetFinishPositive = page.waitForResponse((r) => r.url().endsWith("/v1/actions") && r.status() === 200);
    await page.locator("#tap-approve").waitFor({ state: "visible" });
    await page.locator("#tap-approve").click();
    const posFinishBody = await (await resetFinishPositive).json();
    await page.locator("#device-reset-view").waitFor({ state: "hidden" });
    await page.locator("#notice").waitFor({ state: "visible" });
    if (
      posFinishBody.ok !== true ||
      posFinishBody.vault_id !== VAULT_ID ||
      posFinishBody.device_id !== vault.state.knownDeviceId ||
      posFinishBody.ui_key_bound !== false ||
      posFinishBody.enforcement_mode !== "enforced" ||
      posFinishBody.enforcement_generation !== "4" ||
      posFinishBody.vault_binding_id !== VAULT_BINDING_ID ||
      posFinishBody.device_revocation_version !== "1" ||
      posFinishBody.global_signout_epoch !== "5" ||
      vault.state.resetEnrollVerified !== 1 ||
      vault.state.redirectSinkHits !== 0 ||
      vault.state.resetPendingWrappedKeyGetCalls !== 0 ||
      vault.state.mode !== "enforced" ||
      vault.state.generation !== "4" ||
      vault.state.fenceSeq !== preCommitFenceSeq + 1 ||
      vault.state.journalEpoch !== preCommitJournalEpoch + 1
    ) {
      failures.push(`browser v5 reset_enroll completion failed (body=${JSON.stringify(posFinishBody)}, enroll=${vault.state.resetEnrollVerified}, sink=${vault.state.redirectSinkHits}, wrappedGets=${vault.state.resetPendingWrappedKeyGetCalls}, mode=${vault.state.mode}, gen=${vault.state.generation}, fenceSeq=${vault.state.fenceSeq}, journalEpoch=${vault.state.journalEpoch})`);
    }
    // Post-commit replay of consumed reset_code -> 409 not_reset_pending, zero wrapped_vault_keys!
    const replayAfterCommitResp = await fetch(`${vaultOrigin}/v1/challenges`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ action: probeResetAction, reset_code: vault.state.resetCode }),
    });
    const replayAfterCommitBody = await replayAfterCommitResp.json();
    if (replayAfterCommitResp.status !== 409 || replayAfterCommitBody.error !== "not_reset_pending" || replayAfterCommitBody.wrapped_vault_keys !== undefined) {
      failures.push(`post-commit reset replay not rejected 409 (status=${replayAfterCommitResp.status}, body=${JSON.stringify(replayAfterCommitBody)})`);
    }

    // Committed post-CAS HTTP errors matching real Proxy vaultResetEnroll:
    // Schedule A: verified signed Step B -> external Fence CAS -> rollover fails 503 fence_uncertain
    // with live runtime reporting fenced/locked first, then separate modeled recovery observing enforced
    // at gen 5 (with exactly 1 Step B POST total across both phases).
    simulateStepA(); // gen 4 -> 5, global_signout_epoch 4 -> 5
    await page.evaluate(() => history.replaceState(null, "", "/"));
    await page.reload({ waitUntil: "load" });
    await page.locator("#device-reset-view").waitFor({ state: "visible" });
    await installPrfHelper();
    const beforeUncertainCalls = vault.state.resetActionReceivedCalls;
    vault.state.faultNextResetAction = "committed_fence_uncertain";
    await page.locator("#device-reset-code").fill(vault.state.resetCode);
    await page.locator("#device-reset-enroll-submit").click();
    await page.locator("#tap-approve").waitFor({ state: "visible" });
    const postUncertainStatusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.locator("#tap-approve").click();
    await postUncertainStatusResp;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementMode === "fenced");
    await page.locator("#device-reset-view").waitFor({ state: "hidden" });
    await page.locator("#error").waitFor({ state: "visible" });
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const committedUncertainErr = await page.locator("#error").innerText();
    const noticeHiddenAfterUncertain = await page.locator("#notice").isHidden();
    const appliedModeAfterUncertain = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.enforcementMode ?? "");
    const appliedGenAfterUncertain = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration ?? "");
    if (
      vault.state.resetActionReceivedCalls - beforeUncertainCalls !== 1 ||
      vault.state.resetCommittedUncertainCalls !== 1 ||
      vault.state.vaultState !== "locked" ||
      !noticeHiddenAfterUncertain ||
      !/no answer:/i.test(committedUncertainErr) ||
      /nothing was sent|not done/i.test(committedUncertainErr) ||
      !/check the vault status/i.test(committedUncertainErr) ||
      appliedModeAfterUncertain !== "fenced" ||
      appliedGenAfterUncertain !== "5"
    ) {
      failures.push(`committed 503 fence_uncertain -> fenced/locked failed (totalDelta=${vault.state.resetActionReceivedCalls - beforeUncertainCalls}, calls=${vault.state.resetCommittedUncertainCalls}, vault=${vault.state.vaultState}, noticeHidden=${noticeHiddenAfterUncertain}, err=${JSON.stringify(committedUncertainErr)}, mode=${appliedModeAfterUncertain}, gen=${appliedGenAfterUncertain})`);
    }
    // Separate modeled recovery: Proxy restarts / finishes post-CAS rollover and reports enforced gen 5.
    vault.state.mode = "enforced";
    vault.state.vaultState = "locked";
    vault.state.signedOutStatus = true;
    const recoveredEnforcedStatusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await recoveredEnforcedStatusResp;
    await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementMode === "enforced");
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const resetHiddenAfterRecovery = await page.locator("#device-reset-view").isHidden();
    const appliedGenAfterRecovery = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration ?? "");
    if (
      !resetHiddenAfterRecovery ||
      appliedGenAfterRecovery !== "5" ||
      vault.state.resetActionReceivedCalls - beforeUncertainCalls !== 1
    ) {
      failures.push(`separate enforced recovery observation failed (resetHidden=${resetHiddenAfterRecovery}, gen=${appliedGenAfterRecovery}, totalDelta=${vault.state.resetActionReceivedCalls - beforeUncertainCalls})`);
    }

    // Schedule B: verified signed Step B -> 409 fenced_journal_unexpected_tail -> runtime fenced/locked,
    // WITH an older in-flight reset_pending gen 6 poll held across recovery and released afterward;
    // the late same-generation reset_pending poll MUST NOT restore #device-reset-view or dispatch extra Step B!
    simulateStepA(); // gen 5 -> 6, global_signout_epoch 5 -> 6
    await page.evaluate(() => history.replaceState(null, "", "/"));
    await page.reload({ waitUntil: "load" });
    await page.locator("#device-reset-view").waitFor({ state: "visible" });
    await installPrfHelper();
    const beforeTailCalls = vault.state.resetActionReceivedCalls;
    vault.state.holdNextStatusSnapshot = true;
    const heldPendingStatusStarted = new Promise((resolve) => {
      vault.state.heldStatusStarted = resolve;
    });
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await heldPendingStatusStarted;

    vault.state.faultNextResetAction = "committed_unexpected_tail";
    await page.locator("#device-reset-code").fill(vault.state.resetCode);
    await page.locator("#device-reset-enroll-submit").click();
    await page.locator("#tap-approve").waitFor({ state: "visible" });
    const postTailStatusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.locator("#tap-approve").click();
    await postTailStatusResp;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementMode === "fenced");
    await page.locator("#device-reset-view").waitFor({ state: "hidden" });
    await page.locator("#error").waitFor({ state: "visible" });

    // Release the older held reset_pending gen 6 poll AFTER fenced recovery settled!
    const releasedHeldStatusResp = page.waitForResponse(async (r) => {
      if (!r.url().endsWith("/v1/status") || r.status() !== 200) return false;
      try {
        const j = await r.json();
        return j.enforcement_mode === "reset_pending";
      } catch {
        return false;
      }
    });
    if (vault.state.releaseHeldStatus) vault.state.releaseHeldStatus();
    const latePollBody = await (await releasedHeldStatusResp).json();
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const resetStillHiddenAfterLatePoll = await page.locator("#device-reset-view").isHidden();
    const committedTailErr = await page.locator("#error").innerText();
    const noticeHiddenAfterTail = await page.locator("#notice").isHidden();
    const appliedModeAfterTail = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.enforcementMode ?? "");
    const appliedGenAfterTail = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration ?? "");
    await page.evaluate(() => window.__testRestorePrfGet?.());
    if (
      latePollBody.enforcement_mode !== "reset_pending" ||
      latePollBody.enforcement_generation !== "6" ||
      vault.state.resetActionReceivedCalls - beforeTailCalls !== 1 ||
      vault.state.resetCommittedTailCalls !== 1 ||
      !resetStillHiddenAfterLatePoll ||
      !noticeHiddenAfterTail ||
      !/no answer:/i.test(committedTailErr) ||
      /nothing was sent|not done/i.test(committedTailErr) ||
      !/check the vault status/i.test(committedTailErr) ||
      appliedModeAfterTail !== "fenced" ||
      appliedGenAfterTail !== "6"
    ) {
      failures.push(`committed 409 fenced_journal_unexpected_tail + late pending poll failed (totalDelta=${vault.state.resetActionReceivedCalls - beforeTailCalls}, calls=${vault.state.resetCommittedTailCalls}, resetStillHidden=${resetStillHiddenAfterLatePoll}, noticeHidden=${noticeHiddenAfterTail}, err=${JSON.stringify(committedTailErr)}, mode=${appliedModeAfterTail}, gen=${appliedGenAfterTail})`);
    }

    // 5e. Producer-shaped GET /v1/status nested session_binding + Type C counter bounds +
    //     persisted watermark preservation across invalid generation and reload:
    //     - valid producer-shaped reload (gen 6, rev 2, epoch 7) verifies Type C proof and sets watermark "6",
    //     - absent session_binding (even with flat top-level fields) takes fallback with zero Type C dispatch,
    //     - wrong session_binding.device_id and mismatched duplicated fields refuse before signing/dispatch,
    //     - overflowing 2^63 counters refuse before signing/dispatch and leave watermark unchanged at "6",
    //     - fresh reload after overflowing enforcement_generation accepts valid gen 6 again!
    vault.state.mode = "enforced";
    vault.state.vaultState = "unlocked";
    vault.state.signedOutStatus = false;
    vault.state.holdNextReview = false;
    const otherDeviceId = b64u(new Uint8Array(32).fill(9));
    const watermarkKey = `scro.r21.enforced_gen.${VAULT_ID}`;
    const resetStatusOverrides = () => {
      vault.state.includeSessionBinding = true;
      vault.state.legacyFlatBindingFields = false;
      vault.state.vaultBindingId = VAULT_BINDING_ID;
      vault.state.statusVaultIdOverride = null;
      vault.state.statusGenerationRawOverride = null;
      vault.state.statusOmitMode = false;
      vault.state.statusOmitGeneration = false;
      vault.state.statusOmitGlobalSignoutEpoch = false;
      vault.state.statusLegacyOnly = false;
      vault.state.reviewStatusOverride = null;
      vault.state.holdNextPasskeyOffers = false;
      vault.state.holdNextAudit = false;
      vault.state.serveVerifiedAudit200 = false;
      vault.state.sessionBindingDeviceIdOverride = null;
      vault.state.sessionBindingVaultIdOverride = null;
      vault.state.sessionBindingGenerationOverride = null;
      vault.state.sessionBindingEpochOverride = null;
      vault.state.sessionBindingUiKeyBoundOverride = null;
      vault.state.statusUiOriginOverride = null;
    };
    for (const tcCase of [
      { label: "valid producer-shaped status reload (gen 6, rev 2, epoch 7)", gen: "6", rev: "2", epoch: "7", expectState: "reviewing", expectDelta: 1, expectWatermark: "6" },
      { label: "absent session_binding ignores flat top-level fields", gen: "6", rev: "2", epoch: "7", includeSessionBinding: false, legacyFlatBindingFields: true, expectState: "fencedPrompt", expectDelta: 0, expectWatermark: "6" },
      { label: "wrong session_binding.device_id", gen: "6", rev: "2", epoch: "7", deviceIdOverride: otherDeviceId, expectState: "refused", expectDelta: 0, expectWatermark: "6" },
      { label: "mismatched session_binding.vault_id", gen: "6", rev: "2", epoch: "7", vaultIdOverride: "0".repeat(64), expectState: "refused", expectDelta: 0, expectWatermark: "6" },
      { label: "mismatched session_binding.enforcement_generation", gen: "6", rev: "2", epoch: "7", genOverride: "5", expectState: "refused", expectDelta: 0, expectWatermark: "6" },
      { label: "mismatched session_binding.global_signout_epoch", gen: "6", rev: "2", epoch: "7", epochOverride: "8", expectState: "refused", expectDelta: 0, expectWatermark: "6" },
      { label: "mismatched session_binding.ui_key_bound", gen: "6", rev: "2", epoch: "7", uiKeyBoundOverride: false, expectState: "refused", expectDelta: 0, expectWatermark: "6" },
      { label: "overflowing session_binding.device_revocation_version", gen: "6", rev: "9223372036854775808", epoch: "7", expectState: "refused", expectDelta: 0, expectWatermark: "6" },
      { label: "overflowing global_signout_epoch", gen: "6", rev: "2", epoch: "9223372036854775808", expectState: "refused", expectDelta: 0, expectWatermark: "6" },
      { label: "overflowing enforcement_generation leaves watermark at 6", gen: "9223372036854775808", rev: "2", epoch: "7", expectState: "refused", expectDelta: 0, expectWatermark: "6" },
      { label: "fresh reload recovery after overflowing generation accepts gen 6", gen: "6", rev: "2", epoch: "7", expectState: "reviewing", expectDelta: 1, expectWatermark: "6" },
    ]) {
      resetStatusOverrides();
      vault.state.generation = tcCase.gen;
      vault.state.deviceRevocationVersion = tcCase.rev;
      vault.state.globalSignoutEpoch = tcCase.epoch;
      if (tcCase.includeSessionBinding === false) vault.state.includeSessionBinding = false;
      if (tcCase.legacyFlatBindingFields === true) vault.state.legacyFlatBindingFields = true;
      if (tcCase.deviceIdOverride !== undefined) vault.state.sessionBindingDeviceIdOverride = tcCase.deviceIdOverride;
      if (tcCase.vaultIdOverride !== undefined) vault.state.sessionBindingVaultIdOverride = tcCase.vaultIdOverride;
      if (tcCase.genOverride !== undefined) vault.state.sessionBindingGenerationOverride = tcCase.genOverride;
      if (tcCase.epochOverride !== undefined) vault.state.sessionBindingEpochOverride = tcCase.epochOverride;
      if (tcCase.uiKeyBoundOverride !== undefined) vault.state.sessionBindingUiKeyBoundOverride = tcCase.uiKeyBoundOverride;
      const beforeReq = vault.state.reviewRequestsReceived;
      const beforeVer = vault.state.reviewProofsVerified;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/#device-review=${ATTEMPT_ID}`, { waitUntil: "load" });
      await page.locator(`#device-review[data-state='${tcCase.expectState}']`).waitFor();
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const watermark = await page.evaluate((k) => localStorage.getItem(k), watermarkKey);
      if (
        vault.state.reviewRequestsReceived - beforeReq !== tcCase.expectDelta ||
        vault.state.reviewProofsVerified - beforeVer !== tcCase.expectDelta ||
        watermark !== tcCase.expectWatermark
      ) {
        failures.push(`Type C ${tcCase.label} failed (reqDelta=${vault.state.reviewRequestsReceived - beforeReq}, verDelta=${vault.state.reviewProofsVerified - beforeVer}, watermark=${JSON.stringify(watermark)})`);
      }
    }
    resetStatusOverrides();

    // 5f. Normal protected caller zero-dispatch on missing enforced session_binding
    //     + Type C live-authority fencing across held key load, held signing, and held review reply
    //       (same-device binding replacement, withdrawal, and change-away-and-back at same gen/epoch):
    vault.state.mode = "enforced";
    vault.state.vaultState = "unlocked";
    vault.state.generation = "6";
    vault.state.deviceRevocationVersion = "2";
    vault.state.globalSignoutEpoch = "7";
    vault.state.signedOutStatus = false;
    vault.state.includeSessionBinding = false;
    vault.state.legacyFlatBindingFields = true;
    const beforeMissingProtectedReqs = vault.state.protectedApiRequestsReceived;
    await page.goto("about:blank");
    await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
    await page.locator("#error").waitFor({ state: "visible" });
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const missingBindingErrText = await page.locator("#error").innerText();
    if (
      vault.state.protectedApiRequestsReceived - beforeMissingProtectedReqs !== 0 ||
      !/sign in to the vault/i.test(missingBindingErrText)
    ) {
      failures.push(`normal protected caller dispatched unsigned fetch without enforced session_binding (protectedDelta=${vault.state.protectedApiRequestsReceived - beforeMissingProtectedReqs}, err=${JSON.stringify(missingBindingErrText)})`);
    }
    // Malformed enforced status (invalid/empty vault_id) MUST ALSO refuse locally on normal protected caller with zero dispatch!
    resetStatusOverrides();
    vault.state.mode = "enforced";
    vault.state.vaultState = "unlocked";
    vault.state.generation = "6";
    vault.state.deviceRevocationVersion = "2";
    vault.state.globalSignoutEpoch = "7";
    vault.state.signedOutStatus = false;
    vault.state.statusVaultIdOverride = "";
    const beforeMalformedEnforcedReqs = vault.state.protectedApiRequestsReceived;
    await page.goto("about:blank");
    await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
    await page.locator("#error").waitFor({ state: "visible" });
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const malformedEnforcedErr = await page.locator("#error").innerText();
    if (
      vault.state.protectedApiRequestsReceived - beforeMalformedEnforcedReqs !== 0 ||
      !/invalid vault context/i.test(malformedEnforcedErr)
    ) {
      failures.push(`malformed enforced status dispatched unsigned fetch (protectedDelta=${vault.state.protectedApiRequestsReceived - beforeMalformedEnforcedReqs}, err=${JSON.stringify(malformedEnforcedErr)})`);
    }
    resetStatusOverrides();
    vault.state.includeSessionBinding = false;
    // Explicit enrollment/bootstrap route POST /v1/devices/self stays available without session_binding.
    vault.state.selfStatusResponse = { status: "unknown" };
    await page.goto("about:blank");
    await page.goto(`${vaultOrigin}/#signin=enrolltestnonce000003A`, { waitUntil: "load" });
    await page.locator("#device-enroll[data-state='start']").waitFor();

    // Helper: open a quiet enforced Vault shell (signed-out initial status -> zero background protected calls),
    // then switch to signed-in enforced status, install IndexedDB/ECDSA hold hooks, and drive #device-review.
    const installTypeCHoldHooks = async () => {
      await page.evaluate(() => {
        const origOpen = indexedDB.open.bind(indexedDB);
        const origSign = crypto.subtle.sign.bind(crypto.subtle);
        window.__testEcdsaSignCount = 0;
        window.__testHoldNextIdbOpen = false;
        window.__testHoldNextTypeCSign = false;
        window.__testArmIdbHold = () => {
          window.__testHoldNextIdbOpen = true;
          window.__testIdbStarted = new Promise((resolve) => {
            window.__testMarkIdbStarted = resolve;
          });
          window.__testIdbHoldPromise = new Promise((resolve) => {
            window.__testReleaseIdbOpen = resolve;
          });
        };
        window.__testArmTypeCSignHold = () => {
          window.__testHoldNextTypeCSign = true;
          window.__testTypeCSignStarted = new Promise((resolve) => {
            window.__testMarkTypeCSignStarted = resolve;
          });
          window.__testTypeCSignHoldPromise = new Promise((resolve) => {
            window.__testReleaseTypeCSign = resolve;
          });
        };
        window.__testRestoreTypeCHooks = () => {
          indexedDB.open = origOpen;
          crypto.subtle.sign = origSign;
        };
        indexedDB.open = function (...args) {
          const realReq = origOpen(...args);
          if (window.__testHoldNextIdbOpen) {
            window.__testHoldNextIdbOpen = false;
            const proxyReq = { onupgradeneeded: null, onsuccess: null, onerror: null, result: null, error: null };
            realReq.onupgradeneeded = (ev) => proxyReq.onupgradeneeded?.(ev);
            realReq.onerror = (ev) => {
              proxyReq.error = realReq.error;
              proxyReq.onerror?.(ev);
            };
            realReq.onsuccess = (ev) => {
              proxyReq.result = realReq.result;
              window.__testMarkIdbStarted?.();
              window.__testIdbHoldPromise.then(() => {
                proxyReq.onsuccess?.(ev);
              });
            };
            return proxyReq;
          }
          return realReq;
        };
        crypto.subtle.sign = async (alg, key, data) => {
          const algName = typeof alg === "string" ? alg : alg?.name;
          if (algName === "ECDSA") window.__testEcdsaSignCount += 1;
          const sig = await origSign(alg, key, data);
          if (window.__testHoldNextTypeCSign && algName === "ECDSA") {
            window.__testHoldNextTypeCSign = false;
            window.__testMarkTypeCSignStarted?.();
            await window.__testTypeCSignHoldPromise;
          }
          return sig;
        };
      });
    };

    const openQuietReviewShell = async () => {
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "6";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "7";
      vault.state.signedOutStatus = true;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await page.waitForFunction(() => document.getElementById("device-review")?.dataset.authorityEpoch !== undefined);
      vault.state.signedOutStatus = false;
      await installTypeCHoldHooks();
    };

    const refreshAppliedAuthority = async (expectedBinding) => {
      const beforeEpoch = await page.evaluate(() => document.getElementById("device-review")?.dataset.authorityEpoch ?? "");
      const statusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await statusResp;
      await page.waitForFunction(
        ({ prev, wantBind }) => {
          const el = document.getElementById("device-review");
          return el && el.dataset.authorityEpoch !== prev && el.dataset.vaultBindingId === wantBind;
        },
        { prev: beforeEpoch, wantBind: expectedBinding },
      );
    };

    // (a) Held IndexedDB key load across: same-device replacement, binding withdrawal,
    //     change-away-and-back, and valid -> invalid-type ("true" string) -> same-valid!
    for (const keyHoldCase of [
      { label: "held key load + same-device binding replacement", kind: "replace" },
      { label: "held key load + binding withdrawal", kind: "withdraw" },
      { label: "held key load + binding change away and back", kind: "oscillate" },
      { label: "held key load + valid -> invalid ui_key_bound string -> same valid", kind: "invalid_type_roundtrip" },
    ]) {
      await openQuietReviewShell();
      const beforeReq = vault.state.reviewRequestsReceived;
      await page.evaluate((id) => {
        window.__testEcdsaSignCount = 0;
        window.__testArmIdbHold();
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await page.evaluate(() => window.__testIdbStarted);
      if (keyHoldCase.kind === "replace") {
        vault.state.vaultBindingId = VAULT_BINDING_ID_2;
        await refreshAppliedAuthority(VAULT_BINDING_ID_2);
      } else if (keyHoldCase.kind === "withdraw") {
        vault.state.includeSessionBinding = false;
        await refreshAppliedAuthority("");
      } else if (keyHoldCase.kind === "oscillate") {
        vault.state.vaultBindingId = VAULT_BINDING_ID_2;
        await refreshAppliedAuthority(VAULT_BINDING_ID_2);
        vault.state.vaultBindingId = VAULT_BINDING_ID;
        await refreshAppliedAuthority(VAULT_BINDING_ID);
      } else {
        vault.state.sessionBindingUiKeyBoundOverride = "true";
        await refreshAppliedAuthority(VAULT_BINDING_ID);
        vault.state.sessionBindingUiKeyBoundOverride = null;
        await refreshAppliedAuthority(VAULT_BINDING_ID);
      }
      await page.evaluate(() => window.__testReleaseIdbOpen());
      await page.locator("#device-review[data-state='refused']").waitFor();
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const signsAfter = await page.evaluate(() => window.__testEcdsaSignCount);
      await page.evaluate(() => window.__testRestoreTypeCHooks?.());
      if (signsAfter !== 0 || vault.state.reviewRequestsReceived - beforeReq !== 0) {
        failures.push(`${keyHoldCase.label} signed or dispatched stale Type C proof (signs=${signsAfter}, reqDelta=${vault.state.reviewRequestsReceived - beforeReq})`);
      }
    }

    // (b) Held WebCrypto ECDSA signing across: same-device binding replacement and binding withdrawal.
    for (const signHoldCase of [
      { label: "held signing + same-device binding replacement", kind: "replace" },
      { label: "held signing + binding withdrawal", kind: "withdraw" },
    ]) {
      await openQuietReviewShell();
      const beforeReq = vault.state.reviewRequestsReceived;
      await page.evaluate(() => {
        window.__testArmTypeCSignHold();
        location.hash = `#device-review=${"YXR0ZW1wdC1icm93c2VyMQ"}`;
      });
      await page.evaluate(() => window.__testTypeCSignStarted);
      if (signHoldCase.kind === "replace") {
        vault.state.vaultBindingId = VAULT_BINDING_ID_2;
        await refreshAppliedAuthority(VAULT_BINDING_ID_2);
      } else {
        vault.state.includeSessionBinding = false;
        await refreshAppliedAuthority("");
      }
      await page.evaluate(() => window.__testReleaseTypeCSign());
      await page.locator("#device-review[data-state='refused']").waitFor();
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      await page.evaluate(() => window.__testRestoreTypeCHooks?.());
      if (vault.state.reviewRequestsReceived - beforeReq !== 0) {
        failures.push(`${signHoldCase.label} dispatched stale Type C proof (reqDelta=${vault.state.reviewRequestsReceived - beforeReq})`);
      }
    }

    // (c) Held /review response across same-generation same-device binding replacement,
    //     exact same-authority withdrawal, peer-origin-changed withdrawal, epoch-changed withdrawal,
    //     and an already-active defensive fencedPreview started before the older signed-in reply settles!
    for (const replyHoldCase of [
      { label: "held /review reply + same-generation binding replacement", kind: "replace", expectState: "refused" },
      { label: "held /review reply + same-generation binding withdrawal", kind: "withdraw", expectState: "fencedPrompt" },
      { label: "held /review reply + peer-origin changed without binding", kind: "withdraw_changed_origin", expectState: "refused" },
    ]) {
      await openQuietReviewShell();
      vault.state.holdNextReview = true;
      const revReqStarted = new Promise((resolve) => {
        vault.state.heldReviewRequested = resolve;
      });
      const heldRevResp = page.waitForResponse((r) => r.url().endsWith(`/v1/devices/attempts/${ATTEMPT_ID}/review`) && r.status() === 200);
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await revReqStarted;
      if (replyHoldCase.kind === "replace") {
        vault.state.vaultBindingId = VAULT_BINDING_ID_2;
        await refreshAppliedAuthority(VAULT_BINDING_ID_2);
      } else if (replyHoldCase.kind === "withdraw") {
        vault.state.includeSessionBinding = false;
        await refreshAppliedAuthority("");
      } else {
        vault.state.includeSessionBinding = false;
        vault.state.statusUiOriginOverride = "https://other-ui.example";
        await refreshAppliedAuthority("");
      }
      if (vault.state.releaseHeldReview) vault.state.releaseHeldReview();
      await heldRevResp;
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const domAfter = await page.locator("#device-review").innerText();
      const matchCountAfter = await page.locator("#device-match-number").count();
      const confirmCountAfter = await page.locator("#device-confirm-tap").count();
      const stateAfter = await page.locator("#device-review").getAttribute("data-state");
      await page.evaluate(() => window.__testRestoreTypeCHooks?.());
      if (
        domAfter.includes("HELD_CONFIRMER_LABEL_MUST_NOT_APPEAR") ||
        matchCountAfter !== 0 ||
        confirmCountAfter !== 0 ||
        stateAfter !== replyHoldCase.expectState
      ) {
        failures.push(`${replyHoldCase.label} failed to retire cleanly (state=${stateAfter}, expect=${replyHoldCase.expectState}, matchCount=${matchCountAfter}, confirmCount=${confirmCountAfter})`);
      }
    }

    // (c2) Held /review reply with changed global_signout_epoch AND no session_binding MUST end in refused, not fencedPrompt.
    {
      const savedFloorBeforeEpochWithdraw = await page.evaluate((vid) => localStorage.getItem(`scro.r21.authority_floor.${vid}`), VAULT_ID);
      await openQuietReviewShell();
      vault.state.holdNextReview = true;
      const revReqStarted = new Promise((resolve) => {
        vault.state.heldReviewRequested = resolve;
      });
      const heldRevResp = page.waitForResponse((r) => r.url().endsWith(`/v1/devices/attempts/${ATTEMPT_ID}/review`) && r.status() === 200);
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await revReqStarted;
      vault.state.includeSessionBinding = false;
      vault.state.globalSignoutEpoch = "8";
      await refreshAppliedAuthority("");
      if (vault.state.releaseHeldReview) vault.state.releaseHeldReview();
      await heldRevResp;
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const stateAfterEpochWithdraw = await page.locator("#device-review").getAttribute("data-state");
      const matchAfterEpochWithdraw = await page.locator("#device-match-number").count();
      await page.evaluate(({ vid, saved }) => {
        window.__testRestoreTypeCHooks?.();
        if (saved === null) localStorage.removeItem(`scro.r21.authority_floor.${vid}`);
        else localStorage.setItem(`scro.r21.authority_floor.${vid}`, saved);
      }, { vid: VAULT_ID, saved: savedFloorBeforeEpochWithdraw });
      if (stateAfterEpochWithdraw !== "refused" || matchAfterEpochWithdraw !== 0) {
        failures.push(`held /review reply + epoch-changed withdrawal misclassified as non-refused (state=${stateAfterEpochWithdraw}, matchCount=${matchAfterEpochWithdraw})`);
      }
    }

    // (c2b) Held /review reply + same-tuple binding replacement THEN withdrawal before the old reply settles
    //       MUST retire the pending loader on replacement -> final state refused, NOT fencedPrompt!
    {
      await openQuietReviewShell();
      vault.state.holdNextReview = true;
      const revReqStarted = new Promise((resolve) => {
        vault.state.heldReviewRequested = resolve;
      });
      const heldRevResp = page.waitForResponse((r) => r.url().endsWith(`/v1/devices/attempts/${ATTEMPT_ID}/review`) && r.status() === 200);
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await revReqStarted;
      // Step 1: same-tuple binding replacement -> retires pending loader immediately to refused!
      vault.state.vaultBindingId = VAULT_BINDING_ID_2;
      await refreshAppliedAuthority(VAULT_BINDING_ID_2);
      await page.locator("#device-review[data-state='refused']").waitFor();
      // Step 2: subsequent binding withdrawal while old /review is still held -> MUST stay refused!
      vault.state.includeSessionBinding = false;
      await refreshAppliedAuthority("");
      if (vault.state.releaseHeldReview) vault.state.releaseHeldReview();
      await heldRevResp;
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const stateAfterReplaceThenWithdraw = await page.locator("#device-review").getAttribute("data-state");
      const readTapAfterReplaceThenWithdraw = await page.locator("#device-review-read-tap").count();
      const matchAfterReplaceThenWithdraw = await page.locator("#device-match-number").count();
      await page.evaluate(() => window.__testRestoreTypeCHooks?.());
      if (
        stateAfterReplaceThenWithdraw !== "refused" ||
        readTapAfterReplaceThenWithdraw !== 0 ||
        matchAfterReplaceThenWithdraw !== 0
      ) {
        failures.push(`held /review reply + replacement then withdrawal fell back to withdrawal prompt (state=${stateAfterReplaceThenWithdraw}, readTap=${readTapAfterReplaceThenWithdraw}, matchCount=${matchAfterReplaceThenWithdraw})`);
      }
    }

    // (c3) Held /review reply settling AFTER defensive passkey-only preview is ALREADY active
    //      MUST NOT reset the defensive controller or overwrite fencedPreview with refused!
    {
      const savedFloorBeforeActiveDef = await page.evaluate((vid) => localStorage.getItem(`scro.r21.authority_floor.${vid}`), VAULT_ID);
      await openQuietReviewShell();
      vault.state.holdNextReview = true;
      const revReqStarted = new Promise((resolve) => {
        vault.state.heldReviewRequested = resolve;
      });
      const heldRevResp = page.waitForResponse((r) => r.url().endsWith(`/v1/devices/attempts/${ATTEMPT_ID}/review`) && r.status() === 200);
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await revReqStarted;
      vault.state.mode = "fenced";
      const fencedTransitionResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await fencedTransitionResp;
      await page.locator("#device-review-read-tap").waitFor({ state: "visible" });
      await page.locator("#device-review-read-tap").click();
      await page.locator("#device-stop-request").waitFor({ state: "visible" });
      if (vault.state.releaseHeldReview) vault.state.releaseHeldReview();
      await heldRevResp;
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const stateAfterActiveDef = await page.locator("#device-review").getAttribute("data-state");
      const stopBtnAfterActiveDef = await page.locator("#device-stop-request").count();
      const matchAfterActiveDef = await page.locator("#device-match-number").count();
      const domAfterActiveDef = await page.locator("#device-review").innerText();
      await page.evaluate(({ vid, saved }) => {
        window.__testRestoreTypeCHooks?.();
        if (saved === null) localStorage.removeItem(`scro.r21.authority_floor.${vid}`);
        else localStorage.setItem(`scro.r21.authority_floor.${vid}`, saved);
      }, { vid: VAULT_ID, saved: savedFloorBeforeActiveDef });
      if (
        stateAfterActiveDef !== "fencedPreview" ||
        stopBtnAfterActiveDef !== 1 ||
        matchAfterActiveDef !== 0 ||
        domAfterActiveDef.includes("HELD_CONFIRMER_LABEL_MUST_NOT_APPEAR")
      ) {
        failures.push(`late signed-in /review reply disturbed active defensive fencedPreview (state=${stateAfterActiveDef}, stopBtn=${stopBtnAfterActiveDef}, matchCount=${matchAfterActiveDef})`);
      }
    }

    // (e) Already-displayed signed-in review MUST synchronously clear confirmer fields on same-Vault
    //     binding replacement (to actionable refused) AND on withdrawal (to fencedPrompt)!
    for (const displayedCase of [
      { label: "displayed review + same-Vault binding replacement", kind: "replace", expectState: "refused" },
      { label: "displayed review + same-Vault binding withdrawal", kind: "withdraw", expectState: "fencedPrompt" },
    ]) {
      await openQuietReviewShell();
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await page.locator("#device-review[data-state='reviewing']").waitFor();
      await page.locator("#device-match-number").waitFor({ state: "visible" });
      if (displayedCase.kind === "replace") {
        vault.state.vaultBindingId = VAULT_BINDING_ID_2;
        await refreshAppliedAuthority(VAULT_BINDING_ID_2);
      } else {
        vault.state.includeSessionBinding = false;
        await refreshAppliedAuthority("");
      }
      await page.locator(`#device-review[data-state='${displayedCase.expectState}']`).waitFor();
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const domAfterDisp = await page.locator("#device-review").innerText();
      const matchAfterDisp = await page.locator("#device-match-number").count();
      const confirmAfterDisp = await page.locator("#device-confirm-tap").count();
      await page.evaluate(() => window.__testRestoreTypeCHooks?.());
      if (
        domAfterDisp.includes("HELD_CONFIRMER_LABEL_MUST_NOT_APPEAR") ||
        matchAfterDisp !== 0 ||
        confirmAfterDisp !== 0
      ) {
        failures.push(`${displayedCase.label} left stale confirmer fields (matchCount=${matchAfterDisp}, confirmCount=${confirmAfterDisp})`);
      }
    }

    // (f) Held Confirm ECDSA proof across same-Vault binding replacement AND withdrawal:
    //     MUST retire confirmer fields synchronously and dispatch ZERO stale device.enroll.confirm finish!
    for (const confirmHoldCase of [
      { label: "held Confirm proof + same-Vault binding replacement", kind: "replace", expectState: "refused" },
      { label: "held Confirm proof + same-Vault binding withdrawal", kind: "withdraw", expectState: "fencedPrompt" },
    ]) {
      await openQuietReviewShell();
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await page.locator("#device-review[data-state='reviewing']").waitFor();
      await page.locator("#device-match-number").fill("123456");
      const beforeConfirmAttempts = vault.state.confirmAttemptCalls;
      await page.evaluate(() => window.__testArmTypeCSignHold());
      await page.locator("#device-confirm-tap").click();
      await page.evaluate(() => window.__testTypeCSignStarted);
      if (confirmHoldCase.kind === "replace") {
        vault.state.vaultBindingId = VAULT_BINDING_ID_2;
        await refreshAppliedAuthority(VAULT_BINDING_ID_2);
      } else {
        vault.state.includeSessionBinding = false;
        await refreshAppliedAuthority("");
      }
      await page.locator(`#device-review[data-state='${confirmHoldCase.expectState}']`).waitFor();
      await page.evaluate(() => window.__testReleaseTypeCSign());
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const domAfterConfirmHold = await page.locator("#device-review").innerText();
      const matchAfterConfirmHold = await page.locator("#device-match-number").count();
      const confirmAfterConfirmHold = await page.locator("#device-confirm-tap").count();
      await page.evaluate(() => window.__testRestoreTypeCHooks?.());
      if (
        vault.state.confirmAttemptCalls - beforeConfirmAttempts !== 0 ||
        domAfterConfirmHold.includes("HELD_CONFIRMER_LABEL_MUST_NOT_APPEAR") ||
        matchAfterConfirmHold !== 0 ||
        confirmAfterConfirmHold !== 0
      ) {
        failures.push(`${confirmHoldCase.label} dispatched stale Confirm or kept confirmer fields (confirmDelta=${vault.state.confirmAttemptCalls - beforeConfirmAttempts}, matchCount=${matchAfterConfirmHold}, confirmCount=${confirmAfterConfirmHold})`);
      }
    }

    // (d) Unchanged-tuple positive control: same live binding succeeds cleanly.
    await openQuietReviewShell();
    const beforeUnchangedReq = vault.state.reviewRequestsReceived;
    const beforeUnchangedVer = vault.state.reviewProofsVerified;
    await page.evaluate((id) => {
      location.hash = `#device-review=${id}`;
    }, ATTEMPT_ID);
    await page.locator("#device-review[data-state='reviewing']").waitFor();
    const unchangedWatermark = await page.evaluate((k) => localStorage.getItem(k), watermarkKey);
    await page.evaluate(() => window.__testRestoreTypeCHooks?.());
    if (
      vault.state.reviewRequestsReceived - beforeUnchangedReq !== 1 ||
      vault.state.reviewProofsVerified - beforeUnchangedVer !== 1 ||
      unchangedWatermark !== "6"
    ) {
      failures.push(`unchanged-tuple Type C control failed (reqDelta=${vault.state.reviewRequestsReceived - beforeUnchangedReq}, verDelta=${vault.state.reviewProofsVerified - beforeUnchangedVer}, watermark=${JSON.stringify(unchangedWatermark)})`);
    }

    // (g) Rejected status withdraws usable authority, raises sequence floor so older held valid status
    //     cannot restore it, synchronously retires displayed review, refuses fresh protected reads from
    //     BOTH enforced and staged posture, and recovers on a newer valid status with watermark intact!
    // g1: from enforced with older held valid status + fresh protected read + recovery
    await openQuietReviewShell();
    await page.evaluate((id) => {
      location.hash = `#device-review=${id}`;
    }, ATTEMPT_ID);
    await page.locator("#device-review[data-state='reviewing']").waitFor();
    await page.locator("#device-match-number").waitFor({ state: "visible" });
    vault.state.holdNextStatusSnapshot = true;
    const heldOlderValidStarted = new Promise((resolve) => {
      vault.state.heldStatusStarted = resolve;
    });
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await heldOlderValidStarted;

    // Newer rejected status (overflowing 2^63 generation) arrives while older valid gen-6 status is held!
    vault.state.generation = "9223372036854775808";
    const beforeRejectEpoch = await page.evaluate(() => document.getElementById("device-review")?.dataset.authorityEpoch ?? "");
    const rejectedStatusResp = page.waitForResponse(async (r) => {
      if (!r.url().endsWith("/v1/status") || r.status() !== 200) return false;
      try {
        const j = await r.json();
        return j.enforcement_generation === "9223372036854775808";
      } catch {
        return false;
      }
    });
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await rejectedStatusResp;
    await page.waitForFunction(
      (prev) => {
        const el = document.getElementById("device-review");
        return el && el.dataset.authorityEpoch !== prev && el.dataset.vaultBindingId === "";
      },
      beforeRejectEpoch,
    );
    await page.locator("#device-review[data-state='refused']").waitFor();

    // Release older held valid gen-6 status: MUST NOT restore authority!
    const olderValidReleasedResp = page.waitForResponse(async (r) => {
      if (!r.url().endsWith("/v1/status") || r.status() !== 200) return false;
      try {
        const j = await r.json();
        return j.enforcement_generation === "6";
      } catch {
        return false;
      }
    });
    if (vault.state.releaseHeldStatus) vault.state.releaseHeldStatus();
    await olderValidReleasedResp;
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const bindingAfterOlderRelease = await page.evaluate(() => document.getElementById("device-review")?.dataset.vaultBindingId ?? "");

    // Fresh protected read BEFORE newer valid status arrives MUST refuse with zero dispatch!
    const beforeEnforcedRejectedAudit = vault.state.protectedApiRequestsReceived;
    const afterEnforcedAuditStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
    await afterEnforcedAuditStatus;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const wmAfterEnforcedReject = await page.evaluate((k) => localStorage.getItem(k), watermarkKey);
    const matchCountAfterReject = await page.locator("#device-match-number").count();
    if (
      bindingAfterOlderRelease !== "" ||
      vault.state.protectedApiRequestsReceived - beforeEnforcedRejectedAudit !== 0 ||
      wmAfterEnforcedReject !== "6" ||
      matchCountAfterReject !== 0
    ) {
      failures.push(`rejected enforced status failed to withdraw authority or fence older reply (binding=${JSON.stringify(bindingAfterOlderRelease)}, protectedDelta=${vault.state.protectedApiRequestsReceived - beforeEnforcedRejectedAudit}, wm=${JSON.stringify(wmAfterEnforcedReject)}, matchCount=${matchCountAfterReject})`);
    }

    // Incomplete, regressed, or legacy-shaped follow-up HTTP 200 status observations MUST NOT clear
    // the rejected-authority latch or unlock Type C / unsigned no_proof reads!
    for (const invalidFollowup of [
      { label: "missing enforcement_mode", apply: () => { vault.state.mode = "enforced"; vault.state.generation = "6"; vault.state.statusOmitMode = true; } },
      { label: "fenced missing global_signout_epoch", apply: () => { vault.state.mode = "fenced"; vault.state.generation = "6"; vault.state.statusOmitGlobalSignoutEpoch = true; } },
      { label: "enforced missing enforcement_generation", apply: () => { vault.state.mode = "enforced"; vault.state.statusOmitGeneration = true; } },
      { label: "regressed reset_pending gen 5 after enforced watermark 6", apply: () => { vault.state.mode = "reset_pending"; vault.state.generation = "5"; } },
      { label: "equal reset_pending gen 6 after enforced watermark 6", apply: () => { vault.state.mode = "reset_pending"; vault.state.generation = "6"; } },
      { label: "regressed fenced gen 5 after enforced watermark 6", apply: () => { vault.state.mode = "fenced"; vault.state.generation = "5"; } },
      { label: "legacy-shaped status dropping all R21 fields", apply: () => { vault.state.statusLegacyOnly = true; } },
    ]) {
      vault.state.statusOmitMode = false;
      vault.state.statusOmitGeneration = false;
      vault.state.statusOmitGlobalSignoutEpoch = false;
      vault.state.statusLegacyOnly = false;
      vault.state.mode = "enforced";
      vault.state.generation = "6";
      vault.state.globalSignoutEpoch = "7";
      invalidFollowup.apply();
      const beforeMalformedFollowupEpoch = await page.evaluate(() => document.getElementById("device-review")?.dataset.authorityEpoch ?? "");
      const malformedFollowupResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await malformedFollowupResp;
      await page.waitForFunction(
        (prev) => document.getElementById("device-review")?.dataset.authorityEpoch !== prev,
        beforeMalformedFollowupEpoch,
      );
      const beforeFollowupAudit = vault.state.protectedApiRequestsReceived;
      const afterFollowupAuditStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
      await afterFollowupAuditStatus;
      await page.waitForFunction(() => !document.body.classList.contains("busy"));
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      if (vault.state.protectedApiRequestsReceived - beforeFollowupAudit !== 0) {
        failures.push(`invalid follow-up (${invalidFollowup.label}) cleared rejected-authority latch (protectedDelta=${vault.state.protectedApiRequestsReceived - beforeFollowupAudit})`);
      }
    }
    vault.state.statusOmitMode = false;
    vault.state.statusOmitGeneration = false;
    vault.state.statusOmitGlobalSignoutEpoch = false;
    vault.state.statusLegacyOnly = false;
    vault.state.mode = "enforced";

    // Newer valid gen-6 status restores authority cleanly and allows signed review again!
    vault.state.generation = "6";
    vault.state.globalSignoutEpoch = "7";
    await refreshAppliedAuthority(VAULT_BINDING_ID);
    const beforeRecoverReq = vault.state.reviewRequestsReceived;
    const beforeRecoverVer = vault.state.reviewProofsVerified;
    await page.locator("#device-review button", { hasText: "Try again" }).click();
    await page.locator("#device-review[data-state='reviewing']").waitFor();
    const wmAfterRecover = await page.evaluate((k) => localStorage.getItem(k), watermarkKey);
    await page.evaluate(() => window.__testRestoreTypeCHooks?.());
    if (
      vault.state.reviewRequestsReceived - beforeRecoverReq !== 1 ||
      vault.state.reviewProofsVerified - beforeRecoverVer !== 1 ||
      wmAfterRecover !== "6"
    ) {
      failures.push(`recovery after rejected status failed (reqDelta=${vault.state.reviewRequestsReceived - beforeRecoverReq}, verDelta=${vault.state.reviewProofsVerified - beforeRecoverVer}, wm=${JSON.stringify(wmAfterRecover)})`);
    }

    // g2: fresh staged browser (zero persisted enforced watermarks or authority floors on this origin):
    //     (a) producer-shaped staged runtime fence (mode=fenced, generation=0, epoch=1) keeps protected reads
    //         closed while enabling v12 passkey-only preview and Stop,
    //     (b) producer identity-less fenced bootstrap (mode=fenced, empty vault_id) is classified as restricted/
    //         unavailable (never legacy) with zero protected dispatch,
    //     (c) established staged R21 page -> legacy-shaped status dropping all R21 fields MUST reject with
    //         zero protected dispatch, then recover on valid staged status, and
    //     (d) staged -> rejected enforced JSON-number generation 6 MUST NOT dispatch unsigned!
    const savedR21Storage = await page.evaluate(() => {
      const saved = [];
      for (let i = localStorage.length - 1; i >= 0; i -= 1) {
        const k = localStorage.key(i);
        if (k && (k.startsWith("scro.r21.origin_mark.") || k.startsWith("scro.r21.origin_clear.") || k.startsWith("scro.r21.enforced_gen.") || k.startsWith("scro.r21.authority_floor."))) {
          saved.push([k, localStorage.getItem(k)]);
          localStorage.removeItem(k);
        }
      }
      return saved;
    });
    const clearR21Storage = async () => {
      await page.evaluate(() => {
        for (let i = localStorage.length - 1; i >= 0; i -= 1) {
          const k = localStorage.key(i);
          if (k && (k.startsWith("scro.r21.origin_mark.") || k.startsWith("scro.r21.origin_clear.") || k.startsWith("scro.r21.enforced_gen.") || k.startsWith("scro.r21.authority_floor."))) {
            localStorage.removeItem(k);
          }
        }
      });
    };

    // (g2-a) Producer-shaped staged fence (mode=fenced, gen=0, epoch=1):
    //        - stale staged (0, 1) MUST NOT clear the observed fence,
    //        - protected reads remain closed,
    //        - warm passkey-only preview + held Stop retires cleanly on identity-less fence (zero Stop dispatch),
    //        - verified bound gen-0 fence restores passkey-only preview & Stop!
    resetStatusOverrides();
    vault.state.statusVaultIdOverride = "2".repeat(64);
    vault.state.mode = "staged";
    vault.state.generation = "0";
    vault.state.globalSignoutEpoch = "1";
    vault.state.signedOutStatus = true;
    vault.state.includeSessionBinding = false;
    await page.goto("about:blank");
    await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
    await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementMode === "staged");
    vault.state.mode = "fenced";
    const stagedFencedResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await stagedFencedResp;
    await page.waitForFunction(
      () =>
        document.getElementById("device-reset-view")?.dataset.enforcementMode === "fenced" &&
        document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "0",
    );
    // Equal-counter stale staged (0, 1) MUST NOT clear the observed runtime fence or reopen protected reads!
    const beforeStaleStagedEpoch = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.authorityEpoch ?? "");
    vault.state.mode = "staged";
    const staleStagedResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await staleStagedResp;
    await page.waitForFunction(
      (prev) => document.getElementById("device-reset-view")?.dataset.authorityEpoch !== prev,
      beforeStaleStagedEpoch,
    );
    const modeAfterStaleStaged = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.enforcementMode ?? "");
    const beforeStagedFenceProtected = vault.state.protectedApiRequestsReceived;
    const afterStaleStagedAuditStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
    await afterStaleStagedAuditStatus;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    // Restore valid repeat fenced (0, 1) -> protected reads stay closed while passkey-only preview opens!
    const beforeRepeatFencedEpoch = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.authorityEpoch ?? "");
    vault.state.mode = "fenced";
    const repeatFencedResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await repeatFencedResp;
    await page.waitForFunction(
      (prev) => document.getElementById("device-reset-view")?.dataset.authorityEpoch !== prev && document.getElementById("device-reset-view")?.dataset.enforcementMode === "fenced",
      beforeRepeatFencedEpoch,
    );
    const afterStagedFenceAuditStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
    await afterStagedFenceAuditStatus;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    const beforeStagedFenceStops = vault.state.stopVerifiedCount;
    await page.evaluate((id) => {
      location.hash = `#device-review=${id}`;
    }, ATTEMPT_ID);
    await page.locator("#device-review-read-tap").waitFor({ state: "visible" });
    await page.locator("#device-review-read-tap").click();
    await page.locator("#device-stop-request").waitFor({ state: "visible" });
    const stagedFenceMatchCount = await page.locator("#device-match-number").count();
    // Warm defensive preview + held Stop tap across identity-less fence MUST retire the old target with ZERO Stop dispatch!
    const beforeIdlessWarmStopAttempts = vault.state.stopAttemptCalls;
    await page.locator("#device-stop-request").click();
    await page.locator("#device-stop-tap").waitFor({ state: "visible" });
    await page.evaluate(() => {
      const origGet = navigator.credentials.get.bind(navigator.credentials);
      window.__testWarmStopTapStarted = new Promise((resolve) => {
        window.__testMarkWarmStopTapStarted = resolve;
      });
      const holdPromise = new Promise((resolve) => {
        window.__testReleaseWarmStopTap = resolve;
      });
      window.__testRestoreWarmStopTap = () => {
        navigator.credentials.get = origGet;
      };
      let heldOnce = false;
      navigator.credentials.get = async (opts) => {
        const cred = await origGet(opts);
        if (!heldOnce) {
          heldOnce = true;
          window.__testMarkWarmStopTapStarted?.();
          await holdPromise;
        }
        return cred;
      };
    });
    await page.locator("#device-stop-tap").click();
    await page.evaluate(() => window.__testWarmStopTapStarted);
    await page.locator("#device-review[data-state='stopping']").waitFor();
    vault.state.statusVaultIdOverride = "";
    const warmIdlessResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await warmIdlessResp;
    await page.locator("#device-review[data-state='refused']").waitFor();
    await page.evaluate(() => {
      window.__testReleaseWarmStopTap?.();
      window.__testRestoreWarmStopTap?.();
    });
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const warmIdlessStopDelta = vault.state.stopAttemptCalls - beforeIdlessWarmStopAttempts;
    // Recover ONLY under a verified bound gen-0 fence status -> preview & Stop resume cleanly!
    vault.state.statusVaultIdOverride = "2".repeat(64);
    vault.state.mode = "fenced";
    vault.state.generation = "0";
    vault.state.globalSignoutEpoch = "1";
    await page.locator("#device-review button", { hasText: "Try again" }).click();
    await page.locator("#device-review-read-tap").waitFor({ state: "visible" });
    await page.locator("#device-review-read-tap").click();
    await page.locator("#device-stop-request").waitFor({ state: "visible" });
    await page.locator("#device-stop-request").click();
    await page.locator("#device-stop-tap").waitFor({ state: "visible" });
    await page.locator("#device-stop-tap").click();
    await page.locator("#device-review[data-state='stopped']").waitFor();
    if (
      modeAfterStaleStaged !== "fenced" ||
      vault.state.protectedApiRequestsReceived - beforeStagedFenceProtected !== 0 ||
      stagedFenceMatchCount !== 0 ||
      warmIdlessStopDelta !== 0 ||
      vault.state.stopVerifiedCount - beforeStagedFenceStops !== 1
    ) {
      failures.push(`producer-shaped staged gen=0 fence or warm identity-less retirement failed (modeAfterStaleStaged=${modeAfterStaleStaged}, protectedDelta=${vault.state.protectedApiRequestsReceived - beforeStagedFenceProtected}, matchCount=${stagedFenceMatchCount}, warmIdlessStopDelta=${warmIdlessStopDelta}, stopDelta=${vault.state.stopVerifiedCount - beforeStagedFenceStops})`);
    }

    // (g2-b) Identity-less fenced bootstrap (mode=fenced, empty vault_id): restricted/unavailable, never legacy!
    await clearR21Storage();
    resetStatusOverrides();
    vault.state.statusVaultIdOverride = "";
    vault.state.mode = "fenced";
    vault.state.generation = "0";
    vault.state.globalSignoutEpoch = "0";
    vault.state.signedOutStatus = true;
    vault.state.includeSessionBinding = false;
    await page.goto("about:blank");
    await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
    await page.locator("#error").waitFor({ state: "visible" });
    const beforeIdlessFencedProtected = vault.state.protectedApiRequestsReceived;
    const afterIdlessAuditStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
    await afterIdlessAuditStatus;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    // Even if a later response drops all R21 fields, identity-less fenced bootstrap must NEVER downgrade to legacy!
    vault.state.statusLegacyOnly = true;
    const idlessLegacyResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await idlessLegacyResp;
    const afterIdlessLegacyAuditStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
    await afterIdlessLegacyAuditStatus;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    vault.state.statusLegacyOnly = false;
    await page.evaluate((id) => {
      location.hash = `#device-review=${id}`;
    }, ATTEMPT_ID);
    await page.locator("#device-review[data-state='refused']").waitFor();
    const idlessReviewErr = await page.locator("#device-review").innerText();
    if (
      vault.state.protectedApiRequestsReceived - beforeIdlessFencedProtected !== 0 ||
      !/fenced/i.test(idlessReviewErr)
    ) {
      failures.push(`identity-less fenced bootstrap failed closed check (protectedDelta=${vault.state.protectedApiRequestsReceived - beforeIdlessFencedProtected}, err=${JSON.stringify(idlessReviewErr)})`);
    }

    // (g2-c/d) Established staged R21 page -> legacy-shaped drop rejected, recovers on staged, then rejects JSON-number gen 6!
    await clearR21Storage();
    resetStatusOverrides();
    vault.state.statusVaultIdOverride = "2".repeat(64);
    vault.state.mode = "staged";
    vault.state.generation = "0";
    vault.state.globalSignoutEpoch = "1";
    vault.state.signedOutStatus = true;
    vault.state.includeSessionBinding = false;
    await page.goto("about:blank");
    await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
    await page.waitForFunction(() => document.getElementById("device-review")?.dataset.authorityEpoch !== undefined);
    const beforeStagedLegacyEpoch = await page.evaluate(() => document.getElementById("device-review")?.dataset.authorityEpoch ?? "");
    vault.state.statusLegacyOnly = true;
    const stagedLegacyResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await stagedLegacyResp;
    await page.waitForFunction(
      (prev) => document.getElementById("device-review")?.dataset.authorityEpoch !== prev,
      beforeStagedLegacyEpoch,
    );
    const beforeStagedLegacyAudit = vault.state.protectedApiRequestsReceived;
    const afterStagedLegacyAuditStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
    await afterStagedLegacyAuditStatus;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    if (vault.state.protectedApiRequestsReceived - beforeStagedLegacyAudit !== 0) {
      failures.push(`established staged R21 page accepted legacy-shaped status dropping R21 fields (protectedDelta=${vault.state.protectedApiRequestsReceived - beforeStagedLegacyAudit})`);
    }
    vault.state.statusLegacyOnly = false;
    const beforeStagedRecoverEpoch = await page.evaluate(() => document.getElementById("device-review")?.dataset.authorityEpoch ?? "");
    const stagedRecoverResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await stagedRecoverResp;
    await page.waitForFunction(
      (prev) => document.getElementById("device-review")?.dataset.authorityEpoch !== prev,
      beforeStagedRecoverEpoch,
    );
    const beforeStagedRejectEpoch = await page.evaluate(() => document.getElementById("device-review")?.dataset.authorityEpoch ?? "");
    vault.state.mode = "enforced";
    vault.state.statusGenerationRawOverride = 6;
    const stagedRejectResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await stagedRejectResp;
    await page.waitForFunction(
      (prev) => document.getElementById("device-review")?.dataset.authorityEpoch !== prev,
      beforeStagedRejectEpoch,
    );
    const beforeStagedRejectedAudit = vault.state.protectedApiRequestsReceived;
    const afterStagedAuditStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
    await afterStagedAuditStatus;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    if (vault.state.protectedApiRequestsReceived - beforeStagedRejectedAudit !== 0) {
      failures.push(`staged -> rejected enforced JSON-number generation dispatched unsigned protected read (protectedDelta=${vault.state.protectedApiRequestsReceived - beforeStagedRejectedAudit})`);
    }
    await clearR21Storage();
    await page.evaluate((entries) => {
      for (const [k, v] of entries) {
        if (v !== null) localStorage.setItem(k, v);
      }
    }, savedR21Storage);

    // (h) Held Stop tap during `stopping` across same-Vault binding replacement:
    //     MUST transition cleanly via sessionChanged -> refused with zero pageErrors, actionable Try again,
    //     and ZERO device.enroll.stop dispatch using the retired target!
    await openQuietReviewShell();
    await page.evaluate((id) => {
      location.hash = `#device-review=${id}`;
    }, ATTEMPT_ID);
    await page.locator("#device-review[data-state='reviewing']").waitFor();
    await page.locator("#device-stop-request").click();
    await page.locator("#device-stop-tap").waitFor();
    const beforeStoppingReplaceAttempts = vault.state.stopAttemptCalls;
    await page.evaluate(() => {
      const origGet = navigator.credentials.get.bind(navigator.credentials);
      window.__testStopTapStarted = new Promise((resolve) => {
        window.__testMarkStopTapStarted = resolve;
      });
      const holdPromise = new Promise((resolve) => {
        window.__testReleaseStopTap = resolve;
      });
      window.__testRestoreStopTap = () => {
        navigator.credentials.get = origGet;
      };
      let heldOnce = false;
      navigator.credentials.get = async (opts) => {
        const cred = await origGet(opts);
        if (!heldOnce) {
          heldOnce = true;
          window.__testMarkStopTapStarted?.();
          await holdPromise;
        }
        return cred;
      };
    });
    await page.locator("#device-stop-tap").click();
    await page.evaluate(() => window.__testStopTapStarted);
    await page.locator("#device-review[data-state='stopping']").waitFor();
    vault.state.vaultBindingId = VAULT_BINDING_ID_2;
    await refreshAppliedAuthority(VAULT_BINDING_ID_2);
    await page.locator("#device-review[data-state='refused']").waitFor();
    await page.evaluate(() => {
      window.__testReleaseStopTap?.();
      window.__testRestoreStopTap?.();
      window.__testRestoreTypeCHooks?.();
    });
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const tryAgainEnabled = await page.locator("#device-review button", { hasText: "Try again" }).isEnabled();
    if (!tryAgainEnabled || vault.state.stopAttemptCalls - beforeStoppingReplaceAttempts !== 0) {
      failures.push(`held stopping across same-Vault replacement stranded or dispatched Stop (tryAgainEnabled=${tryAgainEnabled}, stopDelta=${vault.state.stopAttemptCalls - beforeStoppingReplaceAttempts})`);
    }

    // (i) Failing already-started background dashboard read MUST NOT steal focus to #error during review!
    resetStatusOverrides();
    vault.state.mode = "enforced";
    vault.state.vaultState = "unlocked";
    vault.state.generation = "6";
    vault.state.deviceRevocationVersion = "2";
    vault.state.globalSignoutEpoch = "7";
    vault.state.signedOutStatus = false;
    vault.state.holdNextPasskeyOffers = true;
    const heldOffersStarted = new Promise((resolve) => {
      vault.state.heldPasskeyOffersStarted = resolve;
    });
    const heldOffersResp = page.waitForResponse((r) => r.url().endsWith("/v1/passkey-offers") && r.status() === 500);
    await page.goto("about:blank");
    await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
    await heldOffersStarted;
    await page.evaluate((id) => {
      location.hash = `#device-review=${id}`;
    }, ATTEMPT_ID);
    await page.locator("#device-review[data-state='reviewing']").waitFor();
    await page.locator("#device-match-number").focus();
    if (vault.state.releaseHeldPasskeyOffers) vault.state.releaseHeldPasskeyOffers();
    await heldOffersResp;
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const activeAfterBgDashboardFail = await page.evaluate(() => document.activeElement?.id ?? "");
    const errorHiddenAfterBgDashboardFail = await page.locator("#error").isHidden();
    if (activeAfterBgDashboardFail !== "device-match-number" || !errorHiddenAfterBgDashboardFail) {
      failures.push(`failing background dashboard read stole focus during review (active=${activeAfterBgDashboardFail}, errorHidden=${errorHiddenAfterBgDashboardFail})`);
    }

    // (j) Terminal review states (`alreadyEnded` and `stopped`) MUST retire cached authority cleanly
    //     on later binding replacement AND rejected status without throwing or losing the terminal view!
    await openQuietReviewShell();
    vault.state.reviewStatusOverride = "expired";
    await page.evaluate((id) => {
      location.hash = `#device-review=${id}`;
    }, ATTEMPT_ID);
    await page.locator("#device-review[data-state='alreadyEnded']").waitFor();
    vault.state.vaultBindingId = VAULT_BINDING_ID_2;
    await refreshAppliedAuthority(VAULT_BINDING_ID_2);
    const beforeEndedRejectEpoch = await page.evaluate(() => document.getElementById("device-review")?.dataset.authorityEpoch ?? "");
    vault.state.generation = "9223372036854775808";
    const endedRejectResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await endedRejectResp;
    await page.waitForFunction(
      (prev) => document.getElementById("device-review")?.dataset.authorityEpoch !== prev,
      beforeEndedRejectEpoch,
    );
    const stateAfterEndedEvents = await page.locator("#device-review").getAttribute("data-state");
    await page.evaluate(() => window.__testRestoreTypeCHooks?.());
    if (stateAfterEndedEvents !== "alreadyEnded") {
      failures.push(`terminal alreadyEnded review did not survive replacement/rejection cleanly (state=${stateAfterEndedEvents})`);
    }

    await openQuietReviewShell();
    await page.evaluate((id) => {
      location.hash = `#device-review=${id}`;
    }, ATTEMPT_ID);
    await page.locator("#device-review[data-state='reviewing']").waitFor();
    await page.locator("#device-stop-request").click();
    await page.locator("#device-stop-tap").waitFor();
    await page.locator("#device-stop-tap").click();
    await page.locator("#device-review[data-state='stopped']").waitFor();
    vault.state.vaultBindingId = VAULT_BINDING_ID_2;
    await refreshAppliedAuthority(VAULT_BINDING_ID_2);
    const beforeStoppedRejectEpoch = await page.evaluate(() => document.getElementById("device-review")?.dataset.authorityEpoch ?? "");
    vault.state.generation = "9223372036854775808";
    const stoppedRejectResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await stoppedRejectResp;
    await page.waitForFunction(
      (prev) => document.getElementById("device-review")?.dataset.authorityEpoch !== prev,
      beforeStoppedRejectEpoch,
    );
    const stateAfterStoppedEvents = await page.locator("#device-review").getAttribute("data-state");
    await page.evaluate(() => window.__testRestoreTypeCHooks?.());
    if (stateAfterStoppedEvents !== "stopped") {
      failures.push(`terminal stopped review did not survive replacement/rejection cleanly (state=${stateAfterStoppedEvents})`);
    }

    // (i2) Failing already-started background dashboard read MUST NOT steal focus from #device-reset-code after reset opens!
    resetStatusOverrides();
    vault.state.mode = "enforced";
    vault.state.vaultState = "unlocked";
    vault.state.generation = "6";
    vault.state.deviceRevocationVersion = "2";
    vault.state.globalSignoutEpoch = "7";
    vault.state.signedOutStatus = false;
    vault.state.holdNextPasskeyOffers = true;
    const heldOffersResetStarted = new Promise((resolve) => {
      vault.state.heldPasskeyOffersStarted = resolve;
    });
    const heldOffersResetResp = page.waitForResponse((r) => r.url().endsWith("/v1/passkey-offers") && r.status() === 500);
    await page.goto("about:blank");
    await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
    await heldOffersResetStarted;
    vault.state.mode = "reset_pending";
    vault.state.generation = "7";
    vault.state.globalSignoutEpoch = "8";
    vault.state.vaultState = "locked";
    vault.state.signedOutStatus = true;
    const resetOpenedStatusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await resetOpenedStatusResp;
    await page.locator("#device-reset-view").waitFor({ state: "visible" });
    await page.locator("#device-reset-code").focus();
    if (vault.state.releaseHeldPasskeyOffers) vault.state.releaseHeldPasskeyOffers();
    await heldOffersResetResp;
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const activeAfterBgDashboardResetFail = await page.evaluate(() => document.activeElement?.id ?? "");
    const errorHiddenAfterBgDashboardResetFail = await page.locator("#error").isHidden();
    if (activeAfterBgDashboardResetFail !== "device-reset-code" || !errorHiddenAfterBgDashboardResetFail) {
      failures.push(`failing background dashboard read stole focus during reset_pending (active=${activeAfterBgDashboardResetFail}, errorHidden=${errorHiddenAfterBgDashboardResetFail})`);
    }

    // (g3) Latest accepted same-Vault authority floor across reset_pending:
    //      after enforced (6, 7) -> valid reset_pending (8, 9), identical (8, 9) stays valid,
    //      while regressed pending (7, 8) and same-generation epoch regression (8, 8) (as well as
    //      overflow 2^63, regressed gen 5/6, missing epoch, and legacy-shaped status) MUST refuse
    //      with ZERO reset_code dispatch; valid recovery on (8, 9) resumes challenge dispatch, and
    //      same-generation pending->enforced (8, 9) advances enforced watermark cleanly to 8!
    resetStatusOverrides();
    vault.state.mode = "reset_pending";
    vault.state.generation = "8";
    vault.state.globalSignoutEpoch = "9";
    vault.state.vaultState = "locked";
    vault.state.signedOutStatus = true;
    vault.state.includeSessionBinding = false;
    await page.goto("about:blank");
    await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
    await page.locator("#device-reset-view").waitFor({ state: "visible" });
    // Identical pending (8, 9) observation stays valid (no rejection).
    const identicalPendingResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await identicalPendingResp;
    await page.waitForFunction(
      () =>
        document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "8" &&
        document.getElementById("device-reset-view")?.dataset.globalSignoutEpoch === "9",
    );
    for (const resetInvalidCase of [
      { label: "overflow generation 2^63", apply: () => { vault.state.generation = "9223372036854775808"; } },
      { label: "regressed reset_pending (7, 8) after accepted pending (8, 9)", apply: () => { vault.state.generation = "7"; vault.state.globalSignoutEpoch = "8"; } },
      { label: "generation-only regression reset_pending (7, 9) after accepted pending (8, 9)", apply: () => { vault.state.generation = "7"; vault.state.globalSignoutEpoch = "9"; } },
      { label: "same-generation epoch regression reset_pending (8, 8) after (8, 9)", apply: () => { vault.state.generation = "8"; vault.state.globalSignoutEpoch = "8"; } },
      { label: "regressed reset_pending gen 5 after enforced watermark 6", apply: () => { vault.state.generation = "5"; vault.state.globalSignoutEpoch = "9"; } },
      { label: "equal reset_pending gen 6 after enforced watermark 6", apply: () => { vault.state.generation = "6"; vault.state.globalSignoutEpoch = "9"; } },
      { label: "reset_pending gen 8 missing global_signout_epoch", apply: () => { vault.state.generation = "8"; vault.state.statusOmitGlobalSignoutEpoch = true; } },
      { label: "legacy-shaped status dropping all R21 fields", apply: () => { vault.state.statusLegacyOnly = true; } },
    ]) {
      vault.state.statusOmitGlobalSignoutEpoch = false;
      vault.state.statusLegacyOnly = false;
      vault.state.mode = "reset_pending";
      vault.state.generation = "8";
      vault.state.globalSignoutEpoch = "9";
      resetInvalidCase.apply();
      const beforeResetRejectEpoch = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.authorityEpoch ?? "");
      const resetRejectedStatusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await resetRejectedStatusResp;
      await page.waitForFunction(
        (prev) => document.getElementById("device-reset-view")?.dataset.authorityEpoch !== prev,
        beforeResetRejectEpoch,
      );
      const beforeRejectedResetChallenges = vault.state.resetChallengeReceivedCalls;
      const afterRejectedResetSubmitStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.locator("#device-reset-code").fill(vault.state.resetCode);
      await page.locator("#device-reset-enroll-submit").click();
      await afterRejectedResetSubmitStatus;
      await page.waitForFunction(() => !document.body.classList.contains("busy"));
      await page.locator("#error").waitFor({ state: "visible" });
      const rejectedResetErr = await page.locator("#error").innerText();
      if (
        vault.state.resetChallengeReceivedCalls - beforeRejectedResetChallenges !== 0 ||
        !/authority was rejected/i.test(rejectedResetErr)
      ) {
        failures.push(`fresh reset submission during rejected authority (${resetInvalidCase.label}) dispatched reset_code (chDelta=${vault.state.resetChallengeReceivedCalls - beforeRejectedResetChallenges}, err=${JSON.stringify(rejectedResetErr)})`);
      }
    }
    // Recover with valid reset_pending (8, 9) -> reset challenge dispatches cleanly again!
    vault.state.statusOmitGlobalSignoutEpoch = false;
    vault.state.statusLegacyOnly = false;
    vault.state.mode = "reset_pending";
    vault.state.generation = "8";
    vault.state.globalSignoutEpoch = "9";
    const beforeResetRecoverEpoch = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.authorityEpoch ?? "");
    const resetRecoverStatusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await resetRecoverStatusResp;
    await page.waitForFunction(
      (prev) =>
        document.getElementById("device-reset-view")?.dataset.authorityEpoch !== prev &&
        document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "8" &&
        document.getElementById("device-reset-view")?.dataset.globalSignoutEpoch === "9",
      beforeResetRecoverEpoch,
    );
    vault.state.redirectNextResetChallenge = true;
    const beforeRecoveredResetChallenges = vault.state.resetChallengeReceivedCalls;
    await page.locator("#device-reset-code").fill(vault.state.resetCode);
    await page.locator("#device-reset-enroll-submit").click();
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    if (vault.state.resetChallengeReceivedCalls - beforeRecoveredResetChallenges !== 1) {
      failures.push(`reset recovery after validated reset_pending (8, 9) did not resume challenge dispatch (chDelta=${vault.state.resetChallengeReceivedCalls - beforeRecoveredResetChallenges})`);
    }
    // Real pending-to-enforced transition at the same generation/epoch (8, 9) passes and advances watermark to 8!
    vault.state.mode = "enforced";
    vault.state.generation = "8";
    vault.state.globalSignoutEpoch = "9";
    const stepBEnforcedResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await stepBEnforcedResp;
    await page.waitForFunction(
      () =>
        document.getElementById("device-reset-view")?.dataset.enforcementMode === "enforced" &&
        document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "8",
    );
    const wmAfterSameGenEnforced = await page.evaluate((k) => localStorage.getItem(k), watermarkKey);
    if (wmAfterSameGenEnforced !== "8") {
      failures.push(`same-generation pending->enforced (8, 9) did not advance enforced watermark to 8 (wm=${JSON.stringify(wmAfterSameGenEnforced)})`);
    }

    // (g4) Equal-counter stale enforced after runtime fence:
    //      enforced (8, 9) -> fenced (8, 9) -> stale enforced (8, 9) MUST refuse and preserve the fence
    //      with zero protected reads; recovery succeeds only after advancing via reset_pending (9, 10) -> enforced (9, 10)!
    vault.state.mode = "fenced";
    vault.state.generation = "8";
    vault.state.globalSignoutEpoch = "9";
    const enforcedFenceResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await enforcedFenceResp;
    await page.waitForFunction(
      () =>
        document.getElementById("device-reset-view")?.dataset.enforcementMode === "fenced" &&
        document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "8",
    );
    const beforeStaleEnforcedEpoch = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.authorityEpoch ?? "");
    vault.state.mode = "enforced";
    vault.state.signedOutStatus = false;
    vault.state.includeSessionBinding = true;
    const staleEnforcedResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await staleEnforcedResp;
    await page.waitForFunction(
      (prev) => document.getElementById("device-reset-view")?.dataset.authorityEpoch !== prev,
      beforeStaleEnforcedEpoch,
    );
    const modeAfterStaleEnforced = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.enforcementMode ?? "");
    const beforeStaleEnforcedAudit = vault.state.auditRequestsReceived;
    const afterStaleEnforcedAuditStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
    await afterStaleEnforcedAuditStatus;
    await page.waitForFunction(() => !document.body.classList.contains("busy"));
    if (
      modeAfterStaleEnforced !== "fenced" ||
      vault.state.auditRequestsReceived - beforeStaleEnforcedAudit !== 0
    ) {
      failures.push(`stale enforced (8, 9) cleared runtime fence (mode=${modeAfterStaleEnforced}, auditDelta=${vault.state.auditRequestsReceived - beforeStaleEnforcedAudit})`);
    }
    // Valid recovery: Step A reset_pending (9, 10) -> Step B enforced (9, 10).
    vault.state.mode = "reset_pending";
    vault.state.generation = "9";
    vault.state.globalSignoutEpoch = "10";
    vault.state.signedOutStatus = true;
    const g9PendingResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await g9PendingResp;
    await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "9");
    vault.state.mode = "enforced";
    vault.state.vaultState = "unlocked";
    vault.state.signedOutStatus = false;
    vault.state.includeSessionBinding = true;
    vault.state.vaultBindingId = VAULT_BINDING_ID;
    const g9EnforcedResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await g9EnforcedResp;
    await page.waitForFunction(
      () =>
        document.getElementById("device-reset-view")?.dataset.enforcementMode === "enforced" &&
        document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "9",
    );

    // (g5) Real two-tab shared-origin authority floor controls:
    //      a sibling tab advancing global_signout_epoch or enforcement_generation MUST retire:
    //      (a) held Type C proof preparation in Tab 1 (zero ECDSA signs, zero /review dispatch),
    //      (b) fresh protected read from stale Tab 1 (zero /v1/audit dispatch),
    //      (c) held signed-in /review reply in Tab 1 (zero confirmer publication),
    //      (d) held Confirm tap in Tab 1 (zero device.enroll.confirm dispatch)!
    const tab2 = await context.newPage();
    try {
      const openTab1At = async (gen, epoch) => {
        resetStatusOverrides();
        vault.state.mode = "enforced";
        vault.state.vaultState = "unlocked";
        vault.state.generation = gen;
        vault.state.deviceRevocationVersion = "2";
        vault.state.globalSignoutEpoch = epoch;
        vault.state.signedOutStatus = true;
        await page.goto("about:blank");
        await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
        await page.waitForFunction(() => document.getElementById("device-review")?.dataset.authorityEpoch !== undefined);
        vault.state.signedOutStatus = false;
        await installTypeCHoldHooks();
      };

      // (g5-a) Held Type C key load in Tab 1 while Tab 2 advances epoch (9, 10) -> (9, 11).
      await openTab1At("9", "10");
      const beforeTab2HoldKeyReqs = vault.state.reviewRequestsReceived;
      await page.evaluate((id) => {
        window.__testEcdsaSignCount = 0;
        window.__testArmIdbHold();
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await page.evaluate(() => window.__testIdbStarted);
      vault.state.globalSignoutEpoch = "11";
      vault.state.signedOutStatus = true;
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.globalSignoutEpoch === "11");
      vault.state.signedOutStatus = false;
      await page.evaluate(() => window.__testReleaseIdbOpen());
      await page.locator("#device-review[data-state='refused']").waitFor();
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const tab1SignsAfterTab2Epoch = await page.evaluate(() => window.__testEcdsaSignCount);
      await page.evaluate(() => window.__testRestoreTypeCHooks?.());
      if (tab1SignsAfterTab2Epoch !== 0 || vault.state.reviewRequestsReceived - beforeTab2HoldKeyReqs !== 0) {
        failures.push(`two-tab epoch advance during held key load still signed/dispatched (signs=${tab1SignsAfterTab2Epoch}, reqDelta=${vault.state.reviewRequestsReceived - beforeTab2HoldKeyReqs})`);
      }

      // (g5-b) Fresh protected read from stale Tab 1 (at 9, 11) after Tab 2 advances epoch to (9, 12).
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "9";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "11";
      vault.state.signedOutStatus = false;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await page.waitForFunction(() => !document.body.classList.contains("busy") && document.getElementById("device-reset-view")?.dataset.globalSignoutEpoch === "11");
      vault.state.globalSignoutEpoch = "12";
      vault.state.signedOutStatus = true;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.globalSignoutEpoch === "12");
      const beforeStaleTab1Audit = vault.state.auditRequestsReceived;
      const afterStaleTab1AuditStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
      await afterStaleTab1AuditStatus;
      await page.waitForFunction(() => !document.body.classList.contains("busy"));
      if (vault.state.auditRequestsReceived - beforeStaleTab1Audit !== 0) {
        failures.push(`stale Tab 1 dispatched fresh protected read after Tab 2 epoch advance (auditDelta=${vault.state.auditRequestsReceived - beforeStaleTab1Audit})`);
      }

      // (g5-c) Held signed-in /review reply in Tab 1 (at 9, 12) while Tab 2 advances generation to (10, 13).
      await openTab1At("9", "12");
      vault.state.holdNextReview = true;
      const tab1HeldRevStarted = new Promise((resolve) => {
        vault.state.heldReviewRequested = resolve;
      });
      const tab1HeldRevResp = page.waitForResponse((r) => r.url().endsWith(`/v1/devices/attempts/${ATTEMPT_ID}/review`) && r.status() === 200);
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await tab1HeldRevStarted;
      vault.state.generation = "10";
      vault.state.globalSignoutEpoch = "13";
      vault.state.signedOutStatus = true;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "10");
      vault.state.signedOutStatus = false;
      if (vault.state.releaseHeldReview) vault.state.releaseHeldReview();
      await tab1HeldRevResp;
      await page.locator("#device-review[data-state='refused']").waitFor();
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const tab1DomAfterGenAdvance = await page.locator("#device-review").innerText();
      const tab1MatchCountAfterGenAdvance = await page.locator("#device-match-number").count();
      await page.evaluate(() => window.__testRestoreTypeCHooks?.());
      if (tab1DomAfterGenAdvance.includes("HELD_CONFIRMER_LABEL_MUST_NOT_APPEAR") || tab1MatchCountAfterGenAdvance !== 0) {
        failures.push(`held signed-in /review reply published after Tab 2 generation advance (matchCount=${tab1MatchCountAfterGenAdvance})`);
      }

      // (g5-d) Held Confirm tap in Tab 1 (at 10, 13) while Tab 2 advances epoch to (10, 14).
      await openTab1At("10", "13");
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await page.locator("#device-review[data-state='reviewing']").waitFor();
      await page.locator("#device-match-number").fill("123456");
      const beforeTab2ConfirmAttempts = vault.state.confirmAttemptCalls;
      await page.evaluate(() => {
        const origGet = navigator.credentials.get.bind(navigator.credentials);
        window.__testTab1ConfirmStarted = new Promise((resolve) => {
          window.__testMarkTab1ConfirmStarted = resolve;
        });
        const holdPromise = new Promise((resolve) => {
          window.__testReleaseTab1Confirm = resolve;
        });
        window.__testRestoreTab1Confirm = () => {
          navigator.credentials.get = origGet;
        };
        let heldOnce = false;
        navigator.credentials.get = async (opts) => {
          const cred = await origGet(opts);
          if (!heldOnce) {
            heldOnce = true;
            window.__testMarkTab1ConfirmStarted?.();
            await holdPromise;
          }
          return cred;
        };
      });
      await page.locator("#device-confirm-tap").click();
      await page.evaluate(() => window.__testTab1ConfirmStarted);
      vault.state.globalSignoutEpoch = "14";
      vault.state.signedOutStatus = true;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.globalSignoutEpoch === "14");
      await page.locator("#device-review[data-state='refused']").waitFor();
      await page.evaluate(() => {
        window.__testReleaseTab1Confirm?.();
        window.__testRestoreTab1Confirm?.();
        window.__testRestoreTypeCHooks?.();
      });
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      if (vault.state.confirmAttemptCalls - beforeTab2ConfirmAttempts !== 0) {
        failures.push(`held Confirm tap in Tab 1 dispatched after Tab 2 epoch advance (confirmDelta=${vault.state.confirmAttemptCalls - beforeTab2ConfirmAttempts})`);
      }

      // (g5-e) Two-tab held ordinary protected /v1/audit reply discarded after Tab 2 advances epoch (10, 14) -> (10, 15)!
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "10";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "14";
      vault.state.signedOutStatus = false;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await page.waitForFunction(() => !document.body.classList.contains("busy") && document.getElementById("device-reset-view")?.dataset.globalSignoutEpoch === "14");
      vault.state.holdNextAudit = true;
      const tab1HeldAuditStarted = new Promise((resolve) => {
        vault.state.heldAuditStarted = resolve;
      });
      const tab1HeldAuditResp = page.waitForResponse((r) => r.url().includes("/v1/audit") && r.status() === 200);
      await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
      await tab1HeldAuditStarted;
      vault.state.globalSignoutEpoch = "15";
      vault.state.signedOutStatus = true;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.globalSignoutEpoch === "15");
      if (vault.state.releaseHeldAudit) vault.state.releaseHeldAudit();
      await tab1HeldAuditResp;
      await page.waitForFunction(() => !document.body.classList.contains("busy"));
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const auditHtmlAfterTab2Advance = await page.locator("#audit-list").innerText();
      if (auditHtmlAfterTab2Advance.includes("HELD_STALE_AUDIT_MUST_NOT_PUBLISH")) {
        failures.push("held ordinary /v1/audit reply published after sibling tab advanced epoch");
      }

      // (g5-f) Identified same-Vault Fence advance retires held passkey-only preview AND warm held Stop,
      //        while repeat identical fenced refresh preserves preview & Stop!
      resetStatusOverrides();
      vault.state.mode = "fenced";
      vault.state.vaultState = "locked";
      vault.state.generation = "10";
      vault.state.globalSignoutEpoch = "15";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/#device-review=${ATTEMPT_ID}`, { waitUntil: "load" });
      await page.locator("#device-review-read-tap").waitFor({ state: "visible" });
      // (1) Held passkey-only preview reply across identified Fence advance (10, 15) -> (10, 16): MUST NOT publish!
      vault.state.holdNextPasskeyReview = true;
      const heldFencePreviewStarted = new Promise((resolve) => {
        vault.state.heldPasskeyReviewRequested = resolve;
      });
      const heldFencePreviewResp = page.waitForResponse((r) => r.url().endsWith("/v1/actions") && r.status() === 200);
      await page.locator("#device-review-read-tap").click();
      await heldFencePreviewStarted;
      vault.state.globalSignoutEpoch = "16";
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.globalSignoutEpoch === "16");
      await page.locator("#device-review[data-state='refused']").waitFor();
      if (vault.state.releaseHeldPasskeyReview) vault.state.releaseHeldPasskeyReview();
      await heldFencePreviewResp;
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const stateAfterHeldFenceAdvance = await page.locator("#device-review").getAttribute("data-state");
      const stopBtnAfterHeldFenceAdvance = await page.locator("#device-stop-request").count();
      if (stateAfterHeldFenceAdvance !== "refused" || stopBtnAfterHeldFenceAdvance !== 0) {
        failures.push(`held passkey-only preview published after identified Fence advance (state=${stateAfterHeldFenceAdvance}, stopBtn=${stopBtnAfterHeldFenceAdvance})`);
      }
      // (2) Warm preview on (10, 16) + held Stop tap across identified Fence advance (10, 16) -> (10, 17): ZERO Stop dispatch!
      await page.locator("#device-review button", { hasText: "Try again" }).click();
      await page.locator("#device-review-read-tap").waitFor({ state: "visible" });
      await page.locator("#device-review-read-tap").click();
      await page.locator("#device-stop-request").waitFor({ state: "visible" });
      const beforeIdentifiedFenceStopAttempts = vault.state.stopAttemptCalls;
      await page.locator("#device-stop-request").click();
      await page.locator("#device-stop-tap").waitFor({ state: "visible" });
      await page.evaluate(() => {
        const origGet = navigator.credentials.get.bind(navigator.credentials);
        window.__testFenceAdvanceStopStarted = new Promise((resolve) => {
          window.__testMarkFenceAdvanceStopStarted = resolve;
        });
        const holdPromise = new Promise((resolve) => {
          window.__testReleaseFenceAdvanceStop = resolve;
        });
        window.__testRestoreFenceAdvanceStop = () => {
          navigator.credentials.get = origGet;
        };
        let heldOnce = false;
        navigator.credentials.get = async (opts) => {
          const cred = await origGet(opts);
          if (!heldOnce) {
            heldOnce = true;
            window.__testMarkFenceAdvanceStopStarted?.();
            await holdPromise;
          }
          return cred;
        };
      });
      await page.locator("#device-stop-tap").click();
      await page.evaluate(() => window.__testFenceAdvanceStopStarted);
      await page.locator("#device-review[data-state='stopping']").waitFor();
      vault.state.globalSignoutEpoch = "17";
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.globalSignoutEpoch === "17");
      await page.locator("#device-review[data-state='refused']").waitFor();
      await page.evaluate(() => {
        window.__testReleaseFenceAdvanceStop?.();
        window.__testRestoreFenceAdvanceStop?.();
      });
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      if (vault.state.stopAttemptCalls - beforeIdentifiedFenceStopAttempts !== 0) {
        failures.push(`held Stop dispatched after identified same-Vault Fence advance (stopDelta=${vault.state.stopAttemptCalls - beforeIdentifiedFenceStopAttempts})`);
      }
      // (3) Fresh preview under current (10, 17) survives repeat identical fenced (10, 17) refresh and Stop succeeds!
      await page.locator("#device-review button", { hasText: "Try again" }).click();
      await page.locator("#device-review-read-tap").waitFor({ state: "visible" });
      await page.locator("#device-review-read-tap").click();
      await page.locator("#device-stop-request").waitFor({ state: "visible" });
      const repeatCurrentFenceResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await repeatCurrentFenceResp;
      await page.locator("#device-stop-request").click();
      await page.locator("#device-stop-tap").waitFor({ state: "visible" });
      const beforeCurrentFenceStopVer = vault.state.stopVerifiedCount;
      await page.locator("#device-stop-tap").click();
      await page.locator("#device-review[data-state='stopped']").waitFor();
      if (vault.state.stopVerifiedCount - beforeCurrentFenceStopVer !== 1) {
        failures.push(`current fenced preview Stop failed after repeat identical refresh (verDelta=${vault.state.stopVerifiedCount - beforeCurrentFenceStopVer})`);
      }

      // (g5-g) Two warm tabs both in fenced_pending (11, 18): Tab 2 records genuine Step B recovery enforced (11, 18)
      //        first -> warm Tab 1 accepts enforced (11, 18) WITHOUT reload -> subsequent genuine fence (11, 18) retires both!
      resetStatusOverrides();
      vault.state.mode = "reset_pending";
      vault.state.vaultState = "locked";
      vault.state.generation = "11";
      vault.state.globalSignoutEpoch = "18";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "11");
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "11");
      // Tab 1 starts a pre-recovery fenced (11, 18) status read BEFORE Tab 2 recovers; hold Tab 1's reply
      // while Tab 2 observes fenced (11, 18) AND then writes Step B recovery enforced (11, 18).
      // Releasing Tab 1's older fenced (11, 18) MUST NOT promote to post-recovery fenced_enforced or lock out recovery!
      vault.state.mode = "fenced";
      vault.state.holdNextStatusSnapshot = true;
      const tab1HeldPreRecFenceStarted = new Promise((resolve) => {
        vault.state.heldStatusStarted = resolve;
      });
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await tab1HeldPreRecFenceStarted;
      const tab2FencedPendingResp = tab2.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await tab2.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await tab2FencedPendingResp;
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementMode === "fenced");
      // Tab 2 observes Step B recovery enforced (11, 18) first (persists enforced_gen = 11 and 11:18:enforced).
      vault.state.mode = "enforced";
      const tab2RecoverEnforcedResp = tab2.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await tab2.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await tab2RecoverEnforcedResp;
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementMode === "enforced");
      // Now release Tab 1's held pre-recovery fenced (11, 18): Tab 1 catches StalePreRecoveryFenceError,
      // does ONE fresh verified status read (getting enforced 11, 18), and settles cleanly on enforced (11, 18)!
      const tab1FreshRecoveryResp = page.waitForResponse(async (r) => {
        if (!r.url().endsWith("/v1/status") || r.status() !== 200) return false;
        try {
          const j = await r.json();
          return j.enforcement_mode === "enforced" && j.enforcement_generation === "11";
        } catch {
          return false;
        }
      });
      if (vault.state.releaseHeldStatus) vault.state.releaseHeldStatus();
      await tab1FreshRecoveryResp;
      await page.waitForFunction(
        () =>
          document.getElementById("device-reset-view")?.dataset.enforcementMode === "enforced" &&
          document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "11",
      );
      // Subsequent genuine fence at (11, 18) started AFTER recovery promotes to fenced_enforced and blocks stale enforced (11, 18)!
      vault.state.mode = "fenced";
      const tab2PostRecoveryFenceResp = tab2.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await tab2.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await tab2PostRecoveryFenceResp;
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementMode === "fenced");
      const beforeTab1PostFenceEpoch = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.authorityEpoch ?? "");
      vault.state.mode = "enforced";
      const tab1RejectedAfterPostFenceResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await tab1RejectedAfterPostFenceResp;
      await page.waitForFunction(
        (prev) => document.getElementById("device-reset-view")?.dataset.authorityEpoch !== prev,
        beforeTab1PostFenceEpoch,
      );
      const tab1PostFenceAuditBefore = vault.state.auditRequestsReceived;
      const tab1PostFenceAuditStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
      await tab1PostFenceAuditStatus;
      await page.waitForFunction(() => !document.body.classList.contains("busy"));
      if (vault.state.auditRequestsReceived - tab1PostFenceAuditBefore !== 0) {
        failures.push(`post-recovery fence did not retire warm Tab 1 (auditDelta=${vault.state.auditRequestsReceived - tab1PostFenceAuditBefore})`);
      }

      // (g5-h) Cross-tab cached legacy and uninitialized no_proof MUST be retired when Tab 2 establishes R21 authority!
      const savedBeforeLegacyTab = await page.evaluate(() => {
        const saved = [];
        for (let i = localStorage.length - 1; i >= 0; i -= 1) {
          const k = localStorage.key(i);
          if (k && (k.startsWith("scro.r21.origin_mark.") || k.startsWith("scro.r21.origin_clear.") || k.startsWith("scro.r21.enforced_gen.") || k.startsWith("scro.r21.authority_floor."))) {
            saved.push([k, localStorage.getItem(k)]);
            localStorage.removeItem(k);
          }
        }
        return saved;
      });
      for (const cachedCase of [
        { label: "cached legacy status", setup: () => { vault.state.statusLegacyOnly = true; vault.state.signedOutStatus = false; } },
        { label: "cached uninitialized status", setup: () => { vault.state.statusLegacyOnly = false; vault.state.statusVaultIdOverride = ""; vault.state.mode = "uninitialized"; vault.state.generation = "0"; vault.state.globalSignoutEpoch = "0"; vault.state.signedOutStatus = false; } },
      ]) {
        await clearR21Storage();
        resetStatusOverrides();
        cachedCase.setup();
        await page.goto("about:blank");
        await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
        await page.waitForFunction(() => !document.body.classList.contains("busy"));
        // Tab 2 establishes R21 enforced authority on this origin:
        resetStatusOverrides();
        vault.state.statusVaultIdOverride = "7".repeat(64);
        vault.state.mode = "enforced";
        vault.state.generation = "1";
        vault.state.globalSignoutEpoch = "1";
        vault.state.signedOutStatus = true;
        vault.state.includeSessionBinding = false;
        await tab2.goto("about:blank");
        await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
        await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementMode === "enforced");
        // Fresh protected read from stale Tab 1 MUST refuse with ZERO /v1/audit dispatch!
        const beforeLegacyCrossTabAudit = vault.state.auditRequestsReceived;
        const afterLegacyCrossTabStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
        await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
        await afterLegacyCrossTabStatus;
        await page.waitForFunction(() => !document.body.classList.contains("busy"));
        if (vault.state.auditRequestsReceived - beforeLegacyCrossTabAudit !== 0) {
          failures.push(`${cachedCase.label} dispatched fresh no_proof after sibling tab established R21 authority (auditDelta=${vault.state.auditRequestsReceived - beforeLegacyCrossTabAudit})`);
        }
        // Held no_proof /v1/audit reply from stale Tab 1 MUST NOT publish after Tab 2 establishes R21 authority!
        await clearR21Storage();
        resetStatusOverrides();
        cachedCase.setup();
        await page.goto("about:blank");
        await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
        await page.waitForFunction(() => !document.body.classList.contains("busy"));
        vault.state.holdNextAudit = true;
        const heldNoProofAuditStarted = new Promise((resolve) => {
          vault.state.heldAuditStarted = resolve;
        });
        const heldNoProofAuditResp = page.waitForResponse((r) => r.url().includes("/v1/audit") && r.status() === 200);
        await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
        await heldNoProofAuditStarted;
        resetStatusOverrides();
        vault.state.statusVaultIdOverride = "7".repeat(64);
        vault.state.mode = "enforced";
        vault.state.generation = "1";
        vault.state.globalSignoutEpoch = "1";
        vault.state.signedOutStatus = true;
        vault.state.includeSessionBinding = false;
        await tab2.goto("about:blank");
        await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
        await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementMode === "enforced");
        if (vault.state.releaseHeldAudit) vault.state.releaseHeldAudit();
        await heldNoProofAuditResp;
        await page.waitForFunction(() => !document.body.classList.contains("busy"));
        await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
        const heldNoProofAuditText = await page.locator("#audit-list").innerText();
        if (heldNoProofAuditText.includes("HELD_STALE_AUDIT_MUST_NOT_PUBLISH")) {
          failures.push(`${cachedCase.label} published held no_proof /v1/audit reply after sibling tab established R21 authority`);
        }
      }
      await clearR21Storage();
      await page.evaluate((entries) => {
        for (const [k, v] of entries) {
          if (v !== null) localStorage.setItem(k, v);
        }
      }, savedBeforeLegacyTab);

      // (g5-i) Storage events for an unrelated Vault or already-observed identical authority MUST NOT
      //        retire a valid current review or discard a valid held /review reply!
      await openTab1At("12", "19");
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await page.locator("#device-review[data-state='reviewing']").waitFor();
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.evaluate((vid) => {
        const otherVid = "a".repeat(64);
        localStorage.setItem(`scro.r21.enforced_gen.${otherVid}`, "1");
        localStorage.setItem(`scro.r21.authority_floor.${otherVid}`, "1:1:enforced");
        localStorage.removeItem(`scro.r21.authority_floor.${vid}`);
        localStorage.setItem(`scro.r21.authority_floor.${vid}`, "12:19:enforced");
      }, VAULT_ID);
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const stateAfterUnrelatedStorage = await page.locator("#device-review").getAttribute("data-state");
      const matchCountAfterUnrelatedStorage = await page.locator("#device-match-number").count();
      // Also hold a valid /review reply while Tab 2 writes an unrelated Vault key: held reply MUST still publish!
      await openTab1At("12", "19");
      vault.state.holdNextReview = true;
      const heldReviewUnrelatedStarted = new Promise((resolve) => {
        vault.state.heldReviewRequested = resolve;
      });
      const heldReviewUnrelatedResp = page.waitForResponse((r) => r.url().endsWith(`/v1/devices/attempts/${ATTEMPT_ID}/review`) && r.status() === 200);
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await heldReviewUnrelatedStarted;
      await tab2.evaluate(() => {
        const otherVid2 = "b".repeat(64);
        localStorage.setItem(`scro.r21.enforced_gen.${otherVid2}`, "2");
        localStorage.setItem(`scro.r21.authority_floor.${otherVid2}`, "2:2:enforced");
      });
      if (vault.state.releaseHeldReview) vault.state.releaseHeldReview();
      await heldReviewUnrelatedResp;
      await page.locator("#device-review[data-state='reviewing']").waitFor();
      await page.evaluate(() => {
        window.__testRestoreTypeCHooks?.();
        localStorage.removeItem(`scro.r21.enforced_gen.${"a".repeat(64)}`);
        localStorage.removeItem(`scro.r21.authority_floor.${"a".repeat(64)}`);
        localStorage.removeItem(`scro.r21.enforced_gen.${"b".repeat(64)}`);
        localStorage.removeItem(`scro.r21.authority_floor.${"b".repeat(64)}`);
      });
      if (stateAfterUnrelatedStorage !== "reviewing" || matchCountAfterUnrelatedStorage !== 1) {
        failures.push(`unrelated/identical storage event retired valid review (state=${stateAfterUnrelatedStorage}, matchCount=${matchCountAfterUnrelatedStorage})`);
      }

      // (g5-j) Cross-tab origin-scoped identity-less fence propagation:
      //        Tab 2 observing identity-less fenced (empty vault_id) MUST retire BOTH:
      //        (1) Tab 1's held ordinary /v1/audit reply (zero stale publication), AND
      //        (2) Tab 1's warm defensive preview + held Stop tap (zero device.enroll.stop dispatch),
      //        and fresh valid status re-establishes authority cleanly!
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "12";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "19";
      vault.state.signedOutStatus = false;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await page.waitForFunction(() => !document.body.classList.contains("busy") && document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "12");
      vault.state.holdNextAudit = true;
      const tab1IdlessAuditStarted = new Promise((resolve) => {
        vault.state.heldAuditStarted = resolve;
      });
      const tab1IdlessAuditResp = page.waitForResponse((r) => r.url().includes("/v1/audit") && r.status() === 200);
      await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
      await tab1IdlessAuditStarted;
      // Tab 2 observes identity-less fence!
      vault.state.statusVaultIdOverride = "";
      vault.state.mode = "fenced";
      vault.state.generation = "0";
      vault.state.globalSignoutEpoch = "0";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.locator("#error").waitFor({ state: "visible" });
      if (vault.state.releaseHeldAudit) vault.state.releaseHeldAudit();
      await tab1IdlessAuditResp;
      await page.waitForFunction(() => !document.body.classList.contains("busy"));
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const auditTextAfterCrossTabIdless = await page.locator("#audit-list").innerText();
      if (auditTextAfterCrossTabIdless.includes("HELD_STALE_AUDIT_MUST_NOT_PUBLISH")) {
        failures.push("held /v1/audit reply published after sibling tab observed identity-less fence");
      }
      // Fresh valid bound fenced (12, 19) re-establishes authority; open warm preview + held Stop tap,
      // then Tab 2 observes identity-less fence again -> Tab 1 retires immediately with ZERO Stop dispatch!
      resetStatusOverrides();
      vault.state.mode = "fenced";
      vault.state.vaultState = "locked";
      vault.state.generation = "12";
      vault.state.globalSignoutEpoch = "19";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/#device-review=${ATTEMPT_ID}`, { waitUntil: "load" });
      await page.locator("#device-review-read-tap").waitFor({ state: "visible" });
      await page.locator("#device-review-read-tap").click();
      await page.locator("#device-stop-request").waitFor({ state: "visible" });
      const beforeCrossTabIdlessStopAttempts = vault.state.stopAttemptCalls;
      await page.locator("#device-stop-request").click();
      await page.locator("#device-stop-tap").waitFor({ state: "visible" });
      await page.evaluate(() => {
        const origGet = navigator.credentials.get.bind(navigator.credentials);
        window.__testIdlessCrossStopStarted = new Promise((resolve) => {
          window.__testMarkIdlessCrossStopStarted = resolve;
        });
        const holdPromise = new Promise((resolve) => {
          window.__testReleaseIdlessCrossStop = resolve;
        });
        window.__testRestoreIdlessCrossStop = () => {
          navigator.credentials.get = origGet;
        };
        let heldOnce = false;
        navigator.credentials.get = async (opts) => {
          const cred = await origGet(opts);
          if (!heldOnce) {
            heldOnce = true;
            window.__testMarkIdlessCrossStopStarted?.();
            await holdPromise;
          }
          return cred;
        };
      });
      await page.locator("#device-stop-tap").click();
      await page.evaluate(() => window.__testIdlessCrossStopStarted);
      await page.locator("#device-review[data-state='stopping']").waitFor();
      vault.state.statusVaultIdOverride = "";
      vault.state.mode = "fenced";
      vault.state.generation = "0";
      vault.state.globalSignoutEpoch = "0";
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.locator("#error").waitFor({ state: "visible" });
      await page.locator("#device-review[data-state='refused']").waitFor();
      await page.evaluate(() => {
        window.__testReleaseIdlessCrossStop?.();
        window.__testRestoreIdlessCrossStop?.();
      });
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      if (vault.state.stopAttemptCalls - beforeCrossTabIdlessStopAttempts !== 0) {
        failures.push(`held Stop dispatched after sibling tab observed identity-less fence (stopDelta=${vault.state.stopAttemptCalls - beforeCrossTabIdlessStopAttempts})`);
      }
      // Fresh valid bound status re-establishes authority (clears origin restriction) cleanly!
      resetStatusOverrides();
      vault.state.mode = "fenced";
      vault.state.vaultState = "locked";
      vault.state.generation = "12";
      vault.state.globalSignoutEpoch = "19";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await page.locator("#device-review button", { hasText: "Try again" }).click();
      await page.locator("#device-review-read-tap").waitFor({ state: "visible" });

      // (g5-k) Per-mark / per-clear append-only origin restriction keys across:
      //        (1) complete mark + clear in Tab 2 BEFORE Tab 1 releases held /v1/audit (zero stale publication),
      //        (2) complete mark + clear in Tab 2 BEFORE Tab 1 releases held defensive Stop (zero Stop dispatch),
      //        (2b) synchronous mark + clear in Tab 2 so Tab 1's delayed storage handler sees only cleared state yet still retires warm fencedPreview,
      //        (3) fresh cold Tab 3 allocating a distinct non-reused mark key while Tab 1 holds a pre-restriction bound /v1/status
      //            (older reply MUST NOT clear Tab 3's mark), followed by fresh post-restriction recovery + proof-verified GET /v1/audit 200!
      const readOriginSets = async (targetPage) =>
        targetPage.evaluate(() => {
          const marks = [];
          const clears = new Set();
          for (let i = 0; i < localStorage.length; i += 1) {
            const k = localStorage.key(i);
            if (typeof k !== "string") continue;
            if (k.startsWith("scro.r21.origin_mark.") && localStorage.getItem(k) === "1") {
              marks.push(k.slice("scro.r21.origin_mark.".length));
            } else if (k.startsWith("scro.r21.origin_clear.") && Boolean(localStorage.getItem(k))) {
              clears.add(k.slice("scro.r21.origin_clear.".length));
            }
          }
          marks.sort();
          const active = marks.filter((id) => !clears.has(id));
          return { marks, active };
        });
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "13";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "20";
      vault.state.signedOutStatus = false;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await page.waitForFunction(() => !document.body.classList.contains("busy") && document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "13");
      const origBeforeMarkClear = await readOriginSets(page);
      if (origBeforeMarkClear.marks.length === 0 || origBeforeMarkClear.active.length !== 0) {
        failures.push(`origin marks were deleted or still active after clear (${JSON.stringify(origBeforeMarkClear)})`);
      }
      vault.state.holdNextAudit = true;
      const tab1MarkClearAuditStarted = new Promise((resolve) => {
        vault.state.heldAuditStarted = resolve;
      });
      const tab1MarkClearAuditResp = page.waitForResponse((r) => r.url().includes("/v1/audit") && r.status() === 200);
      await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
      await tab1MarkClearAuditStarted;
      // Tab 2 marks identity-less fence AND IMMEDIATELY clears back to the exact same enforced (13, 20) tuple!
      vault.state.statusVaultIdOverride = "";
      vault.state.mode = "fenced";
      vault.state.generation = "0";
      vault.state.globalSignoutEpoch = "0";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.locator("#error").waitFor({ state: "visible" });
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "13";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "20";
      vault.state.signedOutStatus = false;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementMode === "enforced");
      const origAfterMarkClear = await readOriginSets(tab2);
      if (origAfterMarkClear.marks.length <= origBeforeMarkClear.marks.length || origAfterMarkClear.active.length !== 0) {
        failures.push(`mark+clear did not append durable origin mark (${JSON.stringify({ before: origBeforeMarkClear, after: origAfterMarkClear })})`);
      }
      if (vault.state.releaseHeldAudit) vault.state.releaseHeldAudit();
      await tab1MarkClearAuditResp;
      await page.waitForFunction(() => !document.body.classList.contains("busy"));
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const auditTextAfterMarkClear = await page.locator("#audit-list").innerText();
      if (auditTextAfterMarkClear.includes("HELD_STALE_AUDIT_MUST_NOT_PUBLISH")) {
        failures.push("held /v1/audit reply published after sibling tab completed mark+clear to same tuple");
      }
      // Sub-case 2: held defensive Stop tap while Tab 2 completes mark + clear back to the exact same fenced (13, 20) tuple -> ZERO Stop dispatch!
      resetStatusOverrides();
      vault.state.mode = "fenced";
      vault.state.vaultState = "locked";
      vault.state.generation = "13";
      vault.state.globalSignoutEpoch = "20";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/#device-review=${ATTEMPT_ID}`, { waitUntil: "load" });
      await page.locator("#device-review-read-tap").waitFor({ state: "visible" });
      await page.locator("#device-review-read-tap").click();
      await page.locator("#device-stop-request").waitFor({ state: "visible" });
      const beforeMarkClearStopAttempts = vault.state.stopAttemptCalls;
      await page.locator("#device-stop-request").click();
      await page.locator("#device-stop-tap").waitFor({ state: "visible" });
      await page.evaluate(() => {
        const origGet = navigator.credentials.get.bind(navigator.credentials);
        window.__testMarkClearStopStarted = new Promise((resolve) => {
          window.__testMarkClearStopGo = resolve;
        });
        const holdPromise = new Promise((resolve) => {
          window.__testReleaseMarkClearStop = resolve;
        });
        window.__testRestoreMarkClearStop = () => {
          navigator.credentials.get = origGet;
        };
        let heldOnce = false;
        navigator.credentials.get = async (opts) => {
          const cred = await origGet(opts);
          if (!heldOnce) {
            heldOnce = true;
            window.__testMarkClearStopGo?.();
            await holdPromise;
          }
          return cred;
        };
      });
      await page.locator("#device-stop-tap").click();
      await page.evaluate(() => window.__testMarkClearStopStarted);
      await page.locator("#device-review[data-state='stopping']").waitFor();
      vault.state.statusVaultIdOverride = "";
      vault.state.mode = "fenced";
      vault.state.generation = "0";
      vault.state.globalSignoutEpoch = "0";
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.locator("#error").waitFor({ state: "visible" });
      resetStatusOverrides();
      vault.state.mode = "fenced";
      vault.state.vaultState = "locked";
      vault.state.generation = "13";
      vault.state.globalSignoutEpoch = "20";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementMode === "fenced");
      await page.evaluate(() => {
        window.__testReleaseMarkClearStop?.();
        window.__testRestoreMarkClearStop?.();
      });
      await page.locator("#device-review[data-state='refused']").waitFor();
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      if (vault.state.stopAttemptCalls - beforeMarkClearStopAttempts !== 0) {
        failures.push(`held Stop dispatched after sibling tab completed mark+clear (stopDelta=${vault.state.stopAttemptCalls - beforeMarkClearStopAttempts})`);
      }
      // Sub-case 2b: synchronous mark + clear in Tab 2 so Tab 1's delayed storage handler sees ONLY cleared state,
      // yet still retires the warm fencedPreview immediately!
      await page.locator("#device-review button", { hasText: "Try again" }).click();
      await page.locator("#device-review-read-tap").waitFor({ state: "visible" });
      await page.locator("#device-review-read-tap").click();
      await page.locator("#device-stop-request").waitFor({ state: "visible" });
      await tab2.evaluate(async () => {
        const dk = await import("/assets/device-key.js");
        const id = dk.freshNonce16();
        localStorage.setItem(`scro.r21.origin_mark.${id}`, "1");
        localStorage.setItem(`scro.r21.origin_clear.${id}`, "1");
      });
      await page.locator("#device-review[data-state='refused']").waitFor();
      const delayedClearStopBtns = await page.locator("#device-stop-request").count();
      if (delayedClearStopBtns !== 0) {
        failures.push(`delayed storage handler seeing already-cleared origin mark did not retire fencedPreview (stopBtns=${delayedClearStopBtns})`);
      }
      // Sub-case 3: cold Tab 3 appends a fresh distinct active mark while Tab 1 holds pre-restriction bound /v1/status!
      resetStatusOverrides();
      vault.state.mode = "fenced";
      vault.state.vaultState = "locked";
      vault.state.generation = "13";
      vault.state.globalSignoutEpoch = "20";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementMode === "fenced");
      const origBeforeCold = await readOriginSets(page);
      vault.state.holdNextStatusSnapshot = true;
      const tab1PreColdStatusStarted = new Promise((resolve) => {
        vault.state.heldStatusStarted = resolve;
      });
      const tab1PreColdStatusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await tab1PreColdStatusStarted;
      vault.state.statusVaultIdOverride = "";
      vault.state.mode = "fenced";
      vault.state.generation = "0";
      vault.state.globalSignoutEpoch = "0";
      const tab3 = await context.newPage();
      try {
        await tab3.goto(`${vaultOrigin}/`, { waitUntil: "load" });
        await tab3.locator("#error").waitFor({ state: "visible" });
        const origAfterCold = await readOriginSets(tab3);
        if (origAfterCold.marks.length <= origBeforeCold.marks.length || origAfterCold.active.length === 0) {
          failures.push(`cold tab reused or lost origin mark (${JSON.stringify({ before: origBeforeCold, after: origAfterCold })})`);
        }
        const tab1ForcedRetryResp = page.waitForResponse(async (r) => {
          if (!r.url().endsWith("/v1/status") || r.status() !== 200) return false;
          try {
            const j = await r.json();
            return j.vault_id === "" && j.enforcement_mode === "fenced";
          } catch {
            return false;
          }
        });
        if (vault.state.releaseHeldStatus) vault.state.releaseHeldStatus();
        await tab1PreColdStatusResp;
        await tab1ForcedRetryResp;
        await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
        const origAfterHeldStatus = await readOriginSets(page);
        if (origAfterHeldStatus.active.length === 0) {
          failures.push(`held pre-restriction bound /v1/status cleared cold tab mark (${JSON.stringify(origAfterHeldStatus)})`);
        }
      } finally {
        await tab3.close();
      }
      // Sub-case 4: CLEAR-ONLY recovery while Tab 1 holds an identity-less /v1/status reply that started
      //             with THAT EXACT active mark ALREADY present (no new mark ID added after Tab 1 started!).
      //             Tab 2 clears ONLY that pre-existing mark via verified enforced (14, 21). Releasing Tab 1's
      //             held identity-less reply MUST detect the stateToken clear change, MUST NOT re-fence or add
      //             a new mark, retries fresh status -> settles on enforced (14, 21) -> proof-verified Audit 200!
      const origPreHeldIdless = await readOriginSets(page);
      if (origPreHeldIdless.active.length === 0) {
        failures.push(`expected pre-existing active origin mark entering Sub-case 4 (${JSON.stringify(origPreHeldIdless)})`);
      }
      vault.state.statusVaultIdOverride = "";
      vault.state.mode = "fenced";
      vault.state.generation = "0";
      vault.state.globalSignoutEpoch = "0";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      vault.state.holdNextStatusSnapshot = true;
      const tab1HeldIdlessStarted = new Promise((resolve) => {
        vault.state.heldStatusStarted = resolve;
      });
      const tab1HeldIdlessResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await tab1HeldIdlessStarted;
      // Tab 2 recovers DIRECTLY to verified enforced (14, 21) — clearing ONLY the pre-existing mark with ZERO new mark!
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "14";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "21";
      vault.state.signedOutStatus = false;
      vault.state.serveVerifiedAudit200 = true;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "14");
      const origAfterTab2Recovery = await readOriginSets(tab2);
      if (
        origAfterTab2Recovery.active.length !== 0 ||
        origAfterTab2Recovery.marks.join(",") !== origPreHeldIdless.marks.join(",")
      ) {
        failures.push(`clear-only Tab 2 recovery changed mark set unexpectedly (before=${JSON.stringify(origPreHeldIdless)}, after=${JSON.stringify(origAfterTab2Recovery)})`);
      }
      // Release Tab 1's older held identity-less reply: Tab 1 sees stateToken changed (active -> cleared),
      // does NOT add a new mark or re-fence, retries fresh status -> settles cleanly on enforced (14, 21)!
      const tab1FreshAfterHeldIdlessResp = page.waitForResponse(async (r) => {
        if (!r.url().endsWith("/v1/status") || r.status() !== 200) return false;
        try {
          const j = await r.json();
          return j.enforcement_mode === "enforced" && j.enforcement_generation === "14";
        } catch {
          return false;
        }
      });
      if (vault.state.releaseHeldStatus) vault.state.releaseHeldStatus();
      await tab1HeldIdlessResp;
      await tab1FreshAfterHeldIdlessResp;
      await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "14");
      const origAfterFreshRecovery = await readOriginSets(page);
      const beforeFreshPostColdAudit = vault.state.auditRequestsReceived;
      const beforeFreshPostColdAuditProofs = vault.state.auditProofsVerified;
      const freshPostColdAuditResp = page.waitForResponse((r) => r.url().includes("/v1/audit") && r.status() === 200);
      await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
      await freshPostColdAuditResp;
      if (
        origAfterFreshRecovery.marks.join(",") !== origAfterTab2Recovery.marks.join(",") ||
        origAfterFreshRecovery.active.length !== 0 ||
        vault.state.auditRequestsReceived - beforeFreshPostColdAudit !== 1 ||
        vault.state.auditProofsVerified - beforeFreshPostColdAuditProofs !== 1
      ) {
        failures.push(`clear-only held identity-less status or fresh post-restriction audit failed (afterTab2=${JSON.stringify(origAfterTab2Recovery)}, afterTab1=${JSON.stringify(origAfterFreshRecovery)}, auditDelta=${vault.state.auditRequestsReceived - beforeFreshPostColdAudit}, proofDelta=${vault.state.auditProofsVerified - beforeFreshPostColdAuditProofs})`);
      }

      // Sub-case 5: Repeated steady identity-less polls coalesce with ZERO key growth, AND shared storage
      //             write failures on clear & mark fail explicitly with shared_authority_persistence_failed
      //             without claiming local-only recovery!
      vault.state.statusVaultIdOverride = "";
      vault.state.mode = "fenced";
      vault.state.generation = "0";
      vault.state.globalSignoutEpoch = "0";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      const firstSteadyFenceResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await firstSteadyFenceResp;
      await page.waitForFunction(() => {
        for (let i = 0; i < localStorage.length; i += 1) {
          const k = localStorage.key(i);
          if (k && k.startsWith("scro.r21.origin_mark.") && !localStorage.getItem(`scro.r21.origin_clear.${k.slice("scro.r21.origin_mark.".length)}`)) return true;
        }
        return false;
      });
      const origAfterFirstSteadyFence = await readOriginSets(page);
      for (let poll = 0; poll < 3; poll += 1) {
        const repeatPollResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
        await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
        await repeatPollResp;
      }
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const origAfterSteadyPolls = await readOriginSets(page);
      if (
        origAfterSteadyPolls.active.length !== 1 ||
        origAfterSteadyPolls.marks.join(",") !== origAfterFirstSteadyFence.marks.join(",")
      ) {
        failures.push(`repeated steady identity-less polls grew origin mark keys (first=${JSON.stringify(origAfterFirstSteadyFence)}, after=${JSON.stringify(origAfterSteadyPolls)})`);
      }
      // Storage write failure on clear: MUST surface shared_authority_persistence_failed, keep mark active,
      // NOT advance authority to enforced (15, 22), and dispatch ZERO /v1/audit!
      await page.evaluate(() => {
        const errBox = document.getElementById("error");
        if (errBox) errBox.hidden = true;
        const origSet = Storage.prototype.setItem;
        window.__testRestoreStorageSetItem = () => {
          Storage.prototype.setItem = origSet;
        };
        Storage.prototype.setItem = function (k, v) {
          if (typeof k === "string" && k.startsWith("scro.r21.origin_clear.")) {
            throw new DOMException("quota exceeded", "QuotaExceededError");
          }
          return origSet.call(this, k, v);
        };
      });
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "15";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "22";
      vault.state.signedOutStatus = false;
      vault.state.serveVerifiedAudit200 = true;
      const failClearStatusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await failClearStatusResp;
      await page.locator("#error").waitFor({ state: "visible" });
      const failClearErrText = await page.locator("#error").innerText();
      const origAfterFailClear = await readOriginSets(page);
      const genAfterFailClear = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration ?? "");
      const beforeFailClearAudit = vault.state.auditRequestsReceived;
      const afterFailClearAuditStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
      await afterFailClearAuditStatus;
      await page.waitForFunction(() => !document.body.classList.contains("busy"));
      if (
        origAfterFailClear.active.length !== 1 ||
        genAfterFailClear === "15" ||
        vault.state.auditRequestsReceived - beforeFailClearAudit !== 0 ||
        !/shared_authority_persistence_failed|could not save the recovered vault state/i.test(failClearErrText)
      ) {
        failures.push(`failed clear persistence did not stay closed or report error (active=${origAfterFailClear.active.length}, gen=${genAfterFailClear}, auditDelta=${vault.state.auditRequestsReceived - beforeFailClearAudit}, err=${JSON.stringify(failClearErrText)})`);
      }
      // Restore storage -> recover cleanly to enforced (15, 22), then fail mark persistence -> explicit error + locally closed!
      await page.evaluate(() => window.__testRestoreStorageSetItem?.());
      const recoverAfterClearFixResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await recoverAfterClearFixResp;
      await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "15");
      await page.evaluate(() => {
        const errBox = document.getElementById("error");
        if (errBox) errBox.hidden = true;
        const origSet = Storage.prototype.setItem;
        window.__testRestoreStorageSetItem = () => {
          Storage.prototype.setItem = origSet;
        };
        Storage.prototype.setItem = function (k, v) {
          if (typeof k === "string" && k.startsWith("scro.r21.origin_mark.")) {
            throw new DOMException("quota exceeded", "QuotaExceededError");
          }
          return origSet.call(this, k, v);
        };
      });
      vault.state.statusVaultIdOverride = "";
      vault.state.mode = "fenced";
      vault.state.generation = "0";
      vault.state.globalSignoutEpoch = "0";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      const failMarkStatusResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await failMarkStatusResp;
      await page.locator("#error").waitFor({ state: "visible" });
      const failMarkErrText = await page.locator("#error").innerText();
      // Repeat two more failed identity-less polls under quota exhaustion: local pending state MUST stay bounded!
      for (let retryFail = 0; retryFail < 2; retryFail += 1) {
        const repeatFailResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
        await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
        await repeatFailResp;
      }
      const beforeFailMarkAudit = vault.state.auditRequestsReceived;
      const afterFailMarkAuditStatus = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
      await afterFailMarkAuditStatus;
      await page.waitForFunction(() => !document.body.classList.contains("busy"));
      await page.evaluate(() => window.__testRestoreStorageSetItem?.());
      if (
        vault.state.auditRequestsReceived - beforeFailMarkAudit !== 0 ||
        !/shared_authority_persistence_failed|could not save the shared fence state/i.test(failMarkErrText)
      ) {
        failures.push(`failed mark persistence did not fail closed or report explicit error (auditDelta=${vault.state.auditRequestsReceived - beforeFailMarkAudit}, err=${JSON.stringify(failMarkErrText)})`);
      }
      // After quota frees up, Tab 1 recovers cleanly to enforced (16, 23) with bounded storage and verified Audit 200!
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "16";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "23";
      vault.state.signedOutStatus = false;
      vault.state.serveVerifiedAudit200 = true;
      const recoverAfterFailMarksResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await recoverAfterFailMarksResp;
      await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "16");
      const origAfterFailMarkRecovery = await readOriginSets(page);
      const beforePostFailMarkAudit = vault.state.auditRequestsReceived;
      const beforePostFailMarkProofs = vault.state.auditProofsVerified;
      const postFailMarkAuditResp = page.waitForResponse((r) => r.url().includes("/v1/audit") && r.status() === 200);
      await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
      await postFailMarkAuditResp;
      if (
        origAfterFailMarkRecovery.active.length !== 0 ||
        origAfterFailMarkRecovery.marks.length > 8 ||
        vault.state.auditRequestsReceived - beforePostFailMarkAudit !== 1 ||
        vault.state.auditProofsVerified - beforePostFailMarkProofs !== 1
      ) {
        failures.push(`recovery after repeated failed marks failed or grew unbounded (orig=${JSON.stringify(origAfterFailMarkRecovery)}, auditDelta=${vault.state.auditRequestsReceived - beforePostFailMarkAudit}, proofDelta=${vault.state.auditProofsVerified - beforePostFailMarkProofs})`);
      }

      // Sub-case 6: Full 8-mark retained set + backward wall clock (Date.now -> 1970) in Tab 2 while Tab 1 holds
      //             GET /v1/audit: Lamport prefix ensures the newly cleared mark is NOT pruned, the pre-fence
      //             revision token is NOT restored, and Tab 1's held /v1/audit reply is discarded!
      await page.evaluate(async () => {
        const dk = await import("/assets/device-key.js");
        for (let i = localStorage.length - 1; i >= 0; i -= 1) {
          const k = localStorage.key(i);
          if (k && (k.startsWith("scro.r21.origin_mark.") || k.startsWith("scro.r21.origin_clear."))) {
            localStorage.removeItem(k);
          }
        }
        for (let seq = 1; seq <= 8; seq += 1) {
          const id = `${seq.toString(16).padStart(16, "0")}-${dk.freshNonce16()}`;
          localStorage.setItem(`scro.r21.origin_mark.${id}`, "1");
          localStorage.setItem(`scro.r21.origin_clear.${id}`, "1");
        }
      });
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await page.waitForFunction(() => !document.body.classList.contains("busy") && document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "16");
      const origBeforeBackwardClock = await readOriginSets(page);
      vault.state.holdNextAudit = true;
      const tab1BackClockAuditStarted = new Promise((resolve) => {
        vault.state.heldAuditStarted = resolve;
      });
      const tab1BackClockAuditResp = page.waitForResponse((r) => r.url().includes("/v1/audit") && r.status() === 200);
      await page.evaluate(() => document.getElementById("audit-view")?.dispatchEvent(new Event("change")));
      await tab1BackClockAuditStarted;
      // On Tab 2, jump wall clock backward to 1970 and run identity-less fence + verified recovery (pruning)!
      await tab2.addInitScript(() => {
        Date.now = () => 1000;
      });
      vault.state.statusVaultIdOverride = "";
      vault.state.mode = "fenced";
      vault.state.generation = "0";
      vault.state.globalSignoutEpoch = "0";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.locator("#error").waitFor({ state: "visible" });
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "16";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "23";
      vault.state.signedOutStatus = false;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "16");
      const origAfterBackwardClock = await readOriginSets(tab2);
      if (vault.state.releaseHeldAudit) vault.state.releaseHeldAudit();
      await tab1BackClockAuditResp;
      await page.waitForFunction(() => !document.body.classList.contains("busy"));
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const auditTextAfterBackClock = await page.locator("#audit-list").innerText();
      if (
        origAfterBackwardClock.marks.length !== 8 ||
        origAfterBackwardClock.active.length !== 0 ||
        origAfterBackwardClock.marks.join(",") === origBeforeBackwardClock.marks.join(",") ||
        auditTextAfterBackClock.includes("HELD_STALE_AUDIT_MUST_NOT_PUBLISH")
      ) {
        failures.push(`backward-clock pruning restored old token or published held audit (before=${JSON.stringify(origBeforeBackwardClock)}, after=${JSON.stringify(origAfterBackwardClock)})`);
      }

      // Sub-case 7: Two tabs clearing the EXACT SAME active mark at identical counters (16, 23) with
      //             different session bindings (VAULT_BINDING_ID vs VAULT_BINDING_ID_2): Tab 1's older held
      //             recovery reply MUST lose to Tab 2's commit token, retry fresh status, and adopt VAULT_BINDING_ID_2!
      //             Also verify a pre-existing 301f3072 10-char base36 timestamp-prefixed active mark stays restricted on reload!
      await page.evaluate(() => {
        for (let i = localStorage.length - 1; i >= 0; i -= 1) {
          const k = localStorage.key(i);
          if (k && (k.startsWith("scro.r21.origin_mark.") || k.startsWith("scro.r21.origin_clear."))) {
            localStorage.removeItem(k);
          }
        }
        localStorage.setItem("scro.r21.origin_mark.00m5abc123-AAAAAAAAAAAAAAAAAAAAAA", "1");
      });
      // Tab 1 starts a held recovery status carrying VAULT_BINDING_ID at (16, 23) while the legacy mark is active!
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "16";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "23";
      vault.state.vaultBindingId = VAULT_BINDING_ID;
      vault.state.signedOutStatus = false;
      vault.state.holdNextStatusSnapshot = true;
      const tab1SameMarkRecStarted = new Promise((resolve) => {
        vault.state.heldStatusStarted = resolve;
      });
      const tab1SameMarkRecResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await tab1SameMarkRecStarted;
      // Verify legacy timestamp-prefixed mark is actively blocking before Tab 2 recovers!
      const origLegacyActive = await readOriginSets(page);
      if (!origLegacyActive.active.includes("00m5abc123-AAAAAAAAAAAAAAAAAAAAAA")) {
        failures.push(`legacy timestamp-prefixed mark was not recognized as active (${JSON.stringify(origLegacyActive)})`);
      }
      // Tab 2 clears THAT SAME mark at identical counters (16, 23) with newer binding VAULT_BINDING_ID_2!
      vault.state.vaultBindingId = VAULT_BINDING_ID_2;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(
        (want) => document.getElementById("device-reset-view")?.dataset.vaultBindingId === want,
        VAULT_BINDING_ID_2,
      );
      // Release Tab 1's held older reply (VAULT_BINDING_ID): Tab 1 MUST reject it on commit mismatch,
      // run a fresh status retry, and adopt VAULT_BINDING_ID_2 (NOT stale VAULT_BINDING_ID)!
      const tab1FreshAfterSameMarkRace = page.waitForResponse(async (r) => {
        if (!r.url().endsWith("/v1/status") || r.status() !== 200) return false;
        try {
          const j = await r.json();
          return j.session_binding?.vault_binding_id === VAULT_BINDING_ID_2;
        } catch {
          return false;
        }
      });
      if (vault.state.releaseHeldStatus) vault.state.releaseHeldStatus();
      await tab1SameMarkRecResp;
      await tab1FreshAfterSameMarkRace;
      await page.waitForFunction(
        (want) => document.getElementById("device-reset-view")?.dataset.vaultBindingId === want,
        VAULT_BINDING_ID_2,
      );
      const bindingAfterSameMarkRace = await page.evaluate(() => document.getElementById("device-reset-view")?.dataset.vaultBindingId ?? "");
      if (bindingAfterSameMarkRace !== VAULT_BINDING_ID_2) {
        failures.push(`competing same-mark recovery adopted stale binding (got=${bindingAfterSameMarkRace}, want=${VAULT_BINDING_ID_2})`);
      }

      // Sub-case 8: Unrestricted held lower bound observation (16, 23) on Tab 1 crossing a higher bound
      //             commit (17, 24) on Tab 2: stored authority floors MUST NOT regress, and a fresh cold page
      //             enforces (17, 24) and refuses (16, 23)!
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "16";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "23";
      vault.state.vaultBindingId = VAULT_BINDING_ID_2;
      vault.state.signedOutStatus = false;
      vault.state.holdNextStatusSnapshot = true;
      const tab1HeldLowerBoundStarted = new Promise((resolve) => {
        vault.state.heldStatusStarted = resolve;
      });
      const tab1HeldLowerBoundResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await tab1HeldLowerBoundStarted;
      // Tab 2 commits higher bound enforced (17, 24) while Tab 1's (16, 23) is still held!
      vault.state.generation = "17";
      vault.state.globalSignoutEpoch = "24";
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "17");
      if (vault.state.releaseHeldStatus) vault.state.releaseHeldStatus();
      await tab1HeldLowerBoundResp;
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const storedAfterHeldLower = await page.evaluate((vid) => ({
        gen: localStorage.getItem(`scro.r21.enforced_gen.${vid}`),
        floor: localStorage.getItem(`scro.r21.authority_floor.${vid}`),
      }), VAULT_ID);
      if (storedAfterHeldLower.gen !== "17" || storedAfterHeldLower.floor !== "17:24:enforced") {
        failures.push(`held lower bound observation regressed stored authority floor (${JSON.stringify(storedAfterHeldLower)})`);
      }
      // Fresh cold page enforces persisted (17, 24) and refuses downgraded (16, 23)!
      vault.state.generation = "16";
      vault.state.globalSignoutEpoch = "23";
      const tab4 = await context.newPage();
      try {
        await tab4.goto(`${vaultOrigin}/`, { waitUntil: "load" });
        await tab4.locator("#error").waitFor({ state: "visible" });
        const coldRefusalErr = await tab4.locator("#error").innerText();
        if (!/downgrade/i.test(coldRefusalErr)) {
          failures.push(`fresh cold page did not refuse regressed (16, 23) after higher commit (17, 24) (err=${JSON.stringify(coldRefusalErr)})`);
        }
      } finally {
        await tab4.close();
      }

      // Sub-case 9: Identity-less fence with a held post-lock result settling AFTER a newer review took over:
      //             readVaultStatus MUST recheck liveness/sequence after the lock await and MUST NOT
      //             reject or clear the newer active review!
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "17";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "24";
      vault.state.vaultBindingId = VAULT_BINDING_ID_2;
      vault.state.signedOutStatus = true;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "17");
      await page.evaluate(() => {
        const origReq = navigator.locks.request.bind(navigator.locks);
        window.__testRestoreLockReq = () => {
          navigator.locks.request = origReq;
        };
        window.__testHeldLockSettled = new Promise((resolve) => {
          window.__testMarkHeldLockSettled = resolve;
        });
        const releaseHeld = new Promise((resolve) => {
          window.__testReleaseHeldLockResult = resolve;
        });
        let holdFirst = true;
        navigator.locks.request = async (name, opts, cb) => {
          const result = await origReq(name, opts, cb);
          if (holdFirst && name === "scro.r21.authority_commit") {
            holdFirst = false;
            window.__testMarkHeldLockSettled?.();
            await releaseHeld;
          }
          return result;
        };
      });
      vault.state.statusVaultIdOverride = "";
      vault.state.mode = "fenced";
      vault.state.generation = "0";
      vault.state.globalSignoutEpoch = "0";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID_2);
      await page.evaluate(() => window.__testHeldLockSettled);
      // Let sibling tab2 perform a real recovery to valid enforced (17, 24), then open a newer
      // review on ATTEMPT_ID in page while the older identity-less lock result is STILL held!
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "17";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "24";
      vault.state.vaultBindingId = VAULT_BINDING_ID_2;
      vault.state.signedOutStatus = false;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(
        (want) => document.getElementById("device-reset-view")?.dataset.vaultBindingId === want,
        VAULT_BINDING_ID_2,
      );
      const beforeSub9Reqs = vault.state.reviewRequestsReceived;
      const beforeSub9Verified = vault.state.reviewProofsVerified;
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await page.waitForFunction(() => {
        const el = document.getElementById("device-review");
        return Boolean(el && !el.hidden && el.dataset.state && el.dataset.state !== "loading");
      });
      const sub9BeforeRelease = await page.evaluate(() => ({
        state: document.getElementById("device-review")?.dataset.state ?? "",
        reviewText: document.getElementById("device-review")?.innerText ?? "",
        errorText: document.getElementById("error")?.innerText ?? "",
        matchCount: document.querySelectorAll("#device-match-number").length,
      }));
      // Release the older held identity-less fence lock result: newer reviewing screen MUST stay intact!
      await page.evaluate(() => {
        window.__testReleaseHeldLockResult?.();
        window.__testRestoreLockReq?.();
      });
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const stateAfterHeldLockResult = await page.locator("#device-review").getAttribute("data-state");
      const matchAfterHeldLockResult = await page.locator("#device-match-number").count();
      if (
        sub9BeforeRelease.state !== "reviewing" ||
        stateAfterHeldLockResult !== "reviewing" ||
        matchAfterHeldLockResult !== 1
      ) {
        failures.push(
          `superseded identity-less held lock result disturbed newer review (beforeRelease=${JSON.stringify(sub9BeforeRelease)}, afterState=${stateAfterHeldLockResult}, matchCount=${matchAfterHeldLockResult}, revReqDelta=${vault.state.reviewRequestsReceived - beforeSub9Reqs}, revVerDelta=${vault.state.reviewProofsVerified - beforeSub9Verified})`,
        );
      }

      // Sub-case 9b: Sibling-only recovery while Tab 1 holds an identity-less markOriginRestrictedAsync
      //              result (NO newer local status sequence or local navigation on Tab 1): on lock result
      //              release, Tab 1 MUST detect that its mark was already cleared in shared storage, skip
      //              applying stale fence_admission_blocked, and automatically run a fresh status retry!
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "17";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "24";
      vault.state.vaultBindingId = VAULT_BINDING_ID_2;
      vault.state.signedOutStatus = true;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "17");
      await page.evaluate(() => {
        const origReq = navigator.locks.request.bind(navigator.locks);
        window.__testRestoreLockReq9b = () => {
          navigator.locks.request = origReq;
        };
        window.__testHeldLockSettled9b = new Promise((resolve) => {
          window.__testMarkHeldLockSettled9b = resolve;
        });
        const releaseHeld9b = new Promise((resolve) => {
          window.__testReleaseHeldLockResult9b = resolve;
        });
        let holdFirst9b = true;
        navigator.locks.request = async (name, opts, cb) => {
          const result = await origReq(name, opts, cb);
          if (holdFirst9b && name === "scro.r21.authority_commit") {
            holdFirst9b = false;
            window.__testMarkHeldLockSettled9b?.();
            await releaseHeld9b;
          }
          return result;
        };
      });
      vault.state.statusVaultIdOverride = "";
      vault.state.mode = "fenced";
      vault.state.generation = "0";
      vault.state.globalSignoutEpoch = "0";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await page.evaluate(() => window.__testHeldLockSettled9b);
      // Sibling tab2 recovers cleanly while page keeps its exact same local sequence and dashboard view!
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "17";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "24";
      vault.state.vaultBindingId = VAULT_BINDING_ID_2;
      vault.state.signedOutStatus = false;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(
        (want) => document.getElementById("device-reset-view")?.dataset.vaultBindingId === want,
        VAULT_BINDING_ID_2,
      );
      const sub9bFreshRetryResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => {
        window.__testReleaseHeldLockResult9b?.();
        window.__testRestoreLockReq9b?.();
      });
      await sub9bFreshRetryResp;
      await page.waitForFunction(
        (want) => document.getElementById("device-reset-view")?.dataset.vaultBindingId === want,
        VAULT_BINDING_ID_2,
      );
      const sub9bState = await page.evaluate(() => ({
        mode: document.getElementById("device-reset-view")?.dataset.enforcementMode ?? "",
        gen: document.getElementById("device-reset-view")?.dataset.enforcementGeneration ?? "",
        binding: document.getElementById("device-reset-view")?.dataset.vaultBindingId ?? "",
        errorHidden: document.getElementById("error")?.hidden ?? true,
      }));
      if (
        sub9bState.mode !== "enforced" ||
        sub9bState.gen !== "17" ||
        sub9bState.binding !== VAULT_BINDING_ID_2 ||
        !sub9bState.errorHidden
      ) {
        failures.push(`sibling-only recovery did not supersede delayed identity-less lock result (${JSON.stringify(sub9bState)})`);
      }

      // Sub-case 9c: Delayed markOriginRestrictedAsync REJECTION (mark persisted, then post-mark strict scan
      //              threw carrying persistedMarkId) held while sibling tab2 completes real recovery (and
      //              separately when origin stays unreadable with no recovery): recovered sibling MUST allow
      //              fresh retry with zero stale refusal, while genuinely unreadable origin MUST stay closed!
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "17";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "24";
      vault.state.vaultBindingId = VAULT_BINDING_ID_2;
      vault.state.signedOutStatus = true;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "17");
      await page.evaluate(() => {
        const origReq = navigator.locks.request.bind(navigator.locks);
        const origSetItem = Storage.prototype.setItem;
        const origKey = Storage.prototype.key;
        let failPostMarkScan = false;
        let armed = true;
        window.__testRestore9c = () => {
          navigator.locks.request = origReq;
          Storage.prototype.setItem = origSetItem;
          Storage.prototype.key = origKey;
        };
        window.__testHeldErrSettled9c = new Promise((resolve) => {
          window.__testMarkHeldErrSettled9c = resolve;
        });
        const releaseHeldErr9c = new Promise((resolve) => {
          window.__testReleaseHeldErr9c = resolve;
        });
        Storage.prototype.setItem = function (k, v) {
          const r = origSetItem.call(this, k, v);
          if (armed && typeof k === "string" && k.startsWith("scro.r21.origin_mark.")) {
            armed = false;
            failPostMarkScan = true;
          }
          return r;
        };
        Storage.prototype.key = function (idx) {
          if (failPostMarkScan) {
            failPostMarkScan = false;
            throw new DOMException("post-mark scan fault", "SecurityError");
          }
          return origKey.call(this, idx);
        };
        let holdFirstErr9c = true;
        navigator.locks.request = async (name, opts, cb) => {
          try {
            return await origReq(name, opts, cb);
          } catch (err) {
            if (holdFirstErr9c && name === "scro.r21.authority_commit") {
              holdFirstErr9c = false;
              window.__testMarkHeldErrSettled9c?.();
              await releaseHeldErr9c;
            }
            throw err;
          }
        };
      });
      vault.state.statusVaultIdOverride = "";
      vault.state.mode = "fenced";
      vault.state.generation = "0";
      vault.state.globalSignoutEpoch = "0";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await page.evaluate(() => window.__testHeldErrSettled9c);
      // Sibling tab2 recovers cleanly (clearing the persisted mark) while page's error is still held!
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "17";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "24";
      vault.state.vaultBindingId = VAULT_BINDING_ID_2;
      vault.state.signedOutStatus = false;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(
        (want) => document.getElementById("device-reset-view")?.dataset.vaultBindingId === want,
        VAULT_BINDING_ID_2,
      );
      const sub9cFreshRetryResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => {
        window.__testReleaseHeldErr9c?.();
        window.__testRestore9c?.();
      });
      await sub9cFreshRetryResp;
      await page.waitForFunction(
        (want) => document.getElementById("device-reset-view")?.dataset.vaultBindingId === want,
        VAULT_BINDING_ID_2,
      );
      const sub9cState = await page.evaluate(() => ({
        mode: document.getElementById("device-reset-view")?.dataset.enforcementMode ?? "",
        gen: document.getElementById("device-reset-view")?.dataset.enforcementGeneration ?? "",
        binding: document.getElementById("device-reset-view")?.dataset.vaultBindingId ?? "",
        errorHidden: document.getElementById("error")?.hidden ?? true,
      }));
      if (
        sub9cState.mode !== "enforced" ||
        sub9cState.gen !== "17" ||
        sub9cState.binding !== VAULT_BINDING_ID_2 ||
        !sub9cState.errorHidden
      ) {
        failures.push(`sibling-only recovery did not reconcile delayed markOriginRestrictedAsync rejection (${JSON.stringify(sub9cState)})`);
      }
      // Control: genuinely unreadable origin with no recovery MUST stay closed with #error visible!
      try {
        await page.evaluate(() => {
          const origKey = Storage.prototype.key;
          window.__testRestoreUnreadable9c = () => {
            Storage.prototype.key = origKey;
          };
          Storage.prototype.key = function () {
            throw new DOMException("persistent origin scan fault", "SecurityError");
          };
        });
        vault.state.statusVaultIdOverride = "";
        vault.state.mode = "fenced";
        vault.state.generation = "0";
        vault.state.globalSignoutEpoch = "0";
        vault.state.signedOutStatus = true;
        vault.state.includeSessionBinding = false;
        await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
        await page.locator("#error").waitFor({ state: "visible" });
        const unreadableErrText = await page.locator("#error").innerText();
        if (!/shared fence|could not save|could not verify/i.test(unreadableErrText)) {
          failures.push(`genuinely unreadable origin did not report shared persistence failure (err=${JSON.stringify(unreadableErrText)})`);
        }
      } finally {
        await page.evaluate(() => {
          window.__testRestoreUnreadable9c?.();
        });
      }

      // Sub-case 9d: Held immediate-readback failure (setItem succeeded, immediate getItem threw!)
      //              across real sibling recovery AND bounded retention pruning (8 newer mark/clear cycles),
      //              plus local recovery while clear is retained followed by pruning and a fresh protected /review!
      // (9d-1) Held immediate-readback rejection across sibling recovery + bounded retention pruning:
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "17";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "24";
      vault.state.vaultBindingId = VAULT_BINDING_ID_2;
      vault.state.signedOutStatus = true;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "17");
      await page.evaluate(() => {
        const origReq = navigator.locks.request.bind(navigator.locks);
        const origSetItem = Storage.prototype.setItem;
        const origGetItem = Storage.prototype.getItem;
        let failReadbackKey = null;
        let armed = true;
        window.__testRestore9d1 = () => {
          navigator.locks.request = origReq;
          Storage.prototype.setItem = origSetItem;
          Storage.prototype.getItem = origGetItem;
        };
        window.__testHeldErrSettled9d1 = new Promise((resolve) => {
          window.__testMarkHeldErrSettled9d1 = resolve;
        });
        const releaseHeldErr9d1 = new Promise((resolve) => {
          window.__testReleaseHeldErr9d1 = resolve;
        });
        Storage.prototype.setItem = function (k, v) {
          const r = origSetItem.call(this, k, v);
          if (armed && typeof k === "string" && k.startsWith("scro.r21.origin_mark.")) {
            armed = false;
            failReadbackKey = k;
          }
          return r;
        };
        Storage.prototype.getItem = function (k) {
          if (failReadbackKey !== null && k === failReadbackKey) {
            failReadbackKey = null;
            throw new DOMException("immediate mark readback fault", "SecurityError");
          }
          return origGetItem.call(this, k);
        };
        let holdFirstErr9d1 = true;
        navigator.locks.request = async (name, opts, cb) => {
          try {
            return await origReq(name, opts, cb);
          } catch (err) {
            if (holdFirstErr9d1 && name === "scro.r21.authority_commit") {
              holdFirstErr9d1 = false;
              window.__testMarkHeldErrSettled9d1?.();
              await releaseHeldErr9d1;
            }
            throw err;
          }
        };
      });
      vault.state.statusVaultIdOverride = "";
      vault.state.mode = "fenced";
      vault.state.generation = "0";
      vault.state.globalSignoutEpoch = "0";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await page.evaluate(() => window.__testHeldErrSettled9d1);
      // Sibling tab2 recovers (clearing that exact durable mark), then performs 8 newer real guard mark/clear
      // cycles so bounded retention prunes the original mark/clear pair completely before page releases its error!
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "17";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "24";
      vault.state.vaultBindingId = VAULT_BINDING_ID_2;
      vault.state.signedOutStatus = false;
      await tab2.goto("about:blank");
      await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await tab2.waitForFunction(
        (want) => document.getElementById("device-reset-view")?.dataset.vaultBindingId === want,
        VAULT_BINDING_ID_2,
      );
      await tab2.evaluate(async (vid) => {
        const dk = await import("/assets/device-key.js");
        const g = dk.createEnforcementGuard();
        for (let i = 0; i < 8; i += 1) {
          await g.markOriginRestrictedAsync();
          await g.observeAndCommitOriginAsync({
            vaultId: vid,
            mode: "enforced",
            generation: "17",
            globalSignoutEpoch: "24",
            preRequestSnapshot: g.capturePreRequestSnapshot(),
          });
        }
      }, VAULT_ID);
      const sub9d1FreshRetryResp = page.waitForResponse((r) => r.url().endsWith("/v1/status") && r.status() === 200);
      await page.evaluate(() => {
        window.__testReleaseHeldErr9d1?.();
        window.__testRestore9d1?.();
      });
      await sub9d1FreshRetryResp;
      await page.waitForFunction(
        (want) => document.getElementById("device-reset-view")?.dataset.vaultBindingId === want,
        VAULT_BINDING_ID_2,
      );
      const sub9d1State = await page.evaluate(() => ({
        mode: document.getElementById("device-reset-view")?.dataset.enforcementMode ?? "",
        gen: document.getElementById("device-reset-view")?.dataset.enforcementGeneration ?? "",
        binding: document.getElementById("device-reset-view")?.dataset.vaultBindingId ?? "",
        errorHidden: document.getElementById("error")?.hidden ?? true,
      }));
      if (
        sub9d1State.mode !== "enforced" ||
        sub9d1State.gen !== "17" ||
        sub9d1State.binding !== VAULT_BINDING_ID_2 ||
        !sub9d1State.errorHidden
      ) {
        failures.push(`held immediate-readback rejection did not reconcile after sibling recovery and pruning (${JSON.stringify(sub9d1State)})`);
      }

      // (9d-2) Recover in the tab that failed immediate readback, while the
      // sibling's clear is retained. Then test both sides of revision adoption.
      const fenceWarning = page.locator("#error").filter({ hasText: "could not save the shared fence state" });
      const reviewControls = page.locator("#device-match-number, #device-confirm-tap, #device-stop-request, #device-stop-tap");
      const isReview = (request) => request.method() === "POST" &&
        request.url().endsWith(`/v1/devices/attempts/${ATTEMPT_ID}/review`);
      const setStatus9d2 = (fenced) => {
        resetStatusOverrides();
        Object.assign(vault.state, {
          mode: fenced ? "fenced" : "enforced",
          generation: fenced ? "0" : "17",
          globalSignoutEpoch: fenced ? "0" : "24",
          statusVaultIdOverride: fenced ? "" : null,
          signedOutStatus: fenced,
          includeSessionBinding: !fenced,
          vaultState: "unlocked",
          deviceRevocationVersion: "2",
          vaultBindingId: VAULT_BINDING_ID_2,
        });
      };
      const failMarkReadback = async () => {
        await page.evaluate(armMarkReadbackFault);
        try {
          setStatus9d2(true);
          assert.equal(await page.evaluate(() => window.__testR21.readStatus()), false);
          await fenceWarning.waitFor();
          const fault = await page.evaluate(() => ({
            key: window.__testMarkReadback.key,
            fired: window.__testMarkReadback.fired,
          }));
          assert.ok(fault.fired && fault.key, "the mark persisted and immediate readback failed");
          return fault.key;
        } finally {
          await page.evaluate(() => window.__testMarkReadback.restore());
        }
      };
      const readTabStatus = () => page.evaluate(() => window.__testR21.readStatus());
      const waitForAdoption = async (tab, { revision, retained } = {}) => {
        const handle = await tab.waitForFunction(async ({ binding, revision, retained }) => {
          const { createEnforcementGuard } = await import("/assets/device-key.js");
          const shared = createEnforcementGuard().originRestrictionState();
          const local = window.__testR21.status();
          const pairRetained = !retained || (
            localStorage.getItem(retained.mark) === "1" &&
            localStorage.getItem(retained.clear) !== null
          );
          return !shared.restricted && local.revision === shared.revision && (!revision || local.revision === revision) &&
            !local.rejected && local.binding === binding && pairRetained && local.revision;
        }, { binding: VAULT_BINDING_ID_2, revision, retained });
        return handle.jsonValue();
      };

      const originalMark = await failMarkReadback();
      const originalClear = originalMark.replace(".origin_mark.", ".origin_clear.");
      const releaseUnverified = await holdTabStatus(page);
      let recoveredRevision;
      try {
        setStatus9d2(false);
        await tab2.goto("about:blank");
        await tab2.goto(`${vaultOrigin}/`, { waitUntil: "load" });
        recoveredRevision = await waitForAdoption(tab2, { retained: { mark: originalMark, clear: originalClear } });
        assert.equal((await page.evaluate(() => window.__testR21.status())).rejected, true);
        await fenceWarning.waitFor();
      } finally {
        await releaseUnverified();
      }
      await readTabStatus();
      await waitForAdoption(page, { revision: recoveredRevision, retained: { mark: originalMark, clear: originalClear } });
      await fenceWarning.waitFor({ state: "hidden" });

      // Hold authentic origin notifications until the fixture chooses the cut.
      await page.evaluate(() => {
        const queued = new Map();
        let forwarding = null;
        const capture = (event) => {
          if (event === forwarding || event.newValue === null || !/^scro\.r21\.origin_(mark|clear)\./.test(event.key ?? "")) return;
          event.stopImmediatePropagation();
          queued.set(event.key, event);
        };
        window.addEventListener("storage", capture, true);
        window.__testOriginEvents = {
          has: (key) => queued.has(key),
          deliver(key) {
            const event = queued.get(key);
            if (!event) throw new Error("expected sibling storage event was not captured");
            queued.delete(key);
            forwarding = event;
            try { window.dispatchEvent(event); } finally { forwarding = null; }
          },
          restore: () => window.removeEventListener("storage", capture, true),
        };
      });

      try {
        let releaseBeforeAdoption;
        let finalRevision, finalClear;
        try {
          vault.state.releaseHeldReview = null;
          vault.state.holdNextReview = true;
          const request = page.waitForRequest(isReview);
          await page.evaluate((id) => { location.hash = `#device-review=${id}`; }, ATTEMPT_ID);
          await request;
          releaseBeforeAdoption = await holdTabStatus(page);
          const before = await page.evaluate(() => window.__testR21.status());
          assert.equal(before.revision, recoveredRevision);

          const churn = await tab2.evaluate(async ({ vaultId, originalMark, originalClear }) => {
            const { createEnforcementGuard } = await import("/assets/device-key.js");
            const guard = createEnforcementGuard();
            let lastMark;
            for (let i = 0; i < 8; i += 1) {
              lastMark = await guard.markOriginRestrictedAsync();
              const clear = await guard.observeAndCommitOriginAsync({
                vaultId, mode: "enforced", generation: "17", globalSignoutEpoch: "24",
                preRequestSnapshot: guard.capturePreRequestSnapshot(),
              });
              if (!lastMark.ok || !clear.ok) throw new Error("sibling mark/clear failed");
            }
            const shared = guard.originRestrictionState();
            return {
              lastMark: lastMark.markId,
              revision: shared.revision,
              restricted: shared.restricted,
              originalPruned: localStorage.getItem(originalMark) === null && localStorage.getItem(originalClear) === null,
            };
          }, { vaultId: VAULT_ID, originalMark, originalClear });
          assert.equal(churn.restricted, false);
          assert.equal(churn.originalPruned, true);
          assert.notEqual(churn.revision, recoveredRevision);
          finalRevision = churn.revision;
          const finalMark = `scro.r21.origin_mark.${churn.lastMark}`;
          finalClear = `scro.r21.origin_clear.${churn.lastMark}`;
          await page.waitForFunction(([mark, clear]) => window.__testOriginEvents.has(mark) &&
            window.__testOriginEvents.has(clear), [finalMark, finalClear]);
          assert.equal((await page.evaluate(() => window.__testR21.status())).revision, recoveredRevision);
          await page.evaluate((key) => window.__testOriginEvents.deliver(key), finalMark);
          const refused = page.locator("#device-review[data-state='refused'][data-event='sessionChanged']");
          await refused.waitFor();
          assert.equal(await reviewControls.count(), 0);
          const reply = page.waitForResponse((response) => isReview(response.request()) && response.status() === 200);
          assert.ok(vault.state.releaseHeldReview, "the stale reply is held before adoption");
          assert.equal((await page.evaluate(() => window.__testR21.status())).reviewSettled, false);
          vault.state.releaseHeldReview();
          await reply;
          await page.waitForFunction(() => window.__testR21.status().reviewSettled);
          assert.equal(await refused.isVisible(), true);
          assert.equal(await reviewControls.count(), 0);
        } finally {
          vault.state.releaseHeldReview?.();
          await releaseBeforeAdoption?.();
        }

        await page.evaluate(() => { location.hash = ""; });
        await page.locator("#device-review").waitFor({ state: "hidden" });
        await readTabStatus();
        await waitForAdoption(page, { revision: finalRevision });
        const adopted = await page.evaluate(() => window.__testR21.status());
        const requests = vault.state.reviewRequestsReceived;
        const proofs = vault.state.reviewProofsVerified;
        const request = page.waitForRequest(isReview);
        await page.evaluate((id) => { location.hash = `#device-review=${id}`; }, ATTEMPT_ID);
        await request;
        await page.evaluate((key) => window.__testOriginEvents.deliver(key), finalClear);
        assert.equal((await page.evaluate(() => window.__testR21.status())).epoch, adopted.epoch);
        await page.locator("#device-review[data-state='reviewing']").waitFor();
        assert.equal(await page.locator("#device-match-number").count(), 1);
        assert.equal(vault.state.reviewRequestsReceived, requests + 1);
        assert.equal(vault.state.reviewProofsVerified, proofs + 1);
        summary.reviewRevisionCutsVerified = true;
      } finally {
        await page.evaluate(() => window.__testOriginEvents.restore());
      }

      await tab2.goto("about:blank");
      // An older successful HTTP reply cannot clear a newer genuine failure.
      await page.evaluate(() => {
        const fetch = window.fetch;
        const older = { ready: false };
        const held = new Promise((resolve) => { older.release = resolve; });
        window.__testOlderStatus = older;
        window.fetch = async (...args) => {
          window.fetch = fetch;
          const response = await fetch(...args);
          older.ready = true;
          await held;
          return response;
        };
        older.result = window.__testR21.readStatus();
      });
      try {
        await page.waitForFunction(() => window.__testOlderStatus.ready);
        await failMarkReadback();
        const newer = await page.evaluate(() => window.__testR21.status());
        setStatus9d2(false);
        const olderApplied = await page.evaluate(() => {
          window.__testOlderStatus.release();
          return window.__testOlderStatus.result;
        });
        assert.equal(olderApplied, false);
        assert.equal((await page.evaluate(() => window.__testR21.status())).sequence, newer.sequence);
        assert.equal((await page.evaluate(() => window.__testR21.status())).rejected, true);
        await fenceWarning.waitFor();
      } finally {
        await page.evaluate(() => window.__testOlderStatus.release());
      }

      await page.evaluate(() => window.__testR21.reportUnrelatedError());
      await readTabStatus();
      await waitForAdoption(page);
      await page.locator("#error").filter({ hasText: "Unrelated fixture error" }).waitFor();
      summary.authorityWarningRecoveryVerified = true;


      // Sub-case 10: Delayed sibling storage event + storage read fault MUST fail closed at protected
      //              reply publication, fresh protected dispatch, AND defensive Preview/Stop, then
      //              recover cleanly once shared storage is readable again!
      // (a) Held signed-in /review reply + fresh protected GET /v1/audit under authority_floor read fault:
      resetStatusOverrides();
      vault.state.mode = "enforced";
      vault.state.vaultState = "unlocked";
      vault.state.generation = "17";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "24";
      vault.state.vaultBindingId = VAULT_BINDING_ID_2;
      vault.state.signedOutStatus = true;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/`, { waitUntil: "load" });
      await page.waitForFunction(() => document.getElementById("device-reset-view")?.dataset.enforcementGeneration === "17");
      vault.state.signedOutStatus = false;
      vault.state.holdNextReview = true;
      const heldFaultRevStarted = new Promise((resolve) => {
        vault.state.heldReviewRequested = resolve;
      });
      const heldFaultRevResp = page.waitForResponse((r) => r.url().endsWith(`/v1/devices/attempts/${ATTEMPT_ID}/review`) && r.status() === 200);
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await heldFaultRevStarted;
      try {
        await page.evaluate(() => {
          const origGetItem = Storage.prototype.getItem;
          window.__testRestoreGetItem = () => {
            Storage.prototype.getItem = origGetItem;
          };
          Storage.prototype.getItem = function (key) {
            if (typeof key === "string" && key.startsWith("scro.r21.authority_floor.")) {
              throw new DOMException("storage read fault", "SecurityError");
            }
            return origGetItem.call(this, key);
          };
        });
        if (vault.state.releaseHeldReview) vault.state.releaseHeldReview();
        await heldFaultRevResp;
        await page.waitForFunction(() => {
          const el = document.getElementById("device-review");
          return Boolean(el && el.dataset.state && el.dataset.state !== "loading");
        });
        const stateUnderReadFault = await page.locator("#device-review").getAttribute("data-state");
        const matchUnderReadFault = await page.locator("#device-match-number").count();
        if (stateUnderReadFault === "reviewing" || matchUnderReadFault !== 0) {
          failures.push(`held /review reply published under authority_floor read fault (state=${stateUnderReadFault}, matchCount=${matchUnderReadFault})`);
        }
        // Fresh protected /review dispatch under active read fault MUST dispatch ZERO network requests!
        const beforeFaultRevReqs = vault.state.reviewRequestsReceived;
        await page.evaluate((id) => {
          location.hash = `#device-review=${id}`;
        }, ATTEMPT_ID_2);
        await page.waitForFunction(() => {
          const el = document.getElementById("device-review");
          return Boolean(el && el.dataset.state && el.dataset.state !== "loading");
        });
        if (vault.state.reviewRequestsReceived !== beforeFaultRevReqs) {
          failures.push(`protected /review dispatched under authority_floor read fault (delta=${vault.state.reviewRequestsReceived - beforeFaultRevReqs})`);
        }
      } finally {
        await page.evaluate(() => {
          window.__testRestoreGetItem?.();
        });
      }
      // Once storage is readable again, valid recovery at enforced (17, 24) succeeds cleanly!
      await page.evaluate((id) => {
        location.hash = `#device-review=${id}`;
      }, ATTEMPT_ID);
      await page.locator("#device-review[data-state='reviewing']").waitFor();

      // (b) Defensive Preview / Stop under authority_floor read fault MUST fail closed with ZERO Stop dispatch!
      resetStatusOverrides();
      vault.state.mode = "fenced";
      vault.state.vaultState = "locked";
      vault.state.generation = "17";
      vault.state.deviceRevocationVersion = "2";
      vault.state.globalSignoutEpoch = "24";
      vault.state.signedOutStatus = true;
      vault.state.includeSessionBinding = false;
      await page.goto("about:blank");
      await page.goto(`${vaultOrigin}/#device-review=${ATTEMPT_ID}`, { waitUntil: "load" });
      await page.locator("#device-review[data-state='fencedPrompt']").waitFor();
      await page.locator("#device-review-read-tap").click();
      await page.locator("#device-review[data-state='fencedPreview']").waitFor();
      await page.locator("#device-stop-request").click();
      await page.locator("#device-stop-tap").waitFor();
      const beforeReadFaultStopCalls = vault.state.stopAttemptCalls;
      try {
        await page.evaluate(() => {
          const origGetItem = Storage.prototype.getItem;
          window.__testRestoreGetItem = () => {
            Storage.prototype.getItem = origGetItem;
          };
          Storage.prototype.getItem = function (key) {
            if (typeof key === "string" && key.startsWith("scro.r21.authority_floor.")) {
              throw new DOMException("storage read fault", "SecurityError");
            }
            return origGetItem.call(this, key);
          };
        });
        await page.locator("#device-stop-tap").click();
        await page.waitForFunction(() => {
          const el = document.getElementById("device-review");
          return Boolean(el && el.dataset.state === "refused");
        });
        if (vault.state.stopAttemptCalls !== beforeReadFaultStopCalls) {
          failures.push(`defensive Stop dispatched under authority_floor read fault (delta=${vault.state.stopAttemptCalls - beforeReadFaultStopCalls})`);
        }
      } finally {
        await page.evaluate(() => {
          window.__testRestoreGetItem?.();
        });
      }
    } catch (err) {
      await captureFailure();
      throw err;
    } finally {
      if (failures.length > 0) await captureFailure();
      await tab2.close();
    }

    resetStatusOverrides();
    vault.state.deviceRevocationVersion = "1";
    vault.state.globalSignoutEpoch = "19";

    // 6. Persisted enforced->staged client downgrade refusal across full page reload,
    //    preserving local ES384 IndexedDB installation key intact.
    vault.state.signedOutStatus = false;
    vault.state.mode = "staged";
    vault.state.generation = "0";
    await page.evaluate(() => history.replaceState(null, "", "/"));
    await page.reload({ waitUntil: "load" });
    await page.locator("#error").waitFor({ state: "visible" });
    const downgradeErrText = await page.locator("#error").innerText();
    const keyAfterDowngrade = await page.evaluate(async () => {
      const dk = await import("/assets/device-key.js");
      const rec = await dk.loadDeviceKey();
      return rec ? rec.publicKeyB97 : null;
    });
    if (!/downgrade/i.test(downgradeErrText) || keyAfterDowngrade !== seeded.publicKeyB97) {
      failures.push(`persisted enforced->staged downgrade refusal failed (err=${JSON.stringify(downgradeErrText)}, keyPreserved=${keyAfterDowngrade === seeded.publicKeyB97})`);
    }

    summary.heldSignedInResponseBlocked = true;
    summary.heldPasskeySelectionBlocked = true;
    summary.postTapStopAbortVerified = true;
    summary.heldConfirmAcrossFenceBlocked = true;
    summary.resetPendingViewAndBlockedWrappedKeysVerified = true;
    summary.resetChallengeVerified = vault.state.resetChallengeVerified;
    summary.resetActionReceivedCalls = vault.state.resetActionReceivedCalls;
    summary.resetEnrollAttemptCalls = vault.state.resetEnrollAttemptCalls;
    summary.resetEnrollVerified = vault.state.resetEnrollVerified;
    summary.resetPasskeyRemoved403Count = vault.state.resetPasskeyRemoved403Count;
    summary.resetDroppedActionReceived = vault.state.resetDroppedActionReceived;
    summary.resetTruncatedActionReceived = vault.state.resetTruncatedActionReceived;
    summary.resetInvalid200Received = vault.state.resetInvalid200Received;
    summary.resetCommittedUncertainCalls = vault.state.resetCommittedUncertainCalls;
    summary.resetCommittedTailCalls = vault.state.resetCommittedTailCalls;
    summary.latePendingPollFencedOff = true;
    summary.epochOnlyHoldAndOverflowRefused = true;
    summary.typeCMalformedCountersRefused = true;
    summary.typeCLiveAuthorityFenced = true;
    summary.sameTuplePresentationRetirementVerified = true;
    summary.redirectSinkHits = vault.state.redirectSinkHits;
    summary.repeatFencedRefreshPreservedStop = true;
    summary.naturalTabAndCancelVerified = true;
    summary.enrollExpiryAndLockedRecoveryVerified = true;
    summary.optionAExhaustionVerified = true;
    summary.persistedDowngradeRefused = true;
    summary.reviewProofsVerified = vault.state.reviewProofsVerified;
    summary.typeAProofsVerified = vault.state.typeAProofsVerified;
    summary.reviewCookiesObserved = vault.state.reviewCookiesObserved;
    summary.cookieFreeChallengesVerified = vault.state.cookieFreeChallengesVerified;
    summary.fencedReviewReadCount = vault.state.fencedReviewReadCount;
    summary.stopAttemptCalls = vault.state.stopAttemptCalls;
    summary.stopVerifiedCount = vault.state.stopVerifiedCount;
    summary.scopedDenyBeginVerified = vault.state.scopedDenyBeginVerified;
    summary.scopedDenyFinishVerified = vault.state.scopedDenyFinishVerified;
    summary.confirmAttemptCalls = vault.state.confirmAttemptCalls;
    summary.confirmVerifiedCalls = vault.state.confirmVerifiedCalls;
    summary.activeIdAfterStop = activeIdAfterStop;
    summary.cookieLeaks = vault.state.cookieLeaks;
    summary.pageErrors = pageErrors;
    if (vault.state.reviewCookiesObserved < 1) failures.push("expected existing Vault cookie to be sent on signed-in /review");
    if (vault.state.typeAProofsVerified < 4) failures.push(`expected ES384 Type A proofs verified >= 4 (start, refresh, confirm, reset_enroll), got ${vault.state.typeAProofsVerified}`);
    if (vault.state.cookieFreeChallengesVerified < 2) failures.push(`expected cookie-free challenges >= 2, got ${vault.state.cookieFreeChallengesVerified}`);
    if (vault.state.cookieLeaks.length > 0) failures.push(`cookie/proof leaks on cookie-free routes: ${JSON.stringify(vault.state.cookieLeaks)}`);
    if (pageErrors.length > 0) failures.push(`page/CSP errors: ${JSON.stringify(pageErrors)}`);

    if (failures.length > 0) await captureFailure();
    await context.close();
  } catch (err) {
    await captureFailure();
    if (failures.length > 0) {
      console.error(`Recorded failures prior to abort:\n${failures.join("\n")}`);
    }
    throw err;
  } finally {
    diagnostics?.stop();
    if (browser) await browser.close();
    await closeServer(vault.server);
  }

  writeFileSync(path.join(outDir, "report.json"), JSON.stringify({ ...summary, failures }, null, 2));
  if (failures.length > 0) {
    console.error(`r21-browser-acceptance failed:\n${failures.join("\n")}`);
    process.exit(1);
  }
  console.log(`r21-browser-acceptance: OK (${JSON.stringify(summary)})`);
}

const isCli =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isCli) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
