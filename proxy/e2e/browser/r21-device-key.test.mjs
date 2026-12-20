// Single-file zero-dependency WebCrypto verification test for
// `proxy/internal/admin/assets/device-key.js` against the frozen R21 v12
// browser ES384 vectors, held-response fenced review fallback, fifth-mismatch
// decoder, and enforced->staged downgrade refusal.
//
// Run on Mac or Linux: `node --test proxy/e2e/browser/r21-device-key.test.mjs`

import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  BROWSER_KEY_ALG,
  EMPTY_BODY_SHA256,
  EnforcedDowngradeError,
  SharedAuthorityPersistenceError,
  StalePreRecoveryFenceError,
  attemptClaimScopeDigest,
  attemptOpScopeDigest,
  bodySha256Hex,
  buildMessage1,
  buildMessage2,
  buildMessage3,
  codeHashB32,
  createConfirmAttemptTracker,
  createEnforcementGuard,
  createEnrollSyncController,
  createScopedReviewController,
  decodeConfirmRefusal,
  deriveDeviceId,
  deviceStatusScopeDigest,
  generateBrowserDeviceKey,
  handoffBindingId,
  httpRequestDigest,
  parseAndDigestScopedDenyModel,
  parseExternalFenceReview,
  parseR21Fragment,
  parseResetChallengeWrappedKeys,
  parseStatusSessionBinding,
  parseWireDecimal,
  resetAuthDigest,
  resolveEnrollStatusEvent,
  setupAuthDigest,
  signActionBodyProof,
  signCeremonyHeader,
  signDeviceSelfStatusBody,
  signHttpHeader,
  uiBindNonceHash,
  validateResetEnrollResponse,
  verifyES384,
} from "../../internal/admin/assets/device-key.js";
import { deviceEnrollFlow, deviceReviewFlow } from "../../internal/admin/assets/ui-flows.js";
import { b64u, canonicalBytes, challenge, fromB64u, hex, sha256Hex } from "../../internal/admin/assets/vault.js";

// Locate the pinned v12 fixture via R21_FIXTURE_PATH or proxy testdata.
const CANDIDATE_FIXTURE_PATHS = [
  process.env.R21_FIXTURE_PATH,
  new URL("../../docs/testdata/r21-known-device-v1.json", import.meta.url).pathname,
].filter(Boolean);

const EXPECTED_FIXTURE_SHA256 = "8744637696c7214aae3c214444622b3b7f0743b3dc675b6ccb5e20cb7e83f419";

const CANDIDATE_RESET_V5_PATHS = [
  process.env.R21_RESET_V5_VECTORS_PATH,
  new URL("../../docs/testdata/reset-enroll-challenge-vectors-v5.json", import.meta.url).pathname,
].filter(Boolean);

const EXPECTED_RESET_V5_SHA256 = "31224b823224bfef29901b43d9ac3d373aa1cdc49d122048a273b2ca0c13b082";

function loadPinnedResetV5Vectors() {
  for (const p of CANDIDATE_RESET_V5_PATHS) {
    if (existsSync(p)) {
      const raw = readFileSync(p);
      const digest = createHash("sha256").update(raw).digest("hex");
      if (digest === EXPECTED_RESET_V5_SHA256) {
        return JSON.parse(raw.toString("utf8"));
      }
    }
  }
  return null;
}

const resetV5Vectors = loadPinnedResetV5Vectors();

function loadPinnedFixture() {
  for (const p of CANDIDATE_FIXTURE_PATHS) {
    if (existsSync(p)) {
      const raw = readFileSync(p);
      const digest = createHash("sha256").update(raw).digest("hex");
      if (digest === EXPECTED_FIXTURE_SHA256) {
        return JSON.parse(raw.toString("utf8"));
      }
    }
  }
  return null;
}

const fixture = loadPinnedFixture();

async function importFixtureES384Key(keyDef) {
  const pub = fromB64u(keyDef.public_key_x963_b97);
  assert.equal(pub.length, 97);
  assert.equal(pub[0], 0x04);
  const x = b64u(pub.subarray(1, 49));
  const y = b64u(pub.subarray(49, 97));
  const jwk = {
    kty: "EC",
    crv: "P-384",
    x,
    y,
    d: keyDef.private_key_d_b48,
  };
  const privateKey = await globalThis.crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-384" },
    false,
    ["sign"],
  );
  const deviceId = await deriveDeviceId(pub);
  return {
    alg: BROWSER_KEY_ALG,
    deviceId,
    publicKeyB97: keyDef.public_key_x963_b97,
    publicKeyRaw: pub,
    privateKey,
  };
}

describe("Vault device-key.js WebCrypto ES384 primitives", () => {
  it("generates a non-extractable ES384 P-384 key, signs and verifies Types A/B/C", async () => {
    const key = await generateBrowserDeviceKey();
    assert.equal(key.alg, "ES384");
    assert.equal(key.publicKeyRaw.length, 97);
    assert.equal(key.publicKeyRaw[0], 0x04);
    assert.equal(key.privateKey.extractable, false);
    assert.equal(key.deviceId, await deriveDeviceId(key.publicKeyRaw));

    const vaultId = "a".repeat(64);
    const challengeB32 = b64u(new Uint8Array(32).fill(7));
    const action = { kind: "vault.unlock", duration_s: 3600 };
    const proofA = await signActionBodyProof(key, {
      purpose: "vault.unlock",
      origin: "https://vault.fixture.invalid",
      peerOrigin: "https://gate.fixture.invalid",
      vaultId,
      challengeB32,
      action,
      timestampS: "1797206400",
      requestNonce: b64u(new Uint8Array(16).fill(1)),
    });
    assert.equal(proofA.alg, "ES384");
    assert.equal(fromB64u(proofA.signature).length, 96);

    const http = await signHttpHeader(key, {
      purpose: "vault.read",
      origin: "https://vault.fixture.invalid",
      peerOrigin: "https://gate.fixture.invalid",
      vaultId,
      method: "POST",
      pathAndQuery: "/v1/devices/attempts/YXR0ZW1wdC1icm93c2VyMQ/review",
      rawBody: "",
      enforcementGeneration: "1",
      deviceRevocationVersion: "1",
      globalSignoutEpoch: "1",
      sessionBindingId: b64u(new Uint8Array(16).fill(2)),
      timestampS: "1797206400",
      requestNonce: b64u(new Uint8Array(16).fill(3)),
    });
    assert.equal(http.object.format, "http_v1");
    assert.equal(http.object.alg, "ES384");
    assert.equal(fromB64u(http.object.signature).length, 96);

    // Refuse out-of-range int64 overflow (2^63) on each Type C counter independently before signing.
    const validTypeCOpts = {
      purpose: "vault.read",
      origin: "https://vault.fixture.invalid",
      peerOrigin: "https://gate.fixture.invalid",
      vaultId,
      method: "POST",
      pathAndQuery: "/v1/devices/attempts/YXR0ZW1wdC1icm93c2VyMQ/review",
      rawBody: "",
      enforcementGeneration: "2",
      deviceRevocationVersion: "3",
      globalSignoutEpoch: "4",
      sessionBindingId: b64u(new Uint8Array(16).fill(2)),
      timestampS: "1797206400",
      requestNonce: b64u(new Uint8Array(16).fill(3)),
    };
    const overflow = "9223372036854775808";
    await assert.rejects(() => signHttpHeader(key, { ...validTypeCOpts, enforcementGeneration: overflow }), RangeError);
    await assert.rejects(() => signHttpHeader(key, { ...validTypeCOpts, deviceRevocationVersion: overflow }), RangeError);
    await assert.rejects(() => signHttpHeader(key, { ...validTypeCOpts, globalSignoutEpoch: overflow }), RangeError);
  });

  it("refuses enforced->staged, uninitialized, gen=0, and lower-gen downgrades across persisted guard instances", () => {
    const store = new Map();
    const makeMockStorage = (backingMap) => ({
      get length() {
        return backingMap.size;
      },
      key: (i) => Array.from(backingMap.keys())[i] ?? null,
      getItem: (k) => (backingMap.has(k) ? backingMap.get(k) : null),
      setItem: (k, val) => void backingMap.set(k, String(val)),
      removeItem: (k) => void backingMap.delete(k),
    });
    const mockStorage = makeMockStorage(store);
    const vid = "1".repeat(64);
    const g1 = createEnforcementGuard(mockStorage);
    assert.equal(g1.hasAnySeenGeneration(), false);
    assert.equal(g1.hasAnySeenAuthority(), false);
    g1.observe({ vaultId: "", mode: "uninitialized", generation: "0", globalSignoutEpoch: "0" });
    assert.equal(g1.hasAnySeenGeneration(), false);
    assert.equal(g1.hasAnySeenAuthority(), false);
    // Missing generation or epoch MUST NOT default to 0.
    assert.throws(() => g1.observe({ vaultId: vid, mode: "staged", globalSignoutEpoch: "1" }), TypeError);
    assert.throws(() => g1.observe({ vaultId: vid, mode: "staged", generation: "0" }), TypeError);
    assert.throws(() => g1.observe({ vaultId: vid, mode: "staged", generation: "1", globalSignoutEpoch: "1" }), RangeError);
    assert.throws(() => g1.observe({ vaultId: vid, mode: "enforced", globalSignoutEpoch: "1" }), TypeError);
    assert.throws(() => g1.observe({ vaultId: vid, mode: "enforced", generation: "1" }), TypeError);
    assert.throws(() => g1.observe({ vaultId: vid, mode: "fenced", generation: "1" }), TypeError);
    assert.throws(() => g1.observe({ vaultId: vid, mode: "fenced", generation: "0" }), TypeError);
    assert.throws(() => g1.observe({ vaultId: "", mode: "fenced", generation: "0", globalSignoutEpoch: "1" }), TypeError);
    assert.throws(() => g1.observe({ vaultId: vid, mode: "reset_pending", generation: "1" }), TypeError);
    assert.throws(() => g1.observe({ vaultId: vid, mode: "reset_pending", generation: "0", globalSignoutEpoch: "1" }), RangeError);
    assert.throws(() => g1.observe({ vaultId: vid, mode: "enforced", generation: "0", globalSignoutEpoch: "1" }), RangeError);
    assert.throws(() => g1.observe({ vaultId: vid, mode: "fenced", generation: "1", globalSignoutEpoch: "0" }), TypeError);
    assert.equal(g1.seenGeneration(vid), null);
    assert.equal(g1.hasAnySeenGeneration(), false);
    assert.equal(g1.hasAnySeenAuthority(), false);

    // Producer-shaped staged Vault -> runtime fence at generation "0", positive epoch "1" is admissible
    // when no enforced watermark exists (keeping enforced watermark absent while establishing R21 authority),
    // and once fenced at (0, 1), stale staged (0, 1) or (0, 2) MUST NOT clear the fence!
    g1.observe({ vaultId: vid, mode: "staged", generation: "0", globalSignoutEpoch: "1" });
    assert.equal(g1.seenGeneration(vid), null);
    assert.equal(g1.hasAnySeenGeneration(), false);
    assert.equal(g1.hasAnySeenAuthority(), true);
    g1.observe({ vaultId: vid, mode: "fenced", generation: "0", globalSignoutEpoch: "1" });
    assert.equal(g1.seenGeneration(vid), null);
    assert.equal(g1.hasAnySeenGeneration(), false);
    assert.deepEqual(g1.seenAuthority(vid), { generation: "0", globalSignoutEpoch: "1", mode: "fenced", phase: "fenced_staged" });
    assert.throws(
      () => g1.observe({ vaultId: vid, mode: "staged", generation: "0", globalSignoutEpoch: "1" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );
    assert.throws(
      () => g1.observe({ vaultId: vid, mode: "staged", generation: "0", globalSignoutEpoch: "2" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );
    // Repeat fenced (0, 1) remains valid.
    g1.observe({ vaultId: vid, mode: "fenced", generation: "0", globalSignoutEpoch: "1" });

    g1.observe({ vaultId: vid, mode: "enforced", generation: "2", globalSignoutEpoch: "1" });
    assert.equal(g1.seenGeneration(vid), "2");
    assert.equal(g1.hasAnySeenGeneration(), true);

    // Simulate reload with a fresh guard backed by persisted storage.
    const g2 = createEnforcementGuard(mockStorage);
    assert.equal(g2.seenGeneration(vid), "2");
    assert.equal(g2.hasAnySeenGeneration(), true);
    for (const bad of [
      { mode: "staged", generation: "0", globalSignoutEpoch: "1" },
      { mode: "uninitialized", generation: "0", globalSignoutEpoch: "0" },
      { mode: "fenced", generation: "0", globalSignoutEpoch: "1" },
      { mode: "fenced", generation: "1", globalSignoutEpoch: "1" },
      { mode: "reset_pending", generation: "1", globalSignoutEpoch: "2" },
      { mode: "reset_pending", generation: "2", globalSignoutEpoch: "2" },
      { mode: "enforced", generation: "1", globalSignoutEpoch: "1" },
    ]) {
      assert.throws(
        () => g2.observe({ vaultId: vid, ...bad }),
        (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
      );
    }
    // Already-enforced (2, 1) -> fenced (2, 1): repeat fenced passes, but stale enforced (2, 1) or (2, 2) MUST refuse!
    g2.observe({ vaultId: vid, mode: "fenced", generation: "2", globalSignoutEpoch: "1" });
    g2.observe({ vaultId: vid, mode: "fenced", generation: "2", globalSignoutEpoch: "1" });
    assert.throws(
      () => g2.observe({ vaultId: vid, mode: "enforced", generation: "2", globalSignoutEpoch: "1" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );
    assert.throws(
      () => g2.observe({ vaultId: vid, mode: "enforced", generation: "2", globalSignoutEpoch: "2" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );
    // Real post-CAS Step B recovery: reset_pending (3, 2) -> fenced (3, 2) -> enforced (3, 2) passes (witnessed pending!),
    // while fenced (3, 2) -> reset_pending (3, 2) refuses!
    g2.observe({ vaultId: vid, mode: "reset_pending", generation: "3", globalSignoutEpoch: "2" });
    assert.equal(g2.seenGeneration(vid), "2");
    assert.deepEqual(g2.seenAuthority(vid), { generation: "3", globalSignoutEpoch: "2", mode: "reset_pending", phase: "pending" });
    g2.observe({ vaultId: vid, mode: "fenced", generation: "3", globalSignoutEpoch: "2" });
    assert.deepEqual(g2.seenAuthority(vid), { generation: "3", globalSignoutEpoch: "2", mode: "fenced", phase: "fenced_pending" });
    assert.throws(
      () => g2.observe({ vaultId: vid, mode: "reset_pending", generation: "3", globalSignoutEpoch: "2" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );
    g2.observe({ vaultId: vid, mode: "enforced", generation: "3", globalSignoutEpoch: "2" });
    assert.equal(g2.seenGeneration(vid), "3");
    g2.observe({ vaultId: vid, mode: "enforced", generation: "6", globalSignoutEpoch: "7" });
    assert.equal(g2.seenGeneration(vid), "6");
    assert.deepEqual(g2.seenAuthority(vid), { generation: "6", globalSignoutEpoch: "7", mode: "enforced", phase: "enforced" });

    // Out-of-range int64 overflow (2^63), non-decimal, or missing counters MUST throw BEFORE updating
    // either the in-memory or persisted watermark, leaving valid generation 6 intact across reloads!
    assert.throws(() => g2.observe({ vaultId: vid, mode: "enforced", generation: "9223372036854775808", globalSignoutEpoch: "7" }), RangeError);
    assert.throws(() => g2.observe({ vaultId: vid, mode: "enforced", generation: "8", globalSignoutEpoch: "9223372036854775808" }), RangeError);
    assert.throws(() => g2.observe({ vaultId: vid, mode: "enforced", generation: "8" }), TypeError);
    assert.throws(() => g2.observe({ vaultId: vid, mode: "fenced", generation: "6" }), TypeError);
    assert.throws(() => g2.observe({ vaultId: vid, mode: "reset_pending", generation: "7" }), TypeError);
    assert.throws(
      () => g2.observe({ vaultId: vid, mode: "reset_pending", generation: "5", globalSignoutEpoch: "8" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );
    assert.throws(
      () => g2.observe({ vaultId: vid, mode: "reset_pending", generation: "6", globalSignoutEpoch: "8" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );
    assert.throws(() => g2.observe({ vaultId: vid, mode: "enforced", generation: 6, globalSignoutEpoch: "7" }), TypeError);
    assert.throws(() => g2.observe({ vaultId: vid, mode: "enforced", generation: "-1", globalSignoutEpoch: "7" }), TypeError);
    assert.throws(() => g2.observe({ vaultId: vid, mode: "enforced", generation: "06", globalSignoutEpoch: "7" }), TypeError);
    assert.equal(g2.seenGeneration(vid), "6");
    assert.equal(mockStorage.getItem(`scro.r21.enforced_gen.${vid}`), "6");

    // Carry forward latest accepted same-Vault authority across reset_pending:
    // after enforced (6, 7) -> reset_pending (8, 9), identical (8, 9) passes, but regressed (7, 8)
    // and same-generation epoch regression (8, 8) MUST refuse, while real Step B enforced (8, 9) passes!
    g2.observe({ vaultId: vid, mode: "reset_pending", generation: "8", globalSignoutEpoch: "9" });
    assert.equal(g2.seenGeneration(vid), "6");
    assert.deepEqual(g2.seenAuthority(vid), { generation: "8", globalSignoutEpoch: "9", mode: "reset_pending", phase: "pending" });
    g2.observe({ vaultId: vid, mode: "reset_pending", generation: "8", globalSignoutEpoch: "9" });
    for (const regressed of [
      { mode: "reset_pending", generation: "7", globalSignoutEpoch: "8" },
      { mode: "reset_pending", generation: "7", globalSignoutEpoch: "9" },
      { mode: "reset_pending", generation: "8", globalSignoutEpoch: "8" },
      { mode: "fenced", generation: "7", globalSignoutEpoch: "9" },
      { mode: "fenced", generation: "8", globalSignoutEpoch: "8" },
      { mode: "enforced", generation: "7", globalSignoutEpoch: "9" },
      { mode: "enforced", generation: "8", globalSignoutEpoch: "8" },
    ]) {
      assert.throws(
        () => g2.observe({ vaultId: vid, ...regressed }),
        (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
      );
    }

    // Two warm tabs already in fenced_pending (8, 9):
    // Tab A observes Step B recovery enforced (8, 9) first -> Tab B MUST ALSO accept enforced (8, 9)
    // WITHOUT reload, and a subsequent genuine fence at (8, 9) MUST retire BOTH tabs!
    const g3 = createEnforcementGuard(mockStorage);
    const gSiblingTab = createEnforcementGuard(mockStorage);
    assert.equal(g3.seenGeneration(vid), "6");
    assert.deepEqual(g3.seenAuthority(vid), { generation: "8", globalSignoutEpoch: "9", mode: "reset_pending", phase: "pending" });
    g3.observe({ vaultId: vid, mode: "fenced", generation: "8", globalSignoutEpoch: "9" });
    gSiblingTab.observe({ vaultId: vid, mode: "fenced", generation: "8", globalSignoutEpoch: "9" });
    assert.deepEqual(g3.seenAuthority(vid), { generation: "8", globalSignoutEpoch: "9", mode: "fenced", phase: "fenced_pending" });
    // Tab A records recovery enforced (8, 9) and persists watermark 8:
    g3.observe({ vaultId: vid, mode: "enforced", generation: "8", globalSignoutEpoch: "9" });
    assert.equal(g3.seenGeneration(vid), "8");
    // Warm Tab B (still holding in-memory fenced_pending) accepts enforced (8, 9) without reload!
    gSiblingTab.observe({ vaultId: vid, mode: "enforced", generation: "8", globalSignoutEpoch: "9" });
    assert.equal(gSiblingTab.seenGeneration(vid), "8");
    assert.equal(g3.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "8", globalSignoutEpoch: "9" }), true);
    // Sibling tab advances epoch (8, 9) -> (8, 10): g3 immediately sees (8, 9) as superseded!
    gSiblingTab.observe({ vaultId: vid, mode: "enforced", generation: "8", globalSignoutEpoch: "10" });
    assert.equal(g3.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "8", globalSignoutEpoch: "9" }), false);
    assert.equal(g3.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "8", globalSignoutEpoch: "10" }), true);
    // Subsequent genuine fence at (8, 10) transitions to fenced_enforced and retires BOTH warm tabs!
    gSiblingTab.observe({ vaultId: vid, mode: "fenced", generation: "8", globalSignoutEpoch: "10" });
    assert.equal(g3.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "8", globalSignoutEpoch: "10" }), false);
    assert.equal(gSiblingTab.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "8", globalSignoutEpoch: "10" }), false);
    assert.throws(
      () => g3.observe({ vaultId: vid, mode: "enforced", generation: "8", globalSignoutEpoch: "10" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );
    g3.observe({ vaultId: vid, mode: "reset_pending", generation: "9", globalSignoutEpoch: "11" });
    assert.equal(g3.seenGeneration(vid), "8");
    assert.deepEqual(g3.seenAuthority(vid), { generation: "9", globalSignoutEpoch: "11", mode: "reset_pending", phase: "pending" });
    assert.throws(
      () => g3.observe({ vaultId: vid, mode: "staged", generation: "9223372036854775808", globalSignoutEpoch: "1" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );

    // Same-tuple fence recovery requires witnessed pending evidence:
    // (a) cold first observation fenced (8, 9) MUST refuse later enforced (8, 9);
    // (b) enforced (6, 7) -> unwitnessed fenced (8, 9) MUST refuse later enforced (8, 9);
    // (c) witnessed reset_pending (8, 9) -> reload -> fenced (8, 9) -> reload -> enforced (8, 9) PASSES!
    const vidCold = "3".repeat(64);
    const coldMap = new Map();
    const gCold = createEnforcementGuard(makeMockStorage(coldMap));
    gCold.observe({ vaultId: vidCold, mode: "fenced", generation: "8", globalSignoutEpoch: "9" });
    assert.equal(gCold.seenAuthority(vidCold)?.phase, "fenced_enforced");
    assert.throws(
      () => gCold.observe({ vaultId: vidCold, mode: "enforced", generation: "8", globalSignoutEpoch: "9" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );
    const vidSkip = "4".repeat(64);
    const skipMap = new Map();
    const gSkip = createEnforcementGuard(makeMockStorage(skipMap));
    gSkip.observe({ vaultId: vidSkip, mode: "enforced", generation: "6", globalSignoutEpoch: "7" });
    gSkip.observe({ vaultId: vidSkip, mode: "fenced", generation: "8", globalSignoutEpoch: "9" });
    assert.equal(gSkip.seenAuthority(vidSkip)?.phase, "fenced_enforced");
    assert.throws(
      () => gSkip.observe({ vaultId: vidSkip, mode: "enforced", generation: "8", globalSignoutEpoch: "9" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );
    const vidWitnessed = "5".repeat(64);
    const witMap = new Map();
    const witStorage = makeMockStorage(witMap);
    createEnforcementGuard(witStorage).observe({ vaultId: vidWitnessed, mode: "reset_pending", generation: "8", globalSignoutEpoch: "9" });
    createEnforcementGuard(witStorage).observe({ vaultId: vidWitnessed, mode: "fenced", generation: "8", globalSignoutEpoch: "9" });
    const gWitRecover = createEnforcementGuard(witStorage);
    assert.equal(gWitRecover.seenAuthority(vidWitnessed)?.phase, "fenced_pending");
    gWitRecover.observe({ vaultId: vidWitnessed, mode: "enforced", generation: "8", globalSignoutEpoch: "9" });
    assert.equal(gWitRecover.seenGeneration(vidWitnessed), "8");

    // Parent two-member storage format ("8:9") migration preserves numeric floors without inferring
    // mode or Step B evidence: regressed pending (7, 8)/(8, 8) refuse, fenced (8, 9) does NOT unlock
    // enforced (8, 9), while valid pending (8, 9) or enforced (8, 9) upgrades cleanly!
    const vidMig = "6".repeat(64);
    const migMap = new Map([
      [`scro.r21.enforced_gen.${vidMig}`, "6"],
      [`scro.r21.authority_floor.${vidMig}`, "8:9"],
    ]);
    const gMig = createEnforcementGuard(makeMockStorage(migMap));
    assert.deepEqual(gMig.seenAuthority(vidMig), { generation: "8", globalSignoutEpoch: "9", mode: null, phase: "floor_only" });
    assert.throws(
      () => gMig.observe({ vaultId: vidMig, mode: "reset_pending", generation: "7", globalSignoutEpoch: "8" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );
    assert.throws(
      () => gMig.observe({ vaultId: vidMig, mode: "reset_pending", generation: "8", globalSignoutEpoch: "8" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );
    gMig.observe({ vaultId: vidMig, mode: "fenced", generation: "8", globalSignoutEpoch: "9" });
    assert.equal(gMig.seenAuthority(vidMig)?.phase, "fenced_enforced");
    assert.throws(
      () => gMig.observe({ vaultId: vidMig, mode: "enforced", generation: "8", globalSignoutEpoch: "9" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );
    const migOkMap = new Map([
      [`scro.r21.enforced_gen.${vidMig}`, "6"],
      [`scro.r21.authority_floor.${vidMig}`, "8:9"],
    ]);
    const gMigOk = createEnforcementGuard(makeMockStorage(migOkMap));
    gMigOk.observe({ vaultId: vidMig, mode: "reset_pending", generation: "8", globalSignoutEpoch: "9" });
    assert.equal(gMigOk.seenAuthority(vidMig)?.phase, "pending");
    gMigOk.observe({ vaultId: vidMig, mode: "enforced", generation: "8", globalSignoutEpoch: "9" });
    assert.equal(gMigOk.seenGeneration(vidMig), "8");

    // Pending (8, 9) followed by epoch-changed fenced (8, 10) MUST NOT enter fenced_pending:
    // the epoch change means an ordinary sign-out occurred after unseen recovery, so enforced (8, 10) MUST refuse!
    const vidEpochFence = "7".repeat(64);
    const epFenceStorage = makeMockStorage(new Map());
    const gEpFence = createEnforcementGuard(epFenceStorage);
    gEpFence.observe({ vaultId: vidEpochFence, mode: "enforced", generation: "6", globalSignoutEpoch: "7" });
    gEpFence.observe({ vaultId: vidEpochFence, mode: "reset_pending", generation: "8", globalSignoutEpoch: "9" });
    gEpFence.observe({ vaultId: vidEpochFence, mode: "fenced", generation: "8", globalSignoutEpoch: "10" });
    assert.equal(gEpFence.seenAuthority(vidEpochFence)?.phase, "fenced_enforced");
    assert.throws(
      () => gEpFence.observe({ vaultId: vidEpochFence, mode: "enforced", generation: "8", globalSignoutEpoch: "10" }),
      (err) => err instanceof EnforcedDowngradeError && err.code === "enforcement_downgrade_refused",
    );

    // Held pre-recovery fenced (8, 9) in Tab B MUST NOT poison Tab A's genuine Step B recovery enforced (8, 9),
    // while a genuinely later fenced (8, 9) started AFTER recovery still promotes to fenced_enforced and retires both!
    const vidRace = "8".repeat(64);
    const raceStorage = makeMockStorage(new Map());
    const gRaceA = createEnforcementGuard(raceStorage);
    const gRaceB = createEnforcementGuard(raceStorage);
    gRaceA.observe({ vaultId: vidRace, mode: "enforced", generation: "6", globalSignoutEpoch: "7" });
    gRaceB.observe({ vaultId: vidRace, mode: "enforced", generation: "6", globalSignoutEpoch: "7" });
    gRaceA.observe({ vaultId: vidRace, mode: "reset_pending", generation: "8", globalSignoutEpoch: "9" });
    gRaceB.observe({ vaultId: vidRace, mode: "reset_pending", generation: "8", globalSignoutEpoch: "9" });
    const preRecoverySnapB = gRaceB.capturePreRequestSnapshot();
    gRaceA.observe({ vaultId: vidRace, mode: "fenced", generation: "8", globalSignoutEpoch: "9" });
    gRaceA.observe({ vaultId: vidRace, mode: "enforced", generation: "8", globalSignoutEpoch: "9" });
    assert.throws(
      () => gRaceB.observe({ vaultId: vidRace, mode: "fenced", generation: "8", globalSignoutEpoch: "9", preRequestSnapshot: preRecoverySnapB }),
      (err) => err instanceof StalePreRecoveryFenceError && err.code === "stale_pre_recovery_fence",
    );
    // Neither Tab A, Tab B, nor a fresh guard is locked out of valid enforced (8, 9)!
    assert.equal(gRaceA.seenAuthority(vidRace)?.phase, "enforced");
    assert.equal(gRaceB.seenAuthority(vidRace)?.phase, "enforced");
    assert.equal(createEnforcementGuard(raceStorage).seenAuthority(vidRace)?.phase, "enforced");
    gRaceB.observe({ vaultId: vidRace, mode: "enforced", generation: "8", globalSignoutEpoch: "9" });
    // Now a genuinely later fence started AFTER recovery promotes to fenced_enforced and retires both tabs!
    const postRecoverySnapB = gRaceB.capturePreRequestSnapshot();
    gRaceB.observe({ vaultId: vidRace, mode: "fenced", generation: "8", globalSignoutEpoch: "9", preRequestSnapshot: postRecoverySnapB });
    assert.equal(gRaceA.seenAuthority(vidRace)?.phase, "fenced_enforced");
    assert.equal(gRaceA.isTupleCurrent({ vaultId: vidRace, mode: "enforced", generation: "8", globalSignoutEpoch: "9" }), false);
    assert.equal(gRaceB.isTupleCurrent({ vaultId: vidRace, mode: "enforced", generation: "8", globalSignoutEpoch: "9" }), false);

    // Origin-scoped identity-less fence restriction uses independent per-mark and per-clear append-only keys
    // so simultaneous marks never reuse an id or overwrite each other, and an older clear never erases a newer mark.
    const vidOrig = "9".repeat(64);
    const origMap = new Map();
    const origStorage = makeMockStorage(origMap);
    const gOrigA = createEnforcementGuard(origStorage);
    const gOrigB = createEnforcementGuard(origStorage);
    gOrigA.observe({ vaultId: vidOrig, mode: "enforced", generation: "2", globalSignoutEpoch: "3" });
    assert.equal(gOrigA.isTupleCurrent({ vaultId: vidOrig, mode: "enforced", generation: "2", globalSignoutEpoch: "3" }), true);
    assert.deepEqual(gOrigA.originRestrictionState(), { restricted: false, revision: "", stateToken: "|", marks: [], activeMarks: [] });
    const mark1 = gOrigB.markOriginRestricted();
    assert.equal(origMap.get(`scro.r21.origin_mark.${mark1}`), "1");
    assert.equal(gOrigA.isOriginRestricted(), true);
    assert.deepEqual(gOrigA.originRestrictionState(), { restricted: true, revision: `${mark1}=`, stateToken: `${mark1}=|${mark1}`, marks: [mark1], activeMarks: [mark1] });
    assert.equal(gOrigA.isTupleCurrent({ vaultId: vidOrig, mode: "enforced", generation: "2", globalSignoutEpoch: "3" }), false);
    const preSnapMark1 = gOrigA.capturePreRequestSnapshot();
    assert.deepEqual(preSnapMark1.originActiveMarks, [mark1]);
    assert.equal(preSnapMark1.originStateToken, `${mark1}=|${mark1}`);
    assert.equal(gOrigA.clearOriginRestricted(preSnapMark1.originActiveMarks), true);
    const mark1ClearCommit = origMap.get(`scro.r21.origin_clear.${mark1}`);
    assert.equal(origMap.get(`scro.r21.origin_mark.${mark1}`), "1");
    assert.ok(typeof mark1ClearCommit === "string" && mark1ClearCommit.length === 22);
    assert.equal(gOrigA.isOriginRestricted(), false);
    // Clear-only recovery changes both revision and stateToken with a unique 128-bit commit token!
    assert.deepEqual(gOrigA.originRestrictionState(), {
      restricted: false,
      revision: `${mark1}=${mark1ClearCommit}`,
      stateToken: `${mark1}=${mark1ClearCommit}|`,
      marks: [mark1],
      activeMarks: [],
    });
    assert.notEqual(gOrigA.originRestrictionState().stateToken, preSnapMark1.originStateToken);
    assert.equal(gOrigA.hasAnySeenAuthority(), true);
    assert.equal(gOrigA.isTupleCurrent({ vaultId: vidOrig, mode: "enforced", generation: "2", globalSignoutEpoch: "3" }), true);

    // Cold tab reads durable cleared mark1, preserves hasAnySeenAuthority, and allocates a fresh distinct mark2.
    const preColdSnapA = gOrigA.capturePreRequestSnapshot();
    assert.equal(preColdSnapA.originRestrictionRev, `${mark1}=${mark1ClearCommit}`);
    assert.equal(preColdSnapA.originRestricted, false);
    const gOrigCold = createEnforcementGuard(origStorage);
    assert.deepEqual(gOrigCold.originRestrictionState(), {
      restricted: false,
      revision: `${mark1}=${mark1ClearCommit}`,
      stateToken: `${mark1}=${mark1ClearCommit}|`,
      marks: [mark1],
      activeMarks: [],
    });
    assert.equal(gOrigCold.hasAnySeenAuthority(), true);
    const mark2 = gOrigCold.markOriginRestricted();
    assert.notEqual(mark2, mark1);
    assert.equal(origMap.get(`scro.r21.origin_mark.${mark2}`), "1");
    assert.equal(gOrigA.isOriginRestricted(), true);
    assert.deepEqual(gOrigA.originRestrictionState().activeMarks, [mark2]);
    // Coalesced steady-fence polls reuse the persisted active mark2 with ZERO additional storage keys!
    const keysBeforeCoalesce = origMap.size;
    for (let i = 0; i < 5; i += 1) {
      assert.equal(gOrigA.markOriginRestricted({ coalesce: true }), mark2);
    }
    assert.equal(origMap.size, keysBeforeCoalesce);
    // Clearing only the already-cleared mark1 MUST fail (return false) and leave mark2 active!
    assert.equal(gOrigA.clearOriginRestricted([mark1]), false);
    assert.equal(gOrigA.isOriginRestricted(), true);
    assert.deepEqual(gOrigA.originRestrictionState().activeMarks, [mark2]);
    assert.equal(gOrigCold.clearOriginRestricted([mark2]), true);
    assert.equal(gOrigA.isOriginRestricted(), false);

    // Bounded cleared-mark retention + backward wall clock:
    // 8 cleared pairs retained, then Date.now() jumps backward to 1970 before cycle 9..12.
    // Lamport logical sequence prefix guarantees new marks sort strictly AFTER all retained marks,
    // so pruning NEVER drops the new mark or restores the exact pre-fence revision token!
    const boundMap = new Map();
    const boundStorage = makeMockStorage(boundMap);
    const gBound = createEnforcementGuard(boundStorage);
    const snapBeforeCycles = gBound.capturePreRequestSnapshot();
    let snapCycle3 = null;
    for (let cycle = 1; cycle <= 8; cycle += 1) {
      const m = gBound.markOriginRestricted();
      const pre = gBound.capturePreRequestSnapshot();
      assert.equal(gBound.commitOriginRecovery(pre).ok, true);
      if (cycle === 3) snapCycle3 = gBound.capturePreRequestSnapshot();
    }
    const revAt8 = gBound.originRestrictionState().revision;
    const origDateNow = Date.now;
    let backwardMark9 = null;
    try {
      Date.now = () => 1000;
      for (let cycle = 9; cycle <= 12; cycle += 1) {
        const m = gBound.markOriginRestricted();
        if (cycle === 9) backwardMark9 = m;
        const pre = gBound.capturePreRequestSnapshot();
        const rec = gBound.commitOriginRecovery(pre);
        assert.equal(rec.ok, true);
        if (cycle === 9) {
          // Cycle 9 under a 1970 clock MUST still be retained and MUST NOT restore revAt8!
          assert.ok(gBound.originRestrictionState().marks.includes(backwardMark9));
          assert.notEqual(rec.revision, revAt8);
          assert.notEqual(gBound.originRestrictionState().revision, revAt8);
        }
      }
    } finally {
      Date.now = origDateNow;
    }
    const boundAfter = gBound.originRestrictionState();
    assert.equal(boundAfter.restricted, false);
    assert.equal(boundAfter.marks.length, 8);
    assert.ok(boundAfter.marks.includes(backwardMark9));
    assert.ok(boundMap.size <= 16);
    assert.notEqual(boundAfter.revision, snapBeforeCycles.originRestrictionRev);
    assert.notEqual(boundAfter.revision, snapCycle3.originRestrictionRev);
    assert.notEqual(boundAfter.revision, revAt8);

    // commitOriginRecovery MUST refuse to adopt a sibling mark+clear that landed between initial validation
    // and publication (both on already-clear snapshots AND mid-clear during writeClearKeys)!
    {
      const gapMap = new Map();
      const baseGap = makeMockStorage(gapMap);
      const gGapA = createEnforcementGuard(baseGap);
      const gGapB = createEnforcementGuard(baseGap);
      const gm1 = gGapA.markOriginRestricted();
      assert.equal(gGapA.commitOriginRecovery(gGapA.capturePreRequestSnapshot()).ok, true);
      // (a) Already-clear gap: A captures snapshot, B marks+clears gm2 before A commits -> A MUST fail!
      const preAlreadyClear = gGapA.capturePreRequestSnapshot();
      const gm2 = gGapB.markOriginRestricted();
      assert.equal(gGapB.commitOriginRecovery(gGapB.capturePreRequestSnapshot()).ok, true);
      assert.deepEqual(gGapA.commitOriginRecovery(preAlreadyClear), { ok: false, revision: null });
      // (b) Mid-clear gap: A captures snapshot with gm3 active; right as A writes origin_clear.gm3,
      //     sibling B marks+clears gm4 -> A's commitOriginRecovery MUST return ok:false (never adopt gm4)!
      const gm3 = gGapA.markOriginRestricted();
      const preMidClear = gGapA.capturePreRequestSnapshot();
      let injectedMidClear = false;
      const midClearStorage = {
        get length() { return baseGap.length; },
        key: (i) => baseGap.key(i),
        getItem: (k) => baseGap.getItem(k),
        removeItem: (k) => baseGap.removeItem(k),
        setItem: (k, v) => {
          baseGap.setItem(k, v);
          if (!injectedMidClear && k === `scro.r21.origin_clear.${gm3}`) {
            injectedMidClear = true;
            gGapB.markOriginRestricted();
            assert.equal(gGapB.commitOriginRecovery(gGapB.capturePreRequestSnapshot()).ok, true);
          }
        },
      };
      const gGapMid = createEnforcementGuard(midClearStorage);
      assert.deepEqual(gGapMid.commitOriginRecovery(preMidClear), { ok: false, revision: null });
      assert.ok(gm1 && gm2);
    }

    // Competing clear and prune control: zero orphan origin_clear.* keys survive when a sibling clears
    // and prunes a mark either BEFORE or MID-WRITE of an older tab's clear!
    {
      const orphanMap = new Map();
      const baseOrphan = makeMockStorage(orphanMap);
      const gOrphA = createEnforcementGuard(baseOrphan);
      const gOrphB = createEnforcementGuard(baseOrphan);
      const oldestMark = gOrphA.markOriginRestricted();
      const olderSnap = gOrphA.capturePreRequestSnapshot();
      // Sibling B clears oldestMark AND cycles 8 more marks so oldestMark is cleared and pruned!
      assert.equal(gOrphB.clearOriginRestricted([oldestMark]), true);
      for (let i = 0; i < 8; i += 1) {
        const m = gOrphB.markOriginRestricted();
        assert.equal(gOrphB.clearOriginRestricted([m]), true);
      }
      assert.equal(orphanMap.has(`scro.r21.origin_mark.${oldestMark}`), false);
      assert.equal(orphanMap.has(`scro.r21.origin_clear.${oldestMark}`), false);
      // (a) Older tab A now runs clearOriginRestricted([oldestMark]): MUST NOT write an orphan clear key!
      assert.equal(gOrphA.clearOriginRestricted(olderSnap.originActiveMarks), true);
      assert.equal(orphanMap.has(`scro.r21.origin_clear.${oldestMark}`), false);
      // (b) Mid-write race: sibling B prunes raceMark RIGHT AS tab A writes origin_clear.raceMark!
      const raceMark = gOrphA.markOriginRestricted();
      const raceMarkSnap = gOrphA.capturePreRequestSnapshot();
      let prunedMidWrite = false;
      const midPruneStorage = {
        get length() { return baseOrphan.length; },
        key: (i) => baseOrphan.key(i),
        getItem: (k) => baseOrphan.getItem(k),
        removeItem: (k) => baseOrphan.removeItem(k),
        setItem: (k, v) => {
          baseOrphan.setItem(k, v);
          if (!prunedMidWrite && k === `scro.r21.origin_clear.${raceMark}`) {
            prunedMidWrite = true;
            // Simulate sibling pruning raceMark concurrently right after setItem:
            baseOrphan.removeItem(`scro.r21.origin_mark.${raceMark}`);
            baseOrphan.removeItem(`scro.r21.origin_clear.${raceMark}`);
            // Re-insert orphan to also prove sweep removes any pre-existing orphan clear key too!
            baseOrphan.setItem(`scro.r21.origin_clear.${oldestMark}`, "1");
          }
        },
      };
      const gOrphMid = createEnforcementGuard(midPruneStorage);
      assert.equal(gOrphMid.clearOriginRestricted(raceMarkSnap.originActiveMarks), true);
      // Verify ZERO orphan origin_clear.* keys remain and storage stays bounded!
      for (const k of orphanMap.keys()) {
        if (k.startsWith("scro.r21.origin_clear.")) {
          const id = k.slice("scro.r21.origin_clear.".length);
          assert.equal(orphanMap.get(`scro.r21.origin_mark.${id}`), "1", `orphan clear key escaped bound: ${k}`);
        }
      }
      assert.ok(orphanMap.size <= 16);
    }

    // Explicit shared persistence failure handling:
    // (1) Repeated failed mark persistence reuses ONE bounded local mark (never accumulates N ids),
    //     throws SharedAuthorityPersistenceError on each failure, keeps THIS tab restricted locally,
    //     and recovers cleanly with exactly 2 keys once storage space frees up!
    const failMarkMap = new Map();
    const baseFailMark = makeMockStorage(failMarkMap);
    let failMarkQuotaActive = true;
    const failingMarkStorage = {
      get length() { return baseFailMark.length; },
      key: (i) => baseFailMark.key(i),
      getItem: (k) => baseFailMark.getItem(k),
      removeItem: (k) => baseFailMark.removeItem(k),
      setItem: (k, v) => {
        if (failMarkQuotaActive && k.startsWith("scro.r21.origin_mark.")) throw new Error("QuotaExceededError");
        baseFailMark.setItem(k, v);
      },
    };
    const gFailMark = createEnforcementGuard(failingMarkStorage);
    let singleLocalMark = null;
    for (let attempt = 0; attempt < 5; attempt += 1) {
      assert.throws(
        () => gFailMark.markOriginRestricted({ coalesce: attempt > 0 }),
        (err) => err instanceof SharedAuthorityPersistenceError && err.code === "shared_authority_persistence_failed",
      );
      const st = gFailMark.originRestrictionState();
      assert.equal(st.restricted, true);
      assert.equal(st.activeMarks.length, 1);
      if (singleLocalMark === null) singleLocalMark = st.activeMarks[0];
      else assert.equal(st.activeMarks[0], singleLocalMark);
    }
    // Space frees up: commitOriginRecovery promotes the single local mark to a fresh Lamport ID (2 keys total) and recovers!
    failMarkQuotaActive = false;
    const failMarkRecovery = gFailMark.commitOriginRecovery(gFailMark.capturePreRequestSnapshot());
    assert.equal(failMarkRecovery.ok, true);
    assert.equal(gFailMark.isOriginRestricted(), false);
    assert.equal(failMarkMap.size, 2);

    // Delayed quota-failed mark + sibling fills 8 retained pairs:
    // publishing the pending local mark MUST allocate a fresh higher-sequence Lamport ID so it is NEVER
    // immediately pruned back to the exact prior sibling revision token!
    {
      const delayMap = new Map();
      const baseDelay = makeMockStorage(delayMap);
      let quotaFail = true;
      const delayStorageA = {
        get length() { return baseDelay.length; },
        key: (i) => baseDelay.key(i),
        getItem: (k) => baseDelay.getItem(k),
        removeItem: (k) => baseDelay.removeItem(k),
        setItem: (k, v) => {
          if (quotaFail && k.startsWith("scro.r21.origin_mark.")) throw new Error("QuotaExceededError");
          baseDelay.setItem(k, v);
        },
      };
      const gDelayA = createEnforcementGuard(delayStorageA);
      const gDelayB = createEnforcementGuard(baseDelay);
      assert.throws(() => gDelayA.markOriginRestricted(), (e) => e instanceof SharedAuthorityPersistenceError);
      for (let i = 0; i < 8; i += 1) {
        gDelayB.markOriginRestricted();
        assert.equal(gDelayB.commitOriginRecovery(gDelayB.capturePreRequestSnapshot()).ok, true);
      }
      const sibRevBeforePromote = gDelayB.originRestrictionState().revision;
      quotaFail = false;
      const promoteRec = gDelayA.commitOriginRecovery(gDelayA.capturePreRequestSnapshot());
      assert.equal(promoteRec.ok, true);
      assert.equal(gDelayB.originRestrictionState().marks.length, 8);
      assert.notEqual(gDelayB.originRestrictionState().revision, sibRevBeforePromote);
    }

    // Write succeeded + readback failed -> sibling clears that persisted ID -> local retry MUST mint a new
    // active mark ID rather than retrying the already-cleared ID!
    {
      const rbMap = new Map();
      const baseRb = makeMockStorage(rbMap);
      let failNextReadback = true;
      const rbStorage = {
        get length() { return baseRb.length; },
        key: (i) => baseRb.key(i),
        removeItem: (k) => baseRb.removeItem(k),
        setItem: (k, v) => baseRb.setItem(k, v),
        getItem: (k) => {
          if (failNextReadback && k.startsWith("scro.r21.origin_mark.")) {
            failNextReadback = false;
            return null;
          }
          return baseRb.getItem(k);
        },
      };
      const gRbA = createEnforcementGuard(rbStorage);
      const gRbB = createEnforcementGuard(baseRb);
      assert.throws(() => gRbA.markOriginRestricted(), (e) => e instanceof SharedAuthorityPersistenceError);
      const persistedId = [...rbMap.keys()].find((k) => k.startsWith("scro.r21.origin_mark.")).slice("scro.r21.origin_mark.".length);
      assert.equal(gRbB.commitOriginRecovery(gRbB.capturePreRequestSnapshot()).ok, true);
      assert.equal(gRbB.isOriginRestricted(), false);
      const retriedId = gRbA.markOriginRestricted({ coalesce: true });
      assert.notEqual(retriedId, persistedId);
      assert.equal(gRbB.isOriginRestricted(), true);
      assert.deepEqual(gRbB.originRestrictionState().activeMarks, [retriedId]);
    }

    // Two concurrent recoveries clearing the EXACT SAME mark: only ONE commit token wins, and the competing
    // recovery MUST return ok:false (both when sibling clears before write AND when sibling overwrites before readback)!
    {
      const sameClearMap = new Map();
      const baseSameClear = makeMockStorage(sameClearMap);
      const gScA = createEnforcementGuard(baseSameClear);
      const gScB = createEnforcementGuard(baseSameClear);
      const sharedMark = gScA.markOriginRestricted();
      const snapA = gScA.capturePreRequestSnapshot();
      const snapB = gScB.capturePreRequestSnapshot();
      // (a) Sibling B clears sharedMark AFTER A's initial stateToken check and BEFORE A's clear write:
      let bClearedBeforeWrite = false;
      const beforeWriteStorage = {
        get length() { return baseSameClear.length; },
        key: (i) => baseSameClear.key(i),
        removeItem: (k) => baseSameClear.removeItem(k),
        setItem: (k, v) => baseSameClear.setItem(k, v),
        getItem: (k) => {
          if (!bClearedBeforeWrite && k === `scro.r21.origin_clear.${sharedMark}`) {
            bClearedBeforeWrite = true;
            assert.equal(gScB.commitOriginRecovery(snapB).ok, true);
          }
          return baseSameClear.getItem(k);
        },
      };
      const gScRaceA = createEnforcementGuard(beforeWriteStorage);
      const winningCommit = sameClearMap.get(`scro.r21.origin_clear.${sharedMark}`);
      assert.deepEqual(gScRaceA.commitOriginRecovery(snapA), { ok: false, revision: null });
      const postRaceCommit = sameClearMap.get(`scro.r21.origin_clear.${sharedMark}`);
      assert.ok(typeof postRaceCommit === "string" && postRaceCommit.length === 22);
      assert.equal(winningCommit, undefined);
      // (b) Simultaneous overwrite: B overwrites origin_clear.sharedMark2 with B's commit token right AFTER A's setItem:
      const sharedMark2 = gScA.markOriginRestricted();
      const snapA2 = gScA.capturePreRequestSnapshot();
      let bOverwroteDuringWrite = false;
      const duringWriteStorage = {
        get length() { return baseSameClear.length; },
        key: (i) => baseSameClear.key(i),
        getItem: (k) => baseSameClear.getItem(k),
        removeItem: (k) => baseSameClear.removeItem(k),
        setItem: (k, v) => {
          baseSameClear.setItem(k, v);
          if (!bOverwroteDuringWrite && k === `scro.r21.origin_clear.${sharedMark2}`) {
            bOverwroteDuringWrite = true;
            baseSameClear.setItem(k, "AAAAAAAAAAAAAAAAAAAAAA");
          }
        },
      };
      const gScRaceA2 = createEnforcementGuard(duringWriteStorage);
      assert.deepEqual(gScRaceA2.commitOriginRecovery(snapA2), { ok: false, revision: null });
    }

    // Profile upgrade compatibility: active 10-char base36 timestamp-prefixed mark from 301f3072 stays restricted
    // on reload and clears cleanly while sorting strictly before new Lamport-prefixed marks!
    {
      const legacyTsId = "00m5abc123-AAAAAAAAAAAAAAAAAAAAAA";
      const upgMap = new Map([[`scro.r21.origin_mark.${legacyTsId}`, "1"]]);
      const gUpg = createEnforcementGuard(makeMockStorage(upgMap));
      assert.equal(gUpg.isOriginRestricted(), true);
      assert.deepEqual(gUpg.originRestrictionState().activeMarks, [legacyTsId]);
      assert.equal(gUpg.isTupleCurrent({ vaultId: vidOrig, mode: "enforced", generation: "2", globalSignoutEpoch: "3" }), false);
      const upgRec = gUpg.commitOriginRecovery(gUpg.capturePreRequestSnapshot());
      assert.equal(upgRec.ok, true);
      assert.equal(gUpg.isOriginRestricted(), false);
      const newerLamport = gUpg.markOriginRestricted();
      assert.deepEqual(gUpg.originRestrictionState().marks, [legacyTsId, newerLamport]);
    }

    // observeAndCommitOrigin MUST NOT leak authority_floor or enforced_gen writes when origin recovery
    // is superseded by a sibling (same-mark clear race) or fails shared storage persistence!
    {
      const floorMap = new Map();
      const baseFloor = makeMockStorage(floorMap);
      const gFlA = createEnforcementGuard(baseFloor);
      const gFlB = createEnforcementGuard(baseFloor);
      gFlA.observe({ vaultId: vidOrig, mode: "enforced", generation: "6", globalSignoutEpoch: "7" });
      gFlA.markOriginRestricted();
      const preFlA = gFlA.capturePreRequestSnapshot();
      // Sibling B clears the active mark first at (6, 7):
      const preFlB = gFlB.capturePreRequestSnapshot();
      assert.equal(
        gFlB.observeAndCommitOrigin({
          vaultId: vidOrig,
          mode: "enforced",
          generation: "6",
          globalSignoutEpoch: "7",
          preRequestSnapshot: preFlB,
        }).ok,
        true,
      );
      // Now older reply A tries to advance floor/watermark to (9, 10) under its superseded snapshot:
      // MUST return ok:false with ZERO writes to enforced_gen or authority_floor!
      assert.deepEqual(
        gFlA.observeAndCommitOrigin({
          vaultId: vidOrig,
          mode: "enforced",
          generation: "9",
          globalSignoutEpoch: "10",
          preRequestSnapshot: preFlA,
        }),
        { ok: false, revision: null },
      );
      assert.equal(floorMap.get(`scro.r21.enforced_gen.${vidOrig}`), "6");
      assert.equal(floorMap.get(`scro.r21.authority_floor.${vidOrig}`), "6:7:enforced");
      // Also verify failed clear persistence leaks ZERO floor/watermark writes!
      gFlA.markOriginRestricted();
      const preFailFloor = gFlA.capturePreRequestSnapshot();
      const failClearFloorStorage = {
        get length() { return baseFloor.length; },
        key: (i) => baseFloor.key(i),
        getItem: (k) => baseFloor.getItem(k),
        removeItem: (k) => baseFloor.removeItem(k),
        setItem: (k, v) => {
          if (k.startsWith("scro.r21.origin_clear.")) throw new Error("QuotaExceededError");
          baseFloor.setItem(k, v);
        },
      };
      const gFlFail = createEnforcementGuard(failClearFloorStorage);
      assert.throws(
        () =>
          gFlFail.observeAndCommitOrigin({
            vaultId: vidOrig,
            mode: "enforced",
            generation: "9",
            globalSignoutEpoch: "10",
            preRequestSnapshot: preFailFloor,
          }),
        (err) => err instanceof SharedAuthorityPersistenceError && err.code === "shared_authority_persistence_failed",
      );
      assert.equal(floorMap.get(`scro.r21.enforced_gen.${vidOrig}`), "6");
      assert.equal(floorMap.get(`scro.r21.authority_floor.${vidOrig}`), "6:7:enforced");
    }

    // Repeated setItem-success / readback-failure observations MUST keep durable storage bounded to ONE
    // active mark key (not N keys), reconcile cleanly once readback heals, and recover with exactly 2 keys!
    {
      const multiRbMap = new Map();
      const baseMultiRb = makeMockStorage(multiRbMap);
      let readbackBroken = true;
      const multiRbStorage = {
        get length() { return baseMultiRb.length; },
        key: (i) => baseMultiRb.key(i),
        removeItem: (k) => baseMultiRb.removeItem(k),
        setItem: (k, v) => baseMultiRb.setItem(k, v),
        getItem: (k) => {
          if (readbackBroken && k.startsWith("scro.r21.origin_mark.")) return null;
          return baseMultiRb.getItem(k);
        },
      };
      const gMultiRb = createEnforcementGuard(multiRbStorage);
      for (let attempt = 0; attempt < 5; attempt += 1) {
        assert.throws(
          () => gMultiRb.markOriginRestricted({ coalesce: attempt > 0 }),
          (e) => e instanceof SharedAuthorityPersistenceError,
        );
      }
      const markKeysAfter5 = [...multiRbMap.keys()].filter((k) => k.startsWith("scro.r21.origin_mark."));
      assert.equal(markKeysAfter5.length, 1, `expected exactly 1 durable mark after 5 readback failures, got ${markKeysAfter5.length}`);
      readbackBroken = false;
      const reconciledId = gMultiRb.markOriginRestricted({ coalesce: true });
      assert.equal(reconciledId, markKeysAfter5[0].slice("scro.r21.origin_mark.".length));
      assert.equal([...multiRbMap.keys()].filter((k) => k.startsWith("scro.r21.origin_mark.")).length, 1);
      const recMultiRb = gMultiRb.observeAndCommitOrigin({
        vaultId: vidOrig,
        mode: "enforced",
        generation: "6",
        globalSignoutEpoch: "7",
        preRequestSnapshot: gMultiRb.capturePreRequestSnapshot(),
      });
      assert.equal(recMultiRb.ok, true);
      assert.equal(gMultiRb.isOriginRestricted(), false);
      assert.equal([...multiRbMap.keys()].filter((k) => k.startsWith("scro.r21.origin_mark.")).length, 1);
      assert.equal([...multiRbMap.keys()].filter((k) => k.startsWith("scro.r21.origin_clear.")).length, 1);
    }
    // (2) Failed clear persistence throws SharedAuthorityPersistenceError AND MUST NOT clear locally!
    const failClearMap = new Map();
    const baseFailClear = makeMockStorage(failClearMap);
    const failingClearStorage = {
      get length() { return baseFailClear.length; },
      key: (i) => baseFailClear.key(i),
      getItem: (k) => baseFailClear.getItem(k),
      removeItem: (k) => baseFailClear.removeItem(k),
      setItem: (k, v) => {
        if (k.startsWith("scro.r21.origin_clear.")) throw new Error("QuotaExceededError");
        baseFailClear.setItem(k, v);
      },
    };
    const gFailClear = createEnforcementGuard(failingClearStorage);
    gFailClear.observe({ vaultId: vidOrig, mode: "enforced", generation: "2", globalSignoutEpoch: "3" });
    const persistedMarkForFailClear = gFailClear.markOriginRestricted();
    assert.throws(
      () => gFailClear.clearOriginRestricted([persistedMarkForFailClear]),
      (err) => err instanceof SharedAuthorityPersistenceError && err.code === "shared_authority_persistence_failed",
    );
    assert.equal(gFailClear.isOriginRestricted(), true);
    assert.equal(gFailClear.isTupleCurrent({ vaultId: vidOrig, mode: "enforced", generation: "2", globalSignoutEpoch: "3" }), false);

    // Deterministic competing-writer interleaving controls:
    // (1) Simultaneous marks: while Guard 1 is inside markOriginRestricted's setItem, Guard 2 concurrently marks.
    //     Both distinct mark keys survive intact and neither overwrites or reuses the other's revision!
    const raceOrigMap = new Map();
    const baseRaceStorage = makeMockStorage(raceOrigMap);
    const gSim2 = createEnforcementGuard(baseRaceStorage);
    let simMark2 = null;
    let simInjected = false;
    const simInterleavingStorage = {
      get length() {
        return baseRaceStorage.length;
      },
      key: (i) => baseRaceStorage.key(i),
      getItem: (k) => baseRaceStorage.getItem(k),
      removeItem: (k) => baseRaceStorage.removeItem(k),
      setItem: (k, v) => {
        if (!simInjected && k.startsWith("scro.r21.origin_mark.")) {
          simInjected = true;
          simMark2 = gSim2.markOriginRestricted();
        }
        baseRaceStorage.setItem(k, v);
      },
    };
    const gSim1 = createEnforcementGuard(simInterleavingStorage);
    const simMark1 = gSim1.markOriginRestricted();
    assert.ok(simMark2 !== null && simMark1 !== simMark2);
    assert.equal(raceOrigMap.get(`scro.r21.origin_mark.${simMark1}`), "1");
    assert.equal(raceOrigMap.get(`scro.r21.origin_mark.${simMark2}`), "1");
    assert.deepEqual(gSim1.originRestrictionState().activeMarks, [simMark1, simMark2].sort());
    assert.deepEqual(gSim2.originRestrictionState().activeMarks, [simMark1, simMark2].sort());

    // (2) Competing old clear vs new mark: Guard 1 captures activeMarks=[simMark1, simMark2] and begins
    //     clearOriginRestricted; MID-CLEAR (during setItem of origin_clear), Guard 2 injects a new mark3.
    //     Guard 1's clear MUST return false, mark3 MUST remain active, and protected authority stays blocked!
    const preCompSnap = gSim1.capturePreRequestSnapshot();
    let competingMark3 = null;
    let clearRaceInjected = false;
    const clearRaceStorage = {
      get length() {
        return baseRaceStorage.length;
      },
      key: (i) => baseRaceStorage.key(i),
      getItem: (k) => baseRaceStorage.getItem(k),
      removeItem: (k) => baseRaceStorage.removeItem(k),
      setItem: (k, v) => {
        baseRaceStorage.setItem(k, v);
        if (!clearRaceInjected && k.startsWith("scro.r21.origin_clear.")) {
          clearRaceInjected = true;
          competingMark3 = gSim2.markOriginRestricted();
        }
      },
    };
    const gClearRacer = createEnforcementGuard(clearRaceStorage);
    gClearRacer.observe({ vaultId: vidOrig, mode: "enforced", generation: "2", globalSignoutEpoch: "3" });
    assert.equal(gClearRacer.clearOriginRestricted(preCompSnap.originActiveMarks), false);
    assert.ok(competingMark3 !== null && competingMark3 !== simMark1 && competingMark3 !== simMark2);
    assert.equal(gClearRacer.isOriginRestricted(), true);
    assert.equal(gSim2.isOriginRestricted(), true);
    assert.deepEqual(gClearRacer.originRestrictionState().activeMarks, [competingMark3]);
    assert.equal(gClearRacer.isTupleCurrent({ vaultId: vidOrig, mode: "enforced", generation: "2", globalSignoutEpoch: "3" }), false);
    // Only clearing competingMark3 itself completes recovery, preserving all 3 marks durably!
    assert.equal(gSim2.clearOriginRestricted([competingMark3]), true);
    assert.equal(gClearRacer.isOriginRestricted(), false);
    assert.equal(gClearRacer.originRestrictionState().marks.length, 3);
    assert.equal(gClearRacer.isTupleCurrent({ vaultId: vidOrig, mode: "enforced", generation: "2", globalSignoutEpoch: "3" }), true);

    // An out-of-range value pre-written to storage is ignored on read rather than locking out valid generations.
    const poisonedStore = new Map([
      [`scro.r21.enforced_gen.${vid}`, "9223372036854775808"],
      [`scro.r21.authority_floor.${vid}`, "9223372036854775808:1:enforced"],
    ]);
    const gPoison = createEnforcementGuard(makeMockStorage(poisonedStore));
    assert.equal(gPoison.seenGeneration(vid), null);
    assert.equal(gPoison.seenAuthority(vid), null);
    assert.equal(gPoison.hasAnySeenGeneration(), false);
    assert.equal(gPoison.hasAnySeenAuthority(), false);
    gPoison.observe({ vaultId: vid, mode: "enforced", generation: "6", globalSignoutEpoch: "3" });
    assert.equal(gPoison.seenGeneration(vid), "6");
    assert.deepEqual(gPoison.seenAuthority(vid), { generation: "6", globalSignoutEpoch: "3", mode: "enforced", phase: "enforced" });
    assert.equal(gPoison.hasAnySeenGeneration(), true);
    assert.equal(gPoison.hasAnySeenAuthority(), true);
    assert.equal(poisonedStore.get(`scro.r21.enforced_gen.${vid}`), "6");
  });

  it("serializes competing same-mark recoveries and floor/watermark commits under the exclusive authority lock", async () => {
    const vid = "d".repeat(64);
    const sharedMap = new Map();
    const makeStorage = () => ({
      get length() { return sharedMap.size; },
      key: (i) => Array.from(sharedMap.keys())[i] ?? null,
      getItem: (k) => (sharedMap.has(k) ? sharedMap.get(k) : null),
      setItem: (k, v) => { sharedMap.set(k, String(v)); },
      removeItem: (k) => { sharedMap.delete(k); },
    });
    // Shared exclusive Web Locks mock across independent tab guards.
    let lockTail = Promise.resolve();
    const sharedLockManager = {
      request: async (_name, _opts, cb) => {
        const prev = lockTail;
        let release;
        lockTail = new Promise((resolve) => {
          release = resolve;
        });
        await prev;
        try {
          return await cb({});
        } finally {
          release();
        }
      },
    };
    const gTabA = createEnforcementGuard(makeStorage(), { lockManager: sharedLockManager });
    const gTabB = createEnforcementGuard(makeStorage(), { lockManager: sharedLockManager });
    gTabA.observe({ vaultId: vid, mode: "enforced", generation: "6", globalSignoutEpoch: "7" });
    const markRes = await gTabA.markOriginRestrictedAsync();
    assert.equal(markRes.ok, true);
    const activeMark = markRes.markId;

    // Both tabs capture the exact same active mark + empty clear slot BEFORE either acquires the lock.
    const snapA = gTabA.capturePreRequestSnapshot();
    const snapB = gTabB.capturePreRequestSnapshot();
    assert.equal(snapA.originStateToken, snapB.originStateToken);

    // (a) Same-tuple (8, 9) competing recoveries: both tabs capture the exact same active mark + empty clear
    //     slot before either acquires the lock. ONLY Tab A wins, Tab B loses cleanly (ok:false) without
    //     overwriting Tab A's commit token!
    const [sameResA, sameResB] = await Promise.all([
      gTabA.observeAndCommitOriginAsync({
        vaultId: vid,
        mode: "enforced",
        generation: "8",
        globalSignoutEpoch: "9",
        preRequestSnapshot: snapA,
      }),
      gTabB.observeAndCommitOriginAsync({
        vaultId: vid,
        mode: "enforced",
        generation: "8",
        globalSignoutEpoch: "9",
        preRequestSnapshot: snapB,
      }),
    ]);
    assert.equal(sameResA.ok, true);
    assert.equal(sameResB.ok, false);
    assert.equal(sharedMap.get(`scro.r21.enforced_gen.${vid}`), "8");
    assert.equal(sharedMap.get(`scro.r21.authority_floor.${vid}`), "8:9:enforced");
    const winningClearVal = sharedMap.get(`scro.r21.origin_clear.${activeMark}`);
    assert.ok(typeof winningClearVal === "string" && winningClearVal.length === 22);
    assert.equal(sameResA.revision, `${activeMark}=${winningClearVal}`);

    // (b) Floor-advancing competing recoveries: Tab A commits (10, 11) while Tab B holds (9, 10) under the
    //     same pre-clear mark. Tab B waits on the exclusive lock, fails cleanly (ok:false), and leaks ZERO
    //     stale floor/watermark writes!
    const markRes2 = await gTabA.markOriginRestrictedAsync();
    assert.equal(markRes2.ok, true);
    const snapA2 = gTabA.capturePreRequestSnapshot();
    const snapB2 = gTabB.capturePreRequestSnapshot();
    const [advResA, advResB] = await Promise.all([
      gTabA.observeAndCommitOriginAsync({
        vaultId: vid,
        mode: "enforced",
        generation: "10",
        globalSignoutEpoch: "11",
        preRequestSnapshot: snapA2,
      }),
      gTabB.observeAndCommitOriginAsync({
        vaultId: vid,
        mode: "enforced",
        generation: "9",
        globalSignoutEpoch: "10",
        preRequestSnapshot: snapB2,
      }),
    ]);
    assert.equal(advResA.ok, true);
    assert.equal(advResB.ok, false);
    assert.equal(sharedMap.get(`scro.r21.enforced_gen.${vid}`), "10");
    assert.equal(sharedMap.get(`scro.r21.authority_floor.${vid}`), "10:11:enforced");

    // (c) A stale markOriginRestrictedAsync captured before recovery is refused as superseded inside the lock!
    const staleMarkRes = await gTabB.markOriginRestrictedAsync({
      coalesce: true,
      preRequestSnapshot: snapB2,
    });
    assert.equal(staleMarkRes.ok, false);
    assert.equal(staleMarkRes.superseded, true);
    assert.equal(gTabA.isOriginRestricted(), false);

    // (d) Lock manager rejection fails explicitly with SharedAuthorityPersistenceError (never bypasses serialization).
    const brokenLocks = {
      request: async () => {
        throw new Error("SecurityError: locks unavailable");
      },
    };
    const gBrokenLock = createEnforcementGuard(makeStorage(), { lockManager: brokenLocks });
    await assert.rejects(
      () => gBrokenLock.markOriginRestrictedAsync(),
      (err) => err instanceof SharedAuthorityPersistenceError && err.operation === "authority_lock",
    );

    // (e) Unrestricted held lower bound observation (10, 11) crossing a higher bound commit (12, 13):
    //     under the exclusive lock, higher commit persists (12, 13), lower observation is rejected,
    //     stored floors never regress, and a fresh cold guard reads (12, 13)!
    const unresSnapA = gTabA.capturePreRequestSnapshot();
    const unresSnapB = gTabB.capturePreRequestSnapshot();
    assert.equal(unresSnapA.originRestricted, false);
    assert.equal(unresSnapA.originStateToken, unresSnapB.originStateToken);
    const higherPromise = gTabA.observeAndCommitOriginAsync({
      vaultId: vid,
      mode: "enforced",
      generation: "12",
      globalSignoutEpoch: "13",
      preRequestSnapshot: unresSnapA,
    });
    const lowerPromise = gTabB.observeAndCommitOriginAsync({
      vaultId: vid,
      mode: "enforced",
      generation: "10",
      globalSignoutEpoch: "11",
      preRequestSnapshot: unresSnapB,
    });
    const higherRes = await higherPromise;
    assert.equal(higherRes.ok, true);
    await assert.rejects(
      () => lowerPromise,
      (err) => err instanceof EnforcedDowngradeError,
    );
    assert.equal(sharedMap.get(`scro.r21.enforced_gen.${vid}`), "12");
    assert.equal(sharedMap.get(`scro.r21.authority_floor.${vid}`), "12:13:enforced");
    const gFreshCold = createEnforcementGuard(makeStorage(), { lockManager: sharedLockManager });
    assert.equal(gFreshCold.seenGeneration(vid), "12");
    assert.deepEqual(gFreshCold.seenAuthority(vid), {
      generation: "12",
      globalSignoutEpoch: "13",
      mode: "enforced",
      phase: "enforced",
    });

    // (f) Failed persistence on authority_floor or enforced_gen fails closed with SharedAuthorityPersistenceError!
    for (const failPrefix of ["scro.r21.authority_floor.", "scro.r21.enforced_gen."]) {
      const failFloorMap = new Map();
      const baseFailFloor = {
        get length() { return failFloorMap.size; },
        key: (i) => Array.from(failFloorMap.keys())[i] ?? null,
        getItem: (k) => (failFloorMap.has(k) ? failFloorMap.get(k) : null),
        setItem: (k, v) => {
          if (k.startsWith(failPrefix)) throw new Error("QuotaExceededError");
          failFloorMap.set(k, String(v));
        },
        removeItem: (k) => { failFloorMap.delete(k); },
      };
      const gFailPersist = createEnforcementGuard(baseFailFloor, { lockManager: sharedLockManager });
      await assert.rejects(
        () =>
          gFailPersist.observeAndCommitOriginAsync({
            vaultId: vid,
            mode: "enforced",
            generation: "14",
            globalSignoutEpoch: "15",
            preRequestSnapshot: gFailPersist.capturePreRequestSnapshot(),
          }),
        (err) => err instanceof SharedAuthorityPersistenceError && err.code === "shared_authority_persistence_failed",
      );
    }

    // (g) Shared backing with missing Web Locks API (lockManager: null) MUST fail closed in both tabs
    //     rather than falling back to independent per-tab queues; isolated memory-only guard still works.
    {
      const noLockMap = new Map();
      const makeNoLockStorage = () => ({
        get length() { return noLockMap.size; },
        key: (i) => Array.from(noLockMap.keys())[i] ?? null,
        getItem: (k) => (noLockMap.has(k) ? noLockMap.get(k) : null),
        setItem: (k, v) => { noLockMap.set(k, String(v)); },
        removeItem: (k) => { noLockMap.delete(k); },
      });
      const gNoLockA = createEnforcementGuard(makeNoLockStorage(), { lockManager: null });
      const gNoLockB = createEnforcementGuard(makeNoLockStorage(), { lockManager: null });
      for (const g of [gNoLockA, gNoLockB]) {
        await assert.rejects(
          () => g.markOriginRestrictedAsync(),
          (err) => err instanceof SharedAuthorityPersistenceError && err.operation === "authority_lock_unavailable",
        );
        await assert.rejects(
          () =>
            g.observeAndCommitOriginAsync({
              vaultId: vid,
              mode: "enforced",
              generation: "1",
              globalSignoutEpoch: "1",
              preRequestSnapshot: g.capturePreRequestSnapshot(),
            }),
          (err) => err instanceof SharedAuthorityPersistenceError && err.operation === "authority_lock_unavailable",
        );
      }
      assert.equal(noLockMap.size, 0);
      // Isolated in-memory guard (backing === null, lockManager: null) still coordinates locally.
      const gIsolated = createEnforcementGuard(null, { lockManager: null });
      const isoRec = await gIsolated.observeAndCommitOriginAsync({
        vaultId: vid,
        mode: "enforced",
        generation: "1",
        globalSignoutEpoch: "1",
        preRequestSnapshot: gIsolated.capturePreRequestSnapshot(),
      });
      assert.equal(isoRec.ok, true);
    }

    // (h) Installed higher floor (10, 11) + failed initial getItem (or invalid row) with available setItem
    //     and readback MUST fail closed with SharedAuthorityPersistenceError and leave higher rows intact!
    for (const failReadPrefix of ["scro.r21.authority_floor.", "scro.r21.enforced_gen."]) {
      const hiMap = new Map([
        [`scro.r21.enforced_gen.${vid}`, "10"],
        [`scro.r21.authority_floor.${vid}`, "10:11:enforced"],
      ]);
      const baseHi = {
        get length() { return hiMap.size; },
        key: (i) => Array.from(hiMap.keys())[i] ?? null,
        getItem: (k) => (hiMap.has(k) ? hiMap.get(k) : null),
        setItem: (k, v) => { hiMap.set(k, String(v)); },
        removeItem: (k) => { hiMap.delete(k); },
      };
      let failFirstRead = false;
      let writesAttempted = 0;
      const flakyReadStorage = {
        get length() { return baseHi.length; },
        key: (i) => baseHi.key(i),
        removeItem: (k) => baseHi.removeItem(k),
        setItem: (k, v) => {
          writesAttempted += 1;
          baseHi.setItem(k, v);
        },
        getItem: (k) => {
          if (failFirstRead && k.startsWith(failReadPrefix)) {
            failFirstRead = false;
            throw new Error("transient storage read error");
          }
          return baseHi.getItem(k);
        },
      };
      const gLowerMem = createEnforcementGuard(flakyReadStorage, { lockManager: sharedLockManager });
      const preFlakySnap = gLowerMem.capturePreRequestSnapshot();
      failFirstRead = true;
      await assert.rejects(
        () =>
          gLowerMem.observeAndCommitOriginAsync({
            vaultId: vid,
            mode: "enforced",
            generation: "8",
            globalSignoutEpoch: "9",
            preRequestSnapshot: preFlakySnap,
          }),
        (err) => err instanceof SharedAuthorityPersistenceError && err.code === "shared_authority_persistence_failed",
      );
      assert.equal(writesAttempted, 0);
      const gVerifyCold = createEnforcementGuard(baseHi, { lockManager: sharedLockManager });
      assert.equal(gVerifyCold.seenGeneration(vid), "10");
      assert.deepEqual(gVerifyCold.seenAuthority(vid), {
        generation: "10",
        globalSignoutEpoch: "11",
        mode: "enforced",
        phase: "enforced",
      });
    }
    // Invalid stored row also fails closed inside strict observeAndCommitOriginAsync without overwriting!
    {
      const badRowMap = new Map([
        [`scro.r21.enforced_gen.${vid}`, "not-a-decimal"],
        [`scro.r21.authority_floor.${vid}`, "10:11:enforced"],
      ]);
      const baseBadRow = {
        get length() { return badRowMap.size; },
        key: (i) => Array.from(badRowMap.keys())[i] ?? null,
        getItem: (k) => (badRowMap.has(k) ? badRowMap.get(k) : null),
        setItem: (k, v) => { badRowMap.set(k, String(v)); },
        removeItem: (k) => { badRowMap.delete(k); },
      };
      const gBadRow = createEnforcementGuard(baseBadRow, { lockManager: sharedLockManager });
      await assert.rejects(
        () =>
          gBadRow.observeAndCommitOriginAsync({
            vaultId: vid,
            mode: "enforced",
            generation: "8",
            globalSignoutEpoch: "9",
            preRequestSnapshot: gBadRow.capturePreRequestSnapshot(),
          }),
        (err) => err instanceof SharedAuthorityPersistenceError && err.code === "shared_authority_persistence_failed",
      );
      assert.equal(badRowMap.get(`scro.r21.enforced_gen.${vid}`), "not-a-decimal");
      assert.equal(badRowMap.get(`scro.r21.authority_floor.${vid}`), "10:11:enforced");
    }

    // (i) Live mark active + failed authority_floor or enforced_gen persistence MUST keep the shared origin
    //     mark ACTIVE for both a warm sibling and a cold reloaded guard (never visibly clearing the fence
    //     before floor/watermark persist!), roll back any partial write, and allow a later retry to recover!
    for (const failPrefix of ["scro.r21.authority_floor.", "scro.r21.enforced_gen."]) {
      const liveFailMap = new Map([
        [`scro.r21.enforced_gen.${vid}`, "6"],
        [`scro.r21.authority_floor.${vid}`, "6:7:enforced"],
      ]);
      const baseLiveFail = {
        get length() { return liveFailMap.size; },
        key: (i) => Array.from(liveFailMap.keys())[i] ?? null,
        getItem: (k) => (liveFailMap.has(k) ? liveFailMap.get(k) : null),
        setItem: (k, v) => { liveFailMap.set(k, String(v)); },
        removeItem: (k) => { liveFailMap.delete(k); },
      };
      const gWarmSib = createEnforcementGuard(baseLiveFail, { lockManager: sharedLockManager });
      const activeMarkId = (await gWarmSib.markOriginRestrictedAsync()).markId;
      let failActive = true;
      const failWriteStorage = {
        get length() { return baseLiveFail.length; },
        key: (i) => baseLiveFail.key(i),
        getItem: (k) => baseLiveFail.getItem(k),
        removeItem: (k) => baseLiveFail.removeItem(k),
        setItem: (k, v) => {
          if (failActive && k.startsWith(failPrefix)) throw new Error("QuotaExceededError");
          baseLiveFail.setItem(k, v);
        },
      };
      const gFailFloorWithMark = createEnforcementGuard(failWriteStorage, { lockManager: sharedLockManager });
      await assert.rejects(
        () =>
          gFailFloorWithMark.observeAndCommitOriginAsync({
            vaultId: vid,
            mode: "enforced",
            generation: "9",
            globalSignoutEpoch: "10",
            preRequestSnapshot: gFailFloorWithMark.capturePreRequestSnapshot(),
          }),
        (err) => err instanceof SharedAuthorityPersistenceError && err.code === "shared_authority_persistence_failed",
      );
      // Both warm sibling and fresh cold guard MUST still see the active origin mark and intact prior floor (6, 7)!
      const gColdSib = createEnforcementGuard(baseLiveFail, { lockManager: sharedLockManager });
      for (const sib of [gWarmSib, gColdSib]) {
        assert.equal(sib.isOriginRestricted(), true);
        assert.deepEqual(sib.originRestrictionState().activeMarks, [activeMarkId]);
        assert.equal(sib.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "6", globalSignoutEpoch: "7" }), false);
        assert.equal(sib.seenGeneration(vid), "6");
        assert.deepEqual(sib.seenAuthority(vid), {
          generation: "6",
          globalSignoutEpoch: "7",
          mode: "enforced",
          phase: "enforced",
        });
      }
      // Once storage is writable again, a fresh recovery retry clears the active mark and persists (9, 10)!
      failActive = false;
      const retryOk = await gFailFloorWithMark.observeAndCommitOriginAsync({
        vaultId: vid,
        mode: "enforced",
        generation: "9",
        globalSignoutEpoch: "10",
        preRequestSnapshot: gFailFloorWithMark.capturePreRequestSnapshot(),
      });
      assert.equal(retryOk.ok, true);
      assert.equal(retryOk.phase, "enforced");
      assert.equal(gColdSib.isOriginRestricted(), false);
      assert.equal(gColdSib.seenGeneration(vid), "9");
      assert.deepEqual(gColdSib.seenAuthority(vid, { strict: true }), {
        generation: "9",
        globalSignoutEpoch: "10",
        mode: "enforced",
        phase: "enforced",
      });
    }

    // (j) Post-clear enumeration/scan failure inside commitOriginRecovery MUST NOT accept remembered clears
    //     or publish unverified recovery: when undo succeeds, active mark and prior floor (6, 7) stay intact
    //     and a later retry recovers; when undo also fails, this guard stays restricted and keeps the durable
    //     higher floor without returning ok:true!
    for (const blockUndo of [false, true]) {
      const postClearMap = new Map([
        [`scro.r21.enforced_gen.${vid}`, "6"],
        [`scro.r21.authority_floor.${vid}`, "6:7:enforced"],
      ]);
      const basePostClear = {
        get length() { return postClearMap.size; },
        key: (i) => Array.from(postClearMap.keys())[i] ?? null,
        getItem: (k) => (postClearMap.has(k) ? postClearMap.get(k) : null),
        setItem: (k, v) => { postClearMap.set(k, String(v)); },
        removeItem: (k) => { postClearMap.delete(k); },
      };
      const gSeedPost = createEnforcementGuard(basePostClear, { lockManager: sharedLockManager });
      const postMarkId = (await gSeedPost.markOriginRestrictedAsync()).markId;
      let clearWritten = false;
      let postScanFaultActive = true;
      const postScanFaultStorage = {
        get length() {
          if (clearWritten && postScanFaultActive) throw new Error("post-clear scan I/O error");
          return basePostClear.length;
        },
        key: (i) => {
          if (clearWritten && postScanFaultActive) throw new Error("post-clear scan I/O error");
          return basePostClear.key(i);
        },
        getItem: (k) => basePostClear.getItem(k),
        setItem: (k, v) => {
          basePostClear.setItem(k, v);
          if (k === `scro.r21.origin_clear.${postMarkId}`) {
            clearWritten = true;
          }
        },
        removeItem: (k) => {
          if (blockUndo && k === `scro.r21.origin_clear.${postMarkId}`) {
            throw new Error("undo removeItem failed");
          }
          basePostClear.removeItem(k);
        },
      };
      const gPostFault = createEnforcementGuard(postScanFaultStorage, { lockManager: sharedLockManager });
      const prePostSnap = gPostFault.capturePreRequestSnapshot();
      assert.equal(prePostSnap.originRestricted, true);
      await assert.rejects(
        () =>
          gPostFault.observeAndCommitOriginAsync({
            vaultId: vid,
            mode: "enforced",
            generation: "7",
            globalSignoutEpoch: "8",
            preRequestSnapshot: prePostSnap,
          }),
        (err) => err instanceof SharedAuthorityPersistenceError && err.operation === "read_origin_restriction",
      );
      postScanFaultActive = false;
      const gColdCheck = createEnforcementGuard(basePostClear, { lockManager: sharedLockManager });
      if (!blockUndo) {
        // Clear undo succeeded: active mark and prior floor (6, 7) are intact, and a clean retry succeeds!
        assert.equal(gColdCheck.isOriginRestricted(), true);
        assert.deepEqual(gColdCheck.originRestrictionState().activeMarks, [postMarkId]);
        assert.equal(gColdCheck.seenGeneration(vid), "6");
        assert.deepEqual(gColdCheck.seenAuthority(vid), {
          generation: "6",
          globalSignoutEpoch: "7",
          mode: "enforced",
          phase: "enforced",
        });
        const cleanRetry = await gPostFault.observeAndCommitOriginAsync({
          vaultId: vid,
          mode: "enforced",
          generation: "7",
          globalSignoutEpoch: "8",
          preRequestSnapshot: gPostFault.capturePreRequestSnapshot(),
        });
        assert.equal(cleanRetry.ok, true);
        assert.equal(gColdCheck.isOriginRestricted(), false);
        assert.equal(gColdCheck.seenGeneration(vid), "7");
      } else {
        // Undo failed: this guard stays locally restricted (unverified partial recovery remains closed),
        // while the durable higher floor (7, 8) is NOT rolled back beneath the persisted clear key!
        assert.equal(gPostFault.isOriginRestricted(), true);
        assert.equal(gColdCheck.seenGeneration(vid), "7");
        assert.deepEqual(gColdCheck.seenAuthority(vid), {
          generation: "7",
          globalSignoutEpoch: "8",
          mode: "enforced",
          phase: "enforced",
        });
      }
    }

    // (k) Unreadable shared storage with delayed sibling storage event MUST fail closed in EVERY live
    //     dispatch / publication / defensive check (origin scan, authority_floor read, and enforced_gen read),
    //     never returning stale cached unfenced state or a lower tuple, then recover cleanly once readable!
    {
      const faultMap = new Map([
        [`scro.r21.enforced_gen.${vid}`, "6"],
        [`scro.r21.authority_floor.${vid}`, "6:7:enforced"],
      ]);
      let faultMode = null;
      const faultStorageA = {
        get length() {
          if (faultMode === "origin_scan") throw new Error("storage scan I/O error");
          return faultMap.size;
        },
        key: (i) => {
          if (faultMode === "origin_scan") throw new Error("storage scan I/O error");
          return Array.from(faultMap.keys())[i] ?? null;
        },
        getItem: (k) => {
          if (faultMode === "floor_read" && k.startsWith("scro.r21.authority_floor.")) {
            throw new Error("floor read I/O error");
          }
          if (faultMode === "gen_read" && k.startsWith("scro.r21.enforced_gen.")) {
            throw new Error("enforced_gen read I/O error");
          }
          return faultMap.has(k) ? faultMap.get(k) : null;
        },
        setItem: (k, v) => { faultMap.set(k, String(v)); },
        removeItem: (k) => { faultMap.delete(k); },
      };
      const baseFaultB = {
        get length() { return faultMap.size; },
        key: (i) => Array.from(faultMap.keys())[i] ?? null,
        getItem: (k) => (faultMap.has(k) ? faultMap.get(k) : null),
        setItem: (k, v) => { faultMap.set(k, String(v)); },
        removeItem: (k) => { faultMap.delete(k); },
      };
      const gA = createEnforcementGuard(faultStorageA, { lockManager: sharedLockManager });
      const gB = createEnforcementGuard(baseFaultB, { lockManager: sharedLockManager });
      assert.equal(gA.isOriginRestricted(), false);
      assert.equal(gA.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "6", globalSignoutEpoch: "7" }), true);
      assert.deepEqual(gA.seenAuthority(vid, { strict: true }), {
        generation: "6",
        globalSignoutEpoch: "7",
        mode: "enforced",
        phase: "enforced",
      });
      // Sibling B advances to (7, 8) without delivering a storage event to A:
      const sibRes = await gB.observeAndCommitOriginAsync({
        vaultId: vid,
        mode: "enforced",
        generation: "7",
        globalSignoutEpoch: "8",
        preRequestSnapshot: gB.capturePreRequestSnapshot(),
      });
      assert.equal(sibRes.ok, true);
      for (const mode of ["origin_scan", "floor_read", "gen_read"]) {
        faultMode = mode;
        assert.equal(
          gA.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "6", globalSignoutEpoch: "7" }),
          false,
          `isTupleCurrent must fail closed under ${mode}`,
        );
        assert.equal(
          gA.seenAuthority(vid, { strict: true }),
          null,
          `strict seenAuthority must fail closed under ${mode}`,
        );
        if (mode === "origin_scan") {
          const origState = gA.originRestrictionState();
          assert.equal(origState.restricted, true);
          assert.equal(origState.revision, "unreadable");
          // Even a brand-new cold guard fails closed on hasAnySeenAuthority when storage scan throws!
          const gColdErr = createEnforcementGuard(faultStorageA, { lockManager: sharedLockManager });
          assert.equal(gColdErr.hasAnySeenAuthority(), true);
        }
        if (mode === "gen_read") {
          assert.equal(gA.seenGeneration(vid, { strict: true }), null);
        }
      }
      // Strict commit also fails closed under origin_scan:
      faultMode = "origin_scan";
      await assert.rejects(
        () =>
          gA.observeAndCommitOriginAsync({
            vaultId: vid,
            mode: "enforced",
            generation: "7",
            globalSignoutEpoch: "8",
            preRequestSnapshot: gA.capturePreRequestSnapshot(),
          }),
        (err) => err instanceof SharedAuthorityPersistenceError && err.operation === "read_origin_restriction",
      );
      // Once readable again, A refuses stale (6, 7) and accepts valid (7, 8)!
      faultMode = null;
      assert.equal(gA.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "6", globalSignoutEpoch: "7" }), false);
      assert.equal(gA.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "7", globalSignoutEpoch: "8" }), true);
      const recoverAfterReadFault = await gA.observeAndCommitOriginAsync({
        vaultId: vid,
        mode: "enforced",
        generation: "7",
        globalSignoutEpoch: "8",
        preRequestSnapshot: gA.capturePreRequestSnapshot(),
      });
      assert.equal(recoverAfterReadFault.ok, true);
      assert.equal(recoverAfterReadFault.phase, "enforced");
    }

    // (l) Uncertain individual clear readback failure (both ordinary persisted mark AND previously-uncertain
    //     persisted mark; both transient readback fault where rollback verifies undo AND persistent readback
    //     fault where undo cannot verify): a fresh cold observer MUST NEVER see an unrestricted origin paired
    //     with the older (6, 7) floor!
    for (const scenario of [
      { kind: "persisted", persistentReadbackFault: false },
      { kind: "persisted", persistentReadbackFault: true },
      { kind: "uncertain_persisted", persistentReadbackFault: false },
      { kind: "uncertain_persisted", persistentReadbackFault: true },
    ]) {
      const rbClearMap = new Map([
        [`scro.r21.enforced_gen.${vid}`, "6"],
        [`scro.r21.authority_floor.${vid}`, "6:7:enforced"],
      ]);
      const baseRbClear = {
        get length() { return rbClearMap.size; },
        key: (i) => Array.from(rbClearMap.keys())[i] ?? null,
        getItem: (k) => (rbClearMap.has(k) ? rbClearMap.get(k) : null),
        setItem: (k, v) => { rbClearMap.set(k, String(v)); },
        removeItem: (k) => { rbClearMap.delete(k); },
      };
      let failMarkReadbackOnce = scenario.kind === "uncertain_persisted";
      let clearWrittenKey = null;
      let clearReadbackFaultsLeft = scenario.persistentReadbackFault ? 100 : 1;
      const rbClearStorage = {
        get length() { return baseRbClear.length; },
        key: (i) => baseRbClear.key(i),
        getItem: (k) => {
          if (failMarkReadbackOnce && k.startsWith("scro.r21.origin_mark.")) {
            failMarkReadbackOnce = false;
            return null;
          }
          if (clearWrittenKey !== null && k === clearWrittenKey && clearReadbackFaultsLeft > 0) {
            clearReadbackFaultsLeft -= 1;
            throw new Error("individual clear readback I/O error");
          }
          return baseRbClear.getItem(k);
        },
        setItem: (k, v) => {
          baseRbClear.setItem(k, v);
          if (k.startsWith("scro.r21.origin_clear.")) {
            clearWrittenKey = k;
          }
        },
        removeItem: (k) => baseRbClear.removeItem(k),
      };
      const gRbClear = createEnforcementGuard(rbClearStorage, { lockManager: sharedLockManager });
      let activeId;
      if (scenario.kind === "uncertain_persisted") {
        await assert.rejects(
          () => gRbClear.markOriginRestrictedAsync(),
          (err) => err instanceof SharedAuthorityPersistenceError && err.operation === "mark_origin_restricted",
        );
        activeId = gRbClear.originRestrictionState().activeMarks[0];
        assert.equal(rbClearMap.get(`scro.r21.origin_mark.${activeId}`), "1");
      } else {
        activeId = (await gRbClear.markOriginRestrictedAsync()).markId;
      }
      const preRbSnap = gRbClear.capturePreRequestSnapshot();
      await assert.rejects(
        () =>
          gRbClear.observeAndCommitOriginAsync({
            vaultId: vid,
            mode: "enforced",
            generation: "7",
            globalSignoutEpoch: "8",
            preRequestSnapshot: preRbSnap,
          }),
        (err) => err instanceof SharedAuthorityPersistenceError && err.operation === "clear_origin_restricted",
      );
      const gColdObs = createEnforcementGuard(baseRbClear, { lockManager: sharedLockManager });
      if (!scenario.persistentReadbackFault) {
        // Rollback verified ownership, removed our clear, and confirmed the active mark is restored:
        assert.equal(gColdObs.isOriginRestricted(), true, `cold observer must stay restricted (${scenario.kind})`);
        assert.deepEqual(gColdObs.originRestrictionState().activeMarks, [activeId]);
        assert.equal(gColdObs.seenGeneration(vid), "6");
        assert.deepEqual(gColdObs.seenAuthority(vid), {
          generation: "6",
          globalSignoutEpoch: "7",
          mode: "enforced",
          phase: "enforced",
        });
      } else {
        // Rollback could NOT verify undo because readback stayed broken: MUST NOT restore old (6, 7) floor
        // beneath the persisted clear, and this guard stays locally restricted!
        assert.equal(gRbClear.isOriginRestricted(), true);
        assert.equal(gColdObs.seenGeneration(vid), "7");
        assert.deepEqual(gColdObs.seenAuthority(vid), {
          generation: "7",
          globalSignoutEpoch: "8",
          mode: "enforced",
          phase: "enforced",
        });
      }
    }

    // (m) Retention-boundary prunable active-at-entry mark + post-clear scan failure:
    //     destructive pruning MUST wait until the final strict post-clear scan succeeds so an older
    //     active-at-entry mark cannot be deleted before a failing final scan!
    {
      const retMap = new Map([
        [`scro.r21.enforced_gen.${vid}`, "6"],
        [`scro.r21.authority_floor.${vid}`, "6:7:enforced"],
      ]);
      const baseRet = {
        get length() { return retMap.size; },
        key: (i) => Array.from(retMap.keys())[i] ?? null,
        getItem: (k) => (retMap.has(k) ? retMap.get(k) : null),
        setItem: (k, v) => { retMap.set(k, String(v)); },
        removeItem: (k) => { retMap.delete(k); },
      };
      const gRetSeed = createEnforcementGuard(baseRet, { lockManager: sharedLockManager });
      // Create an older active mark (seq 1), then create and clear 8 newer marks (seqs 2..9) directly in
      // shared storage so oldActiveId sits beyond MAX_RETAINED_CLEARED_MARKS (8) once cleared!
      const oldActiveId = (await gRetSeed.markOriginRestrictedAsync()).markId;
      for (let seq = 2; seq <= 9; seq += 1) {
        const newerId = `${seq.toString(16).padStart(16, "0")}-${"A".repeat(22)}`;
        retMap.set(`scro.r21.origin_mark.${newerId}`, "1");
        retMap.set(`scro.r21.origin_clear.${newerId}`, "A".repeat(22));
      }
      let clearedOldMark = false;
      let postScanBroken = true;
      const retFaultStorage = {
        get length() {
          if (clearedOldMark && postScanBroken) throw new Error("retention-boundary final scan I/O error");
          return baseRet.length;
        },
        key: (i) => {
          if (clearedOldMark && postScanBroken) throw new Error("retention-boundary final scan I/O error");
          return baseRet.key(i);
        },
        getItem: (k) => baseRet.getItem(k),
        setItem: (k, v) => {
          baseRet.setItem(k, v);
          if (k === `scro.r21.origin_clear.${oldActiveId}`) {
            clearedOldMark = true;
          }
        },
        removeItem: (k) => baseRet.removeItem(k),
      };
      const gRet = createEnforcementGuard(retFaultStorage, { lockManager: sharedLockManager });
      const preRetSnap = gRet.capturePreRequestSnapshot();
      assert.deepEqual(preRetSnap.originActiveMarks, [oldActiveId]);
      await assert.rejects(
        () =>
          gRet.observeAndCommitOriginAsync({
            vaultId: vid,
            mode: "enforced",
            generation: "7",
            globalSignoutEpoch: "8",
            preRequestSnapshot: preRetSnap,
          }),
        (err) => err instanceof SharedAuthorityPersistenceError && err.operation === "read_origin_restriction",
      );
      postScanBroken = false;
      // Cold observer MUST see oldActiveId STILL ACTIVE (not pruned!) and intact prior floor (6, 7)!
      const gRetCold = createEnforcementGuard(baseRet, { lockManager: sharedLockManager });
      assert.equal(gRetCold.isOriginRestricted(), true);
      assert.deepEqual(gRetCold.originRestrictionState().activeMarks, [oldActiveId]);
      assert.equal(retMap.get(`scro.r21.origin_mark.${oldActiveId}`), "1");
      assert.equal(retMap.has(`scro.r21.origin_clear.${oldActiveId}`), false);
      assert.equal(gRetCold.seenGeneration(vid), "6");
      assert.deepEqual(gRetCold.seenAuthority(vid), {
        generation: "6",
        globalSignoutEpoch: "7",
        mode: "enforced",
        phase: "enforced",
      });
      // Once storage is readable again, retry succeeds, verifies release, and safely prunes oldActiveId!
      const retRecover = await gRet.observeAndCommitOriginAsync({
        vaultId: vid,
        mode: "enforced",
        generation: "7",
        globalSignoutEpoch: "8",
        preRequestSnapshot: gRet.capturePreRequestSnapshot(),
      });
      assert.equal(retRecover.ok, true);
      assert.equal(gRetCold.isOriginRestricted(), false);
      assert.equal(gRetCold.originRestrictionState().marks.length, 8);
      assert.equal(retMap.has(`scro.r21.origin_mark.${oldActiveId}`), false);
      assert.equal(gRetCold.seenGeneration(vid), "7");
      assert.deepEqual(gRetCold.seenAuthority(vid, { strict: true }), {
        generation: "7",
        globalSignoutEpoch: "8",
        mode: "enforced",
        phase: "enforced",
      });
    }

    // (n) Truly local-only (unpersisted quota-failed) mark + failed recovery verification MUST NOT roll back
    //     validated higher floors to (6, 7) when shared storage holds no active fence for cold siblings; AND
    //     a post-mark strict scan failure in markOriginRestrictedAsync carries persistedMarkId!
    {
      const locOnlyMap = new Map([
        [`scro.r21.enforced_gen.${vid}`, "6"],
        [`scro.r21.authority_floor.${vid}`, "6:7:enforced"],
      ]);
      const baseLocOnly = {
        get length() { return locOnlyMap.size; },
        key: (i) => Array.from(locOnlyMap.keys())[i] ?? null,
        getItem: (k) => (locOnlyMap.has(k) ? locOnlyMap.get(k) : null),
        setItem: (k, v) => { locOnlyMap.set(k, String(v)); },
        removeItem: (k) => { locOnlyMap.delete(k); },
      };
      let quotaFailMark = true;
      let clearWrittenOnce = false;
      let failPostScan = false;
      const locOnlyStorage = {
        get length() {
          if (clearWrittenOnce && failPostScan) throw new Error("post-clear scan I/O error");
          return baseLocOnly.length;
        },
        key: (i) => {
          if (clearWrittenOnce && failPostScan) throw new Error("post-clear scan I/O error");
          return baseLocOnly.key(i);
        },
        getItem: (k) => baseLocOnly.getItem(k),
        setItem: (k, v) => {
          if (quotaFailMark && k.startsWith("scro.r21.origin_mark.")) {
            throw new Error("QuotaExceededError");
          }
          baseLocOnly.setItem(k, v);
          if (k.startsWith("scro.r21.origin_clear.")) {
            clearWrittenOnce = true;
          }
        },
        removeItem: (k) => baseLocOnly.removeItem(k),
      };
      const gLocOnly = createEnforcementGuard(locOnlyStorage, { lockManager: sharedLockManager });
      await assert.rejects(
        () => gLocOnly.markOriginRestrictedAsync(),
        (err) => err instanceof SharedAuthorityPersistenceError && err.operation === "mark_origin_restricted",
      );
      // Confirm the mark is truly local-only (absent from shared storage):
      assert.equal(gLocOnly.isOriginRestricted(), true);
      const coldBeforeRec = createEnforcementGuard(baseLocOnly, { lockManager: sharedLockManager });
      assert.equal(coldBeforeRec.isOriginRestricted(), false);
      // Now storage is writable, but post-clear verification fails: rollback removes the promoted replacement
      // keys, sees NO active shared mark, and MUST retain the durable higher (7, 8) floors for cold siblings!
      quotaFailMark = false;
      failPostScan = true;
      await assert.rejects(
        () =>
          gLocOnly.observeAndCommitOriginAsync({
            vaultId: vid,
            mode: "enforced",
            generation: "7",
            globalSignoutEpoch: "8",
            preRequestSnapshot: gLocOnly.capturePreRequestSnapshot(),
          }),
        (err) => err instanceof SharedAuthorityPersistenceError && err.operation === "read_origin_restriction",
      );
      failPostScan = false;
      assert.equal(gLocOnly.isOriginRestricted(), true);
      const coldAfterLocOnlyFail = createEnforcementGuard(baseLocOnly, { lockManager: sharedLockManager });
      assert.equal(coldAfterLocOnlyFail.seenGeneration(vid), "7");
      assert.deepEqual(coldAfterLocOnlyFail.seenAuthority(vid), {
        generation: "7",
        globalSignoutEpoch: "8",
        mode: "enforced",
        phase: "enforced",
      });

      // Post-mark strict scan failure inside markOriginRestrictedAsync carries persistedMarkId:
      let markSetId = null;
      let breakPostMarkScan = false;
      const postMarkFaultStorage = {
        get length() {
          if (breakPostMarkScan) throw new Error("post-mark scan I/O error");
          return baseLocOnly.length;
        },
        key: (i) => {
          if (breakPostMarkScan) throw new Error("post-mark scan I/O error");
          return baseLocOnly.key(i);
        },
        getItem: (k) => baseLocOnly.getItem(k),
        setItem: (k, v) => {
          baseLocOnly.setItem(k, v);
          if (k.startsWith("scro.r21.origin_mark.")) {
            markSetId = k.slice("scro.r21.origin_mark.".length);
            breakPostMarkScan = true;
          }
        },
        removeItem: (k) => baseLocOnly.removeItem(k),
      };
      const gPostMarkErr = createEnforcementGuard(postMarkFaultStorage, { lockManager: sharedLockManager });
      let caughtErr = null;
      try {
        await gPostMarkErr.markOriginRestrictedAsync();
      } catch (err) {
        caughtErr = err;
      }
      breakPostMarkScan = false;
      assert.ok(caughtErr instanceof SharedAuthorityPersistenceError);
      assert.equal(caughtErr.operation, "read_origin_restriction");
      assert.equal(typeof markSetId, "string");
      assert.equal(caughtErr.persistedMarkId, markSetId);
    }

    // (o) Uncertain mark (setItem succeeded, immediate readback failed) reconciliation across sibling
    //     recovery + bounded retention pruning vs truly unpersisted quota failure and unrecovered cases:
    {
      // (o1) Write-success/readback-failure across sibling recovery AND bounded retention pruning (8+ newer marks):
      const o1Map = new Map([
        [`scro.r21.enforced_gen.${vid}`, "6"],
        [`scro.r21.authority_floor.${vid}`, "6:7:enforced"],
      ]);
      const baseO1 = {
        get length() { return o1Map.size; },
        key: (i) => Array.from(o1Map.keys())[i] ?? null,
        getItem: (k) => (o1Map.has(k) ? o1Map.get(k) : null),
        setItem: (k, v) => { o1Map.set(k, String(v)); },
        removeItem: (k) => { o1Map.delete(k); },
      };
      let failImmediateReadback = true;
      const o1StorageA = {
        get length() { return baseO1.length; },
        key: (i) => baseO1.key(i),
        getItem: (k) => {
          if (failImmediateReadback && k.startsWith("scro.r21.origin_mark.")) {
            failImmediateReadback = false;
            throw new Error("immediate readback I/O error");
          }
          return baseO1.getItem(k);
        },
        setItem: (k, v) => baseO1.setItem(k, v),
        removeItem: (k) => baseO1.removeItem(k),
      };
      const gO1A = createEnforcementGuard(o1StorageA, { lockManager: sharedLockManager });
      const gO1B = createEnforcementGuard(baseO1, { lockManager: sharedLockManager });
      let o1Err = null;
      try {
        await gO1A.markOriginRestrictedAsync();
      } catch (err) {
        o1Err = err;
      }
      assert.ok(o1Err instanceof SharedAuthorityPersistenceError);
      assert.equal(o1Err.operation, "mark_origin_restricted");
      assert.equal(typeof o1Err.uncertainMarkId, "string");
      // Before sibling recovery, A stays restricted (unrecovered uncertain write stays closed!):
      assert.equal(gO1A.isOriginRestricted(), true);
      assert.equal(gO1A.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "6", globalSignoutEpoch: "7" }), false);
      // Sibling B recovers (clearing o1Err.uncertainMarkId), then runs 8 newer mark/clear cycles so bounded
      // retention prunes o1Err.uncertainMarkId completely from shared storage!
      const bRec0 = await gO1B.observeAndCommitOriginAsync({
        vaultId: vid,
        mode: "enforced",
        generation: "6",
        globalSignoutEpoch: "7",
        preRequestSnapshot: gO1B.capturePreRequestSnapshot(),
      });
      assert.equal(bRec0.ok, true);
      for (let i = 0; i < 8; i += 1) {
        assert.equal((await gO1B.markOriginRestrictedAsync()).ok, true);
        const r = await gO1B.observeAndCommitOriginAsync({
          vaultId: vid,
          mode: "enforced",
          generation: "6",
          globalSignoutEpoch: "7",
          preRequestSnapshot: gO1B.capturePreRequestSnapshot(),
        });
        assert.equal(r.ok, true);
      }
      assert.equal(o1Map.has(`scro.r21.origin_mark.${o1Err.uncertainMarkId}`), false);
      assert.equal(o1Map.has(`scro.r21.origin_clear.${o1Err.uncertainMarkId}`), false);
      // A now reconciles against verified superseding shared history (zero active marks + 8 newer cleared marks):
      assert.equal(gO1A.isOriginRestricted(), false);
      assert.equal(gO1A.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "6", globalSignoutEpoch: "7" }), true);

      // (o2) Immediate-readback failure -> local recovery while clear is STILL retained -> THEN later pruning
      //      of 8 newer marks: A MUST stay unrestricted (never resurrecting the retired local mark)!
      const o2Map = new Map([
        [`scro.r21.enforced_gen.${vid}`, "6"],
        [`scro.r21.authority_floor.${vid}`, "6:7:enforced"],
      ]);
      const baseO2 = {
        get length() { return o2Map.size; },
        key: (i) => Array.from(o2Map.keys())[i] ?? null,
        getItem: (k) => (o2Map.has(k) ? o2Map.get(k) : null),
        setItem: (k, v) => { o2Map.set(k, String(v)); },
        removeItem: (k) => { o2Map.delete(k); },
      };
      let failO2Readback = true;
      const o2StorageA = {
        get length() { return baseO2.length; },
        key: (i) => baseO2.key(i),
        getItem: (k) => {
          if (failO2Readback && k.startsWith("scro.r21.origin_mark.")) {
            failO2Readback = false;
            throw new Error("immediate readback I/O error");
          }
          return baseO2.getItem(k);
        },
        setItem: (k, v) => baseO2.setItem(k, v),
        removeItem: (k) => baseO2.removeItem(k),
      };
      const gO2A = createEnforcementGuard(o2StorageA, { lockManager: sharedLockManager });
      const gO2B = createEnforcementGuard(baseO2, { lockManager: sharedLockManager });
      let o2Err = null;
      try {
        await gO2A.markOriginRestrictedAsync();
      } catch (err) {
        o2Err = err;
      }
      assert.ok(o2Err instanceof SharedAuthorityPersistenceError && typeof o2Err.uncertainMarkId === "string");
      // Sibling B clears it (1 recovery — clear key still retained in storage):
      assert.equal(
        (await gO2B.observeAndCommitOriginAsync({
          vaultId: vid,
          mode: "enforced",
          generation: "6",
          globalSignoutEpoch: "7",
          preRequestSnapshot: gO2B.capturePreRequestSnapshot(),
        })).ok,
        true,
      );
      // A recovers locally while clear is retained (retiring its local copy):
      assert.equal(
        (await gO2A.observeAndCommitOriginAsync({
          vaultId: vid,
          mode: "enforced",
          generation: "6",
          globalSignoutEpoch: "7",
          preRequestSnapshot: gO2A.capturePreRequestSnapshot(),
        })).ok,
        true,
      );
      // Later B runs 8 newer mark/clear cycles pruning o2Err.uncertainMarkId: A MUST stay unrestricted!
      for (let i = 0; i < 8; i += 1) {
        assert.equal((await gO2B.markOriginRestrictedAsync()).ok, true);
        assert.equal(
          (await gO2B.observeAndCommitOriginAsync({
            vaultId: vid,
            mode: "enforced",
            generation: "6",
            globalSignoutEpoch: "7",
            preRequestSnapshot: gO2B.capturePreRequestSnapshot(),
          })).ok,
          true,
        );
      }
      assert.equal(o2Map.has(`scro.r21.origin_mark.${o2Err.uncertainMarkId}`), false);
      assert.equal(gO2A.isOriginRestricted(), false);
      assert.equal(gO2A.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "6", globalSignoutEpoch: "7" }), true);

      // (o3) Truly unpersisted (QuotaExceededError on setItem): MUST STAY CLOSED even after sibling runs
      //      8+ newer recoveries (because the mark was never written to shared storage for any sibling to clear)!
      const o3Map = new Map([
        [`scro.r21.enforced_gen.${vid}`, "6"],
        [`scro.r21.authority_floor.${vid}`, "6:7:enforced"],
      ]);
      const baseO3 = {
        get length() { return o3Map.size; },
        key: (i) => Array.from(o3Map.keys())[i] ?? null,
        getItem: (k) => (o3Map.has(k) ? o3Map.get(k) : null),
        setItem: (k, v) => { o3Map.set(k, String(v)); },
        removeItem: (k) => { o3Map.delete(k); },
      };
      const o3StorageA = {
        get length() { return baseO3.length; },
        key: (i) => baseO3.key(i),
        getItem: (k) => baseO3.getItem(k),
        setItem: (k, v) => {
          if (k.startsWith("scro.r21.origin_mark.")) throw new Error("QuotaExceededError");
          baseO3.setItem(k, v);
        },
        removeItem: (k) => baseO3.removeItem(k),
      };
      const gO3A = createEnforcementGuard(o3StorageA, { lockManager: sharedLockManager });
      const gO3B = createEnforcementGuard(baseO3, { lockManager: sharedLockManager });
      let o3Err = null;
      try {
        await gO3A.markOriginRestrictedAsync();
      } catch (err) {
        o3Err = err;
      }
      assert.ok(o3Err instanceof SharedAuthorityPersistenceError);
      assert.equal(o3Err.uncertainMarkId, undefined);
      for (let i = 0; i < 9; i += 1) {
        assert.equal((await gO3B.markOriginRestrictedAsync()).ok, true);
        assert.equal(
          (await gO3B.observeAndCommitOriginAsync({
            vaultId: vid,
            mode: "enforced",
            generation: "6",
            globalSignoutEpoch: "7",
            preRequestSnapshot: gO3B.capturePreRequestSnapshot(),
          })).ok,
          true,
        );
      }
      assert.equal(gO3A.isOriginRestricted(), true);
      assert.equal(gO3A.isTupleCurrent({ vaultId: vid, mode: "enforced", generation: "6", globalSignoutEpoch: "7" }), false);
    }
  });

  it("holds an older signed-in /review response across fenced fallback and refuses to restore confirmer fields", () => {
    const attemptId = "YXR0ZW1wdC1icm93c2VyMQ";
    const stopBinding = "9acfd3529abd5c06eaf610d870990d9f73f4e259950e076c4966b78c59f2346a";
    const ctrl = createScopedReviewController(attemptId);

    // 1. Start a signed-in /review request and capture its requestToken (response held in flight).
    const olderToken = ctrl.beginSignedInReview();
    assert.ok(olderToken !== null);

    // 2. While the older signed-in response is held, Vault enters fenced / reset_pending fallback.
    const fallbackState = ctrl.enterFencedFallback();
    assert.equal(fallbackState.mode, "fenced_fallback");
    assert.equal(fallbackState.attemptId, attemptId);
    assert.equal(ctrl.hasConfirmerFields(), false);
    assert.equal(fallbackState.review.can_confirm, false);

    // 3. The older signed-in response arrives late carrying full confirmer fields.
    const lateApply = ctrl.applySignedInReview(olderToken, {
      attempt_id: attemptId,
      authority_source: "live_store",
      status: "waiting",
      started_at: "2026-12-14T00:00:00Z",
      recovery_eligible_at: "2026-12-15T00:00:00Z",
      expires_at: "2026-12-22T00:00:00Z",
      can_confirm: true,
      match_closed: false,
      recovery_available: true,
      stop_target_binding: stopBinding,
      device_kind: "browser",
      label: "Fixture Browser on Linux",
      target_device_id: "UtLudwht6R0iBQ9mN-zuJQ7ZZGLzX3IxtsQ53pEjL-I",
      target_device_public_key: "BIE11g6TfBV2FnIX95AXiflyFIJhm5O--F9lP3p3D7yD88mD-miQbxxZgh7ElSS5LAPOXpeYkoeT0IOD_bShgy_wPDNHAehThEo8v2wEJ8u2vkQDvPsYBuzJEAI-PsrrIg",
      match_generation: "1",
    });
    assert.equal(lateApply.applied, false);
    assert.equal(lateApply.reason, "stale_or_fenced");
    assert.equal(ctrl.hasConfirmerFields(), false);
    assert.equal(ctrl.snapshot().review.can_confirm, false);
    assert.equal(ctrl.snapshot().review.label, undefined);
    assert.equal(ctrl.snapshot().review.target_device_id, undefined);

    // 4. Fresh passkey-only device.review.read populates ONLY the exact 6 external_fence fields.
    const passkeyToken = ctrl.beginPasskeyReview();
    const fencedApplied = ctrl.applyExternalFenceReview(passkeyToken, {
      attempt_id: attemptId,
      authority_source: "external_fence",
      can_confirm: false,
      started_at: "2026-12-14T00:00:00Z",
      status: "pending_fenced",
      stop_target_binding: stopBinding,
    });
    assert.equal(fencedApplied.applied, true);
    const fencedSnap = fencedApplied.state;
    assert.equal(fencedSnap.mode, "external_fence");
    assert.equal(fencedSnap.review.stop_target_binding, stopBinding);
    assert.equal(ctrl.hasConfirmerFields(), false);

    // 5. Re-delivering the held signed-in response even after external_fence preview is ALSO rejected.
    const lateAfterFence = ctrl.applySignedInReview(olderToken, {
      attempt_id: attemptId,
      can_confirm: true,
      label: "Late Leaked Label",
      stop_target_binding: stopBinding,
      match_generation: "1",
    });
    assert.equal(lateAfterFence.applied, false);
    assert.equal(ctrl.hasConfirmerFields(), false);
    assert.equal(ctrl.snapshot().review.can_confirm, false);
  });

  it("drops cached confirmer fields immediately on fenced fallback after an earlier signed-in load", () => {
    const attemptId = "YXR0ZW1wdC1icm93c2VyMQ";
    const stopBinding = "9acfd3529abd5c06eaf610d870990d9f73f4e259950e076c4966b78c59f2346a";
    const ctrl = createScopedReviewController(attemptId);
    const t1 = ctrl.beginSignedInReview();
    ctrl.applySignedInReview(t1, {
      attempt_id: attemptId,
      authority_source: "live_store",
      status: "waiting",
      started_at: "2026-12-14T00:00:00Z",
      can_confirm: true,
      match_closed: false,
      recovery_available: true,
      stop_target_binding: stopBinding,
      device_kind: "browser",
      label: "Firefox on Linux",
      target_device_id: "UtLudwht6R0iBQ9mN-zuJQ7ZZGLzX3IxtsQ53pEjL-I",
      target_device_public_key: "BIE11g6TfBV2FnIX95AXiflyFIJhm5O--F9lP3p3D7yD88mD-miQbxxZgh7ElSS5LAPOXpeYkoeT0IOD_bShgy_wPDNHAehThEo8v2wEJ8u2vkQDvPsYBuzJEAI-PsrrIg",
      match_generation: "1",
    });
    assert.equal(ctrl.hasConfirmerFields(), true);
    ctrl.enterFencedFallback();
    assert.equal(ctrl.hasConfirmerFields(), false);
    assert.equal(ctrl.snapshot().attemptId, attemptId);
    assert.equal(ctrl.snapshot().review.can_confirm, false);
  });

  it("decodes 409 match_attempts_exhausted with optional event_id, 409 attempt_blocked, and 410 attempt_expired", () => {
    const receipt = decodeConfirmRefusal(409, {
      error: "match_attempts_exhausted",
      attempt_id: "YXR0ZW1wdC1icm93c2VyMQ",
      match_closed: true,
      wrong_match_count: 5,
      recovery_eligible_at: "2026-12-15T00:00:00Z",
      expires_at: "2026-12-22T00:00:00Z",
      recovery_available: true,
      event_id: "ZXZ0LWV4aGF1c3QtMDAwMQ",
    });
    assert.equal(receipt.kind, "match_exhausted");
    assert.equal(receipt.eventId, "ZXZ0LWV4aGF1c3QtMDAwMQ");
    assert.equal(receipt.recoveryAvailable, true);

    // Fresh-caller attempt-level 409 omits event_id and reflects live recovery_available=false.
    const fresh = decodeConfirmRefusal(409, {
      error: "match_attempts_exhausted",
      attempt_id: "YXR0ZW1wdC1icm93c2VyMQ",
      match_closed: true,
      wrong_match_count: 5,
      recovery_eligible_at: "2026-12-15T00:00:00Z",
      expires_at: "2026-12-22T00:00:00Z",
      recovery_available: false,
    });
    assert.equal(fresh.kind, "match_exhausted");
    assert.equal(fresh.eventId, null);
    assert.equal(fresh.recoveryAvailable, false);

    assert.equal(decodeConfirmRefusal(409, { error: "attempt_blocked" }).kind, "attempt_blocked");
    assert.equal(decodeConfirmRefusal(409, { error: "attempt_already_confirmed" }).kind, "already_ended");
    assert.equal(decodeConfirmRefusal(409, { error: "attempt_cancelled" }).kind, "already_ended");
    assert.equal(decodeConfirmRefusal(410, { error: "attempt_expired" }).kind, "attempt_expired");
    assert.equal(decodeConfirmRefusal(403, { error: "match_number_wrong" }).kind, "match_wrong");
  });

  it("keeps confirm operation_id stable for retries and parses R21 fragments cleanly", () => {
    const tracker = createConfirmAttemptTracker();
    const op1 = tracker.operationIdFor("YXR0ZW1wdC1icm93c2VyMQ", "1", "000000");
    const op2 = tracker.operationIdFor("YXR0ZW1wdC1icm93c2VyMQ", "1", "000000");
    const op3 = tracker.operationIdFor("YXR0ZW1wdC1icm93c2VyMQ", "1", "482917");
    assert.equal(op1, op2);
    assert.notEqual(op1, op3);
    assert.equal(fromB64u(op1).length, 16);

    assert.deepEqual(parseR21Fragment("#devices"), { kind: "devices" });
    assert.deepEqual(parseR21Fragment("#device-review=YXR0ZW1wdC1icm93c2VyMQ"), {
      kind: "device-review",
      attemptId: "YXR0ZW1wdC1icm93c2VyMQ",
    });
    assert.equal(parseR21Fragment("#device-review=bad!").invalid, true);
    assert.deepEqual(parseR21Fragment("#deny=apr_FixtureApproval1"), {
      kind: "deny-scoped",
      approvalId: "apr_FixtureApproval1",
    });
  });

  it("keeps unchanged waiting/exhausted polls valid and rejects older same-flow reads after refresh or cancel", () => {
    // Unchanged waiting status dispatches cleanly without IllegalTransition.
    let state = deviceEnrollFlow.step(deviceEnrollFlow.initial, "waiting");
    assert.equal(state, "waiting");
    state = deviceEnrollFlow.step(state, resolveEnrollStatusEvent({ status: "waiting" }));
    assert.equal(state, "waiting");

    // Older in-flight poll cannot overtake a newer poll or a local mutation (refresh/cancel).
    const sync = createEnrollSyncController();
    const olderPoll = sync.beginPoll();
    const newerPoll = sync.beginPoll();
    assert.equal(sync.acceptPoll(olderPoll), false);
    assert.equal(sync.acceptPoll(newerPoll), true);

    const pollBeforeCancel = sync.beginPoll();
    sync.recordMutation(); // e.g., cancel or refresh committed locally
    assert.equal(sync.acceptPoll(pollBeforeCancel), false);

    // Live comparison number expiry transitions waiting -> numberExpired, and refresh returns to waiting.
    const expiredEvent = resolveEnrollStatusEvent(
      { status: "waiting", match_expires_at: "2026-12-14T00:05:00Z" },
      { nowMs: Date.parse("2026-12-14T00:06:00Z") },
    );
    assert.equal(expiredEvent, "numberExpired");
    state = deviceEnrollFlow.step(state, expiredEvent);
    assert.equal(state, "numberExpired");
    state = deviceEnrollFlow.step(state, "numberExpired");
    assert.equal(state, "numberExpired");
    state = deviceEnrollFlow.step(state, "refresh");
    assert.equal(state, "waiting");

    // Open matchExhausted screen stays valid on unchanged poll and advances to recoveryEligible.
    state = deviceEnrollFlow.step(state, "matchExhausted");
    assert.equal(state, "matchExhausted");
    state = deviceEnrollFlow.step(state, resolveEnrollStatusEvent({ status: "waiting", match_closed: true }));
    assert.equal(state, "matchExhausted");
    state = deviceEnrollFlow.step(state, resolveEnrollStatusEvent({ status: "recovery_ready", match_closed: true }));
    assert.equal(state, "recoveryEligible");
    state = deviceEnrollFlow.step(state, "recoveryReady");
    assert.equal(state, "recoveryEligible");
  });

  it("preserves a verified passkey-only external_fence preview and stop_target_binding across repeat fenced status refreshes", () => {
    const attemptId = "YXR0ZW1wdC1icm93c2VyMQ";
    const stopBinding = "9acfd3529abd5c06eaf610d870990d9f73f4e259950e076c4966b78c59f2346a";
    const ctrl = createScopedReviewController(attemptId);

    // Initial fenced status while signed-in clears confirmer fields and enters fallback.
    const t1 = ctrl.beginSignedInReview();
    ctrl.applySignedInReview(t1, {
      attempt_id: attemptId,
      authority_source: "live_store",
      status: "waiting",
      started_at: "2026-12-14T00:00:00Z",
      can_confirm: true,
      match_closed: false,
      recovery_available: true,
      stop_target_binding: stopBinding,
      device_kind: "browser",
      label: "Chrome on macOS",
      target_device_id: "UtLudwht6R0iBQ9mN-zuJQ7ZZGLzX3IxtsQ53pEjL-I",
      target_device_public_key: "BIE11g6TfBV2FnIX95AXiflyFIJhm5O--F9lP3p3D7yD88mD-miQbxxZgh7ElSS5LAPOXpeYkoeT0IOD_bShgy_wPDNHAehThEo8v2wEJ8u2vkQDvPsYBuzJEAI-PsrrIg",
      match_generation: "1",
    });
    assert.equal(ctrl.hasConfirmerFields(), true);
    const firstSync = ctrl.syncFencedStatus();
    assert.equal(firstSync.enteredFallback, true);
    assert.equal(ctrl.hasConfirmerFields(), false);
    assert.equal(ctrl.snapshot().review.stop_target_binding, null);

    // Passkey-only device.review.read populates the 6-field external_fence preview with stop_target_binding.
    const passkeyToken = ctrl.beginPasskeyReview();
    const appliedFence = ctrl.applyExternalFenceReview(passkeyToken, {
      attempt_id: attemptId,
      authority_source: "external_fence",
      can_confirm: false,
      started_at: "2026-12-14T00:00:00Z",
      status: "pending_fenced",
      stop_target_binding: stopBinding,
    });
    assert.equal(appliedFence.applied, true);
    assert.equal(ctrl.snapshot().review.stop_target_binding, stopBinding);
    assert.equal(ctrl.isCurrentStopTarget(ctrl.snapshot().epoch, attemptId, stopBinding), true);

    // Subsequent fenced status refreshes MUST preserve the verified preview and stop_target_binding!
    const repeatSync = ctrl.syncFencedStatus();
    assert.equal(repeatSync.enteredFallback, false);
    assert.equal(repeatSync.preservedExternalFence, true);
    assert.equal(ctrl.snapshot().review.stop_target_binding, stopBinding);
    assert.equal(ctrl.snapshot().mode, "external_fence");
    assert.equal(ctrl.isCurrentStopTarget(ctrl.snapshot().epoch, attemptId, stopBinding), true);

    // A stale passkey-only read held across fallback or a newer read CANNOT publish!
    const heldPasskeyToken = ctrl.beginPasskeyReview();
    assert.equal(ctrl.isCurrentStopTarget(passkeyToken, attemptId, stopBinding), false);
    ctrl.enterFencedFallback();
    const staleFenceRes = ctrl.applyExternalFenceReview(heldPasskeyToken, {
      attempt_id: attemptId,
      authority_source: "external_fence",
      can_confirm: false,
      started_at: "2026-12-14T00:00:00Z",
      status: "pending_fenced",
      stop_target_binding: stopBinding,
    });
    assert.equal(staleFenceRes.applied, false);
    assert.equal(staleFenceRes.reason, "stale_epoch");
    assert.equal(ctrl.snapshot().review.stop_target_binding, null);

    // Forced re-read (e.g. 403 stop_attempt_unverified) cleanly returns to fencedPrompt.
    assert.equal(deviceReviewFlow.step("fencedPreview", "fencedFallback"), "fencedPrompt");
    assert.equal(deviceReviewFlow.step("confirmingStop", "fencedFallback"), "fencedPrompt");
    assert.equal(deviceReviewFlow.step("confirmed", "fencedFallback"), "fencedPrompt");
    assert.equal(deviceReviewFlow.step("stopping", "fencedFallback"), "fencedPrompt");
    assert.equal(deviceReviewFlow.step("confirmed", "requestStop"), "confirmingStop");
    assert.equal(deviceReviewFlow.step("confirmingStop", "backConfirmed"), "confirmed");

    // Unfenced passkey-only live_store review preserves terminal/match_closed fields without fabricating external_fence.
    const liveCtrl = createScopedReviewController(attemptId);
    const liveToken = liveCtrl.beginPasskeyReview();
    const liveApplied = liveCtrl.applyLiveStorePasskeyReview(liveToken, {
      attempt_id: attemptId,
      authority_source: "live_store",
      status: "blocked",
      started_at: "2026-12-14T00:00:00Z",
      match_closed: true,
      recovery_available: false,
      outcome_reason: "owner_stopped",
    });
    assert.equal(liveApplied.applied, true);
    const liveSnap = liveApplied.state;
    assert.equal(liveSnap.mode, "live_passkey");
    assert.equal(liveSnap.review.authority_source, "live_store");
    assert.equal(liveSnap.review.status, "blocked");
    assert.equal(liveSnap.review.stop_target_binding, null);
    assert.equal(liveCtrl.hasConfirmerFields(), false);
    // Entering fenced mode from live_passkey MUST trigger fallback, and stale live_store token is rejected!
    assert.equal(liveCtrl.syncFencedStatus().enteredFallback, true);
    const staleLive = liveCtrl.applyLiveStorePasskeyReview(liveToken, {
      attempt_id: attemptId,
      authority_source: "live_store",
      status: "waiting",
      started_at: "2026-12-14T00:00:00Z",
      match_closed: false,
      recovery_available: true,
    });
    assert.equal(staleLive.applied, false);
    assert.equal(staleLive.reason, "stale_epoch");

    // Enrollment flow checks: checking->cancel, recoveryEligible->refresh (while !matchClosed).
    assert.equal(deviceEnrollFlow.step("checking", "cancel"), "cancelled");
    assert.equal(deviceEnrollFlow.step("recoveryEligible", "refresh"), "recoveryEligible");
  });

  it("strictly validates operator-reset v5 challenge wrapped_vault_keys entries", () => {
    const valid = [
      {
        credential_id: "cGstcHJpbWFyeS0wMDAwMQ",
        prf_salt: "oaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaE",
        wrapped_vault_key: "srKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrKy",
      },
    ];
    const parsed = parseResetChallengeWrappedKeys(valid);
    assert.equal(parsed.length, 1);
    assert.deepEqual(Object.keys(parsed[0]).sort(), ["credential_id", "prf_salt", "wrapped_vault_key"]);

    // Reject empty/non-array, unwrap_key leak, extra metadata, missing key, non-canonical base64url, duplicates.
    assert.throws(() => parseResetChallengeWrappedKeys([]), TypeError);
    assert.throws(() => parseResetChallengeWrappedKeys(null), TypeError);
    assert.throws(() => parseResetChallengeWrappedKeys([{ ...valid[0], unwrap_key: "AAAA" }]), TypeError);
    assert.throws(() => parseResetChallengeWrappedKeys([{ ...valid[0], name: "Daily Passkey" }]), TypeError);
    assert.throws(() => parseResetChallengeWrappedKeys([{ credential_id: valid[0].credential_id, prf_salt: valid[0].prf_salt }]), TypeError);
    assert.throws(() => parseResetChallengeWrappedKeys([{ ...valid[0], prf_salt: "not+base64url==" }]), TypeError);
    assert.throws(() => parseResetChallengeWrappedKeys([valid[0], valid[0]]), TypeError);
  });

  it("strictly validates the complete Step B vault.reset_enroll confirmation response", () => {
    const expected = {
      expectedVaultId: "1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216",
      expectedDeviceId: "UtLudwht6R0iBQ9mN-zuJQ7ZZGLzX3IxtsQ53pEjL-I",
      expectedGeneration: "4",
      expectedGlobalSignoutEpoch: "5",
      expectedUiKeyBound: false,
    };
    const valid = {
      ok: true,
      vault_id: expected.expectedVaultId,
      device_id: expected.expectedDeviceId,
      vault_binding_id: "dmF1bHQtYmluZGluZy0wMQ",
      ui_key_bound: false,
      enforcement_mode: "enforced",
      enforcement_generation: "4",
      device_revocation_version: "1",
      global_signout_epoch: "5",
    };
    const checked = validateResetEnrollResponse(valid, expected);
    assert.equal(checked.vault_binding_id, valid.vault_binding_id);
    assert.equal(checked.enforcement_generation, "4");
    assert.equal(checked.device_revocation_version, "1");
    assert.equal(checked.global_signout_epoch, "5");

    // Reject bare {"ok":true}, wrong vault/device/generation/mode, missing/invalid B16 binding,
    // wrong-but-plausible revocation version ("2"), stale ("4") or advanced ("6" / huge) signout epoch,
    // and invalid captured expected epoch.
    assert.throws(() => validateResetEnrollResponse({ ok: true }, expected), TypeError);
    assert.throws(() => validateResetEnrollResponse({ ...valid, ok: false }, expected), TypeError);
    assert.throws(() => validateResetEnrollResponse({ ...valid, vault_id: "0".repeat(64) }, expected), TypeError);
    assert.throws(() => validateResetEnrollResponse({ ...valid, device_id: "other-device-id" }, expected), TypeError);
    assert.throws(() => validateResetEnrollResponse({ ...valid, enforcement_generation: "5" }, expected), TypeError);
    assert.throws(() => validateResetEnrollResponse({ ...valid, enforcement_mode: "reset_pending" }, expected), TypeError);
    assert.throws(() => validateResetEnrollResponse({ ...valid, vault_binding_id: undefined }, expected), TypeError);
    assert.throws(() => validateResetEnrollResponse({ ...valid, vault_binding_id: "short" }, expected), TypeError);
    assert.throws(() => validateResetEnrollResponse({ ...valid, vault_binding_id: "dmF1bHQtYmluZGluZy0wMR" }, expected), TypeError); // non-canonical trailing bits
    assert.throws(() => validateResetEnrollResponse({ ...valid, ui_key_bound: true }, expected), TypeError);
    assert.throws(() => validateResetEnrollResponse({ ...valid, device_revocation_version: "0" }, expected), TypeError);
    assert.throws(() => validateResetEnrollResponse({ ...valid, device_revocation_version: "2" }, expected), TypeError);
    assert.throws(() => validateResetEnrollResponse({ ...valid, global_signout_epoch: "4" }, expected), TypeError);
    assert.throws(() => validateResetEnrollResponse({ ...valid, global_signout_epoch: "6" }, expected), TypeError);
    assert.throws(() => validateResetEnrollResponse({ ...valid, global_signout_epoch: "99999999999999999999" }, expected), RangeError);
    assert.throws(() => validateResetEnrollResponse(valid, { ...expected, expectedGlobalSignoutEpoch: null }), TypeError);
    assert.throws(() => validateResetEnrollResponse(valid, { ...expected, expectedGlobalSignoutEpoch: "0" }), TypeError);

    // Matching out-of-range int64 overflow (2^63 = 9223372036854775808) on BOTH captured expectation and ack MUST throw!
    const int64Overflow = "9223372036854775808";
    const int64Max = "9223372036854775807";
    assert.throws(
      () => validateResetEnrollResponse({ ...valid, enforcement_generation: int64Overflow }, { ...expected, expectedGeneration: int64Overflow }),
      RangeError,
    );
    assert.throws(
      () => validateResetEnrollResponse({ ...valid, global_signout_epoch: int64Overflow }, { ...expected, expectedGlobalSignoutEpoch: int64Overflow }),
      RangeError,
    );
    // Exact int64 max (2^63 - 1) is the highest valid bounded D+ value.
    const maxValid = validateResetEnrollResponse(
      { ...valid, enforcement_generation: int64Max, global_signout_epoch: int64Max },
      { ...expected, expectedGeneration: int64Max, expectedGlobalSignoutEpoch: int64Max },
    );
    assert.equal(maxValid.enforcement_generation, int64Max);
    assert.equal(maxValid.global_signout_epoch, int64Max);
    assert.equal(parseWireDecimal(int64Max, { positive: true }), int64Max);
    assert.throws(() => parseWireDecimal(int64Overflow, { positive: true }), RangeError);
    assert.throws(() => parseWireDecimal(1, { positive: true }), TypeError);
  });

  it("strictly validates producer-shaped GET /v1/status nested session_binding and ignores flat top-level fields", () => {
    const vid = "1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216";
    const devId = "UtLudwht6R0iBQ9mN-zuJQ7ZZGLzX3IxtsQ53pEjL-I";
    const otherDevId = b64u(new Uint8Array(32).fill(9));
    const bindId = "dmF1bHQtYmluZGluZy0wMQ";
    const producerStatus = {
      vault: "unlocked",
      setup_needed: false,
      state_seq: 10,
      vault_id: vid,
      enforcement_mode: "enforced",
      enforcement_generation: "6",
      global_signout_epoch: "7",
      ui_key_bound: true,
      session_binding: {
        device_id: devId,
        device_revocation_version: "2",
        enforcement_generation: "6",
        global_signout_epoch: "7",
        ui_key_bound: true,
        vault_binding_id: bindId,
        vault_id: vid,
      },
    };
    const parsed = parseStatusSessionBinding(producerStatus, { expectedDeviceId: devId });
    assert.deepEqual(parsed, {
      deviceId: devId,
      vaultId: vid,
      vaultBindingId: bindId,
      uiKeyBound: true,
      enforcementGeneration: "6",
      deviceRevocationVersion: "2",
      globalSignoutEpoch: "7",
    });

    // Absent session_binding returns null even when flat top-level legacy fields are present.
    assert.equal(
      parseStatusSessionBinding({
        vault_id: vid,
        enforcement_mode: "enforced",
        enforcement_generation: "6",
        global_signout_epoch: "7",
        device_revocation_version: "2",
        vault_binding_id: bindId,
      }),
      null,
    );

    // Wrong local device_id, duplicated field mismatches, overflowing counters, and non-canonical IDs throw.
    assert.throws(() => parseStatusSessionBinding(producerStatus, { expectedDeviceId: otherDevId }), TypeError);
    assert.throws(
      () => parseStatusSessionBinding({ ...producerStatus, session_binding: { ...producerStatus.session_binding, vault_id: "0".repeat(64) } }),
      TypeError,
    );
    assert.throws(
      () => parseStatusSessionBinding({ ...producerStatus, session_binding: { ...producerStatus.session_binding, enforcement_generation: "5" } }),
      TypeError,
    );
    assert.throws(
      () => parseStatusSessionBinding({ ...producerStatus, session_binding: { ...producerStatus.session_binding, global_signout_epoch: "8" } }),
      TypeError,
    );
    assert.throws(
      () => parseStatusSessionBinding({ ...producerStatus, session_binding: { ...producerStatus.session_binding, ui_key_bound: false } }),
      TypeError,
    );
    assert.throws(
      () => parseStatusSessionBinding({ ...producerStatus, session_binding: { ...producerStatus.session_binding, device_revocation_version: "9223372036854775808" } }),
      RangeError,
    );
    assert.throws(
      () => parseStatusSessionBinding({
        ...producerStatus,
        global_signout_epoch: "9223372036854775808",
        session_binding: { ...producerStatus.session_binding, global_signout_epoch: "9223372036854775808" },
      }),
      RangeError,
    );
    assert.throws(
      () => parseStatusSessionBinding({ ...producerStatus, session_binding: { ...producerStatus.session_binding, vault_binding_id: "dmF1bHQtYmluZGluZy0wMR" } }),
      TypeError,
    );
  });
});

describe("R21 v12 pinned fixture (87446376) byte-exact browser ES384 verification", { skip: fixture === null }, () => {
  it("verifies device_id derivation and every browser ES384 Message 1, 2, 3 and signature in 87446376", async () => {
    const env = fixture.environment;
    const knownDev = fixture.identities.devices.browser_known;
    const newDev = fixture.identities.devices.browser_new;

    assert.equal(await deriveDeviceId(fromB64u(knownDev.vault_key.public_key_x963_b97)), knownDev.device_id);
    assert.equal(await deriveDeviceId(fromB64u(knownDev.ui_key.public_key_x963_b97)), knownDev.ui_device_id);
    assert.equal(await deriveDeviceId(fromB64u(newDev.vault_key.public_key_x963_b97)), newDev.device_id);
    assert.equal(await deriveDeviceId(fromB64u(newDev.ui_key.public_key_x963_b97)), newDev.ui_device_id);

    // 1. Self-hosted setup_auth_digest & Message 1 + signature.
    const setupSH = fixture.vectors.setup_self_hosted;
    assert.equal(await setupAuthDigest(setupSH.setup_code), setupSH.setup_auth_digest);
    const setupMsg = buildMessage1({
      purpose: "vault.setup",
      origin: env.vault_origin,
      peerOrigin: env.ui_origin,
      vaultId: env.vault_id,
      scopeDigestB32: setupSH.challenge_b32,
      bodySha256Hex: await bodySha256Hex(setupSH.canonical_action),
      deviceId: setupSH.device_proof.device_id,
      timestampS: setupSH.device_proof.timestamp_s,
      requestNonce: setupSH.device_proof.request_nonce,
    });
    assert.equal(hex(setupMsg), setupSH.device_proof.signed_message_hex);
    assert.equal(
      await verifyES384(knownDev.vault_key.public_key_x963_b97, setupMsg, setupSH.device_proof.signature_b64),
      true,
    );

    // 2. Hosted claim setup_auth_digest & Message 1 + signature.
    const setupHC = fixture.vectors.setup_hosted_claim;
    assert.equal(await setupAuthDigest(setupHC.claim_secret), setupHC.setup_auth_digest);
    const hcMsg = buildMessage1({
      purpose: "vault.setup",
      origin: env.vault_origin,
      peerOrigin: env.ui_origin,
      vaultId: env.vault_id,
      scopeDigestB32: setupHC.challenge_b32,
      bodySha256Hex: await bodySha256Hex(setupHC.canonical_action),
      deviceId: setupHC.device_proof.device_id,
      timestampS: setupHC.device_proof.timestamp_s,
      requestNonce: setupHC.device_proof.request_nonce,
    });
    assert.equal(hex(hcMsg), setupHC.device_proof.signed_message_hex);
    assert.equal(
      await verifyES384(knownDev.vault_key.public_key_x963_b97, hcMsg, setupHC.device_proof.signature_b64),
      true,
    );

    // 3. POST /v1/devices/self scope digest, Message 1, and fresh signing round-trip.
    const selfVec = fixture.vectors.device_self_status_staged_and_reset.self_status;
    assert.equal(await deviceStatusScopeDigest(env.vault_id, newDev.device_id), selfVec.scope_digest_b32);
    const selfMsg = buildMessage1({
      purpose: "device.status",
      origin: env.vault_origin,
      peerOrigin: env.ui_origin,
      vaultId: env.vault_id,
      scopeDigestB32: selfVec.scope_digest_b32,
      bodySha256Hex: await bodySha256Hex(selfVec.body_canonical),
      deviceId: newDev.device_id,
      timestampS: selfVec.device_proof.timestamp_s,
      requestNonce: selfVec.device_proof.request_nonce,
    });
    assert.equal(hex(selfMsg), selfVec.device_proof.signed_message_hex);
    assert.equal(
      await verifyES384(newDev.vault_key.public_key_x963_b97, selfMsg, selfVec.device_proof.signature_b64),
      true,
    );

    // 4. Enrollment lifecycle: status_read, claim, self_cancel, confirm, refresh_number, locked recovery.
    const life = fixture.vectors.enroll_browser_lifecycle;
    assert.equal(
      await attemptOpScopeDigest("device.attempt.read", env.vault_id, life.attempt_id),
      life.status_read.scope_digest_b32,
    );
    const statusMsg = buildMessage1({
      purpose: "device.attempt.read",
      origin: env.vault_origin,
      peerOrigin: env.ui_origin,
      vaultId: env.vault_id,
      scopeDigestB32: life.status_read.scope_digest_b32,
      bodySha256Hex: await bodySha256Hex(life.status_read.raw_body),
      deviceId: newDev.device_id,
      timestampS: life.status_read.header.object.timestamp_s,
      requestNonce: life.status_read.header.object.request_nonce,
    });
    assert.equal(hex(statusMsg), life.status_read.signed_message_hex);
    assert.equal(
      await verifyES384(newDev.vault_key.public_key_x963_b97, statusMsg, life.status_read.header.object.signature),
      true,
    );

    const claimBody = JSON.parse(life.claim.raw_body);
    assert.equal(
      await attemptClaimScopeDigest(env.vault_id, life.attempt_id, claimBody.operation_id),
      life.claim.scope_digest_b32,
    );
    const claimMsg = buildMessage1({
      purpose: "device.attempt.claim",
      origin: env.vault_origin,
      peerOrigin: env.ui_origin,
      vaultId: env.vault_id,
      scopeDigestB32: life.claim.scope_digest_b32,
      bodySha256Hex: await bodySha256Hex(life.claim.raw_body),
      deviceId: newDev.device_id,
      timestampS: life.claim.header.object.timestamp_s,
      requestNonce: life.claim.header.object.request_nonce,
    });
    assert.equal(hex(claimMsg), life.claim.signed_message_hex);
    assert.equal(
      await verifyES384(newDev.vault_key.public_key_x963_b97, claimMsg, life.claim.header.object.signature),
      true,
    );

    assert.equal(
      await attemptOpScopeDigest("device.attempt.cancel", env.vault_id, life.attempt_id),
      life.self_cancel.scope_digest_b32,
    );
    const cancelMsg = buildMessage1({
      purpose: "device.attempt.cancel",
      origin: env.vault_origin,
      peerOrigin: env.ui_origin,
      vaultId: env.vault_id,
      scopeDigestB32: life.self_cancel.scope_digest_b32,
      bodySha256Hex: await bodySha256Hex(life.self_cancel.raw_body),
      deviceId: newDev.device_id,
      timestampS: life.self_cancel.header.object.timestamp_s,
      requestNonce: life.self_cancel.header.object.request_nonce,
    });
    assert.equal(hex(cancelMsg), life.self_cancel.signed_message_hex);
    assert.equal(
      await verifyES384(newDev.vault_key.public_key_x963_b97, cancelMsg, life.self_cancel.header.object.signature),
      true,
    );

    // 5. First UI-key bind begin, signin_start (Message 3), signin_finish (Message 2 + handoff_binding_id).
    const sess = fixture.vectors.session_and_cookies_browser;
    assert.equal(await uiBindNonceHash(sess.first_ui_key_bind_begin.ui_bind_nonce), sess.first_ui_key_bind_begin.ui_bind_nonce_hash);
    assert.equal(
      await httpRequestDigest("POST", "/v1/devices/ui-key-bind/begin", EMPTY_BODY_SHA256),
      sess.first_ui_key_bind_begin.request_digest,
    );
    const bindMsg = buildMessage2({
      purpose: "vault.read",
      origin: env.vault_origin,
      peerOrigin: env.ui_origin,
      vaultId: env.vault_id,
      enforcementGeneration: sess.enforcement_generation,
      deviceRevocationVersion: sess.device_revocation_version,
      globalSignoutEpoch: sess.global_signout_epoch,
      sessionBindingId: sess.first_ui_key_bind_begin.header.object.session_binding_id,
      requestDigest: sess.first_ui_key_bind_begin.request_digest,
      keyId: knownDev.device_id,
      timestampS: sess.first_ui_key_bind_begin.header.object.timestamp_s,
      requestNonce: sess.first_ui_key_bind_begin.header.object.request_nonce,
    });
    assert.equal(hex(bindMsg), sess.first_ui_key_bind_begin.signed_message_hex);
    assert.equal(
      await verifyES384(knownDev.vault_key.public_key_x963_b97, bindMsg, sess.first_ui_key_bind_begin.header.object.signature),
      true,
    );

    const startMsg = buildMessage3({
      uiOrigin: env.ui_origin,
      vaultOrigin: env.vault_origin,
      ceremonyId: sess.signin_start_proof.ceremony_id,
      signinTxBindingId: sess.signin_start_proof.signin_tx_binding_id,
      uiBindNonceHash: sess.signin_start_proof.ui_bind_nonce_hash,
      uiDeviceId: sess.signin_start_proof.ui_device_id,
      timestampS: sess.signin_start_proof.timestamp_s,
      clientNonce: sess.signin_start_proof.client_nonce,
    });
    assert.equal(hex(startMsg), sess.signin_start_proof.signed_message_hex);
    assert.equal(
      await verifyES384(knownDev.ui_key.public_key_x963_b97, startMsg, sess.signin_start_proof.ui_key_proof_b64),
      true,
    );

    const fin = sess.signin_finish_exchange_proof;
    assert.equal(await codeHashB32(fin.code), fin.code_hash_b32);
    assert.equal(await handoffBindingId(fin.ceremony_id, fin.code, fin.signin_tx_binding_id), fin.handoff_binding_id);
    assert.equal(
      await httpRequestDigest("POST", "/api/signin/finish", await bodySha256Hex(fin.raw_body)),
      fin.request_digest,
    );
    const finMsg = buildMessage2({
      purpose: "gate.signin_finish",
      origin: env.ui_origin,
      peerOrigin: env.vault_origin,
      vaultId: env.vault_id,
      enforcementGeneration: fin.header.object.enforcement_generation,
      deviceRevocationVersion: fin.header.object.device_revocation_version,
      globalSignoutEpoch: fin.header.object.global_signout_epoch,
      sessionBindingId: fin.handoff_binding_id,
      requestDigest: fin.request_digest,
      keyId: knownDev.ui_device_id,
      timestampS: fin.header.object.timestamp_s,
      requestNonce: fin.header.object.request_nonce,
    });
    assert.equal(hex(finMsg), fin.signed_message_hex);
    assert.equal(
      await verifyES384(knownDev.ui_key.public_key_x963_b97, finMsg, fin.header.object.signature),
      true,
    );

    // 6. Protected Vault read, protected Gate read, privileged relay finish.
    const pv = fixture.vectors.protected_vault_read_browser;
    assert.equal(await httpRequestDigest(pv.method, pv.path_and_query, pv.body_sha256), pv.request_digest);
    const pvMsg = buildMessage2({
      purpose: "vault.read",
      origin: env.vault_origin,
      peerOrigin: env.ui_origin,
      vaultId: env.vault_id,
      enforcementGeneration: pv.header.object.enforcement_generation,
      deviceRevocationVersion: pv.header.object.device_revocation_version,
      globalSignoutEpoch: pv.header.object.global_signout_epoch,
      sessionBindingId: pv.vault_binding_id,
      requestDigest: pv.request_digest,
      keyId: knownDev.device_id,
      timestampS: pv.header.object.timestamp_s,
      requestNonce: pv.header.object.request_nonce,
    });
    assert.equal(hex(pvMsg), pv.signed_message_hex);
    assert.equal(await verifyES384(knownDev.vault_key.public_key_x963_b97, pvMsg, pv.header.object.signature), true);

    const pg = fixture.vectors.protected_gate_read_browser;
    assert.equal(await httpRequestDigest(pg.method, pg.path_and_query, pg.body_sha256), pg.request_digest);
    const pgMsg = buildMessage2({
      purpose: "gate.read",
      origin: env.ui_origin,
      peerOrigin: env.vault_origin,
      vaultId: env.vault_id,
      enforcementGeneration: pg.header.object.enforcement_generation,
      deviceRevocationVersion: pg.header.object.device_revocation_version,
      globalSignoutEpoch: pg.header.object.global_signout_epoch,
      sessionBindingId: pg.gate_binding_id,
      requestDigest: pg.request_digest,
      keyId: knownDev.ui_device_id,
      timestampS: pg.header.object.timestamp_s,
      requestNonce: pg.header.object.request_nonce,
    });
    assert.equal(hex(pgMsg), pg.signed_message_hex);
    assert.equal(await verifyES384(knownDev.ui_key.public_key_x963_b97, pgMsg, pg.header.object.signature), true);

    const rf = fixture.vectors.privileged_relay_finish_browser;
    const rfMsg = buildMessage1({
      purpose: `relay.finish:${rf.relay_name}`,
      origin: env.vault_origin,
      peerOrigin: env.ui_origin,
      vaultId: env.vault_id,
      scopeDigestB32: rf.challenge_digest_b32,
      bodySha256Hex: rf.body_sha256,
      deviceId: knownDev.device_id,
      timestampS: rf.header.object.timestamp_s,
      requestNonce: rf.header.object.request_nonce,
    });
    assert.equal(hex(rfMsg), rf.signed_message_hex);
    assert.equal(await verifyES384(knownDev.vault_key.public_key_x963_b97, rfMsg, rf.header.object.signature), true);

    // 7. Signed-in POST /v1/devices/attempts/{attempt_id}/review (v12 browser ES384 vector) + 6-field fenced fallback.
    const rev = fixture.vectors.defensive_actions.signed_in_device_review;
    assert.equal(rev.body_sha256, EMPTY_BODY_SHA256);
    assert.equal(await httpRequestDigest(rev.method, rev.path_and_query, EMPTY_BODY_SHA256), rev.request_digest);
    const revBrowser = rev.browser_eligible_confirmer_request;
    const revAttemptId = rev.expected_can_confirm_true_response.attempt_id;
    const revMsg = buildMessage2({
      purpose: "vault.read",
      origin: env.vault_origin,
      peerOrigin: env.ui_origin,
      vaultId: env.vault_id,
      enforcementGeneration: revBrowser.header.object.enforcement_generation,
      deviceRevocationVersion: revBrowser.header.object.device_revocation_version,
      globalSignoutEpoch: revBrowser.header.object.global_signout_epoch,
      sessionBindingId: revBrowser.header.object.session_binding_id,
      requestDigest: rev.request_digest,
      keyId: knownDev.device_id,
      timestampS: revBrowser.header.object.timestamp_s,
      requestNonce: revBrowser.header.object.request_nonce,
    });
    assert.equal(hex(revMsg), revBrowser.signed_message_hex);
    assert.equal(await verifyES384(knownDev.vault_key.public_key_x963_b97, revMsg, revBrowser.header.object.signature), true);

    // Verify our signHttpHeader produces a valid verifying signature for the exact /review route.
    const importedKnown = await importFixtureES384Key(knownDev.vault_key);
    const signedRev = await signHttpHeader(importedKnown, {
      purpose: "vault.read",
      origin: env.vault_origin,
      peerOrigin: env.ui_origin,
      vaultId: env.vault_id,
      method: "POST",
      pathAndQuery: rev.path_and_query,
      rawBody: "",
      enforcementGeneration: revBrowser.header.object.enforcement_generation,
      deviceRevocationVersion: revBrowser.header.object.device_revocation_version,
      globalSignoutEpoch: revBrowser.header.object.global_signout_epoch,
      sessionBindingId: revBrowser.header.object.session_binding_id,
      timestampS: revBrowser.header.object.timestamp_s,
      requestNonce: revBrowser.header.object.request_nonce,
    });
    assert.equal(signedRev.requestDigest, rev.request_digest);
    assert.equal(await verifyES384(knownDev.vault_key.public_key_x963_b97, revMsg, signedRev.object.signature), true);

    // Verify external_fence 6-field fallback response schema matches the pinned fixture verbatim.
    const parsedFallback = parseExternalFenceReview(
      rev.fenced_or_reset_pending_client_fallback.fallback_response_schema,
      revAttemptId,
    );
    assert.deepEqual(parsedFallback, rev.fenced_or_reset_pending_client_fallback.fallback_response_schema);

    // 8. Scoped approval deny (approval.deny_scoped) exact 4-field Gate-UI-origin model & challenge_b32 in 87446376.
    const sdeny = fixture.vectors.defensive_actions.approval_deny_scoped_passkey_only_commit;
    const sdenyModel = JSON.parse(sdeny.canonical_change);
    const digestedDeny = await parseAndDigestScopedDenyModel(sdenyModel, {
      expectedApprovalId: sdenyModel.approvalId,
      expectedUiOrigin: env.ui_origin,
      vaultOrigin: env.vault_origin,
    });
    assert.equal(digestedDeny.canonicalChange, sdeny.canonical_change);
    assert.equal(digestedDeny.challengeB32, sdeny.challenge_b32);
    // Reject Vault origin in place of Gate UI origin and reject extra/wrong keys.
    await assert.rejects(
      () =>
        parseAndDigestScopedDenyModel(
          { ...sdenyModel, origin: env.vault_origin },
          { expectedApprovalId: sdenyModel.approvalId, expectedUiOrigin: env.ui_origin, vaultOrigin: env.vault_origin },
        ),
      TypeError,
    );
    await assert.rejects(
      () =>
        parseAndDigestScopedDenyModel(
          { ...sdenyModel, version: 1, ceremony: "approval.deny_scoped" },
          { expectedApprovalId: sdenyModel.approvalId, expectedUiOrigin: env.ui_origin, vaultOrigin: env.vault_origin },
        ),
      TypeError,
    );

    // 9. Frozen v12 vault.reset_enroll (resetAuthDigest + exact 7-field canonical_action + ES384 device_proof in 87446376).
    const resetVec = fixture.vectors.device_self_status_staged_and_reset.operator_zero_device_reset_enroll;
    assert.equal(await resetAuthDigest(resetVec.reset_code), resetVec.reset_auth_digest);
    const resetActionObj = JSON.parse(resetVec.canonical_action);
    assert.deepEqual(Object.keys(resetActionObj).sort(), [
      "device_id",
      "device_key_alg",
      "device_kind",
      "device_public_key",
      "kind",
      "reset_auth_digest",
      "vault_id",
    ]);
    const resetBodyHash = await bodySha256Hex(resetVec.canonical_action);
    const resetMsg = buildMessage1({
      purpose: "vault.reset_enroll",
      origin: env.vault_origin,
      peerOrigin: env.ui_origin,
      vaultId: env.vault_id,
      scopeDigestB32: resetVec.challenge_b32,
      bodySha256Hex: resetBodyHash,
      deviceId: resetVec.device_proof.device_id,
      timestampS: resetVec.device_proof.timestamp_s,
      requestNonce: resetVec.device_proof.request_nonce,
    });
    assert.equal(hex(resetMsg), resetVec.device_proof.signed_message_hex);
    assert.equal(await verifyES384(resetActionObj.device_public_key, resetMsg, resetVec.device_proof.signature_b64), true);
  });
});

describe("R21 operator-reset v5 challenge vectors (31224b82) byte-exact browser verification", { skip: resetV5Vectors === null }, () => {
  it("verifies canonical action, reset_auth_digest, challenge derivation, and strict 3-field wrapped_vault_keys across all v5 positive cases", async () => {
    const pos = resetV5Vectors.positive_cases;
    const reqBody = pos.normal_within_ceremony_ttl.request_body;
    const canon = canonicalBytes(reqBody.action);
    assert.equal(new TextDecoder().decode(canon), pos.normal_within_ceremony_ttl.canonical_action_unchanged);
    assert.equal(await sha256Hex(canon), pos.normal_within_ceremony_ttl.canonical_action_sha256);
    assert.equal(await resetAuthDigest(reqBody.reset_code), reqBody.action.reset_auth_digest);

    for (const name of ["normal_within_ceremony_ttl", "capped_at_ceremony_expiry", "pre_commit_retry_after_lost_begin_reply"]) {
      const c = pos[name];
      const chBytes = await challenge(canon, fromB64u(c.response_body.nonce));
      assert.equal(b64u(chBytes), c.response_body.challenge, `challenge mismatch in ${name}`);
      const wks = parseResetChallengeWrappedKeys(c.response_body.wrapped_vault_keys);
      assert.equal(wks.length, 1, `expected 1 PRF unlocking key in ${name}`);
      assert.equal(wks[0].credential_id, resetV5Vectors.passkey_set_inputs.included_prf_unlocking_credential_id);
    }
  });
});
