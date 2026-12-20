// Browser Vault-origin installation key (ES384 P-384/SHA-384 in IndexedDB),
// R21 device proof builders (Types A/B/C/D, Messages 1/2/3), enforced-mode
// downgrade guard, scoped review fallback controller, and fifth-mismatch
// confirm response decoder. Pure Web Crypto + IndexedDB, zero DOM.

import { b64u, canonicalize, fromB64u, randomBytes, sha256, sha256Hex } from "./vault.js";

const subtle = globalThis.crypto.subtle;
const utf8 = new TextEncoder();

export const BROWSER_KEY_ALG = "ES384";
export const P384_RAW_PUBLIC_KEY_BYTES = 97;
export const P384_SIGNATURE_BYTES = 96;
export const EMPTY_BODY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const PROOF_DOMAIN = "scro/v1/device-proof";
const SETUP_AUTH_DOMAIN = "scro/v1/setup-auth";
const RESET_AUTH_DOMAIN = "scro/v1/reset-auth";
const DEVICE_STATUS_DOMAIN = "scro/v1/device-status";
const ATTEMPT_OP_DOMAIN = "scro/v1/attempt-op";
const ATTEMPT_CLAIM_DOMAIN = "scro/v1/attempt-claim";
const HTTP_REQUEST_DOMAIN = "scro/v1/http-request";
const SIGNIN_HANDOFF_DOMAIN = "scro/v1/signin-handoff";

const DEFAULT_DB_NAME = "scro-vault-device-keys";
const DEFAULT_STORE_NAME = "keys";
const DEFAULT_KEY_RECORD_ID = "primary";

const HEX64 = /^[0-9a-f]{64}$/;
const DECIMAL_NONNEG = /^(0|[1-9][0-9]*)$/;
const DECIMAL_POS = /^[1-9][0-9]*$/;

function nulJoin(parts) {
  const encoded = parts.map((p) => utf8.encode(String(p)));
  const total = encoded.reduce((n, b) => n + b.length, 0) + Math.max(0, encoded.length - 1);
  const out = new Uint8Array(total);
  let at = 0;
  for (let i = 0; i < encoded.length; i++) {
    if (i > 0) out[at++] = 0;
    out.set(encoded[i], at);
    at += encoded[i].length;
  }
  return out;
}

function assertDecimal(value, positive, label) {
  const s = String(value);
  const re = positive ? DECIMAL_POS : DECIMAL_NONNEG;
  if (!re.test(s)) throw new TypeError(`${label}: expected decimal integer string`);
  if (BigInt(s) > 9223372036854775807n) throw new RangeError(`${label}: exceeds int64 max`);
  return s;
}

/**
 * Strictly validates a wire D+ (positive=true) or D0 (positive=false) decimal
 * string within signed int64 bounds [1..2^63-1] / [0..2^63-1].
 */
export function parseWireDecimal(value, { positive = true, label = "decimal" } = {}) {
  if (typeof value !== "string") throw new TypeError(`${label}: expected decimal string`);
  return assertDecimal(value, positive, label);
}

function assertHex64(value, label) {
  if (typeof value !== "string" || !HEX64.test(value)) {
    throw new TypeError(`${label}: expected 64 lowercase hex digits`);
  }
  return value;
}

function assertExactB64u(value, expectedBytes, label) {
  const decoded = fromB64u(value);
  if (decoded.length !== expectedBytes || b64u(decoded) !== value) {
    throw new TypeError(`${label}: expected canonical ${expectedBytes}-byte base64url`);
  }
  return value;
}

export function validateP384PublicKeyRaw(raw) {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  if (bytes.length !== P384_RAW_PUBLIC_KEY_BYTES || bytes[0] !== 0x04) {
    throw new TypeError("expected 97-byte uncompressed P-384 X9.63 public key");
  }
  return bytes;
}

export async function deriveDeviceId(publicKeyRaw) {
  const raw = validateP384PublicKeyRaw(publicKeyRaw);
  return b64u(await sha256(raw));
}

export function freshNonce16() {
  return b64u(randomBytes(16));
}

export function nowTimestampS(nowMs = Date.now()) {
  return String(Math.floor(nowMs / 1000));
}

// ---- Exact v12 digest helpers ----

export async function setupAuthDigest(setupCode) {
  return sha256Hex(nulJoin([SETUP_AUTH_DOMAIN, setupCode]));
}

export async function resetAuthDigest(resetCode) {
  return sha256Hex(nulJoin([RESET_AUTH_DOMAIN, resetCode]));
}

export async function uiBindNonceHash(uiBindNonce) {
  if (!uiBindNonce) return "";
  return b64u(await sha256(utf8.encode(String(uiBindNonce))));
}

export async function codeHashB32(code) {
  return b64u(await sha256(utf8.encode(String(code))));
}

export async function handoffBindingId(ceremonyId, code, signinTxBindingId) {
  assertExactB64u(ceremonyId, 16, "ceremonyId");
  assertExactB64u(signinTxBindingId, 16, "signinTxBindingId");
  const codeHash = await codeHashB32(code);
  return b64u(await sha256(nulJoin([SIGNIN_HANDOFF_DOMAIN, ceremonyId, codeHash, signinTxBindingId])));
}

export async function deviceStatusScopeDigest(vaultId, deviceId) {
  assertHex64(vaultId, "vaultId");
  assertExactB64u(deviceId, 32, "deviceId");
  return b64u(await sha256(nulJoin([DEVICE_STATUS_DOMAIN, vaultId, deviceId])));
}

export async function attemptOpScopeDigest(purpose, vaultId, attemptId) {
  assertHex64(vaultId, "vaultId");
  assertExactB64u(attemptId, 16, "attemptId");
  return b64u(await sha256(nulJoin([ATTEMPT_OP_DOMAIN, purpose, vaultId, attemptId])));
}

export async function attemptClaimScopeDigest(vaultId, attemptId, operationId) {
  assertHex64(vaultId, "vaultId");
  assertExactB64u(attemptId, 16, "attemptId");
  assertExactB64u(operationId, 16, "operationId");
  return b64u(await sha256(nulJoin([ATTEMPT_CLAIM_DOMAIN, vaultId, attemptId, operationId])));
}

export async function httpRequestDigest(method, pathAndQuery, bodySha256Hex = EMPTY_BODY_SHA256) {
  assertHex64(bodySha256Hex, "bodySha256Hex");
  return sha256Hex(nulJoin([HTTP_REQUEST_DOMAIN, String(method).toUpperCase(), String(pathAndQuery), bodySha256Hex]));
}

export async function bodySha256Hex(rawBodyBytes) {
  if (rawBodyBytes === undefined || rawBodyBytes === null || rawBodyBytes === "") {
    return EMPTY_BODY_SHA256;
  }
  const bytes = typeof rawBodyBytes === "string" ? utf8.encode(rawBodyBytes) : new Uint8Array(rawBodyBytes);
  return bytes.length === 0 ? EMPTY_BODY_SHA256 : sha256Hex(bytes);
}

// ---- Exact v12 Message 1, Message 2, Message 3 ----

export function buildMessage1({
  alg = BROWSER_KEY_ALG,
  purpose,
  origin,
  peerOrigin = "",
  vaultId,
  scopeDigestB32,
  bodySha256Hex: bodyHash,
  deviceId,
  timestampS,
  requestNonce,
}) {
  if (alg !== BROWSER_KEY_ALG) throw new TypeError("browser proofs require alg ES384");
  assertHex64(vaultId, "vaultId");
  assertExactB64u(scopeDigestB32, 32, "scopeDigestB32");
  assertHex64(bodyHash, "bodySha256Hex");
  assertExactB64u(deviceId, 32, "deviceId");
  const ts = assertDecimal(timestampS, true, "timestampS");
  assertExactB64u(requestNonce, 16, "requestNonce");
  return nulJoin([
    PROOF_DOMAIN,
    alg,
    purpose,
    origin,
    peerOrigin,
    vaultId,
    scopeDigestB32,
    bodyHash,
    deviceId,
    ts,
    requestNonce,
  ]);
}

export function buildMessage2({
  alg = BROWSER_KEY_ALG,
  purpose,
  origin,
  peerOrigin = "",
  vaultId,
  enforcementGeneration,
  deviceRevocationVersion,
  globalSignoutEpoch,
  sessionBindingId,
  requestDigest,
  keyId,
  timestampS,
  requestNonce,
}) {
  if (alg !== BROWSER_KEY_ALG) throw new TypeError("browser proofs require alg ES384");
  assertHex64(vaultId, "vaultId");
  const gen = assertDecimal(enforcementGeneration, false, "enforcementGeneration");
  const rev = assertDecimal(deviceRevocationVersion, false, "deviceRevocationVersion");
  const epoch = assertDecimal(globalSignoutEpoch, false, "globalSignoutEpoch");
  const bindingBytes = fromB64u(sessionBindingId);
  if ((bindingBytes.length !== 16 && bindingBytes.length !== 32) || b64u(bindingBytes) !== sessionBindingId) {
    throw new TypeError("sessionBindingId: expected B16 or B32");
  }
  assertHex64(requestDigest, "requestDigest");
  assertExactB64u(keyId, 32, "keyId");
  const ts = assertDecimal(timestampS, true, "timestampS");
  assertExactB64u(requestNonce, 16, "requestNonce");
  return nulJoin([
    PROOF_DOMAIN,
    alg,
    purpose,
    origin,
    peerOrigin,
    vaultId,
    gen,
    rev,
    epoch,
    sessionBindingId,
    requestDigest,
    keyId,
    ts,
    requestNonce,
  ]);
}

export function buildMessage3({
  alg = BROWSER_KEY_ALG,
  uiOrigin,
  vaultOrigin,
  ceremonyId,
  signinTxBindingId,
  uiBindNonceHash: bindHash = "",
  uiDeviceId,
  timestampS,
  clientNonce,
}) {
  if (alg !== BROWSER_KEY_ALG) throw new TypeError("browser proofs require alg ES384");
  assertExactB64u(ceremonyId, 16, "ceremonyId");
  assertExactB64u(signinTxBindingId, 16, "signinTxBindingId");
  if (bindHash !== "") assertExactB64u(bindHash, 32, "uiBindNonceHash");
  assertExactB64u(uiDeviceId, 32, "uiDeviceId");
  const ts = assertDecimal(timestampS, true, "timestampS");
  assertExactB64u(clientNonce, 16, "clientNonce");
  return nulJoin([
    PROOF_DOMAIN,
    alg,
    "gate.signin_start",
    uiOrigin,
    vaultOrigin,
    ceremonyId,
    signinTxBindingId,
    bindHash,
    uiDeviceId,
    ts,
    clientNonce,
  ]);
}

// ---- WebCrypto ES384 signing & verification ----

export async function signES384(privateKey, messageBytes) {
  const sig = new Uint8Array(
    await subtle.sign({ name: "ECDSA", hash: "SHA-384" }, privateKey, messageBytes),
  );
  if (sig.length !== P384_SIGNATURE_BYTES) {
    throw new Error(`unexpected ES384 signature length ${sig.length}`);
  }
  return b64u(sig);
}

export async function verifyES384(publicKeyRawOrB97, messageBytes, signatureB96) {
  const raw =
    typeof publicKeyRawOrB97 === "string"
      ? validateP384PublicKeyRaw(fromB64u(publicKeyRawOrB97))
      : validateP384PublicKeyRaw(publicKeyRawOrB97);
  const sig = fromB64u(signatureB96);
  if (sig.length !== P384_SIGNATURE_BYTES) return false;
  const key = await subtle.importKey("raw", raw, { name: "ECDSA", namedCurve: "P-384" }, false, ["verify"]);
  return subtle.verify({ name: "ECDSA", hash: "SHA-384" }, key, sig, messageBytes);
}

// ---- Proof envelope constructors (Types A, B, C, D) ----

/** Type A (action_body_v1): in-body device_proof for POST /v1/actions. */
export async function signActionBodyProof(
  keyRecord,
  { purpose, origin, peerOrigin = "", vaultId, challengeB32, action, timestampS = nowTimestampS(), requestNonce = freshNonce16() },
) {
  const actionHash = await sha256Hex(utf8.encode(canonicalize(action)));
  const msg = buildMessage1({
    alg: BROWSER_KEY_ALG,
    purpose,
    origin,
    peerOrigin,
    vaultId,
    scopeDigestB32: challengeB32,
    bodySha256Hex: actionHash,
    deviceId: keyRecord.deviceId,
    timestampS,
    requestNonce,
  });
  const signature = await signES384(keyRecord.privateKey, msg);
  return {
    alg: BROWSER_KEY_ALG,
    timestamp_s: String(timestampS),
    request_nonce: requestNonce,
    signature,
  };
}

/** Type A top-level body for POST /v1/devices/self. */
export async function signDeviceSelfStatusBody(
  keyRecord,
  { origin, peerOrigin = "", vaultId, timestampS = nowTimestampS(), requestNonce = freshNonce16() },
) {
  const core = {
    device_id: keyRecord.deviceId,
    device_key_alg: BROWSER_KEY_ALG,
    device_public_key: keyRecord.publicKeyB97,
    vault_id: vaultId,
  };
  const bodyHash = await sha256Hex(utf8.encode(canonicalize(core)));
  const scopeDigestB32 = await deviceStatusScopeDigest(vaultId, keyRecord.deviceId);
  const msg = buildMessage1({
    alg: BROWSER_KEY_ALG,
    purpose: "device.status",
    origin,
    peerOrigin,
    vaultId,
    scopeDigestB32,
    bodySha256Hex: bodyHash,
    deviceId: keyRecord.deviceId,
    timestampS,
    requestNonce,
  });
  const signature = await signES384(keyRecord.privateKey, msg);
  return {
    ...core,
    alg: BROWSER_KEY_ALG,
    timestamp_s: String(timestampS),
    request_nonce: requestNonce,
    signature,
  };
}

/** Type B (ceremony_v1): X-Scro-Device-Proof header value for relay finishes and attempt ops. */
export async function signCeremonyHeader(
  keyRecord,
  { purpose, origin, peerOrigin = "", vaultId, scopeDigestB32, rawBody = "", timestampS = nowTimestampS(), requestNonce = freshNonce16() },
) {
  const bodyHash = await bodySha256Hex(rawBody);
  const msg = buildMessage1({
    alg: BROWSER_KEY_ALG,
    purpose,
    origin,
    peerOrigin,
    vaultId,
    scopeDigestB32,
    bodySha256Hex: bodyHash,
    deviceId: keyRecord.deviceId,
    timestampS,
    requestNonce,
  });
  const signature = await signES384(keyRecord.privateKey, msg);
  const envelope = {
    alg: BROWSER_KEY_ALG,
    device_id: keyRecord.deviceId,
    format: "ceremony_v1",
    purpose,
    request_nonce: requestNonce,
    scope_digest_b32: scopeDigestB32,
    signature,
    timestamp_s: String(timestampS),
    v: 1,
  };
  return {
    object: envelope,
    header: b64u(utf8.encode(canonicalize(envelope))),
  };
}

/** Type C (http_v1): X-Scro-Device-Proof header value for protected HTTP requests. */
export async function signHttpHeader(
  keyRecord,
  {
    purpose,
    origin,
    peerOrigin = "",
    vaultId,
    method,
    pathAndQuery,
    rawBody = "",
    enforcementGeneration,
    deviceRevocationVersion,
    globalSignoutEpoch,
    sessionBindingId,
    deviceId = keyRecord.deviceId,
    timestampS = nowTimestampS(),
    requestNonce = freshNonce16(),
  },
) {
  const bodyHash = await bodySha256Hex(rawBody);
  const reqDigest = await httpRequestDigest(method, pathAndQuery, bodyHash);
  const msg = buildMessage2({
    alg: BROWSER_KEY_ALG,
    purpose,
    origin,
    peerOrigin,
    vaultId,
    enforcementGeneration,
    deviceRevocationVersion,
    globalSignoutEpoch,
    sessionBindingId,
    requestDigest: reqDigest,
    keyId: keyRecord.deviceId,
    timestampS,
    requestNonce,
  });
  const signature = await signES384(keyRecord.privateKey, msg);
  const envelope = {
    alg: BROWSER_KEY_ALG,
    device_id: deviceId,
    device_revocation_version: String(deviceRevocationVersion),
    enforcement_generation: String(enforcementGeneration),
    format: "http_v1",
    global_signout_epoch: String(globalSignoutEpoch),
    key_id: keyRecord.deviceId,
    purpose,
    request_nonce: requestNonce,
    session_binding_id: sessionBindingId,
    signature,
    timestamp_s: String(timestampS),
    v: 1,
  };
  return {
    object: envelope,
    requestDigest: reqDigest,
    header: b64u(utf8.encode(canonicalize(envelope))),
  };
}

// ---- Non-extractable ES384 key generation & IndexedDB custody ----

export async function generateBrowserDeviceKey() {
  const pair = await subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-384" },
    false,
    ["sign", "verify"],
  );
  const publicKeyRaw = validateP384PublicKeyRaw(new Uint8Array(await subtle.exportKey("raw", pair.publicKey)));
  const publicKeyB97 = b64u(publicKeyRaw);
  const deviceId = await deriveDeviceId(publicKeyRaw);
  return {
    version: 1,
    alg: BROWSER_KEY_ALG,
    deviceId,
    publicKeyB97,
    publicKeyRaw,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    createdAt: new Date().toISOString(),
  };
}

function openKeyDb(dbName = DEFAULT_DB_NAME) {
  return new Promise((resolve, reject) => {
    if (typeof globalThis.indexedDB === "undefined") {
      reject(new Error("IndexedDB is unavailable in this browser context"));
      return;
    }
    const req = globalThis.indexedDB.open(dbName, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(DEFAULT_STORE_NAME)) {
        db.createObjectStore(DEFAULT_STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("failed to open device key database"));
  });
}

function idbReq(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("IndexedDB request failed"));
  });
}

/** Read an existing non-extractable ES384 key without generating a new one. */
export async function loadDeviceKey(dbName = DEFAULT_DB_NAME, recordId = DEFAULT_KEY_RECORD_ID) {
  const db = await openKeyDb(dbName);
  try {
    const tx = db.transaction(DEFAULT_STORE_NAME, "readonly");
    const rec = await idbReq(tx.objectStore(DEFAULT_STORE_NAME).get(recordId));
    if (!rec || rec.alg !== BROWSER_KEY_ALG || !rec.privateKey || !rec.publicKeyB97 || !rec.deviceId) {
      return null;
    }
    return rec;
  } finally {
    db.close();
  }
}

/** Load the stored non-extractable ES384 key or generate and persist one. */
export async function ensureDeviceKey(dbName = DEFAULT_DB_NAME, recordId = DEFAULT_KEY_RECORD_ID) {
  const existing = await loadDeviceKey(dbName, recordId);
  if (existing) return existing;
  const created = await generateBrowserDeviceKey();
  const db = await openKeyDb(dbName);
  try {
    const tx = db.transaction(DEFAULT_STORE_NAME, "readwrite");
    await idbReq(tx.objectStore(DEFAULT_STORE_NAME).put(created, recordId));
    return created;
  } finally {
    db.close();
  }
}

/** Remove the stored installation key (used on explicit reset / key-loss recovery). */
export async function clearDeviceKey(dbName = DEFAULT_DB_NAME, recordId = DEFAULT_KEY_RECORD_ID) {
  const db = await openKeyDb(dbName);
  try {
    const tx = db.transaction(DEFAULT_STORE_NAME, "readwrite");
    await idbReq(tx.objectStore(DEFAULT_STORE_NAME).delete(recordId));
  } finally {
    db.close();
  }
}

// ---- Enforced -> Staged downgrade refusal ----

export class EnforcedDowngradeError extends Error {
  constructor(vaultId, seenGeneration, reportedMode, reportedGeneration) {
    super(`refused enforcement downgrade for vault ${vaultId}: previously enforced at generation ${seenGeneration}, server reported ${reportedMode} generation ${reportedGeneration}`);
    this.code = "enforcement_downgrade_refused";
  }
}

export class StalePreRecoveryFenceError extends Error {
  constructor(vaultId, generation, globalSignoutEpoch) {
    super(`discarded pre-recovery fenced status (${generation}, ${globalSignoutEpoch}) for vault ${vaultId} superseded by shared recovery`);
    this.code = "stale_pre_recovery_fence";
  }
}

export class SharedAuthorityPersistenceError extends Error {
  constructor(operation, cause) {
    super(`could not persist shared vault authority (${operation}); close other vault tabs or clear storage before continuing`);
    this.name = "SharedAuthorityPersistenceError";
    this.code = "shared_authority_persistence_failed";
    this.operation = operation;
    if (cause !== undefined) this.cause = cause;
  }
}

const ENFORCED_GEN_STORAGE_PREFIX = "scro.r21.enforced_gen.";
const AUTHORITY_FLOOR_STORAGE_PREFIX = "scro.r21.authority_floor.";
const ORIGIN_MARK_STORAGE_PREFIX = "scro.r21.origin_mark.";
const ORIGIN_CLEAR_STORAGE_PREFIX = "scro.r21.origin_clear.";
const AUTHORITY_LOCK_NAME = "scro.r21.authority_commit";
const MAX_RETAINED_CLEARED_MARKS = 8;
const ORIGIN_MARK_SEQ_PREFIX_RE = /^[0-9a-f]{16}-/;
const ORIGIN_MARK_LEGACY_TS_PREFIX_RE = /^[0-9a-z]{10}-/;
const R21_ENFORCEMENT_MODES = new Set(["uninitialized", "staged", "enforced", "fenced", "reset_pending"]);

export function createEnforcementGuard(storage = null, { lockManager = undefined } = {}) {
  const enforcedByVault = new Map();
  const authorityFloorByVault = new Map();
  const localOriginMarks = new Set();
  const localOriginClears = new Map();
  let localUnpersistedMark = null;
  let localUnpersistedMarkUncertain = false;
  let lastAllocatedMarkSeq = 0n;
  let lastReadableMarks = new Set();
  let lastReadableClears = new Map();
  const backing = storage ?? (typeof localStorage !== "undefined" ? localStorage : null);
  const locks =
    lockManager !== undefined
      ? lockManager
      : typeof navigator !== "undefined" && navigator?.locks && typeof navigator.locks.request === "function"
        ? navigator.locks
        : null;
  let localLockTail = Promise.resolve();

  async function withAuthorityLock(fn) {
    if (locks && typeof locks.request === "function") {
      let entered = false;
      try {
        return await locks.request(AUTHORITY_LOCK_NAME, { mode: "exclusive" }, async () => {
          entered = true;
          return fn();
        });
      } catch (err) {
        if (entered) throw err;
        throw new SharedAuthorityPersistenceError("authority_lock", err);
      }
    }
    if (backing !== null) {
      // Shared persistent storage requires cross-tab coordination (Web Locks API);
      // never silently fall back to an instance-local queue over shared rows.
      throw new SharedAuthorityPersistenceError("authority_lock_unavailable");
    }
    const prev = localLockTail;
    let release;
    localLockTail = new Promise((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  function parseOriginMarkSeq(id) {
    if (typeof id === "string" && ORIGIN_MARK_SEQ_PREFIX_RE.test(id)) {
      return BigInt(`0x${id.slice(0, 16)}`);
    }
    return 0n;
  }

  function compareOriginMarkIds(a, b) {
    const seqA = parseOriginMarkSeq(a);
    const seqB = parseOriginMarkSeq(b);
    if (seqA < seqB) return -1;
    if (seqA > seqB) return 1;
    return a < b ? -1 : a > b ? 1 : 0;
  }

  function isValidOriginMarkId(id) {
    if (typeof id !== "string" || id.length === 0) return false;
    try {
      let noncePart = id;
      if (ORIGIN_MARK_SEQ_PREFIX_RE.test(id)) {
        noncePart = id.slice(17);
      } else if (ORIGIN_MARK_LEGACY_TS_PREFIX_RE.test(id)) {
        noncePart = id.slice(11);
      }
      assertExactB64u(noncePart, 16, "origin_mark_id");
      return true;
    } catch {
      return false;
    }
  }

  function isValidOriginClearValue(val) {
    if (val === "1") return true;
    if (typeof val !== "string" || val.length === 0) return false;
    try {
      assertExactB64u(val, 16, "origin_clear_commit");
      return true;
    } catch {
      return false;
    }
  }

  function newOriginMarkId() {
    // Strictly monotonic Lamport logical sequence prefix (independent of wall clock):
    // every new mark sorts strictly after all retained marks so pruning can never drop
    // a newly cleared mark or restore a prior revision token even if Date.now() moves backwards.
    const cur = readOriginRestrictedState();
    let maxSeq = lastAllocatedMarkSeq;
    for (const id of cur.allMarks) {
      const seq = parseOriginMarkSeq(id);
      if (seq > maxSeq) maxSeq = seq;
    }
    const nextSeq = maxSeq + 1n;
    lastAllocatedMarkSeq = nextSeq;
    const seqHex = nextSeq.toString(16).padStart(16, "0");
    return `${seqHex}-${freshNonce16()}`;
  }

  function clearLocalUnpersistedMark() {
    localUnpersistedMark = null;
    localUnpersistedMarkUncertain = false;
  }

  function reconcileLocalUnpersistedWithScan(scannedMarks, scannedClears) {
    if (localUnpersistedMark === null || !localUnpersistedMarkUncertain) return;
    // (a) The uncertain mark is visibly present AND cleared in shared storage: retire local copy now
    //     so later bounded retention pruning can never resurrect it as active.
    if (scannedMarks.has(localUnpersistedMark) && scannedClears.has(localUnpersistedMark)) {
      clearLocalUnpersistedMark();
      return;
    }
    // (b) The uncertain mark was pruned from shared storage while zero active shared marks remain
    //     and at least MAX_RETAINED_CLEARED_MARKS strictly newer cleared marks exist in backing:
    //     bounded retention only prunes cleared marks, so verified sibling recovery superseded it.
    if (!scannedMarks.has(localUnpersistedMark)) {
      let hasActiveShared = false;
      const clearedSeqs = [];
      for (const id of scannedMarks) {
        if (!scannedClears.has(id)) {
          hasActiveShared = true;
          break;
        }
        clearedSeqs.push(parseOriginMarkSeq(id));
      }
      if (!hasActiveShared && clearedSeqs.length >= MAX_RETAINED_CLEARED_MARKS) {
        const uncertainSeq = parseOriginMarkSeq(localUnpersistedMark);
        let minClearedSeq = clearedSeqs[0];
        for (let i = 1; i < clearedSeqs.length; i += 1) {
          if (clearedSeqs[i] < minClearedSeq) minClearedSeq = clearedSeqs[i];
        }
        if (minClearedSeq > uncertainSeq) {
          clearLocalUnpersistedMark();
        }
      }
    }
  }

  function readOriginRestrictedState({ strict = false } = {}) {
    let marks;
    let clears;
    if (backing) {
      try {
        if (typeof backing.length === "number" && typeof backing.key === "function") {
          const scannedMarks = new Set();
          const scannedClears = new Map();
          for (let i = 0; i < backing.length; i += 1) {
            const k = backing.key(i);
            if (typeof k !== "string") continue;
            if (k.startsWith(ORIGIN_MARK_STORAGE_PREFIX)) {
              const id = k.slice(ORIGIN_MARK_STORAGE_PREFIX.length);
              if (isValidOriginMarkId(id) && backing.getItem(k) === "1") {
                scannedMarks.add(id);
              }
            } else if (k.startsWith(ORIGIN_CLEAR_STORAGE_PREFIX)) {
              const id = k.slice(ORIGIN_CLEAR_STORAGE_PREFIX.length);
              const rawClear = backing.getItem(k);
              if (isValidOriginMarkId(id) && isValidOriginClearValue(rawClear)) {
                scannedClears.set(id, rawClear);
              }
            }
          }
          reconcileLocalUnpersistedWithScan(scannedMarks, scannedClears);
          lastReadableMarks = scannedMarks;
          lastReadableClears = scannedClears;
          marks = new Set(scannedMarks);
          clears = new Map(scannedClears);
          if (localUnpersistedMark !== null) marks.add(localUnpersistedMark);
        } else {
          marks = new Set(localOriginMarks);
          clears = new Map(localOriginClears);
        }
      } catch (err) {
        if (strict) {
          throw new SharedAuthorityPersistenceError("read_origin_restriction", err);
        }
        // Fail closed on live origin-scan error rather than trusting a stale unrestricted cache.
        const fallbackMarks = [...new Set([...lastReadableMarks, ...(localUnpersistedMark ? [localUnpersistedMark] : [])])].sort(compareOriginMarkIds);
        return {
          restricted: true,
          unreadable: true,
          revision: "unreadable",
          stateToken: "unreadable|unreadable",
          allMarks: fallbackMarks,
          activeMarks: ["unreadable"],
          clears: new Map(lastReadableClears),
        };
      }
    } else {
      marks = new Set(localOriginMarks);
      clears = new Map(localOriginClears);
    }
    const allMarks = [...marks].sort(compareOriginMarkIds);
    const activeMarks = allMarks.filter((id) => !clears.has(id));
    const revision = allMarks.map((id) => `${id}=${clears.get(id) ?? ""}`).join(",");
    const stateToken = `${revision}|${activeMarks.join(",")}`;
    return {
      restricted: activeMarks.length > 0,
      unreadable: false,
      revision,
      stateToken,
      allMarks,
      activeMarks,
      clears,
    };
  }

  function isOriginRestricted() {
    return readOriginRestrictedState().restricted;
  }

  function originRestrictedSeq() {
    return readOriginRestrictedState().revision;
  }

  function originRestrictionState({ strict = false } = {}) {
    const s = readOriginRestrictedState({ strict });
    return {
      restricted: s.restricted,
      revision: s.revision,
      stateToken: s.stateToken,
      marks: s.allMarks,
      activeMarks: s.activeMarks,
    };
  }

  function maxStoredMarkSeq() {
    let maxSeq = 0n;
    const cur = readOriginRestrictedState();
    for (const id of cur.allMarks) {
      if (id === localUnpersistedMark) continue;
      const seq = parseOriginMarkSeq(id);
      if (seq > maxSeq) maxSeq = seq;
    }
    return maxSeq;
  }

  function markOriginRestricted({ coalesce = false } = {}) {
    if (backing && localUnpersistedMark !== null) {
      // Reconcile any prior uncertain write before allocating another key:
      // - if it actually persisted and is still active, reconcile it with zero new keys;
      // - if it persisted and was already cleared by a sibling, discard it so we mint a fresh active key;
      // - if readback is still failing/absent, reuse the same single key unless a sibling advanced past its seq.
      const prevId = localUnpersistedMark;
      const prevMarkKey = `${ORIGIN_MARK_STORAGE_PREFIX}${prevId}`;
      const prevClearKey = `${ORIGIN_CLEAR_STORAGE_PREFIX}${prevId}`;
      let prevMarkVal = null;
      let prevClearVal = null;
      try {
        prevMarkVal = backing.getItem(prevMarkKey);
        prevClearVal = backing.getItem(prevClearKey);
      } catch {
        prevMarkVal = null;
        prevClearVal = null;
      }
      if (prevMarkVal === "1" && !isValidOriginClearValue(prevClearVal)) {
        clearLocalUnpersistedMark();
        lastReadableMarks.add(prevId);
        return prevId;
      }
      if (prevMarkVal === "1" && isValidOriginClearValue(prevClearVal)) {
        clearLocalUnpersistedMark();
        lastReadableMarks.add(prevId);
        lastReadableClears.set(prevId, prevClearVal);
      }
    }
    if (coalesce) {
      const cur = readOriginRestrictedState();
      if (cur.restricted) {
        // Coalesce repeated steady-fence polls only when an active mark is confirmed persisted in backing.
        const persistedActive = cur.activeMarks.find(
          (id) => id !== localUnpersistedMark && (!backing || backing.getItem(`${ORIGIN_MARK_STORAGE_PREFIX}${id}`) === "1"),
        );
        if (persistedActive !== undefined) {
          return persistedActive;
        }
      }
    }
    // Reuse the single bounded localUnpersistedMark while its sequence still exceeds stored marks
    // (bounding repeated setItem-success/readback-failure retries to 1 durable key), and mint a fresh
    // higher-sequence Lamport ID whenever no prior unpersisted mark exists or a sibling advanced past it.
    const canReuseUnpersisted =
      localUnpersistedMark !== null && parseOriginMarkSeq(localUnpersistedMark) > maxStoredMarkSeq();
    let candidateId = canReuseUnpersisted ? localUnpersistedMark : newOriginMarkId();
    while (!canReuseUnpersisted && (localOriginMarks.has(candidateId) || candidateId === localUnpersistedMark)) {
      candidateId = newOriginMarkId();
    }
    if (backing) {
      const key = `${ORIGIN_MARK_STORAGE_PREFIX}${candidateId}`;
      let setSucceeded = false;
      try {
        backing.setItem(key, "1");
        setSucceeded = true;
        if (backing.getItem(key) !== "1") {
          throw new Error("origin mark readback mismatch");
        }
        clearLocalUnpersistedMark();
        lastReadableMarks.add(candidateId);
      } catch (err) {
        // Keep at most one bounded local unpersisted mark across repeated write failures,
        // distinguishing a write-succeeded/readback-failed uncertain mark from a truly unpersisted quota failure.
        if (localUnpersistedMark === null || !canReuseUnpersisted) {
          localUnpersistedMark = candidateId;
          localUnpersistedMarkUncertain = setSucceeded;
        } else if (localUnpersistedMark === candidateId && setSucceeded) {
          localUnpersistedMarkUncertain = true;
        }
        const persistErr = new SharedAuthorityPersistenceError("mark_origin_restricted", err);
        if (setSucceeded) {
          persistErr.uncertainMarkId = candidateId;
        }
        throw persistErr;
      }
      return candidateId;
    }
    localOriginMarks.add(candidateId);
    return candidateId;
  }

  function pruneOldClearedMarks({ strict = false } = {}) {
    const pruned = new Set();
    const cur = readOriginRestrictedState({ strict });
    if (cur.unreadable) return pruned;
    const clearedMarks = cur.allMarks.filter((id) => !cur.activeMarks.includes(id));
    if (clearedMarks.length > MAX_RETAINED_CLEARED_MARKS) {
      const toPrune = clearedMarks.slice(0, clearedMarks.length - MAX_RETAINED_CLEARED_MARKS);
      for (const oldId of toPrune) {
        if (backing && typeof backing.removeItem === "function") {
          try {
            // Delete origin_mark FIRST, then origin_clear, so a concurrent scanner can never observe a pruned mark as active.
            backing.removeItem(`${ORIGIN_MARK_STORAGE_PREFIX}${oldId}`);
            backing.removeItem(`${ORIGIN_CLEAR_STORAGE_PREFIX}${oldId}`);
            pruned.add(oldId);
          } catch {
            // Best-effort pruning never fails recovery.
          }
        } else {
          localOriginMarks.delete(oldId);
          localOriginClears.delete(oldId);
          pruned.add(oldId);
        }
        lastReadableMarks.delete(oldId);
        lastReadableClears.delete(oldId);
      }
    }
    // Sweep any orphan origin_clear.<id> key whose corresponding origin_mark.<id> was already pruned by a sibling.
    if (backing && typeof backing.length === "number" && typeof backing.key === "function" && typeof backing.removeItem === "function") {
      try {
        const orphanClearKeys = [];
        for (let i = 0; i < backing.length; i += 1) {
          const k = backing.key(i);
          if (typeof k !== "string" || !k.startsWith(ORIGIN_CLEAR_STORAGE_PREFIX)) continue;
          const id = k.slice(ORIGIN_CLEAR_STORAGE_PREFIX.length);
          if (!isValidOriginMarkId(id)) continue;
          if (backing.getItem(`${ORIGIN_MARK_STORAGE_PREFIX}${id}`) !== "1") {
            orphanClearKeys.push({ key: k, id });
          }
        }
        for (const { key, id } of orphanClearKeys) {
          backing.removeItem(key);
          lastReadableClears.delete(id);
        }
      } catch {
        // Best-effort orphan sweep never fails recovery.
      }
    }
    return pruned;
  }

  function nextLocalOnlyMarkId() {
    const nextSeq = lastAllocatedMarkSeq + 1n;
    lastAllocatedMarkSeq = nextSeq;
    return `${nextSeq.toString(16).padStart(16, "0")}-${freshNonce16()}`;
  }

  function rollbackWrittenClears(
    attemptedClears,
    promoted,
    expectedActiveMarks = [],
    restoredUnpersistedId = null,
    restoredUnpersistedUncertain = false,
  ) {
    if (restoredUnpersistedId !== null && localUnpersistedMark === null) {
      localUnpersistedMark = restoredUnpersistedId;
      localUnpersistedMarkUncertain = Boolean(restoredUnpersistedUncertain);
    }
    if (!backing) return true;
    let allUndone = true;
    for (const [id, expectedCommitId] of attemptedClears.entries()) {
      const clearKey = `${ORIGIN_CLEAR_STORAGE_PREFIX}${id}`;
      try {
        const curVal = backing.getItem(clearKey);
        if (curVal === expectedCommitId) {
          if (typeof backing.removeItem === "function") {
            backing.removeItem(clearKey);
          }
          if (backing.getItem(clearKey) !== null) {
            allUndone = false;
          } else {
            lastReadableClears.delete(id);
          }
        } else if (curVal !== null) {
          // A different commit value is persisted; never delete another writer's clear and never treat undo as complete.
          allUndone = false;
        } else {
          lastReadableClears.delete(id);
        }
      } catch {
        allUndone = false;
      }
    }
    for (const publishedId of promoted.values()) {
      const markKey = `${ORIGIN_MARK_STORAGE_PREFIX}${publishedId}`;
      try {
        if (typeof backing.removeItem === "function") {
          backing.removeItem(markKey);
        }
        if (backing.getItem(markKey) !== null) {
          allUndone = false;
        } else {
          lastReadableMarks.delete(publishedId);
        }
      } catch {
        allUndone = false;
      }
    }
    // Never declare rollback complete (and never restore older authority floors) unless every active-at-entry
    // mark is positively verified still active and uncleared in shared storage; a truly local-only mark
    // (absent from shared storage) does NOT protect cold siblings and must not trigger floor rollback.
    if (allUndone && Array.isArray(expectedActiveMarks) && expectedActiveMarks.length > 0) {
      for (const activeId of expectedActiveMarks) {
        const markKey = `${ORIGIN_MARK_STORAGE_PREFIX}${activeId}`;
        const clearKey = `${ORIGIN_CLEAR_STORAGE_PREFIX}${activeId}`;
        try {
          const markVal = backing.getItem(markKey);
          const clearVal = backing.getItem(clearKey);
          if (markVal !== "1" || clearVal !== null) {
            allUndone = false;
          }
        } catch {
          allUndone = false;
        }
      }
    }
    return allUndone;
  }

  function writeClearKeys(toClear, { requireWin = false, strict = false, prune = true } = {}) {
    const commitId = freshNonce16();
    const promoted = new Map();
    const committedClears = new Map();
    const attemptedClears = new Map();
    const priorUnpersistedMark = localUnpersistedMark;
    const priorUnpersistedUncertain = localUnpersistedMarkUncertain;
    if (backing) {
      for (const id of toClear) {
        if (localUnpersistedMark === id) {
          // If the earlier uncertain write actually persisted in backing and is still active, clear it directly;
          // if it was never persisted (e.g. quota failure), mint a fresh higher-sequence Lamport ID so it sorts
          // strictly after any sibling-filled retained pairs and cannot be pruned back to a prior token.
          const existingMarkKey = `${ORIGIN_MARK_STORAGE_PREFIX}${id}`;
          const existingClearKey = `${ORIGIN_CLEAR_STORAGE_PREFIX}${id}`;
          let alreadyPersisted = false;
          try {
            alreadyPersisted = backing.getItem(existingMarkKey) === "1";
          } catch (err) {
            if (strict) {
              const allUndone = rollbackWrittenClears(attemptedClears, promoted, toClear, priorUnpersistedMark, priorUnpersistedUncertain);
              const persistErr = new SharedAuthorityPersistenceError("clear_origin_restricted", err);
              persistErr.partialClearPersisted = !allUndone;
              if (!allUndone && localUnpersistedMark === null) {
                localUnpersistedMark = nextLocalOnlyMarkId();
                localUnpersistedMarkUncertain = false;
              }
              throw persistErr;
            }
            alreadyPersisted = false;
          }
          if (alreadyPersisted) {
            try {
              const existingClear = backing.getItem(existingClearKey);
              if (isValidOriginClearValue(existingClear)) {
                clearLocalUnpersistedMark();
                lastReadableMarks.add(id);
                lastReadableClears.set(id, existingClear);
                if (requireWin) {
                  const allUndone = rollbackWrittenClears(attemptedClears, promoted, toClear, priorUnpersistedMark, priorUnpersistedUncertain);
                  return { won: false, pruned: new Set(), promoted, committedClears, attemptedClears, priorUnpersistedMark, priorUnpersistedUncertain, partialClearPersisted: !allUndone };
                }
                continue;
              }
              // Record attempted clear BEFORE setItem so a post-write readback failure still reconciles this exact key.
              attemptedClears.set(id, commitId);
              backing.setItem(existingClearKey, commitId);
              if (backing.getItem(existingClearKey) !== commitId) {
                throw new Error("origin clear readback mismatch");
              }
              clearLocalUnpersistedMark();
              lastReadableMarks.add(id);
              lastReadableClears.set(id, commitId);
              committedClears.set(id, commitId);
            } catch (err) {
              const allUndone = rollbackWrittenClears(attemptedClears, promoted, toClear, priorUnpersistedMark, priorUnpersistedUncertain);
              const persistErr = new SharedAuthorityPersistenceError("clear_origin_restricted", err);
              persistErr.partialClearPersisted = !allUndone;
              if (!allUndone && localUnpersistedMark === null) {
                localUnpersistedMark = nextLocalOnlyMarkId();
                localUnpersistedMarkUncertain = false;
              }
              throw persistErr;
            }
            continue;
          }
          const publishedId = newOriginMarkId();
          const markKey = `${ORIGIN_MARK_STORAGE_PREFIX}${publishedId}`;
          const clearKey = `${ORIGIN_CLEAR_STORAGE_PREFIX}${publishedId}`;
          try {
            promoted.set(id, publishedId);
            attemptedClears.set(publishedId, commitId);
            backing.setItem(markKey, "1");
            backing.setItem(clearKey, commitId);
            if (backing.getItem(markKey) !== "1" || backing.getItem(clearKey) !== commitId) {
              throw new Error("origin mark/clear readback mismatch");
            }
            clearLocalUnpersistedMark();
            lastReadableMarks.add(publishedId);
            lastReadableClears.set(publishedId, commitId);
            committedClears.set(publishedId, commitId);
          } catch (err) {
            const allUndone = rollbackWrittenClears(attemptedClears, promoted, toClear, priorUnpersistedMark, priorUnpersistedUncertain);
            const persistErr = new SharedAuthorityPersistenceError("clear_origin_restricted", err);
            persistErr.partialClearPersisted = !allUndone;
            if (!allUndone && localUnpersistedMark === null) {
              localUnpersistedMark = nextLocalOnlyMarkId();
              localUnpersistedMarkUncertain = false;
            }
            throw persistErr;
          }
          continue;
        }
        const markKey = `${ORIGIN_MARK_STORAGE_PREFIX}${id}`;
        const clearKey = `${ORIGIN_CLEAR_STORAGE_PREFIX}${id}`;
        try {
          if (backing.getItem(markKey) !== "1") {
            if (requireWin) {
              const allUndone = rollbackWrittenClears(attemptedClears, promoted, toClear, priorUnpersistedMark, priorUnpersistedUncertain);
              return { won: false, pruned: new Set(), promoted, committedClears, attemptedClears, priorUnpersistedMark, priorUnpersistedUncertain, partialClearPersisted: !allUndone };
            }
            continue;
          }
          const existingClear = backing.getItem(clearKey);
          if (isValidOriginClearValue(existingClear)) {
            // Another tab already cleared this mark with its own commit token; never overwrite it.
            if (requireWin) {
              const allUndone = rollbackWrittenClears(attemptedClears, promoted, toClear, priorUnpersistedMark, priorUnpersistedUncertain);
              return { won: false, pruned: new Set(), promoted, committedClears, attemptedClears, priorUnpersistedMark, priorUnpersistedUncertain, partialClearPersisted: !allUndone };
            }
            continue;
          }
          // Record attempted clear BEFORE setItem so a post-write readback failure still reconciles this exact key.
          attemptedClears.set(id, commitId);
          backing.setItem(clearKey, commitId);
          // If a sibling pruned the mark concurrently during setItem, remove any leftover clear key so no orphan remains.
          if (backing.getItem(markKey) !== "1") {
            if (typeof backing.removeItem === "function") {
              backing.removeItem(clearKey);
            }
            lastReadableClears.delete(id);
            if (requireWin) {
              const allUndone = rollbackWrittenClears(attemptedClears, promoted, toClear, priorUnpersistedMark, priorUnpersistedUncertain);
              return { won: false, pruned: new Set(), promoted, committedClears, attemptedClears, priorUnpersistedMark, priorUnpersistedUncertain, partialClearPersisted: !allUndone };
            }
            continue;
          }
          const readback = backing.getItem(clearKey);
          if (readback !== commitId) {
            if (isValidOriginClearValue(readback)) {
              // Concurrent sibling recovery won the write with a distinct commit token.
              lastReadableClears.set(id, readback);
              if (requireWin) {
                const allUndone = rollbackWrittenClears(attemptedClears, promoted, toClear, priorUnpersistedMark, priorUnpersistedUncertain);
                return { won: false, pruned: new Set(), promoted, committedClears, attemptedClears, priorUnpersistedMark, priorUnpersistedUncertain, partialClearPersisted: !allUndone };
              }
              continue;
            }
            throw new Error("origin clear readback mismatch");
          }
          lastReadableClears.set(id, commitId);
          committedClears.set(id, commitId);
        } catch (err) {
          const allUndone = rollbackWrittenClears(attemptedClears, promoted, toClear, priorUnpersistedMark, priorUnpersistedUncertain);
          const persistErr = err instanceof SharedAuthorityPersistenceError
            ? err
            : new SharedAuthorityPersistenceError("clear_origin_restricted", err);
          persistErr.partialClearPersisted = !allUndone;
          if (!allUndone && localUnpersistedMark === null) {
            localUnpersistedMark = nextLocalOnlyMarkId();
            localUnpersistedMarkUncertain = false;
          }
          throw persistErr;
        }
      }
      let pruned = new Set();
      if (prune) {
        try {
          pruned = pruneOldClearedMarks({ strict });
        } catch (err) {
          const allUndone = rollbackWrittenClears(attemptedClears, promoted, toClear, priorUnpersistedMark, priorUnpersistedUncertain);
          const persistErr = err instanceof SharedAuthorityPersistenceError
            ? err
            : new SharedAuthorityPersistenceError("read_origin_restriction", err);
          persistErr.partialClearPersisted = !allUndone;
          if (!allUndone && localUnpersistedMark === null) {
            localUnpersistedMark = nextLocalOnlyMarkId();
            localUnpersistedMarkUncertain = false;
          }
          throw persistErr;
        }
      }
      return { won: true, pruned, promoted, committedClears, attemptedClears, priorUnpersistedMark, priorUnpersistedUncertain };
    }
    for (const id of toClear) {
      localOriginClears.set(id, commitId);
      committedClears.set(id, commitId);
    }
    const pruned = prune ? pruneOldClearedMarks({ strict }) : new Set();
    return { won: true, pruned, promoted, committedClears, attemptedClears, priorUnpersistedMark, priorUnpersistedUncertain };
  }

  function clearOriginRestricted(observedMarks = null) {
    // Clear only marks that were already observed before the recovery status request started.
    // Writes independent per-mark clear keys so a concurrent mark from another tab is never overwritten.
    const toClear = Array.isArray(observedMarks)
      ? observedMarks.filter((id) => isValidOriginMarkId(id))
      : readOriginRestrictedState().activeMarks;
    writeClearKeys(toClear);
    return !readOriginRestrictedState().restricted;
  }

  function commitOriginRecoveryInternal(preRequestSnapshot) {
    if (!preRequestSnapshot || typeof preRequestSnapshot.originStateToken !== "string") {
      return { ok: false, revision: null, partialClearPersisted: false };
    }
    const cur = readOriginRestrictedState({ strict: true });
    if (cur.stateToken !== preRequestSnapshot.originStateToken) {
      return { ok: false, revision: null, partialClearPersisted: false };
    }
    const baseMarks = Array.isArray(preRequestSnapshot.originMarks) ? preRequestSnapshot.originMarks : [];
    const baseClears = preRequestSnapshot.originClears instanceof Map ? preRequestSnapshot.originClears : new Map();
    const activeToClear = Array.isArray(preRequestSnapshot.originActiveMarks)
      ? preRequestSnapshot.originActiveMarks.filter((id) => isValidOriginMarkId(id))
      : [];
    if (!cur.restricted) {
      return { ok: true, revision: preRequestSnapshot.originRestrictionRev, partialClearPersisted: false };
    }
    // Defer destructive pruning until AFTER the final strict post-clear scan succeeds so an
    // active-at-entry mark can never be deleted before recovery verification completes.
    const {
      won,
      promoted,
      committedClears,
      attemptedClears,
      priorUnpersistedMark,
      priorUnpersistedUncertain,
      partialClearPersisted = false,
    } = writeClearKeys(activeToClear, { requireWin: true, strict: true, prune: false });
    if (!won) {
      return { ok: false, revision: null, partialClearPersisted };
    }
    const expectedMarks = baseMarks
      .map((id) => promoted.get(id) ?? id)
      .sort(compareOriginMarkIds);
    const expectedRevision = expectedMarks
      .map((id) => `${id}=${committedClears.get(id) ?? baseClears.get(id) ?? ""}`)
      .join(",");
    const expectedStateToken = `${expectedRevision}|`;
    let after;
    try {
      after = readOriginRestrictedState({ strict: true });
    } catch (err) {
      const allUndone = rollbackWrittenClears(attemptedClears, promoted, activeToClear, priorUnpersistedMark, priorUnpersistedUncertain);
      const persistErr = err instanceof SharedAuthorityPersistenceError
        ? err
        : new SharedAuthorityPersistenceError("read_origin_restriction", err);
      persistErr.partialClearPersisted = !allUndone;
      if (!allUndone && localUnpersistedMark === null) {
        localUnpersistedMark = nextLocalOnlyMarkId();
        localUnpersistedMarkUncertain = false;
      }
      throw persistErr;
    }
    if (after.stateToken !== expectedStateToken) {
      const allUndone = rollbackWrittenClears(attemptedClears, promoted, activeToClear, priorUnpersistedMark, priorUnpersistedUncertain);
      if (!allUndone && localUnpersistedMark === null) {
        localUnpersistedMark = nextLocalOnlyMarkId();
        localUnpersistedMarkUncertain = false;
      }
      return { ok: false, revision: null, partialClearPersisted: !allUndone };
    }
    // Release is now strictly verified; run post-verification retention pruning and re-read final revision.
    const pruned = pruneOldClearedMarks();
    if (pruned.size === 0) {
      return { ok: true, revision: expectedRevision, partialClearPersisted: false };
    }
    const postPruneRevision = expectedMarks
      .filter((id) => !pruned.has(id))
      .map((id) => `${id}=${committedClears.get(id) ?? baseClears.get(id) ?? ""}`)
      .join(",");
    const postPruneStateToken = `${postPruneRevision}|`;
    let postPrune;
    try {
      postPrune = readOriginRestrictedState({ strict: true });
    } catch (err) {
      // Recovery was already committed and older marks were pruned; never roll back valid higher floors.
      const persistErr = err instanceof SharedAuthorityPersistenceError
        ? err
        : new SharedAuthorityPersistenceError("read_origin_restriction", err);
      persistErr.partialClearPersisted = true;
      if (localUnpersistedMark === null) {
        localUnpersistedMark = nextLocalOnlyMarkId();
        localUnpersistedMarkUncertain = false;
      }
      throw persistErr;
    }
    if (postPrune.stateToken !== postPruneStateToken) {
      if (localUnpersistedMark === null) {
        localUnpersistedMark = nextLocalOnlyMarkId();
        localUnpersistedMarkUncertain = false;
      }
      return { ok: false, revision: null, partialClearPersisted: true };
    }
    return { ok: true, revision: postPruneRevision, partialClearPersisted: false };
  }

  function commitOriginRecovery(preRequestSnapshot) {
    const res = commitOriginRecoveryInternal(preRequestSnapshot);
    return { ok: res.ok, revision: res.revision };
  }

  function readSeen(vaultId, { strict = false } = {}) {
    const mem = enforcedByVault.get(vaultId);
    let stored;
    if (backing) {
      let raw;
      try {
        raw = backing.getItem(`${ENFORCED_GEN_STORAGE_PREFIX}${vaultId}`);
      } catch (err) {
        if (strict) throw new SharedAuthorityPersistenceError("read_enforced_generation", err);
        raw = null;
      }
      if (raw !== null && raw !== undefined) {
        if (typeof raw !== "string") {
          if (strict) throw new SharedAuthorityPersistenceError("read_enforced_generation");
        } else {
          try {
            stored = BigInt(parseWireDecimal(raw, { positive: true, label: "stored_enforced_generation" }));
          } catch (err) {
            if (strict) throw new SharedAuthorityPersistenceError("read_enforced_generation", err);
          }
        }
      }
    }
    if (mem !== undefined && stored !== undefined) return mem > stored ? mem : stored;
    return mem ?? stored;
  }

  function writeSeen(vaultId, gen, { strict = false } = {}) {
    const prev = readSeen(vaultId, { strict });
    const nextGen = prev !== undefined && prev > gen ? prev : gen;
    if (backing) {
      const key = `${ENFORCED_GEN_STORAGE_PREFIX}${vaultId}`;
      const encoded = nextGen.toString();
      try {
        backing.setItem(key, encoded);
        if (strict && backing.getItem(key) !== encoded) {
          throw new Error("enforced generation readback mismatch");
        }
      } catch (err) {
        if (strict) {
          throw new SharedAuthorityPersistenceError("write_enforced_generation", err);
        }
      }
    }
    enforcedByVault.set(vaultId, nextGen);
  }

  const R21_INITIALIZED_MODES = new Set(["staged", "fenced", "reset_pending", "enforced"]);

  // Strict per-generation monotonic phase lattice:
  //   gen === 0: floor_only (0) < staged (1) < fenced_staged (2)
  //   gen >= 1:  floor_only (0) < pending (1) < fenced_pending (2) < enforced (3) < fenced_enforced (4)
  // fenced_pending is entered ONLY when pending was witnessed at that exact same generation;
  // cold fenced or fenced after enforced enters fenced_enforced (rank 4), which never reverts to enforced (rank 3).
  function phaseRank(phase) {
    switch (phase) {
      case "floor_only": return 0;
      case "staged": return 1;
      case "fenced_staged": return 2;
      case "pending": return 1;
      case "fenced_pending": return 2;
      case "enforced": return 3;
      case "fenced_enforced": return 4;
      default: return -1;
    }
  }

  function phaseToMode(phase) {
    switch (phase) {
      case "staged": return "staged";
      case "fenced_staged":
      case "fenced_pending":
      case "fenced_enforced":
        return "fenced";
      case "pending": return "reset_pending";
      case "enforced": return "enforced";
      default: return null;
    }
  }

  function parseAuthorityTuple(raw) {
    if (typeof raw !== "string") return undefined;
    const parts = raw.split(":");
    if (parts.length !== 2 && parts.length !== 3) return undefined;
    const g = BigInt(parseWireDecimal(parts[0], { positive: false, label: "stored_authority_generation" }));
    const e = BigInt(parseWireDecimal(parts[1], { positive: false, label: "stored_authority_epoch" }));
    if (parts.length === 2) {
      // Preserve parent two-member numeric floor ("<gen>:<epoch>") without inferring a mode or Step B evidence.
      return { generation: g, epoch: e, phase: "floor_only" };
    }
    let phase = parts[2];
    if (phase === "reset_pending") phase = "pending";
    else if (phase === "fenced") phase = g === 0n ? "fenced_staged" : "fenced_enforced";
    if (phaseRank(phase) < 0) return undefined;
    if (g === 0n && phase !== "floor_only" && phase !== "staged" && phase !== "fenced_staged") return undefined;
    if (g > 0n && (phase === "staged" || phase === "fenced_staged")) return undefined;
    return { generation: g, epoch: e, phase };
  }

  function mergeAuthorityRecords(a, b) {
    if (a.generation !== b.generation) {
      const newer = a.generation > b.generation ? a : b;
      const maxEp = a.epoch > b.epoch ? a.epoch : b.epoch;
      return { generation: newer.generation, epoch: maxEp, phase: newer.phase };
    }
    const maxEp = a.epoch > b.epoch ? a.epoch : b.epoch;
    const rankA = phaseRank(a.phase);
    const rankB = phaseRank(b.phase);
    return {
      generation: a.generation,
      epoch: maxEp,
      phase: rankB >= rankA ? b.phase : a.phase,
    };
  }

  function readAuthority(vaultId, { strict = false } = {}) {
    const mem = authorityFloorByVault.get(vaultId);
    let stored;
    if (backing) {
      let raw;
      try {
        raw = backing.getItem(`${AUTHORITY_FLOOR_STORAGE_PREFIX}${vaultId}`);
      } catch (err) {
        if (strict) throw new SharedAuthorityPersistenceError("read_authority_floor", err);
        raw = null;
      }
      if (raw !== null && raw !== undefined) {
        if (typeof raw !== "string") {
          if (strict) throw new SharedAuthorityPersistenceError("read_authority_floor");
        } else {
          try {
            stored = parseAuthorityTuple(raw);
            if (strict && stored === undefined) {
              throw new Error("invalid stored authority floor");
            }
          } catch (err) {
            if (strict) throw new SharedAuthorityPersistenceError("read_authority_floor", err);
          }
        }
      }
    }
    if (mem !== undefined && stored !== undefined) {
      return mergeAuthorityRecords(mem, stored);
    }
    return mem ?? stored;
  }

  function writeAuthority(vaultId, gen, ep, phase, { strict = false } = {}) {
    const prev = readAuthority(vaultId, { strict });
    const next = prev !== undefined
      ? mergeAuthorityRecords(prev, { generation: gen, epoch: ep, phase })
      : { generation: gen, epoch: ep, phase };
    if (backing) {
      const key = `${AUTHORITY_FLOOR_STORAGE_PREFIX}${vaultId}`;
      const encoded = `${next.generation.toString()}:${next.epoch.toString()}:${next.phase}`;
      try {
        backing.setItem(key, encoded);
        if (strict && backing.getItem(key) !== encoded) {
          throw new Error("authority floor readback mismatch");
        }
      } catch (err) {
        if (strict) {
          throw new SharedAuthorityPersistenceError("write_authority_floor", err);
        }
      }
    }
    authorityFloorByVault.set(vaultId, next);
  }

  function resolveNextPhase(mode, gen, ep, prevAuth) {
    if (mode === "staged") return "staged";
    if (mode === "reset_pending") return "pending";
    if (mode === "enforced") return "enforced";
    if (gen === 0n) return "fenced_staged";
    // Post-CAS runtime fence over a witnessed pending tuple is distinguished from a cold,
    // epoch-changed, or post-enforcement fence: only the exact witnessed (gen, epoch) pending
    // tuple may enter fenced_pending and later recover to enforced at that same tuple.
    if (
      prevAuth !== undefined &&
      prevAuth.generation === gen &&
      prevAuth.epoch === ep &&
      (prevAuth.phase === "pending" || prevAuth.phase === "fenced_pending")
    ) {
      return "fenced_pending";
    }
    return "fenced_enforced";
  }

  function assertAdmissibleTransition(vaultId, mode, gen, ep, genStr, epStr, prevEnforced, prevAuth, preRequestAuthority) {
    if (prevEnforced !== undefined) {
      if (mode === "staged" || mode === "uninitialized") {
        throw new EnforcedDowngradeError(vaultId, prevEnforced.toString(), mode, genStr);
      }
      if (mode === "reset_pending" ? (gen === 0n || gen <= prevEnforced) : (gen === 0n || gen < prevEnforced)) {
        throw new EnforcedDowngradeError(vaultId, prevEnforced.toString(), mode, genStr);
      }
    }
    const nextPhase = resolveNextPhase(mode, gen, ep, prevAuth);
    if (prevAuth !== undefined) {
      if (gen < prevAuth.generation || ep < prevAuth.epoch) {
        throw new EnforcedDowngradeError(vaultId, prevAuth.generation.toString(), mode, genStr);
      }
      if (gen === prevAuth.generation && phaseRank(nextPhase) < phaseRank(prevAuth.phase)) {
        throw new EnforcedDowngradeError(vaultId, prevAuth.generation.toString(), mode, genStr);
      }
      // If a fenced status request started BEFORE shared Step B recovery reached enforced at this exact
      // (gen, epoch), refuse to promote the older reply into a post-recovery fenced_enforced without a fresh read.
      if (
        preRequestAuthority !== undefined &&
        mode === "fenced" &&
        nextPhase === "fenced_enforced" &&
        prevAuth.generation === gen &&
        prevAuth.epoch === ep &&
        prevAuth.phase === "enforced"
      ) {
        const startedAfterRecovery =
          preRequestAuthority !== null &&
          preRequestAuthority.generation === genStr &&
          preRequestAuthority.globalSignoutEpoch === epStr &&
          (preRequestAuthority.phase === "enforced" || preRequestAuthority.phase === "fenced_enforced");
        if (!startedAfterRecovery) {
          throw new StalePreRecoveryFenceError(vaultId, genStr, epStr);
        }
      }
    }
    return nextPhase;
  }

  function hasAnySeenGeneration() {
    if (enforcedByVault.size > 0) return true;
    if (backing) {
      try {
        if (typeof backing.length === "number" && typeof backing.key === "function") {
          for (let i = 0; i < backing.length; i += 1) {
            const k = backing.key(i);
            if (typeof k !== "string" || !k.startsWith(ENFORCED_GEN_STORAGE_PREFIX)) continue;
            const vid = k.slice(ENFORCED_GEN_STORAGE_PREFIX.length);
            if (!HEX64.test(vid)) continue;
            const raw = backing.getItem(k);
            if (typeof raw !== "string") continue;
            try {
              parseWireDecimal(raw, { positive: true, label: "stored_enforced_generation" });
              return true;
            } catch {
              // Ignore poisoned/out-of-range storage entries.
            }
          }
        }
      } catch {
        // Fail closed: unreadable shared storage must never look like an uninitialized legacy origin.
        return true;
      }
    }
    return false;
  }

  function hasAnySeenAuthority() {
    const orig = readOriginRestrictedState();
    if (orig.restricted || orig.unreadable || orig.allMarks.length > 0 || hasAnySeenGeneration() || authorityFloorByVault.size > 0) return true;
    if (backing) {
      try {
        if (typeof backing.length === "number" && typeof backing.key === "function") {
          for (let i = 0; i < backing.length; i += 1) {
            const k = backing.key(i);
            if (typeof k !== "string" || !k.startsWith(AUTHORITY_FLOOR_STORAGE_PREFIX)) continue;
            const vid = k.slice(AUTHORITY_FLOOR_STORAGE_PREFIX.length);
            if (!HEX64.test(vid)) continue;
            const raw = backing.getItem(k);
            try {
              if (parseAuthorityTuple(raw) !== undefined) return true;
            } catch {
              // Ignore poisoned/out-of-range storage entries.
            }
          }
        }
      } catch {
        // Fail closed: unreadable shared storage must never look like an uninitialized legacy origin.
        return true;
      }
    }
    return false;
  }

  function capturePreRequestSnapshot() {
    const authorities = new Map();
    for (const vid of authorityFloorByVault.keys()) {
      const a = readAuthority(vid);
      if (a !== undefined) {
        authorities.set(vid, { generation: a.generation.toString(), globalSignoutEpoch: a.epoch.toString(), mode: phaseToMode(a.phase), phase: a.phase });
      }
    }
    if (backing) {
      try {
        if (typeof backing.length === "number" && typeof backing.key === "function") {
          for (let i = 0; i < backing.length; i += 1) {
            const k = backing.key(i);
            if (typeof k !== "string" || !k.startsWith(AUTHORITY_FLOOR_STORAGE_PREFIX)) continue;
            const vid = k.slice(AUTHORITY_FLOOR_STORAGE_PREFIX.length);
            if (!HEX64.test(vid) || authorities.has(vid)) continue;
            const a = readAuthority(vid);
            if (a !== undefined) {
              authorities.set(vid, { generation: a.generation.toString(), globalSignoutEpoch: a.epoch.toString(), mode: phaseToMode(a.phase), phase: a.phase });
            }
          }
        }
      } catch {
        // Ignore storage enumeration errors during pre-request snapshot; strict commit re-reads under the lock.
      }
    }
    const orig = readOriginRestrictedState();
    return {
      authorities,
      originRestricted: orig.restricted,
      originRestrictionRev: orig.revision,
      originStateToken: orig.stateToken,
      originMarks: orig.allMarks,
      originClears: new Map(orig.clears),
      originActiveMarks: orig.activeMarks,
    };
  }

  function parseInitializedTuple({ vaultId, mode, generation, globalSignoutEpoch, preRequestAuthority, strict = false }) {
    if (typeof mode !== "string" || !R21_INITIALIZED_MODES.has(mode)) {
      throw new TypeError("enforcement_mode must be a known initialized R21 mode");
    }
    if (typeof vaultId !== "string" || !HEX64.test(vaultId)) {
      throw new TypeError("vault_id must be a 64-character lowercase hex string");
    }
    const prevEnforced = readSeen(vaultId, { strict });
    const prevAuth = readAuthority(vaultId, { strict });
    if (mode === "staged") {
      if (prevEnforced !== undefined) {
        const rawGen = generation !== undefined && generation !== null ? String(generation) : "0";
        throw new EnforcedDowngradeError(vaultId, prevEnforced.toString(), mode, rawGen);
      }
      const genStr = parseWireDecimal(generation, { positive: false, label: "enforcement_generation" });
      if (genStr !== "0") {
        throw new RangeError("staged enforcement_generation must be 0");
      }
      const epStr = parseWireDecimal(globalSignoutEpoch, { positive: false, label: "global_signout_epoch" });
      const ep = BigInt(epStr);
      const nextPhase = assertAdmissibleTransition(vaultId, mode, 0n, ep, genStr, epStr, prevEnforced, prevAuth, preRequestAuthority);
      return { gen: 0n, ep, prevEnforced, nextPhase };
    }
    const genStr = parseWireDecimal(generation, { positive: false, label: "enforcement_generation" });
    const gen = BigInt(genStr);
    if (prevEnforced !== undefined) {
      if (mode === "reset_pending" ? (gen === 0n || gen <= prevEnforced) : (gen === 0n || gen < prevEnforced)) {
        throw new EnforcedDowngradeError(vaultId, prevEnforced.toString(), mode, genStr);
      }
    }
    // Producer-shaped runtime fence over a persisted staged Vault legitimately reports mode="fenced",
    // generation="0", positive epoch when no enforced watermark exists; enforced and reset_pending always require gen >= 1.
    if (gen === 0n && mode !== "fenced") {
      throw new RangeError(`${mode} enforcement_generation must be positive`);
    }
    const epStr = parseWireDecimal(globalSignoutEpoch, { positive: true, label: "global_signout_epoch" });
    const ep = BigInt(epStr);
    const nextPhase = assertAdmissibleTransition(vaultId, mode, gen, ep, genStr, epStr, prevEnforced, prevAuth, preRequestAuthority);
    return { gen, ep, prevEnforced, nextPhase };
  }

  function validateStatusTuple({ vaultId, mode, generation, globalSignoutEpoch, preRequestSnapshot, preRequestAuthority, strict = false }) {
    if (typeof mode !== "string" || !R21_ENFORCEMENT_MODES.has(mode)) {
      throw new TypeError("enforcement_mode must be a known R21 mode");
    }
    if (mode === "uninitialized") {
      const hasVaultId = vaultId !== undefined && vaultId !== null && vaultId !== "";
      if (hasVaultId && (typeof vaultId !== "string" || !HEX64.test(vaultId))) {
        throw new TypeError("vault_id must be a 64-character lowercase hex string");
      }
      if (hasVaultId) {
        const prev = readSeen(vaultId, { strict });
        if (prev !== undefined) {
          const rawGen = generation !== undefined && generation !== null ? String(generation) : "0";
          throw new EnforcedDowngradeError(vaultId, prev.toString(), mode, rawGen);
        }
        const prevAuth = readAuthority(vaultId, { strict });
        if (prevAuth !== undefined) {
          const rawGen = generation !== undefined && generation !== null ? String(generation) : "0";
          throw new EnforcedDowngradeError(vaultId, prevAuth.generation.toString(), mode, rawGen);
        }
      }
      if (generation !== undefined) {
        const genStr = parseWireDecimal(generation, { positive: false, label: "enforcement_generation" });
        if (genStr !== "0") {
          throw new RangeError("uninitialized enforcement_generation must be 0");
        }
      }
      if (globalSignoutEpoch !== undefined) {
        parseWireDecimal(globalSignoutEpoch, { positive: false, label: "global_signout_epoch" });
      }
      return { uninitialized: true };
    }
    const effectivePreAuth = preRequestAuthority !== undefined
      ? preRequestAuthority
      : preRequestSnapshot !== undefined
        ? (preRequestSnapshot.authorities.get(vaultId) ?? null)
        : undefined;
    const parsed = parseInitializedTuple({
      vaultId,
      mode,
      generation,
      globalSignoutEpoch,
      preRequestAuthority: effectivePreAuth,
      strict,
    });
    return { uninitialized: false, parsed };
  }

  function persistAuthorityThenClearOrigin({ vaultId, mode, checked, preRequestSnapshot }) {
    // Capture prior raw floor/watermark values so if any step fails (floor write, watermark write,
    // or origin clear write), we roll back cleanly: a cold sibling can NEVER observe an unrestricted
    // origin with a stale floor, AND a failed origin clear never leaks a new floor/watermark!
    const floorKey = `${AUTHORITY_FLOOR_STORAGE_PREFIX}${vaultId}`;
    const genKey = `${ENFORCED_GEN_STORAGE_PREFIX}${vaultId}`;
    const prevFloorMem = authorityFloorByVault.get(vaultId);
    const prevGenMem = enforcedByVault.get(vaultId);
    let prevFloorRaw = null;
    let prevGenRaw = null;
    if (backing) {
      try {
        prevFloorRaw = backing.getItem(floorKey);
      } catch (err) {
        throw new SharedAuthorityPersistenceError("read_authority_floor", err);
      }
      try {
        prevGenRaw = backing.getItem(genKey);
      } catch (err) {
        throw new SharedAuthorityPersistenceError("read_enforced_generation", err);
      }
    }
    const rollbackFloors = () => {
      if (prevFloorMem === undefined) authorityFloorByVault.delete(vaultId);
      else authorityFloorByVault.set(vaultId, prevFloorMem);
      if (prevGenMem === undefined) enforcedByVault.delete(vaultId);
      else enforcedByVault.set(vaultId, prevGenMem);
      if (backing) {
        try {
          if (prevFloorRaw === null || prevFloorRaw === undefined) {
            if (typeof backing.removeItem === "function") backing.removeItem(floorKey);
          } else {
            backing.setItem(floorKey, prevFloorRaw);
          }
        } catch {
          // Best-effort rollback on failed persistence.
        }
        try {
          if (prevGenRaw === null || prevGenRaw === undefined) {
            if (typeof backing.removeItem === "function") backing.removeItem(genKey);
          } else {
            backing.setItem(genKey, prevGenRaw);
          }
        } catch {
          // Best-effort rollback on failed persistence.
        }
      }
    };
    const { gen, ep, nextPhase } = checked.parsed;
    const liveSeen = readSeen(vaultId, { strict: true });
    try {
      // 1. Persist monotonic authority_floor and enforced_gen WHILE any active origin mark stays active.
      writeAuthority(vaultId, gen, ep, nextPhase, { strict: true });
      if (mode === "enforced" && (liveSeen === undefined || gen > liveSeen)) {
        writeSeen(vaultId, gen, { strict: true });
      }
      // 2. Only after durable floor/watermark persistence succeeds, clear and strictly verify the origin state.
      const recovery = commitOriginRecoveryInternal(preRequestSnapshot);
      if (!recovery.ok) {
        if (!recovery.partialClearPersisted) {
          rollbackFloors();
        }
        return { ok: false, revision: null, phase: null };
      }
      return { ok: true, revision: recovery.revision, phase: nextPhase };
    } catch (err) {
      if (!err?.partialClearPersisted) {
        rollbackFloors();
      }
      throw err;
    }
  }

  return {
    observe({ vaultId, mode, generation, globalSignoutEpoch, preRequestSnapshot, preRequestAuthority }) {
      const checked = validateStatusTuple({ vaultId, mode, generation, globalSignoutEpoch, preRequestSnapshot, preRequestAuthority });
      if (checked.uninitialized) return;
      const { gen, ep, prevEnforced, nextPhase } = checked.parsed;
      writeAuthority(vaultId, gen, ep, nextPhase);
      if (mode === "enforced" && (prevEnforced === undefined || gen > prevEnforced)) {
        writeSeen(vaultId, gen);
      }
    },
    observeAndCommitOrigin({ vaultId, mode, generation, globalSignoutEpoch, preRequestSnapshot, preRequestAuthority }) {
      if (preRequestSnapshot && typeof preRequestSnapshot.originStateToken === "string") {
        const curOrig = readOriginRestrictedState({ strict: true });
        if (curOrig.stateToken !== preRequestSnapshot.originStateToken) {
          return { ok: false, revision: null };
        }
      }
      const checked = validateStatusTuple({ vaultId, mode, generation, globalSignoutEpoch, preRequestSnapshot, preRequestAuthority, strict: true });
      if (checked.uninitialized) {
        return { ok: true, revision: preRequestSnapshot?.originRestrictionRev ?? "" };
      }
      const res = persistAuthorityThenClearOrigin({ vaultId, mode, checked, preRequestSnapshot });
      return { ok: res.ok, revision: res.revision };
    },
    async observeAndCommitOriginAsync({
      vaultId,
      mode,
      generation,
      globalSignoutEpoch,
      preRequestSnapshot,
      preRequestAuthority,
      isCurrent = () => true,
    }) {
      return withAuthorityLock(() => {
        if (!isCurrent()) {
          return { ok: false, aborted: true, revision: null };
        }
        if (preRequestSnapshot && typeof preRequestSnapshot.originStateToken === "string") {
          const curOrig = readOriginRestrictedState({ strict: true });
          if (curOrig.stateToken !== preRequestSnapshot.originStateToken) {
            return { ok: false, aborted: false, revision: null };
          }
        }
        const checked = validateStatusTuple({
          vaultId,
          mode,
          generation,
          globalSignoutEpoch,
          preRequestSnapshot,
          preRequestAuthority,
          strict: true,
        });
        if (checked.uninitialized) {
          return { ok: true, aborted: false, revision: preRequestSnapshot?.originRestrictionRev ?? "", phase: null };
        }
        const recovery = persistAuthorityThenClearOrigin({ vaultId, mode, checked, preRequestSnapshot });
        return { ok: recovery.ok, aborted: false, revision: recovery.revision, phase: recovery.phase ?? null };
      });
    },
    async markOriginRestrictedAsync({ coalesce = false, preRequestSnapshot = null, isCurrent = () => true } = {}) {
      return withAuthorityLock(() => {
        if (!isCurrent()) {
          return { ok: false, aborted: true, superseded: false, markId: null };
        }
        if (preRequestSnapshot && typeof preRequestSnapshot.originStateToken === "string") {
          const cur = readOriginRestrictedState({ strict: true });
          if (cur.stateToken !== preRequestSnapshot.originStateToken) {
            return { ok: false, aborted: false, superseded: true, markId: null };
          }
        }
        const markId = markOriginRestricted({ coalesce });
        let postMark;
        try {
          postMark = readOriginRestrictedState({ strict: true });
        } catch (err) {
          const persistErr = err instanceof SharedAuthorityPersistenceError
            ? err
            : new SharedAuthorityPersistenceError("read_origin_restriction", err);
          persistErr.persistedMarkId = markId;
          throw persistErr;
        }
        return {
          ok: true,
          aborted: false,
          superseded: false,
          markId,
          revision: postMark.revision,
          stateToken: postMark.stateToken,
        };
      });
    },
    isTupleCurrent({ vaultId, mode, generation, globalSignoutEpoch }) {
      try {
        const orig = readOriginRestrictedState({ strict: true });
        if (orig.restricted) return false;
        parseInitializedTuple({ vaultId, mode, generation, globalSignoutEpoch, strict: true });
        return true;
      } catch {
        return false;
      }
    },
    seenGeneration(vaultId, { strict = false } = {}) {
      if (typeof vaultId !== "string" || !HEX64.test(vaultId)) return null;
      try {
        const g = readSeen(vaultId, { strict });
        return g === undefined ? null : g.toString();
      } catch {
        return null;
      }
    },
    seenAuthority(vaultId, { strict = false } = {}) {
      if (typeof vaultId !== "string" || !HEX64.test(vaultId)) return null;
      try {
        if (strict) {
          const orig = readOriginRestrictedState({ strict: true });
          if (orig.restricted) return null;
          readSeen(vaultId, { strict: true });
        }
        const a = readAuthority(vaultId, { strict });
        return a === undefined
          ? null
          : { generation: a.generation.toString(), globalSignoutEpoch: a.epoch.toString(), mode: phaseToMode(a.phase), phase: a.phase };
      } catch {
        return null;
      }
    },
    capturePreRequestSnapshot,
    isOriginRestricted,
    originRestrictedSeq,
    originRestrictionState,
    markOriginRestricted,
    clearOriginRestricted,
    commitOriginRecovery,
    hasAnySeenGeneration,
    hasAnySeenAuthority,
  };
}

// ---- Scoped review fallback controller (held signed-in response guard) ----

const CONFIRMER_KEYS = Object.freeze([
  "device_kind",
  "label",
  "target_device_id",
  "target_device_public_key",
  "match_generation",
]);

const EXTERNAL_FENCE_KEYS = Object.freeze([
  "attempt_id",
  "authority_source",
  "can_confirm",
  "started_at",
  "status",
  "stop_target_binding",
]);

/**
 * Validates the exact 6-field `external_fence` response from passkey-only
 * `device.review.read` when Vault is `fenced` or `reset_pending`.
 */
export function parseExternalFenceReview(payload, expectedAttemptId) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new TypeError("external_fence review must be a JSON object");
  }
  const keys = Object.keys(payload).sort();
  if (keys.length !== EXTERNAL_FENCE_KEYS.length || keys.some((k, i) => k !== EXTERNAL_FENCE_KEYS[i])) {
    throw new TypeError("external_fence review must contain exactly the 6 pinned fields");
  }
  if (payload.attempt_id !== expectedAttemptId) {
    throw new TypeError("external_fence review attempt_id mismatch");
  }
  if (payload.authority_source !== "external_fence" || payload.can_confirm !== false || payload.status !== "pending_fenced") {
    throw new TypeError("external_fence review has invalid status or authority_source");
  }
  assertHex64(payload.stop_target_binding, "stop_target_binding");
  return Object.freeze({
    attempt_id: payload.attempt_id,
    authority_source: "external_fence",
    can_confirm: false,
    started_at: String(payload.started_at),
    status: "pending_fenced",
    stop_target_binding: payload.stop_target_binding,
  });
}

/**
 * Stateful controller for `/#device-review=<attempt_id>`.
 * Guarantees that entering `fenced` / `reset_pending` fallback immediately
 * discards all cached confirmer fields while retaining the exact `attempt_id`,
 * and that any older in-flight signed-in `/review` response resolving after
 * fallback CANNOT restore or republish confirmer fields.
 */
export function createScopedReviewController(attemptId) {
  assertExactB64u(attemptId, 16, "attemptId");
  let epoch = 0;
  let mode = "idle"; // "idle" | "signed_in" | "fenced_fallback" | "external_fence"
  let current = Object.freeze({
    attempt_id: attemptId,
    authority_source: null,
    can_confirm: false,
    status: null,
    started_at: null,
    stop_target_binding: null,
  });

  function snapshot() {
    return Object.freeze({
      attemptId,
      mode,
      epoch,
      review: current,
    });
  }

  function hasConfirmerFields(obj) {
    return CONFIRMER_KEYS.some((k) => obj && Object.prototype.hasOwnProperty.call(obj, k) && obj[k] !== undefined && obj[k] !== null);
  }

  return {
    snapshot,
    hasConfirmerFields: () => hasConfirmerFields(current),

    beginSignedInReview() {
      if (mode === "fenced_fallback" || mode === "external_fence") {
        return null;
      }
      epoch += 1;
      mode = "signed_in";
      return epoch;
    },

    /**
     * Captures a monotonic pre-request epoch for passkey-only `device.review.read`
     * before the first network request (`POST /v1/challenges`). Any fallback,
     * newer read, or attempt switch invalidates this token before publication.
     */
    beginPasskeyReview() {
      epoch += 1;
      return epoch;
    },

    enterFencedFallback() {
      epoch += 1;
      mode = "fenced_fallback";
      // Drop every cached confirmer field immediately; retain ONLY exact attempt_id.
      current = Object.freeze({
        attempt_id: attemptId,
        authority_source: null,
        can_confirm: false,
        status: null,
        started_at: null,
        stop_target_binding: null,
      });
      return snapshot();
    },

    applySignedInReview(requestToken, payload) {
      if (mode === "fenced_fallback" || mode === "external_fence" || requestToken !== epoch) {
        return { applied: false, reason: "stale_or_fenced", state: snapshot() };
      }
      if (!payload || typeof payload !== "object" || payload.attempt_id !== attemptId) {
        throw new TypeError("signed-in review payload attempt_id mismatch");
      }
      if (payload.can_confirm === true) {
        current = Object.freeze({
          attempt_id: payload.attempt_id,
          authority_source: payload.authority_source ?? "live_store",
          can_confirm: true,
          status: payload.status,
          started_at: payload.started_at,
          recovery_eligible_at: payload.recovery_eligible_at ?? null,
          expires_at: payload.expires_at ?? null,
          match_closed: Boolean(payload.match_closed),
          recovery_available: Boolean(payload.recovery_available),
          stop_target_binding: assertHex64(payload.stop_target_binding, "stop_target_binding"),
          device_kind: payload.device_kind,
          label: payload.label,
          target_device_id: payload.target_device_id,
          target_device_public_key: payload.target_device_public_key,
          match_generation: String(payload.match_generation),
        });
      } else {
        // Strictly withhold confirmer fields when can_confirm is false.
        current = Object.freeze({
          attempt_id: payload.attempt_id,
          authority_source: payload.authority_source ?? "live_store",
          can_confirm: false,
          status: payload.status,
          started_at: payload.started_at,
          recovery_eligible_at: payload.recovery_eligible_at ?? null,
          expires_at: payload.expires_at ?? null,
          match_closed: Boolean(payload.match_closed),
          recovery_available: Boolean(payload.recovery_available),
          stop_target_binding: payload.stop_target_binding ? assertHex64(payload.stop_target_binding, "stop_target_binding") : null,
          outcome_at: payload.outcome_at ?? null,
          outcome_reason: payload.outcome_reason ?? null,
        });
      }
      return { applied: true, state: snapshot() };
    },

    applyExternalFenceReview(requestToken, payload) {
      if (typeof requestToken !== "number" || requestToken !== epoch) {
        return { applied: false, reason: "stale_epoch", state: snapshot() };
      }
      const parsed = parseExternalFenceReview(payload, attemptId);
      mode = "external_fence";
      current = parsed;
      return { applied: true, state: snapshot() };
    },

    /**
     * Applies an unfenced passkey-only `device.review.read` response
     * (`authority_source: "live_store"`), strictly withholding confirmer fields
     * while preserving terminal outcome, `match_closed`, and `recovery_available`.
     * Rejects stale epochs captured before fallback or another review read.
     */
    applyLiveStorePasskeyReview(requestToken, payload) {
      if (typeof requestToken !== "number" || requestToken !== epoch) {
        return { applied: false, reason: "stale_epoch", state: snapshot() };
      }
      if (!payload || typeof payload !== "object" || payload.attempt_id !== attemptId) {
        throw new TypeError("live_store passkey review payload attempt_id mismatch");
      }
      mode = "live_passkey";
      current = Object.freeze({
        attempt_id: payload.attempt_id,
        authority_source: payload.authority_source ?? "live_store",
        can_confirm: false,
        status: payload.status ?? null,
        started_at: payload.started_at ?? null,
        recovery_eligible_at: payload.recovery_eligible_at ?? null,
        expires_at: payload.expires_at ?? null,
        match_closed: Boolean(payload.match_closed),
        recovery_available: Boolean(payload.recovery_available),
        stop_target_binding: payload.stop_target_binding ? assertHex64(payload.stop_target_binding, "stop_target_binding") : null,
        outcome_at: payload.outcome_at ?? null,
        outcome_reason: payload.outcome_reason ?? null,
      });
      return { applied: true, state: snapshot() };
    },

    /**
     * Verifies after passkey tap that the controller is still on the exact
     * pre-tap epoch, attempt, and `stop_target_binding` before dispatching Stop.
     */
    isCurrentStopTarget(expectedEpoch, expectedAttemptId, expectedBinding) {
      return (
        epoch === expectedEpoch &&
        attemptId === expectedAttemptId &&
        typeof expectedBinding === "string" &&
        expectedBinding.length === 64 &&
        current.attempt_id === expectedAttemptId &&
        current.stop_target_binding === expectedBinding
      );
    },

    /**
     * Handles a fenced/reset_pending status update without wiping an already-
     * verified `external_fence` passkey-only preview and its `stop_target_binding`.
     */
    syncFencedStatus() {
      if (mode === "external_fence") {
        return { enteredFallback: false, preservedExternalFence: true, state: snapshot() };
      }
      if (mode === "fenced_fallback") {
        return { enteredFallback: false, preservedExternalFence: false, state: snapshot() };
      }
      return { enteredFallback: true, preservedExternalFence: false, state: this.enterFencedFallback() };
    },
  };
}

// ---- Enrollment same-flow poll ordering & live status event mapping ----

/**
 * Guards an open enrollment flow so an older in-flight status poll cannot
 * overwrite a newer poll or a local mutation (refresh, cancel, claim, recover,
 * or live comparison-number expiry).
 */
export function createEnrollSyncController() {
  let mutationEpoch = 0;
  let latestPollSeq = 0;
  return {
    beginPoll() {
      latestPollSeq += 1;
      return Object.freeze({ pollSeq: latestPollSeq, epoch: mutationEpoch });
    },
    acceptPoll(token) {
      return Boolean(token && token.epoch === mutationEpoch && token.pollSeq === latestPollSeq);
    },
    recordMutation() {
      mutationEpoch += 1;
      return mutationEpoch;
    },
    snapshot() {
      return Object.freeze({ mutationEpoch, latestPollSeq });
    },
  };
}

/**
 * Maps a `POST /v1/devices/attempts/{id}/status` payload (plus live wall clock)
 * to the exact `deviceEnrollFlow` event name.
 */
export function resolveEnrollStatusEvent(payload, { nowMs = Date.now(), knownMatchExpiresAt = null } = {}) {
  const status = payload?.status;
  if (status === "confirmed") return "confirmed";
  if (status === "blocked") return "blocked";
  if (status === "expired") return "expired";
  if (status === "cancelled") return "cancel";
  if (status === "recovery_ready") return "recoveryReady";
  if (payload?.match_closed) return "matchExhausted";
  const expiresAt = payload?.match_expires_at ?? knownMatchExpiresAt;
  if (payload?.match_number_expired === true) return "numberExpired";
  if (typeof expiresAt === "string" && expiresAt.length > 0) {
    const parsedMs = Date.parse(expiresAt);
    if (Number.isFinite(parsedMs) && parsedMs <= nowMs) return "numberExpired";
  }
  return "waiting";
}

// ---- Confirm operation_id stability & 409/410 response decoder ----

export function createConfirmAttemptTracker() {
  let pending = null;
  return {
    operationIdFor(attemptId, matchGeneration, matchNumber) {
      if (
        pending &&
        pending.attemptId === attemptId &&
        pending.matchGeneration === String(matchGeneration) &&
        pending.matchNumber === String(matchNumber)
      ) {
        return pending.operationId;
      }
      const operationId = freshNonce16();
      pending = {
        attemptId,
        matchGeneration: String(matchGeneration),
        matchNumber: String(matchNumber),
        operationId,
      };
      return operationId;
    },
    clear() {
      pending = null;
    },
  };
}

/**
 * Decodes terminal/exhaustion confirm refusal responses per §4.3.2.
 * Treats `event_id` as OPTIONAL on `409 match_attempts_exhausted` (present on
 * initial 5th mismatch & exact 10-field receipt resend; omitted on fresh-caller
 * attempt-level responses).
 */
export function decodeConfirmRefusal(statusCode, body) {
  const code = body && typeof body.error === "string" ? body.error : `http_${statusCode}`;
  if (statusCode === 409 && code === "match_attempts_exhausted") {
    return Object.freeze({
      kind: "match_exhausted",
      attemptId: String(body.attempt_id ?? ""),
      matchClosed: body.match_closed === true,
      wrongMatchCount: Number(body.wrong_match_count ?? 5),
      recoveryEligibleAt: body.recovery_eligible_at ?? null,
      expiresAt: body.expires_at ?? null,
      recoveryAvailable: body.recovery_available === true,
      eventId: typeof body.event_id === "string" ? body.event_id : null,
    });
  }
  if (statusCode === 409 && code === "attempt_blocked") {
    return Object.freeze({ kind: "attempt_blocked", code });
  }
  if (
    statusCode === 409 &&
    (code === "attempt_already_confirmed" || code === "attempt_cancelled" || code === "attempt_already_enrolled")
  ) {
    return Object.freeze({ kind: "already_ended", code });
  }
  if (statusCode === 410 && code === "attempt_expired") {
    return Object.freeze({ kind: "attempt_expired", code });
  }
  if (statusCode === 403 && code === "match_number_wrong") {
    return Object.freeze({ kind: "match_wrong", code });
  }
  return Object.freeze({ kind: "other", statusCode, code });
}

// ---- Fragment parser for R21 Vault routes (#device-review=, #devices, #deny=) ----

export function parseR21Fragment(hash) {
  const raw = typeof hash === "string" && hash.startsWith("#") ? hash.slice(1) : "";
  if (!raw) return null;
  if (raw === "devices") return { kind: "devices" };
  const params = new URLSearchParams(raw);
  if (params.has("device-review")) {
    const attemptId = params.get("device-review") ?? "";
    try {
      assertExactB64u(attemptId, 16, "attemptId");
      return { kind: "device-review", attemptId };
    } catch {
      return { kind: "device-review", invalid: true };
    }
  }
  if (params.has("deny")) {
    const approvalId = params.get("deny") ?? "";
    if (/^apr_[A-Za-z0-9_-]{8,64}$/.test(approvalId)) {
      return { kind: "deny-scoped", approvalId };
    }
    return { kind: "deny-scoped", invalid: true };
  }
  return null;
}

const SCOPED_DENY_KEYS = Object.freeze(["approvalId", "kind", "nonce", "origin"]);

/**
 * Validates the exact v12 4-field `approval.deny_scoped` render model
 * `{ approvalId, kind: "approval.deny_scoped", nonce, origin }` (§5.3.7),
 * where `origin` is the distinct paired Gate UI origin, and computes its
 * canonical JSON and SHA-256 WebAuthn challenge digest.
 */
const WebHref = globalThis.URL;

function canonicalOrigin(value) {
  if (typeof value !== "string" || value.length === 0) return null;
  try {
    const parsed = new WebHref(value);
    if ((parsed.protocol !== "https:" && parsed.protocol !== "http:") || parsed.username || parsed.password) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

export async function parseAndDigestScopedDenyModel(
  model,
  { expectedApprovalId, expectedUiOrigin, vaultOrigin = null },
) {
  if (!model || typeof model !== "object" || Array.isArray(model)) {
    throw new TypeError("scoped deny model must be a JSON object");
  }
  const uiOrigin = canonicalOrigin(expectedUiOrigin);
  if (!uiOrigin) {
    throw new TypeError("expectedUiOrigin must be a valid origin");
  }
  if (vaultOrigin !== null) {
    const vOrigin = canonicalOrigin(vaultOrigin);
    if (!vOrigin) {
      throw new TypeError("vaultOrigin must be a valid origin");
    }
    if (uiOrigin === vOrigin) {
      throw new TypeError("scoped deny Gate UI origin must be distinct from Vault origin");
    }
  }

  let fields = model;
  if (model.signed && typeof model.signed === "object" && typeof model.signed.change === "string") {
    fields = JSON.parse(model.signed.change);
  }
  if (!fields || typeof fields !== "object" || Array.isArray(fields)) {
    throw new TypeError("scoped deny model fields must be an object");
  }
  const keys = Object.keys(fields).sort();
  if (keys.length !== SCOPED_DENY_KEYS.length || keys.some((k, i) => k !== SCOPED_DENY_KEYS[i])) {
    throw new TypeError("scoped deny model must contain exactly approvalId, kind, nonce, origin");
  }
  if (fields.approvalId !== expectedApprovalId) {
    throw new TypeError("scoped deny approvalId mismatch");
  }
  if (fields.kind !== "approval.deny_scoped") {
    throw new TypeError("scoped deny kind must be approval.deny_scoped");
  }
  if (typeof fields.nonce !== "string" || !/^[A-Za-z0-9_-]{22,43}$/.test(fields.nonce)) {
    throw new TypeError("scoped deny nonce must be base64url");
  }
  const nonceBytes = fromB64u(fields.nonce);
  if (nonceBytes.length < 16 || b64u(nonceBytes) !== fields.nonce) {
    throw new TypeError("scoped deny nonce must be canonical >= 16-byte base64url");
  }
  if (fields.origin !== uiOrigin) {
    throw new TypeError("scoped deny origin must match the paired Gate UI origin");
  }
  const canonicalChange = canonicalize({
    approvalId: fields.approvalId,
    kind: "approval.deny_scoped",
    nonce: fields.nonce,
    origin: fields.origin,
  });
  const challengeBytes = await sha256(utf8.encode(canonicalChange));
  return Object.freeze({
    approvalId: fields.approvalId,
    kind: "approval.deny_scoped",
    nonce: fields.nonce,
    origin: fields.origin,
    canonicalChange,
    challengeBytes,
    challengeB32: b64u(challengeBytes),
  });
}

const RESET_WRAPPED_KEY_FIELDS = Object.freeze(["credential_id", "prf_salt", "wrapped_vault_key"]);

/**
 * Strictly validates `wrapped_vault_keys` returned by `POST /v1/challenges`
 * for `vault.reset_enroll` under immutable operator-reset v5:
 * non-empty array of exact 3-field `{ credential_id, prf_salt, wrapped_vault_key }`
 * entries with canonical non-empty base64url values, zero `unwrap_key` or extra
 * metadata, and unique `credential_id`s.
 */
export function parseResetChallengeWrappedKeys(raw) {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new TypeError("reset challenge returned no unlocking PRF passkeys");
  }
  const seen = new Set();
  const out = [];
  for (const item of raw) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new TypeError("reset challenge wrapped_vault_keys entry must be an object");
    }
    const keys = Object.keys(item).sort();
    if (keys.length !== RESET_WRAPPED_KEY_FIELDS.length || keys.some((k, i) => k !== RESET_WRAPPED_KEY_FIELDS[i])) {
      throw new TypeError("reset challenge wrapped_vault_keys entry must carry exactly credential_id, prf_salt, wrapped_vault_key");
    }
    for (const k of RESET_WRAPPED_KEY_FIELDS) {
      const val = item[k];
      if (typeof val !== "string" || val.length === 0 || !/^[A-Za-z0-9_-]+$/.test(val)) {
        throw new TypeError(`reset challenge ${k} must be non-empty base64url`);
      }
      const decoded = fromB64u(val);
      if (decoded.length === 0 || b64u(decoded) !== val) {
        throw new TypeError(`reset challenge ${k} must be canonical base64url`);
      }
    }
    if (seen.has(item.credential_id)) {
      throw new TypeError("reset challenge wrapped_vault_keys contains duplicate credential_id");
    }
    seen.add(item.credential_id);
    out.push(Object.freeze({
      credential_id: item.credential_id,
      prf_salt: item.prf_salt,
      wrapped_vault_key: item.wrapped_vault_key,
    }));
  }
  return Object.freeze(out);
}

/**
 * Validates the complete Step B `POST /v1/actions` (`vault.reset_enroll`)
 * confirmation envelope against the submitted action and captured pending
 * authority (matching Proxy `vaultResetEnroll`).
 */
export function validateResetEnrollResponse(
  raw,
  { expectedVaultId, expectedDeviceId, expectedGeneration, expectedGlobalSignoutEpoch, expectedUiKeyBound = false },
) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new TypeError("reset confirmation must be a JSON object");
  }
  const wantGeneration = parseWireDecimal(expectedGeneration, { positive: true, label: "expectedGeneration" });
  const wantGlobalSignoutEpoch = parseWireDecimal(expectedGlobalSignoutEpoch, { positive: true, label: "expectedGlobalSignoutEpoch" });
  if (raw.ok !== true) {
    throw new TypeError("reset confirmation must carry ok: true");
  }
  if (typeof raw.vault_id !== "string" || !HEX64.test(raw.vault_id) || raw.vault_id !== expectedVaultId) {
    throw new TypeError("reset confirmation vault_id does not match submitted vault");
  }
  if (typeof raw.device_id !== "string" || raw.device_id !== expectedDeviceId) {
    throw new TypeError("reset confirmation device_id does not match submitted device");
  }
  if (typeof raw.vault_binding_id !== "string" || !/^[A-Za-z0-9_-]{21}[AQgw]$/.test(raw.vault_binding_id)) {
    throw new TypeError("reset confirmation vault_binding_id must be a B16 base64url token");
  }
  const bindingBytes = fromB64u(raw.vault_binding_id);
  if (bindingBytes.length !== 16 || b64u(bindingBytes) !== raw.vault_binding_id) {
    throw new TypeError("reset confirmation vault_binding_id must be canonical 16-byte base64url");
  }
  if (typeof raw.ui_key_bound !== "boolean") {
    throw new TypeError("reset confirmation must carry boolean ui_key_bound");
  }
  if (expectedUiKeyBound !== null && raw.ui_key_bound !== expectedUiKeyBound) {
    throw new TypeError("reset confirmation ui_key_bound mismatch");
  }
  if (raw.enforcement_mode !== "enforced") {
    throw new TypeError("reset confirmation must report enforcement_mode enforced");
  }
  const gotGeneration = parseWireDecimal(raw.enforcement_generation, { positive: true, label: "enforcement_generation" });
  if (gotGeneration !== wantGeneration) {
    throw new TypeError("reset confirmation enforcement_generation does not match captured pending generation");
  }
  if (raw.device_revocation_version !== "1") {
    throw new TypeError("reset confirmation must report initial device_revocation_version 1");
  }
  const gotGlobalSignoutEpoch = parseWireDecimal(raw.global_signout_epoch, { positive: true, label: "global_signout_epoch" });
  if (gotGlobalSignoutEpoch !== wantGlobalSignoutEpoch) {
    throw new TypeError("reset confirmation global_signout_epoch does not match captured pending epoch");
  }
  return Object.freeze({
    ok: true,
    vault_id: raw.vault_id,
    device_id: raw.device_id,
    vault_binding_id: raw.vault_binding_id,
    ui_key_bound: raw.ui_key_bound,
    enforcement_mode: raw.enforcement_mode,
    enforcement_generation: gotGeneration,
    device_revocation_version: raw.device_revocation_version,
    global_signout_epoch: gotGlobalSignoutEpoch,
  });
}

/**
 * Parses and strictly validates the nested `session_binding` tuple emitted by
 * Proxy `GET /v1/status` (`admin.go::status`), cross-checking duplicated
 * authority fields against top-level status and optionally matching
 * `device_id` to the local browser installation.
 *
 * Returns `null` only when `statusBody.session_binding` is absent or null.
 * Flat top-level `vault_binding_id` / `device_revocation_version` fields are
 * ignored.
 */
export function parseStatusSessionBinding(statusBody, { expectedDeviceId = null } = {}) {
  if (!statusBody || typeof statusBody !== "object" || Array.isArray(statusBody)) {
    throw new TypeError("status payload must be a JSON object");
  }
  const sb = statusBody.session_binding;
  if (sb === undefined || sb === null) return null;
  if (typeof sb !== "object" || Array.isArray(sb)) {
    throw new TypeError("status session_binding must be a JSON object");
  }
  const vaultId = assertHex64(sb.vault_id, "session_binding.vault_id");
  if (statusBody.vault_id !== vaultId) {
    throw new TypeError("session_binding.vault_id does not match status vault_id");
  }
  const deviceId = assertExactB64u(sb.device_id, 32, "session_binding.device_id");
  if (expectedDeviceId !== null && deviceId !== expectedDeviceId) {
    throw new TypeError("session_binding.device_id does not match local installation");
  }
  const vaultBindingId = assertExactB64u(sb.vault_binding_id, 16, "session_binding.vault_binding_id");
  if (typeof sb.ui_key_bound !== "boolean") {
    throw new TypeError("session_binding.ui_key_bound must be a boolean");
  }
  if (statusBody.ui_key_bound !== undefined && statusBody.ui_key_bound !== sb.ui_key_bound) {
    throw new TypeError("session_binding.ui_key_bound does not match status ui_key_bound");
  }
  const topGeneration = parseWireDecimal(statusBody.enforcement_generation, {
    positive: true,
    label: "enforcement_generation",
  });
  const enforcementGeneration = parseWireDecimal(sb.enforcement_generation, {
    positive: true,
    label: "session_binding.enforcement_generation",
  });
  if (enforcementGeneration !== topGeneration) {
    throw new TypeError("session_binding.enforcement_generation does not match status enforcement_generation");
  }
  const deviceRevocationVersion = parseWireDecimal(sb.device_revocation_version, {
    positive: true,
    label: "session_binding.device_revocation_version",
  });
  const topSignoutEpoch = parseWireDecimal(statusBody.global_signout_epoch, {
    positive: true,
    label: "global_signout_epoch",
  });
  const globalSignoutEpoch = parseWireDecimal(sb.global_signout_epoch, {
    positive: true,
    label: "session_binding.global_signout_epoch",
  });
  if (globalSignoutEpoch !== topSignoutEpoch) {
    throw new TypeError("session_binding.global_signout_epoch does not match status global_signout_epoch");
  }
  return Object.freeze({
    deviceId,
    vaultId,
    vaultBindingId,
    uiKeyBound: sb.ui_key_bound,
    enforcementGeneration,
    deviceRevocationVersion,
    globalSignoutEpoch,
  });
}
