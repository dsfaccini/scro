import { Schema } from "effect"

// UI-origin non-extractable ES384 (P-384/SHA-384) installation key (`K_ui`) in
// IndexedDB, R21 v12 Type C (`http_v1`) and Type D (`signin_start_v1`) proof
// builders, tab-isolated `sessionStorage` ceremony bindings, and enforced-mode
// downgrade guard. Strict TypeScript: zero `as`, zero `any`, zero `!`.

export const BROWSER_KEY_ALG = "ES384"
export const P384_RAW_PUBLIC_KEY_BYTES = 97
export const P384_SIGNATURE_BYTES = 96
export const EMPTY_BODY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

export const UI_KEY_DB_NAME = "scro-ui-device-keys"
export const UI_KEY_STORE_NAME = "keys"
export const UI_KEY_RECORD_ID = "primary"
export const SESSION_TOKEN_RECORD_ID = "cookie-free-session-token"

const PROOF_DOMAIN = "scro/v1/device-proof"
const HTTP_REQUEST_DOMAIN = "scro/v1/http-request"
const SIGNIN_HANDOFF_DOMAIN = "scro/v1/signin-handoff"
const SIGNIN_TX_PREFIX = "scro.r21.signin."

const HEX64 = /^[0-9a-f]{64}$/
const DECIMAL_NONNEG = /^(0|[1-9][0-9]*)$/
const DECIMAL_POS = /^[1-9][0-9]*$/
const utf8 = new TextEncoder()

export type GateProofPurpose =
  | "gate.read"
  | "gate.push_write"
  | "gate.push_narrow"
  | "gate.session_action"
  | "gate.signin_finish"

export const SessionBinding = Schema.Struct({
  gate_binding_id: Schema.String,
  vault_id: Schema.String,
  device_id: Schema.String,
  ui_device_id: Schema.String,
  enforcement_generation: Schema.String,
  device_revocation_version: Schema.String,
  global_signout_epoch: Schema.String,
})
export type SessionBinding = typeof SessionBinding.Type

export const R21SessionEnvelope = Schema.Struct({
  signedIn: Schema.Boolean,
  vaultUrl: Schema.NullOr(Schema.String),
  sessionTransport: Schema.optionalKey(Schema.Literals(["cookie", "header"])),
  vaultId: Schema.optionalKey(Schema.NullOr(Schema.String)),
  enforcementMode: Schema.optionalKey(
    Schema.NullOr(Schema.Literals(["uninitialized", "staged", "enforced", "fenced", "reset_pending"])),
  ),
  enforcementGeneration: Schema.optionalKey(Schema.NullOr(Schema.String)),
  sessionBinding: Schema.optionalKey(Schema.NullOr(SessionBinding)),
})
export type R21SessionEnvelope = typeof R21SessionEnvelope.Type

export const R21SignInStarted = Schema.Struct({
  nonce: Schema.String,
  vaultUrl: Schema.String,
  ceremony_id: Schema.optionalKey(Schema.String),
  gate_ceremony_mac: Schema.optionalKey(Schema.String),
  expires_at_s: Schema.optionalKey(Schema.String),
  vault_id: Schema.optionalKey(Schema.String),
  enforcement_generation: Schema.optionalKey(Schema.String),
  signinToken: Schema.optionalKey(Schema.String),
})
export type R21SignInStarted = typeof R21SignInStarted.Type

export const R21SignInFinishOk = Schema.Struct({
  ok: Schema.Literal(true),
  sessionBinding: Schema.optionalKey(Schema.NullOr(SessionBinding)),
  sessionToken: Schema.optionalKey(Schema.String),
})
export type R21SignInFinishOk = typeof R21SignInFinishOk.Type

const StoredSignInTxSchema = Schema.Struct({
  ceremony_id: Schema.String,
  signin_tx_binding_id: Schema.String,
  ui_bind_nonce_hash: Schema.String,
  vault_id: Schema.optionalKey(Schema.String),
  enforcement_generation: Schema.optionalKey(Schema.String),
  vault_origin: Schema.optionalKey(Schema.String),
  signinToken: Schema.optionalKey(Schema.String),
})
export type StoredSignInTx = typeof StoredSignInTxSchema.Type

export interface BrowserUiKeyRecord {
  readonly version: 1
  readonly alg: "ES384"
  readonly uiDeviceId: string
  readonly publicKeyB97: string
  readonly publicKeyRaw: Uint8Array
  readonly privateKey: CryptoKey
  readonly publicKey: CryptoKey
  readonly createdAt: string
}

const decodeStoredSignInTx = Schema.decodeUnknownOption(StoredSignInTxSchema)
const decodeR21SessionEnvelope = Schema.decodeUnknownOption(R21SessionEnvelope)

export function b64uEncode(bytes: Uint8Array): string {
  let bin = ""
  for (const byte of bytes) bin += String.fromCharCode(byte)
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

export function b64uDecode(encoded: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(encoded) || encoded.length % 4 === 1) {
    throw new TypeError("not base64url without padding")
  }
  const padded = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (encoded.length % 4)) % 4)
  const bin = atob(padded)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i)
  }
  return out
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
}

function nulJoin(parts: ReadonlyArray<string>): Uint8Array {
  const encoded = parts.map((p) => utf8.encode(p))
  const total = encoded.reduce((n, b) => n + b.length, 0) + Math.max(0, encoded.length - 1)
  const out = new Uint8Array(total)
  let at = 0
  for (let i = 0; i < encoded.length; i++) {
    if (i > 0) out[at++] = 0
    const chunk = encoded[i]
    if (chunk !== undefined) {
      out.set(chunk, at)
      at += chunk.length
    }
  }
  return out
}

function canonicalJsonObject(obj: Readonly<Record<string, string | number | boolean | null>>): string {
  const keys = Object.keys(obj).sort()
  const parts: Array<string> = []
  for (const key of keys) {
    const val = obj[key]
    if (val === undefined) continue
    parts.push(`${JSON.stringify(key)}:${JSON.stringify(val)}`)
  }
  return `{${parts.join(",")}}`
}

function assertDecimal(value: string, positive: boolean, label: string): string {
  const re = positive ? DECIMAL_POS : DECIMAL_NONNEG
  if (!re.test(value)) throw new TypeError(`${label}: expected decimal integer string`)
  if (BigInt(value) > 9223372036854775807n) throw new RangeError(`${label}: exceeds int64 max`)
  return value
}

function assertHex64(value: string, label: string): string {
  if (!HEX64.test(value)) throw new TypeError(`${label}: expected 64 lowercase hex digits`)
  return value
}

function assertExactB64u(value: string, expectedBytes: number, label: string): string {
  const decoded = b64uDecode(value)
  if (decoded.length !== expectedBytes || b64uEncode(decoded) !== value) {
    throw new TypeError(`${label}: expected canonical ${expectedBytes}-byte base64url`)
  }
  return value
}

export function freshNonce16(): string {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return b64uEncode(bytes)
}

export function nowTimestampS(nowMs: number = Date.now()): string {
  return String(Math.floor(nowMs / 1000))
}

async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength)
  copy.set(data)
  const digest = await crypto.subtle.digest("SHA-256", copy)
  return new Uint8Array(digest)
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  return toHex(await sha256Bytes(data))
}

export async function bodySha256Hex(rawBody: string): Promise<string> {
  if (rawBody.length === 0) return EMPTY_BODY_SHA256
  return sha256Hex(utf8.encode(rawBody))
}

export async function computeUiBindNonceHash(uiBindNonce: string): Promise<string> {
  if (uiBindNonce.length === 0) return ""
  return b64uEncode(await sha256Bytes(utf8.encode(uiBindNonce)))
}

export async function computeHandoffBindingId(
  ceremonyId: string,
  code: string,
  signinTxBindingId: string,
): Promise<string> {
  assertExactB64u(ceremonyId, 16, "ceremonyId")
  assertExactB64u(signinTxBindingId, 16, "signinTxBindingId")
  const codeHash = b64uEncode(await sha256Bytes(utf8.encode(code)))
  return b64uEncode(await sha256Bytes(nulJoin([SIGNIN_HANDOFF_DOMAIN, ceremonyId, codeHash, signinTxBindingId])))
}

export async function computeHttpRequestDigest(
  method: string,
  pathAndQuery: string,
  rawBody: string = "",
): Promise<string> {
  const bodyHash = await bodySha256Hex(rawBody)
  return sha256Hex(nulJoin([HTTP_REQUEST_DOMAIN, method.toUpperCase(), pathAndQuery, bodyHash]))
}

export function buildGateMessage2(input: {
  readonly purpose: GateProofPurpose
  readonly uiOrigin: string
  readonly vaultOrigin: string
  readonly vaultId: string
  readonly enforcementGeneration: string
  readonly deviceRevocationVersion: string
  readonly globalSignoutEpoch: string
  readonly sessionBindingId: string
  readonly requestDigest: string
  readonly keyId: string
  readonly timestampS: string
  readonly requestNonce: string
}): Uint8Array {
  assertHex64(input.vaultId, "vaultId")
  const gen = assertDecimal(input.enforcementGeneration, false, "enforcementGeneration")
  const rev = assertDecimal(input.deviceRevocationVersion, false, "deviceRevocationVersion")
  const epoch = assertDecimal(input.globalSignoutEpoch, false, "globalSignoutEpoch")
  const bindingBytes = b64uDecode(input.sessionBindingId)
  if (
    (bindingBytes.length !== 16 && bindingBytes.length !== 32) ||
    b64uEncode(bindingBytes) !== input.sessionBindingId
  ) {
    throw new TypeError("sessionBindingId: expected B16 or B32")
  }
  assertHex64(input.requestDigest, "requestDigest")
  assertExactB64u(input.keyId, 32, "keyId")
  const ts = assertDecimal(input.timestampS, true, "timestampS")
  assertExactB64u(input.requestNonce, 16, "requestNonce")
  return nulJoin([
    PROOF_DOMAIN,
    BROWSER_KEY_ALG,
    input.purpose,
    input.uiOrigin,
    input.vaultOrigin,
    input.vaultId,
    gen,
    rev,
    epoch,
    input.sessionBindingId,
    input.requestDigest,
    input.keyId,
    ts,
    input.requestNonce,
  ])
}

export function buildGateMessage3(input: {
  readonly uiOrigin: string
  readonly vaultOrigin: string
  readonly ceremonyId: string
  readonly signinTxBindingId: string
  readonly uiBindNonceHash: string
  readonly uiDeviceId: string
  readonly timestampS: string
  readonly clientNonce: string
}): Uint8Array {
  assertExactB64u(input.ceremonyId, 16, "ceremonyId")
  assertExactB64u(input.signinTxBindingId, 16, "signinTxBindingId")
  if (input.uiBindNonceHash.length > 0) {
    assertExactB64u(input.uiBindNonceHash, 32, "uiBindNonceHash")
  }
  assertExactB64u(input.uiDeviceId, 32, "uiDeviceId")
  const ts = assertDecimal(input.timestampS, true, "timestampS")
  assertExactB64u(input.clientNonce, 16, "clientNonce")
  return nulJoin([
    PROOF_DOMAIN,
    BROWSER_KEY_ALG,
    "gate.signin_start",
    input.uiOrigin,
    input.vaultOrigin,
    input.ceremonyId,
    input.signinTxBindingId,
    input.uiBindNonceHash,
    input.uiDeviceId,
    ts,
    input.clientNonce,
  ])
}

async function signES384(privateKey: CryptoKey, messageBytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(messageBytes.byteLength)
  copy.set(messageBytes)
  const sigBuf = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-384" }, privateKey, copy)
  const sig = new Uint8Array(sigBuf)
  if (sig.length !== P384_SIGNATURE_BYTES) {
    throw new Error(`unexpected ES384 signature length ${sig.length}`)
  }
  return b64uEncode(sig)
}

export interface SignInStartBody {
  readonly alg: "ES384"
  readonly ceremony_id: string
  readonly signin_tx_binding_id: string
  readonly ui_bind_nonce_hash: string
  readonly ui_device_public_key: string
  readonly ui_key_proof: string
  readonly timestamp_s: string
  readonly client_nonce: string
}

/** Build the Type D (`signin_start_v1`) body for `POST /api/signin/start`. */
export async function signSignInStartBody(
  key: BrowserUiKeyRecord,
  input: {
    readonly uiOrigin: string
    readonly vaultOrigin: string
    readonly ceremonyId?: string
    readonly signinTxBindingId?: string
    readonly uiBindNonceHash?: string
    readonly timestampS?: string
    readonly clientNonce?: string
  },
): Promise<SignInStartBody> {
  const ceremonyId = input.ceremonyId ?? freshNonce16()
  const signinTxBindingId = input.signinTxBindingId ?? freshNonce16()
  const uiBindNonceHash = input.uiBindNonceHash ?? ""
  const timestampS = input.timestampS ?? nowTimestampS()
  const clientNonce = input.clientNonce ?? freshNonce16()
  const msg = buildGateMessage3({
    uiOrigin: input.uiOrigin,
    vaultOrigin: input.vaultOrigin,
    ceremonyId,
    signinTxBindingId,
    uiBindNonceHash,
    uiDeviceId: key.uiDeviceId,
    timestampS,
    clientNonce,
  })
  const proof = await signES384(key.privateKey, msg)
  return {
    alg: BROWSER_KEY_ALG,
    ceremony_id: ceremonyId,
    signin_tx_binding_id: signinTxBindingId,
    ui_bind_nonce_hash: uiBindNonceHash,
    ui_device_public_key: key.publicKeyB97,
    ui_key_proof: proof,
    timestamp_s: timestampS,
    client_nonce: clientNonce,
  }
}

/** Build the Type C (`http_v1`) `X-Scro-Device-Proof` header value for Gate HTTP calls. */
export async function signGateHttpHeader(
  key: BrowserUiKeyRecord,
  input: {
    readonly purpose: GateProofPurpose
    readonly uiOrigin: string
    readonly vaultOrigin: string
    readonly vaultId: string
    readonly method: string
    readonly pathAndQuery: string
    readonly rawBody?: string
    readonly enforcementGeneration: string
    readonly deviceRevocationVersion: string
    readonly globalSignoutEpoch: string
    readonly sessionBindingId: string
    readonly deviceId: string | null
    readonly timestampS?: string
    readonly requestNonce?: string
  },
): Promise<string> {
  const timestampS = input.timestampS ?? nowTimestampS()
  const requestNonce = input.requestNonce ?? freshNonce16()
  const requestDigest = await computeHttpRequestDigest(input.method, input.pathAndQuery, input.rawBody ?? "")
  const msg = buildGateMessage2({
    purpose: input.purpose,
    uiOrigin: input.uiOrigin,
    vaultOrigin: input.vaultOrigin,
    vaultId: input.vaultId,
    enforcementGeneration: input.enforcementGeneration,
    deviceRevocationVersion: input.deviceRevocationVersion,
    globalSignoutEpoch: input.globalSignoutEpoch,
    sessionBindingId: input.sessionBindingId,
    requestDigest,
    keyId: key.uiDeviceId,
    timestampS,
    requestNonce,
  })
  const signature = await signES384(key.privateKey, msg)
  const envelope = canonicalJsonObject({
    alg: BROWSER_KEY_ALG,
    device_id: input.deviceId,
    device_revocation_version: input.deviceRevocationVersion,
    enforcement_generation: input.enforcementGeneration,
    format: "http_v1",
    global_signout_epoch: input.globalSignoutEpoch,
    key_id: key.uiDeviceId,
    purpose: input.purpose,
    request_nonce: requestNonce,
    session_binding_id: input.sessionBindingId,
    signature,
    timestamp_s: timestampS,
    v: 1,
  })
  return b64uEncode(utf8.encode(envelope))
}

/** Classify a Gate HTTP route to its exact v12 proof purpose, or `null` when bootstrap/unauthenticated. */
export function gateProofPurpose(method: string, pathAndQuery: string): GateProofPurpose | null {
  const upper = method.toUpperCase()
  const pathname = pathAndQuery.split("?")[0] ?? pathAndQuery
  if (pathname === "/api/session" || pathname === "/api/health" || pathname === "/api/signin/start" || pathname === "/api/logout") {
    return null
  }
  if (upper === "POST" && pathname === "/api/signin/finish") return "gate.signin_finish"
  if (upper === "POST" && pathname === "/api/push/apns/v1/waiting") return "gate.read"
  if (
    upper === "POST" &&
    (pathname === "/api/push/subscribe" || pathname === "/api/push/apns" || pathname === "/api/push/apns/v1/registration")
  ) {
    return "gate.push_write"
  }
  if (
    upper === "POST" &&
    (pathname === "/api/push/muted" ||
      pathname === "/api/push/unsubscribe" ||
      pathname === "/api/push/apns/muted" ||
      pathname === "/api/push/apns/unregister" ||
      pathname === "/api/push/apns/v1/muted" ||
      pathname === "/api/push/apns/v1/unregister" ||
      pathname === "/api/push/devices/stop")
  ) {
    return "gate.push_narrow"
  }
  if (upper === "GET" && pathname.startsWith("/api/")) return "gate.read"
  if (upper === "POST" && pathname.startsWith("/api/")) return "gate.session_action"
  return null
}

// ---- Non-extractable ES384 K_ui IndexedDB storage ----

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function isCryptoKey(value: unknown): value is CryptoKey {
  return typeof CryptoKey !== "undefined" && value instanceof CryptoKey
}

function validateStoredUiKey(value: unknown): BrowserUiKeyRecord | null {
  if (!isRecord(value)) return null
  if (value["version"] !== 1 || value["alg"] !== BROWSER_KEY_ALG) return null
  const uiDeviceId = value["uiDeviceId"]
  const publicKeyB97 = value["publicKeyB97"]
  const publicKeyRaw = value["publicKeyRaw"]
  const privateKey = value["privateKey"]
  const publicKey = value["publicKey"]
  const createdAt = value["createdAt"]
  if (
    typeof uiDeviceId !== "string" ||
    typeof publicKeyB97 !== "string" ||
    !(publicKeyRaw instanceof Uint8Array) ||
    publicKeyRaw.length !== P384_RAW_PUBLIC_KEY_BYTES ||
    publicKeyRaw[0] !== 0x04 ||
    !isCryptoKey(privateKey) ||
    !isCryptoKey(publicKey) ||
    typeof createdAt !== "string"
  ) {
    return null
  }
  return {
    version: 1,
    alg: BROWSER_KEY_ALG,
    uiDeviceId,
    publicKeyB97,
    publicKeyRaw,
    privateKey,
    publicKey,
    createdAt,
  }
}

export async function generateUiDeviceKey(): Promise<BrowserUiKeyRecord> {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, ["sign", "verify"])
  const publicKeyRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey))
  if (publicKeyRaw.length !== P384_RAW_PUBLIC_KEY_BYTES || publicKeyRaw[0] !== 0x04) {
    throw new Error("invalid generated P-384 public key")
  }
  const publicKeyB97 = b64uEncode(publicKeyRaw)
  const uiDeviceId = b64uEncode(await sha256Bytes(publicKeyRaw))
  return {
    version: 1,
    alg: BROWSER_KEY_ALG,
    uiDeviceId,
    publicKeyB97,
    publicKeyRaw,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    createdAt: new Date().toISOString(),
  }
}

function openUiKeyDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("IndexedDB is unavailable"))
      return
    }
    const req = indexedDB.open(UI_KEY_DB_NAME, 1)
    req.onupgradeneeded = () => {
      const db = req.result
      if (!db.objectStoreNames.contains(UI_KEY_STORE_NAME)) {
        db.createObjectStore(UI_KEY_STORE_NAME)
      }
    }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error ?? new Error("failed to open UI device key database"))
  })
}

function awaitIdb<T>(req: IDBRequest<T>): Promise<unknown> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error ?? new Error("IndexedDB request failed"))
  })
}

function awaitIdbTransaction(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve()
    tx.onerror = () => reject(tx.error ?? new Error("IndexedDB transaction failed"))
    tx.onabort = () => reject(tx.error ?? new Error("IndexedDB transaction aborted"))
  })
}

/** Read existing `K_ui` from UI-origin IndexedDB without generating a new one. */
export async function loadUiDeviceKey(): Promise<BrowserUiKeyRecord | null> {
  const db = await openUiKeyDb()
  try {
    const tx = db.transaction(UI_KEY_STORE_NAME, "readonly")
    const raw: unknown = await awaitIdb(tx.objectStore(UI_KEY_STORE_NAME).get(UI_KEY_RECORD_ID))
    return validateStoredUiKey(raw)
  } finally {
    db.close()
  }
}

/** Load existing `K_ui` or create and persist a new non-extractable ES384 key in IndexedDB. */
export async function ensureUiDeviceKey(): Promise<BrowserUiKeyRecord> {
  const existing = await loadUiDeviceKey()
  if (existing !== null) return existing
  const created = await generateUiDeviceKey()
  const db = await openUiKeyDb()
  try {
    const tx = db.transaction(UI_KEY_STORE_NAME, "readwrite")
    await awaitIdb(tx.objectStore(UI_KEY_STORE_NAME).put(created, UI_KEY_RECORD_ID))
    return created
  } finally {
    db.close()
  }
}

export async function clearUiDeviceKey(): Promise<void> {
  const db = await openUiKeyDb()
  try {
    const tx = db.transaction(UI_KEY_STORE_NAME, "readwrite")
    await awaitIdb(tx.objectStore(UI_KEY_STORE_NAME).delete(UI_KEY_RECORD_ID))
  } finally {
    db.close()
  }
}

// ---- Origin-scoped cookie-free session token storage (IndexedDB + in-memory fallback) ----

let memoryCookieFreeSessionToken: string | null = null

let pendingCookieFreeTokenOp: Promise<void> = Promise.resolve()

export async function loadCookieFreeSessionToken(): Promise<string | null> {
  await pendingCookieFreeTokenOp
  if (typeof indexedDB === "undefined") {
    return memoryCookieFreeSessionToken
  }
  try {
    const db = await openUiKeyDb()
    try {
      const tx = db.transaction(UI_KEY_STORE_NAME, "readonly")
      const raw: unknown = await awaitIdb(tx.objectStore(UI_KEY_STORE_NAME).get(SESSION_TOKEN_RECORD_ID))
      const token = typeof raw === "string" && raw.length > 0 ? raw : null
      memoryCookieFreeSessionToken = token
      return token
    } finally {
      db.close()
    }
  } catch {
    return null
  }
}

export async function saveCookieFreeSessionToken(token: string): Promise<void> {
  const next = pendingCookieFreeTokenOp.then(async () => {
    if (typeof indexedDB === "undefined") {
      memoryCookieFreeSessionToken = token
      return
    }
    const db = await openUiKeyDb()
    try {
      const tx = db.transaction(UI_KEY_STORE_NAME, "readwrite")
      const txDone = awaitIdbTransaction(tx)
      txDone.catch(() => undefined)
      await awaitIdb(tx.objectStore(UI_KEY_STORE_NAME).put(token, SESSION_TOKEN_RECORD_ID))
      await txDone
      memoryCookieFreeSessionToken = token
    } finally {
      db.close()
    }
  })
  pendingCookieFreeTokenOp = next.catch(() => undefined)
  await next
}

/**
 * Compare-and-delete the stored cookie-free session token only when it matches
 * `expectedToken`. A tokenless request (`null`, `undefined`, or `""`) never
 * retires a stored token.
 */
export async function clearCookieFreeSessionTokenIfMatches(
  expectedToken: string | null | undefined,
): Promise<boolean> {
  if (expectedToken === null || expectedToken === undefined || expectedToken === "") {
    return false
  }
  const next = pendingCookieFreeTokenOp.then(async (): Promise<boolean> => {
    if (typeof indexedDB === "undefined") {
      if (memoryCookieFreeSessionToken === expectedToken) {
        memoryCookieFreeSessionToken = null
        return true
      }
      return false
    }
    const db = await openUiKeyDb()
    try {
      const tx = db.transaction(UI_KEY_STORE_NAME, "readwrite")
      const txDone = awaitIdbTransaction(tx)
      txDone.catch(() => undefined)
      const store = tx.objectStore(UI_KEY_STORE_NAME)
      const deleted = await new Promise<boolean>((resolve, reject) => {
        const getReq = store.get(SESSION_TOKEN_RECORD_ID)
        getReq.onerror = () => reject(getReq.error ?? new Error("IndexedDB request failed"))
        getReq.onsuccess = () => {
          if (getReq.result !== expectedToken) {
            resolve(false)
            return
          }
          const delReq = store.delete(SESSION_TOKEN_RECORD_ID)
          delReq.onerror = () => reject(delReq.error ?? new Error("IndexedDB delete failed"))
          delReq.onsuccess = () => resolve(true)
        }
      })
      await txDone
      if (deleted && memoryCookieFreeSessionToken === expectedToken) {
        memoryCookieFreeSessionToken = null
      }
      return deleted
    } finally {
      db.close()
    }
  })
  pendingCookieFreeTokenOp = next.then(
    () => undefined,
    () => undefined,
  )
  return await next
}

export async function clearCookieFreeSessionToken(): Promise<void> {
  const next = pendingCookieFreeTokenOp.then(async () => {
    if (typeof indexedDB === "undefined") {
      memoryCookieFreeSessionToken = null
      return
    }
    try {
      const db = await openUiKeyDb()
      try {
        const tx = db.transaction(UI_KEY_STORE_NAME, "readwrite")
        const txDone = awaitIdbTransaction(tx)
        txDone.catch(() => undefined)
        await awaitIdb(tx.objectStore(UI_KEY_STORE_NAME).delete(SESSION_TOKEN_RECORD_ID))
        await txDone
        memoryCookieFreeSessionToken = null
      } finally {
        db.close()
      }
    } catch {
      // Ignore IndexedDB unavailability during cleanup.
    }
  })
  pendingCookieFreeTokenOp = next.catch(() => undefined)
  await next
}

// ---- Tab-isolated sessionStorage ceremony binding ----

export function saveSignInTx(tx: StoredSignInTx): void {
  try {
    sessionStorage.setItem(`${SIGNIN_TX_PREFIX}${tx.ceremony_id}`, JSON.stringify(tx))
  } catch {
    // Storage unavailable: sign-in finish will report missing binding.
  }
}

export function loadSignInTx(ceremonyId: string): StoredSignInTx | null {
  try {
    const raw = sessionStorage.getItem(`${SIGNIN_TX_PREFIX}${ceremonyId}`)
    if (raw === null) return null
    const parsed: unknown = JSON.parse(raw)
    const decoded = decodeStoredSignInTx(parsed)
    return decoded._tag === "Some" ? decoded.value : null
  } catch {
    return null
  }
}

export function clearSignInTx(ceremonyId: string): void {
  try {
    sessionStorage.removeItem(`${SIGNIN_TX_PREFIX}${ceremonyId}`)
  } catch {
    // Ignore storage cleanup error.
  }
}

// ---- Fragment parsing & enforced->staged downgrade guard ----

export function parseUiBindFragment(hash: string): { readonly uiBindNonce: string; readonly deviceId: string } | null {
  if (!hash.startsWith("#")) return null
  const params = new URLSearchParams(hash.slice(1))
  const uiBindNonce = params.get("bind")
  const deviceId = params.get("device")
  if (uiBindNonce === null || deviceId === null) return null
  try {
    assertExactB64u(uiBindNonce, 16, "uiBindNonce")
    assertExactB64u(deviceId, 32, "deviceId")
    return { uiBindNonce, deviceId }
  } catch {
    return null
  }
}

export function parseSignInReturnFragment(
  hash: string,
): { readonly code: string; readonly ceremonyId: string | null } | null {
  if (!hash.startsWith("#")) return null
  const params = new URLSearchParams(hash.slice(1))
  const code = params.get("code")
  if (code === null || !/^[A-Za-z0-9_-]+$/.test(code)) return null
  const ceremony = params.get("ceremony")
  if (ceremony !== null) {
    try {
      assertExactB64u(ceremony, 16, "ceremony")
      return { code, ceremonyId: ceremony }
    } catch {
      return null
    }
  }
  return { code, ceremonyId: null }
}

const ENFORCED_GEN_PREFIX = "scro.r21.enforced_gen."
const seenEnforcedGen = new Map<string, bigint>()

export class EnforcementDowngradeError extends Error {
  readonly code = "enforcement_downgrade_refused"
  constructor(vaultId: string, prevGen: string, mode: string, nextGen: string) {
    super(`Refused enforcement downgrade for vault ${vaultId} from generation ${prevGen} to ${mode} ${nextGen}.`)
  }
}

function readPersistedEnforcedGen(vaultId: string): bigint | undefined {
  const mem = seenEnforcedGen.get(vaultId)
  let stored: bigint | undefined
  try {
    if (typeof localStorage !== "undefined") {
      const raw = localStorage.getItem(`${ENFORCED_GEN_PREFIX}${vaultId}`)
      if (raw !== null && DECIMAL_POS.test(raw)) {
        stored = BigInt(raw)
      }
    }
  } catch {
    // Storage unavailable; fall back to in-memory map.
  }
  if (mem !== undefined && stored !== undefined) return mem > stored ? mem : stored
  return mem ?? stored
}

function persistEnforcedGen(vaultId: string, gen: bigint): void {
  seenEnforcedGen.set(vaultId, gen)
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(`${ENFORCED_GEN_PREFIX}${vaultId}`, gen.toString())
    }
  } catch {
    // Ignore storage persistence errors.
  }
}

export function observeGateEnforcement(vaultId: string, mode: string, genStr: string): void {
  if (!DECIMAL_NONNEG.test(genStr)) return
  const gen = BigInt(genStr)
  const prev = readPersistedEnforcedGen(vaultId)
  if (prev !== undefined) {
    if (mode === "staged" || mode === "uninitialized" || gen === 0n || (mode === "enforced" && gen < prev)) {
      throw new EnforcementDowngradeError(vaultId, prev.toString(), mode, genStr)
    }
    if (mode === "enforced" && gen > prev) {
      persistEnforcedGen(vaultId, gen)
    }
    return
  }
  if (mode === "enforced" && gen >= 1n) {
    persistEnforcedGen(vaultId, gen)
  }
}

export function observeGateBinding(binding: SessionBinding): void {
  observeGateEnforcement(binding.vault_id, "enforced", binding.enforcement_generation)
}

function envelopeEnforcementTriple(env: R21SessionEnvelope): {
  readonly vaultId: string
  readonly mode: string
  readonly genStr: string
} | null {
  const vaultId = env.sessionBinding?.vault_id ?? env.vaultId ?? null
  const mode = env.enforcementMode ?? (env.sessionBinding !== undefined && env.sessionBinding !== null ? "enforced" : null)
  const genStr = env.sessionBinding?.enforcement_generation ?? env.enforcementGeneration ?? null
  if (vaultId === null || mode === null || genStr === null) return null
  return { vaultId, mode, genStr }
}

/** Pure decode of a Gate `/api/session` envelope without persisting any enforcement floor. */
export function parseGateSessionEnvelope(body: unknown): R21SessionEnvelope | null {
  const decoded = decodeR21SessionEnvelope(body)
  return decoded._tag === "None" ? null : decoded.value
}

/**
 * Pure read-only downgrade check against already-persisted enforcement floors.
 * Throws `EnforcementDowngradeError` on downgrade without writing `seenEnforcedGen`
 * or `localStorage`, so a rejected late candidate has zero authority-publication
 * side effects.
 */
export function checkGateSessionEnvelopeDowngrade(env: R21SessionEnvelope): void {
  const triple = envelopeEnforcementTriple(env)
  if (triple === null || !DECIMAL_NONNEG.test(triple.genStr)) return
  const prev = readPersistedEnforcedGen(triple.vaultId)
  if (prev === undefined) return
  const gen = BigInt(triple.genStr)
  if (
    triple.mode === "staged" ||
    triple.mode === "uninitialized" ||
    gen === 0n ||
    (triple.mode === "enforced" && gen < prev)
  ) {
    throw new EnforcementDowngradeError(triple.vaultId, prev.toString(), triple.mode, triple.genStr)
  }
}

export function observeGateSessionEnvelope(body: unknown): R21SessionEnvelope | null {
  const env = parseGateSessionEnvelope(body)
  if (env === null) return null
  const triple = envelopeEnforcementTriple(env)
  if (triple !== null) {
    observeGateEnforcement(triple.vaultId, triple.mode, triple.genStr)
  }
  return env
}
