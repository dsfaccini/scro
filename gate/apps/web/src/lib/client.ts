import { Schema } from "effect"
import { ApiErrorBody, DraftCreated, SessionStatus } from "./api"
import { isCookieFreeOriginUrl } from "./cookie-free"
import {
  EnforcementDowngradeError,
  type R21SessionEnvelope,
  R21SignInFinishOk,
  R21SignInStarted,
  type SessionBinding,
  checkGateSessionEnvelopeDowngrade,
  clearCookieFreeSessionTokenIfMatches,
  clearSignInTx,
  computeHandoffBindingId,
  computeUiBindNonceHash,
  ensureUiDeviceKey,
  gateProofPurpose,
  loadCookieFreeSessionToken,
  loadSignInTx,
  loadUiDeviceKey,
  observeGateBinding,
  observeGateSessionEnvelope,
  parseGateSessionEnvelope,
  saveCookieFreeSessionToken,
  saveSignInTx,
  signGateHttpHeader,
  signSignInStartBody,
} from "./device-proof"

// Browser-side calls to the web API. Responses are decoded, never trusted.
// When the server advertises an R21 `sessionBinding`, protected Gate calls
// carry a fresh request-bound ES384 `X-Scro-Device-Proof` (`http_v1`).

const decodeError = Schema.decodeUnknownOption(ApiErrorBody)
const AuthConflictCode = Schema.Struct({
  code: Schema.optionalKey(Schema.String),
  error: Schema.optionalKey(Schema.String),
})
const decodeAuthConflict = Schema.decodeUnknownOption(AuthConflictCode)
const REVOCATION_CONFLICT_RE = /device_revoked|session_ended|enforcement_generation_mismatch|global_signout/i
const CLIENT_PROOF_ERROR_RE = /device_proof_required|proof_expired|proof_replayed|device_proof_invalid/i

interface EnvelopeAuthority {
  readonly present: boolean
  readonly vaultId: string | null | undefined
  readonly enforcementMode: R21SessionEnvelope["enforcementMode"]
  readonly enforcementGeneration: string | null | undefined
}

interface AuthoritySnapshot {
  readonly epoch: number
  readonly resetEpoch: number
  readonly observed: boolean
  readonly signedIn: boolean | null
  readonly binding: SessionBinding | null
  readonly boundToken: string | null
  readonly envelopeAuthority: EnvelopeAuthority
  readonly vaultOrigin: string | null
  readonly vaultUrl: string | null
}

interface SessionAuthorityTuple {
  readonly signedIn: boolean | null
  readonly binding: SessionBinding | null
  readonly boundToken: string | null
  readonly envelopeAuthority: EnvelopeAuthority
  readonly vaultOrigin: string | null
  readonly vaultUrl: string | null
}

interface ResolvedVaultUrl {
  readonly url: string
  readonly snap: AuthoritySnapshot
}

const ABSENT_ENVELOPE_AUTHORITY: EnvelopeAuthority = {
  present: false,
  vaultId: undefined,
  enforcementMode: undefined,
  enforcementGeneration: undefined,
}

const EMPTY_AUTHORITY: SessionAuthorityTuple = {
  signedIn: null,
  binding: null,
  boundToken: null,
  envelopeAuthority: ABSENT_ENVELOPE_AUTHORITY,
  vaultOrigin: null,
  vaultUrl: null,
}

let activeSignedIn: boolean | null = null
let activeBinding: SessionBinding | null = null
let activeBoundToken: string | null = null
let activeEnvelopeAuthority: EnvelopeAuthority = ABSENT_ENVELOPE_AUTHORITY
let activeVaultOrigin: string | null = null
let activeVaultUrl: string | null = null
let authorityObserved = false
let sessionEpoch = 0
let authorityResetEpoch = 0
let sessionBootstrapInFlight: {
  readonly initEpoch: number
  readonly initResetEpoch: number
  readonly initObserved: boolean
  readonly initToken: string | null
  readonly promise: Promise<number | null>
} | null = null
let vaultUrlRead: { readonly initEpoch: number; readonly promise: Promise<ResolvedVaultUrl> } | undefined

function sameSessionBinding(a: SessionBinding | null, b: SessionBinding | null): boolean {
  if (a === b) return true
  if (a === null || b === null) return false
  return (
    a.gate_binding_id === b.gate_binding_id &&
    a.vault_id === b.vault_id &&
    a.device_id === b.device_id &&
    a.ui_device_id === b.ui_device_id &&
    a.enforcement_generation === b.enforcement_generation &&
    a.device_revocation_version === b.device_revocation_version &&
    a.global_signout_epoch === b.global_signout_epoch
  )
}

function sameEnvelopeAuthority(a: EnvelopeAuthority, b: EnvelopeAuthority): boolean {
  return (
    a.present === b.present &&
    a.vaultId === b.vaultId &&
    a.enforcementMode === b.enforcementMode &&
    a.enforcementGeneration === b.enforcementGeneration
  )
}

function sameAuthorityTuple(a: SessionAuthorityTuple, b: SessionAuthorityTuple): boolean {
  return (
    a.signedIn === b.signedIn &&
    a.boundToken === b.boundToken &&
    a.vaultOrigin === b.vaultOrigin &&
    a.vaultUrl === b.vaultUrl &&
    sameEnvelopeAuthority(a.envelopeAuthority, b.envelopeAuthority) &&
    sameSessionBinding(a.binding, b.binding)
  )
}

function currentAuthorityTuple(): SessionAuthorityTuple {
  return {
    signedIn: activeSignedIn,
    binding: activeBinding,
    boundToken: activeBoundToken,
    envelopeAuthority: activeEnvelopeAuthority,
    vaultOrigin: activeVaultOrigin,
    vaultUrl: activeVaultUrl,
  }
}

function captureSnapshot(): AuthoritySnapshot {
  return {
    epoch: sessionEpoch,
    resetEpoch: authorityResetEpoch,
    observed: authorityObserved,
    signedIn: activeSignedIn,
    binding: activeBinding,
    boundToken: activeBoundToken,
    envelopeAuthority: activeEnvelopeAuthority,
    vaultOrigin: activeVaultOrigin,
    vaultUrl: activeVaultUrl,
  }
}

function isSnapshotCurrent(snap: AuthoritySnapshot): boolean {
  return (
    snap.epoch === sessionEpoch &&
    snap.resetEpoch === authorityResetEpoch &&
    snap.observed === authorityObserved &&
    sameAuthorityTuple(snap, currentAuthorityTuple())
  )
}

function isProtectedSnapshotCurrent(snap: AuthoritySnapshot): boolean {
  if (isSnapshotCurrent(snap)) return true
  // Right after finishBoundSignIn(), enforced protected calls already hold
  // (binding, boundToken, envelopeAuthority, vaultOrigin) before the first /api/session
  // read confirms it and hydrates vaultUrl for the exact same session authority.
  return (
    !snap.observed &&
    authorityObserved &&
    snap.resetEpoch === authorityResetEpoch &&
    snap.binding !== null &&
    snap.boundToken === activeBoundToken &&
    snap.vaultOrigin !== null &&
    (snap.vaultUrl === null || snap.vaultUrl === activeVaultUrl) &&
    activeSignedIn === true &&
    snap.vaultOrigin === activeVaultOrigin &&
    sameEnvelopeAuthority(snap.envelopeAuthority, activeEnvelopeAuthority) &&
    sameSessionBinding(snap.binding, activeBinding)
  )
}

const isCookieFreeOrigin = (): boolean => {
  if (typeof window === "undefined") return false
  return isCookieFreeOriginUrl(window.location.origin)
}

const isSessionHeaderPath = (path: string): boolean => {
  const pathname = path.split("?")[0] ?? path
  return pathname !== "/api/health" && pathname !== "/api/signin/start" && pathname !== "/api/signin/finish"
}

interface SessionAuthHeaders {
  readonly headers: Record<string, string>
  readonly sessionToken: string | null
}

const EMPTY_SESSION_AUTH: SessionAuthHeaders = { headers: {}, sessionToken: null }

async function readSessionAuthHeaders(): Promise<SessionAuthHeaders> {
  if (!isCookieFreeOrigin()) return EMPTY_SESSION_AUTH
  const token = await loadCookieFreeSessionToken()
  if (token === null || token === "") return EMPTY_SESSION_AUTH
  return { headers: { "X-Scro-Session": token }, sessionToken: token }
}

export function clearSessionBinding(retire?: { readonly token: string | null }): void {
  sessionEpoch += 1
  authorityResetEpoch += 1
  authorityObserved = false
  activeSignedIn = null
  activeBinding = null
  activeBoundToken = null
  activeEnvelopeAuthority = ABSENT_ENVELOPE_AUTHORITY
  activeVaultUrl = null
  sessionBootstrapInFlight = null
  vaultUrlRead = undefined
  if (isCookieFreeOrigin() && retire !== undefined) {
    void clearCookieFreeSessionTokenIfMatches(retire.token).catch(() => undefined)
  }
}

function resolveSessionTupleFromEnvelope(
  env: R21SessionEnvelope,
  fallback: SessionAuthorityTuple,
  requestToken: string | null = null,
): SessionAuthorityTuple {
  let nextOrigin: string | null = fallback.vaultOrigin
  let nextVaultUrl: string | null = fallback.vaultUrl
  if (env.vaultUrl === null) {
    nextOrigin = null
    nextVaultUrl = null
  } else {
    try {
      nextOrigin = new URL(env.vaultUrl).origin
      nextVaultUrl = env.vaultUrl
    } catch {
      // Ignore malformed vaultUrl; schema checks cover navigation.
    }
  }
  let nextBinding: SessionBinding | null = fallback.binding
  if (!env.signedIn) {
    nextBinding = null
  } else if (env.sessionBinding !== undefined) {
    nextBinding = env.sessionBinding
  }
  const nextBoundToken = isCookieFreeOrigin() && env.signedIn ? requestToken : null
  const hasEnvelopeAuthority =
    env.vaultId !== undefined || env.enforcementMode !== undefined || env.enforcementGeneration !== undefined
  const nextEnvelopeAuthority: EnvelopeAuthority = hasEnvelopeAuthority
    ? {
        present: true,
        vaultId: env.vaultId,
        enforcementMode: env.enforcementMode,
        enforcementGeneration: env.enforcementGeneration,
      }
    : ABSENT_ENVELOPE_AUTHORITY
  return {
    signedIn: env.signedIn,
    binding: nextBinding,
    boundToken: nextBoundToken,
    envelopeAuthority: nextEnvelopeAuthority,
    vaultOrigin: nextOrigin,
    vaultUrl: nextVaultUrl,
  }
}

function matchesColdBootstrap(
  body: unknown,
  initObserved: boolean,
  initResetEpoch: number,
  requestToken: string | null = null,
): boolean {
  if (initObserved || !authorityObserved || authorityResetEpoch !== initResetEpoch) return false
  // Pure decode + read-only downgrade check: never persist or raise an enforcement
  // floor from a late candidate before/without establishing authority equivalence.
  const env = parseGateSessionEnvelope(body)
  if (env === null) return false
  checkGateSessionEnvelopeDowngrade(env)
  const candidate = resolveSessionTupleFromEnvelope(env, EMPTY_AUTHORITY, requestToken)
  if (!authorityObserved || authorityResetEpoch !== initResetEpoch) return false
  return sameAuthorityTuple(candidate, currentAuthorityTuple())
}

async function recordSessionFromBody(
  body: unknown,
  readEpoch: number,
  requestToken: string | null = null,
): Promise<number | null> {
  if (readEpoch !== sessionEpoch) return null
  const env = observeGateSessionEnvelope(body)
  if (env === null || readEpoch !== sessionEpoch) return null
  const fallback = authorityObserved ? currentAuthorityTuple() : EMPTY_AUTHORITY
  const next = resolveSessionTupleFromEnvelope(env, fallback, requestToken)
  const retireToken = next.signedIn === false && isCookieFreeOrigin() ? requestToken : null
  const prev = currentAuthorityTuple()
  if (!authorityObserved || !sameAuthorityTuple(prev, next)) {
    const disagreesWithPrebound =
      !authorityObserved &&
      activeBinding !== null &&
      (next.signedIn !== true ||
        next.boundToken !== activeBoundToken ||
        !sameSessionBinding(activeBinding, next.binding) ||
        !sameEnvelopeAuthority(activeEnvelopeAuthority, next.envelopeAuthority) ||
        (activeVaultOrigin !== null && next.vaultOrigin !== activeVaultOrigin) ||
        (activeVaultUrl !== null && next.vaultUrl !== activeVaultUrl))
    const isAuthorityReplacement = authorityObserved || disagreesWithPrebound
    activeSignedIn = next.signedIn
    activeVaultOrigin = next.vaultOrigin
    activeVaultUrl = next.vaultUrl
    activeBinding = next.binding
    activeBoundToken = next.boundToken
    activeEnvelopeAuthority = next.envelopeAuthority
    authorityObserved = true
    sessionEpoch += 1
    if (isAuthorityReplacement) {
      authorityResetEpoch += 1
    }
    sessionBootstrapInFlight = null
    vaultUrlRead = undefined
  }
  const recordedEpoch = sessionEpoch
  if (retireToken !== null) {
    await clearCookieFreeSessionTokenIfMatches(retireToken).catch(() => undefined)
  }
  return sessionEpoch === recordedEpoch ? recordedEpoch : null
}

function isClientProofError(body: unknown): boolean {
  const decoded = decodeAuthConflict(body)
  if (decoded._tag === "None") return false
  const code = decoded.value.code ?? ""
  const error = decoded.value.error ?? ""
  return CLIENT_PROOF_ERROR_RE.test(code) || CLIENT_PROOF_ERROR_RE.test(error)
}

function isAuthRevocationConflict(status: number, body: unknown): boolean {
  if (status === 401) return true
  if (status !== 409) return false
  const decoded = decodeAuthConflict(body)
  if (decoded._tag === "None") return false
  const code = decoded.value.code ?? ""
  const error = decoded.value.error ?? ""
  return REVOCATION_CONFLICT_RE.test(code) || REVOCATION_CONFLICT_RE.test(error)
}

function shouldRetireCookieFreeToken(status: number, body: unknown): boolean {
  if (!isAuthRevocationConflict(status, body)) return false
  return !isClientProofError(body)
}

async function ensureSessionBootstrap(
  initEpoch: number,
  initResetEpoch: number,
  initObserved: boolean,
  explicitToken?: string | null,
): Promise<number> {
  if (sessionEpoch !== initEpoch) {
    throw new StaleSessionError("Session changed before bootstrap.")
  }
  const tokenMatches =
    !isCookieFreeOrigin() || explicitToken === undefined || activeBoundToken === explicitToken
  if (activeBinding !== null && activeVaultOrigin !== null && tokenMatches) return sessionEpoch
  if (typeof window === "undefined") return sessionEpoch
  const targetToken = explicitToken === undefined ? null : explicitToken
  if (
    sessionBootstrapInFlight !== null &&
    sessionBootstrapInFlight.initEpoch === initEpoch &&
    sessionBootstrapInFlight.initResetEpoch === initResetEpoch &&
    sessionBootstrapInFlight.initObserved === initObserved &&
    sessionBootstrapInFlight.initToken === targetToken
  ) {
    const resolvedEpoch = await sessionBootstrapInFlight.promise
    if (resolvedEpoch === null || sessionEpoch !== resolvedEpoch) {
      throw new StaleSessionError("Session changed during session bootstrap.")
    }
    return resolvedEpoch
  }
  const bootEpoch = initEpoch
  const bootResetEpoch = initResetEpoch
  const bootObserved = initObserved
  const run = (async (): Promise<number | null> => {
    try {
      const sessionAuth: SessionAuthHeaders =
        explicitToken !== undefined
          ? explicitToken === null || explicitToken === ""
            ? EMPTY_SESSION_AUTH
            : { headers: { "X-Scro-Session": explicitToken }, sessionToken: explicitToken }
          : await readSessionAuthHeaders()
      const response = await fetch("/api/session", { headers: sessionAuth.headers })
      if (!response.ok) {
        return sessionEpoch === bootEpoch ? bootEpoch : null
      }
      if (sessionEpoch !== bootEpoch && (bootObserved || !authorityObserved || authorityResetEpoch !== bootResetEpoch)) {
        return null
      }
      const body: unknown = await response.json().catch(() => null)
      if (sessionEpoch === bootEpoch) {
        return await recordSessionFromBody(body, bootEpoch, sessionAuth.sessionToken)
      }
      if (matchesColdBootstrap(body, bootObserved, bootResetEpoch, sessionAuth.sessionToken)) {
        return sessionEpoch
      }
      return null
    } catch (cause) {
      if (cause instanceof EnforcementDowngradeError) throw cause
      if (sessionEpoch !== bootEpoch) return null
      // Let the caller's protected request surface transport/auth errors.
      return bootEpoch
    }
  })()
  const entry = {
    initEpoch: bootEpoch,
    initResetEpoch: bootResetEpoch,
    initObserved: bootObserved,
    initToken: targetToken,
    promise: run,
  }
  sessionBootstrapInFlight = entry
  try {
    const resolvedEpoch = await run
    if (resolvedEpoch === null || sessionEpoch !== resolvedEpoch) {
      throw new StaleSessionError("Session changed during session bootstrap.")
    }
    return resolvedEpoch
  } finally {
    if (sessionBootstrapInFlight === entry) sessionBootstrapInFlight = null
  }
}

export class RequestFailed extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message)
  }
}

export class StaleSessionError extends Error {
  readonly code = "session_owner_changed"
  constructor(message: string) {
    super(message)
  }
}

const readWithSnapshot = async <T>(
  response: Response,
  schema: Schema.Decoder<T>,
  path: string,
  snap: AuthoritySnapshot,
  requestToken: string | null = null,
): Promise<{ readonly value: T; readonly postSnap: AuthoritySnapshot }> => {
  const body: unknown = await response.json().catch(() => null)
  const snapCurrent =
    path === "/api/session" || path === "/api/signin/start" || path === "/api/signin/finish"
      ? isSnapshotCurrent(snap)
      : isProtectedSnapshotCurrent(snap)
  const coldSessionMatch =
    !snapCurrent &&
    path === "/api/session" &&
    response.ok &&
    matchesColdBootstrap(body, snap.observed, snap.resetEpoch, requestToken)
  if (!snapCurrent && !coldSessionMatch) {
    throw new StaleSessionError("Session changed while request was in flight.")
  }
  if (!response.ok) {
    if (path !== "/api/session" && isAuthRevocationConflict(response.status, body)) {
      sessionEpoch += 1
      authorityResetEpoch += 1
      authorityObserved = false
      activeSignedIn = null
      activeBinding = null
      activeBoundToken = null
      activeEnvelopeAuthority = ABSENT_ENVELOPE_AUTHORITY
      activeVaultUrl = null
      sessionBootstrapInFlight = null
      vaultUrlRead = undefined
      if (isCookieFreeOrigin() && shouldRetireCookieFreeToken(response.status, body)) {
        await clearCookieFreeSessionTokenIfMatches(requestToken).catch(() => undefined)
      }
    }
    const error = decodeError(body)
    throw new RequestFailed(
      response.status,
      error._tag === "Some"
        ? error.value.error
        : `scro answered ${response.status} without saying why. Try again; if it keeps failing, check the server log.`,
    )
  }
  if (path === "/api/session" && !coldSessionMatch) {
    await recordSessionFromBody(body, snap.epoch, requestToken)
  }
  const postSnap = path === "/api/session" ? captureSnapshot() : snap
  const decoded = Schema.decodeUnknownOption(schema)(body)
  if (decoded._tag === "None") {
    throw new Error("scro answered in a shape this page cannot read. Reload the page and try again.")
  }
  return { value: decoded.value, postSnap }
}

const read = async <T>(
  response: Response,
  schema: Schema.Decoder<T>,
  path: string,
  snap: AuthoritySnapshot,
  requestToken: string | null = null,
): Promise<T> => (await readWithSnapshot(response, schema, path, snap, requestToken)).value

async function prepareProtectedProof(
  method: string,
  path: string,
  rawBody: string,
): Promise<{
  readonly headers: Record<string, string>
  readonly sessionToken: string | null
  readonly snap: AuthoritySnapshot
}> {
  const initEpoch = sessionEpoch
  const initResetEpoch = authorityResetEpoch
  const initObserved = authorityObserved
  const purpose = gateProofPurpose(method, path)
  if (purpose === null || purpose === "gate.signin_finish") {
    const snap = captureSnapshot()
    const sessionAuth = isSessionHeaderPath(path) ? await readSessionAuthHeaders() : EMPTY_SESSION_AUTH
    if (path !== "/api/session" && !isSnapshotCurrent(snap)) {
      throw new StaleSessionError("Session changed while loading session token.")
    }
    return { headers: sessionAuth.headers, sessionToken: sessionAuth.sessionToken, snap }
  }
  if (typeof window === "undefined") {
    return { headers: {}, sessionToken: null, snap: captureSnapshot() }
  }
  const cookieFree = isCookieFreeOrigin()
  let sessionAuth: SessionAuthHeaders = EMPTY_SESSION_AUTH
  if (cookieFree) {
    // Pair the K_ui binding with the exact IDB session token that obtained it.
    // If another tab writes a newer token while our bootstrap is in flight,
    // re-bootstrap against that token instead of sending a new token without proof.
    for (let attempt = 0; attempt < 2; attempt += 1) {
      sessionAuth = isSessionHeaderPath(path) ? await readSessionAuthHeaders() : EMPTY_SESSION_AUTH
      const needsBootstrap =
        activeBinding === null ||
        activeVaultOrigin === null ||
        activeBoundToken !== sessionAuth.sessionToken
      if (needsBootstrap) {
        const postBootEpoch = await ensureSessionBootstrap(
          sessionEpoch,
          authorityResetEpoch,
          authorityObserved,
          sessionAuth.sessionToken,
        )
        if (sessionEpoch !== postBootEpoch) {
          throw new StaleSessionError("Session changed while bootstrapping session binding.")
        }
      }
      const latestAuth = isSessionHeaderPath(path) ? await readSessionAuthHeaders() : EMPTY_SESSION_AUTH
      if (latestAuth.sessionToken === sessionAuth.sessionToken) {
        break
      }
      if (attempt === 1) {
        throw new StaleSessionError("Session token changed while bootstrapping session binding.")
      }
    }
  } else if (activeBinding === null || activeVaultOrigin === null) {
    const postBootEpoch = await ensureSessionBootstrap(initEpoch, initResetEpoch, initObserved)
    if (sessionEpoch !== postBootEpoch) {
      throw new StaleSessionError("Session changed while bootstrapping session binding.")
    }
  }
  const snap = captureSnapshot()
  if (snap.binding === null || snap.vaultOrigin === null) {
    if (!cookieFree) {
      sessionAuth = isSessionHeaderPath(path) ? await readSessionAuthHeaders() : EMPTY_SESSION_AUTH
    } else if (sessionAuth.sessionToken !== null && snap.boundToken !== sessionAuth.sessionToken) {
      // Never send an unbootstrapped cookie-free token without its matching binding.
      return { headers: {}, sessionToken: null, snap }
    }
    if (!isProtectedSnapshotCurrent(snap)) {
      throw new StaleSessionError("Session changed while loading session token.")
    }
    return { headers: sessionAuth.headers, sessionToken: sessionAuth.sessionToken, snap }
  }
  const key = await loadUiDeviceKey().catch(() => null)
  if (!isProtectedSnapshotCurrent(snap)) {
    throw new StaleSessionError("Session changed while loading device signing key.")
  }
  if (!cookieFree) {
    sessionAuth = isSessionHeaderPath(path) ? await readSessionAuthHeaders() : EMPTY_SESSION_AUTH
    if (!isProtectedSnapshotCurrent(snap)) {
      throw new StaleSessionError("Session changed while loading session token.")
    }
  } else if (snap.boundToken !== sessionAuth.sessionToken) {
    throw new StaleSessionError("Session token no longer matches bound session.")
  }
  if (key === null) {
    return { headers: sessionAuth.headers, sessionToken: sessionAuth.sessionToken, snap }
  }
  const header = await signGateHttpHeader(key, {
    purpose,
    uiOrigin: window.location.origin,
    vaultOrigin: snap.vaultOrigin,
    vaultId: snap.binding.vault_id,
    method,
    pathAndQuery: path,
    rawBody,
    enforcementGeneration: snap.binding.enforcement_generation,
    deviceRevocationVersion: snap.binding.device_revocation_version,
    globalSignoutEpoch: snap.binding.global_signout_epoch,
    sessionBindingId: snap.binding.gate_binding_id,
    deviceId: snap.binding.device_id,
  })
  if (!isProtectedSnapshotCurrent(snap)) {
    throw new StaleSessionError("Session changed while signing request proof.")
  }
  return {
    headers: { ...sessionAuth.headers, "X-Scro-Device-Proof": header },
    sessionToken: sessionAuth.sessionToken,
    snap,
  }
}

export const getJson = async <T>(path: string, schema: Schema.Decoder<T>, signal?: AbortSignal): Promise<T> => {
  const { headers, sessionToken, snap } = await prepareProtectedProof("GET", path, "")
  if (path !== "/api/session" && !isProtectedSnapshotCurrent(snap)) {
    throw new StaleSessionError("Session changed before request dispatch.")
  }
  return read(await fetch(path, { headers, ...(signal === undefined ? {} : { signal }) }), schema, path, snap, sessionToken)
}

export const postJson = async <T>(path: string, body: unknown, schema: Schema.Decoder<T>): Promise<T> => {
  const rawBody = JSON.stringify(body)
  const { headers: proof, sessionToken, snap } = await prepareProtectedProof("POST", path, rawBody)
  if (path !== "/api/session" && !isProtectedSnapshotCurrent(snap)) {
    throw new StaleSessionError("Session changed before request dispatch.")
  }
  const result = await read(
    await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json", ...proof },
      body: rawBody,
    }),
    schema,
    path,
    snap,
    sessionToken,
  )
  if (path === "/api/logout" || path === "/api/logout-everywhere" || path === "/api/logout-everywhere/vault") {
    clearSessionBinding()
    if (isCookieFreeOrigin()) {
      await clearCookieFreeSessionTokenIfMatches(sessionToken).catch(() => undefined)
    }
  }
  return result
}

/**
 * Starts a sign-in ceremony. When `vaultUrl` is known and IndexedDB/WebCrypto
 * are available, sends an R21 Type D (`signin_start_v1`) `ES384` `K_ui` proof
 * and persists the tab-isolated `{ ceremony_id, signin_tx_binding_id }` in
 * `sessionStorage` so reload/retry stays bound to the exact ceremony.
 */
/**
 * The vault-page handoff fragment for an enforced sign-in start. It carries
 * every field the proxy's `signin.finish` relay verifies under the gate
 * ceremony MAC (ceremony id, expiry, MAC); the vault page adds `ui_device_id`
 * and `ui_bind_nonce_hash` from the ceremony change it receives at begin.
 * Dropping `expires` here once made every enforced browser sign-in refuse
 * `ceremony_mac_invalid` at the proxy.
 */
export const signInFragment = (started: R21SignInStarted): string =>
  started.ceremony_id === undefined || started.gate_ceremony_mac === undefined
    ? `signin=${started.nonce}`
    : `signin=${started.nonce}&ceremony=${started.ceremony_id}&mac=${started.gate_ceremony_mac}${started.expires_at_s === undefined ? "" : `&expires=${started.expires_at_s}`}`

export const startBoundSignIn = async (
  vaultUrlKnown: string | null,
  uiBindNonce: string = "",
): Promise<{ readonly vaultUrl: string; readonly fragment: string }> => {
  clearSessionBinding()
  const startEpoch = sessionEpoch
  const assertStartCurrent = (stage: string): void => {
    if (sessionEpoch !== startEpoch) {
      throw new StaleSessionError(`Sign-in start was superseded ${stage}.`)
    }
  }
  let vaultOrigin = vaultUrlKnown !== null ? new URL(vaultUrlKnown).origin : activeVaultOrigin
  if (vaultOrigin === null) {
    try {
      const sessionAuth = await readSessionAuthHeaders()
      const response = await fetch("/api/session", { headers: sessionAuth.headers })
      assertStartCurrent("while resolving vault origin")
      if (response.ok) {
        const body: unknown = await response.json().catch(() => null)
        assertStartCurrent("while reading vault origin")
        const env = observeGateSessionEnvelope(body)
        if (env !== null && env.vaultUrl !== null) {
          vaultOrigin = new URL(env.vaultUrl).origin
        }
      }
    } catch (cause) {
      if (cause instanceof StaleSessionError || cause instanceof EnforcementDowngradeError) throw cause
    }
  }
  let requestBody: Record<string, unknown> = {}
  let pendingTx: {
    readonly ceremony_id: string
    readonly signin_tx_binding_id: string
    readonly ui_bind_nonce_hash: string
  } | null = null
  if (vaultOrigin !== null && typeof window !== "undefined") {
    const key = await ensureUiDeviceKey().catch(() => null)
    assertStartCurrent("while preparing device key")
    if (key !== null) {
      const bindHash = await computeUiBindNonceHash(uiBindNonce)
      assertStartCurrent("while hashing bind nonce")
      const signed = await signSignInStartBody(key, {
        uiOrigin: window.location.origin,
        vaultOrigin,
        uiBindNonceHash: bindHash,
      })
      assertStartCurrent("while signing start proof")
      requestBody = { ...signed }
      pendingTx = {
        ceremony_id: signed.ceremony_id,
        signin_tx_binding_id: signed.signin_tx_binding_id,
        ui_bind_nonce_hash: bindHash,
      }
    }
  }
  assertStartCurrent("before dispatching sign-in start")
  const rawBody = JSON.stringify(requestBody)
  const startSnap: AuthoritySnapshot = {
    epoch: startEpoch,
    resetEpoch: authorityResetEpoch,
    observed: authorityObserved,
    signedIn: activeSignedIn,
    binding: null,
    boundToken: activeBoundToken,
    envelopeAuthority: activeEnvelopeAuthority,
    vaultOrigin: activeVaultOrigin,
    vaultUrl: activeVaultUrl,
  }
  const started = await read(
    await fetch("/api/signin/start", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: rawBody,
    }),
    R21SignInStarted,
    "/api/signin/start",
    startSnap,
  )
  assertStartCurrent("before saving sign-in ceremony")
  if (pendingTx !== null && started.ceremony_id !== undefined && started.gate_ceremony_mac !== undefined) {
    const resolvedVaultOrigin = new URL(started.vaultUrl).origin
    if (activeVaultOrigin !== resolvedVaultOrigin || activeVaultUrl !== started.vaultUrl) {
      activeVaultOrigin = resolvedVaultOrigin
      activeVaultUrl = started.vaultUrl
      sessionEpoch += 1
      authorityResetEpoch += 1
      vaultUrlRead = undefined
    }
    saveSignInTx({
      ...pendingTx,
      vault_origin: resolvedVaultOrigin,
      ...(started.vault_id === undefined ? {} : { vault_id: started.vault_id }),
      ...(started.enforcement_generation === undefined ? {} : { enforcement_generation: started.enforcement_generation }),
      ...(started.signinToken === undefined ? {} : { signinToken: started.signinToken }),
    })
    return {
      vaultUrl: started.vaultUrl,
      fragment: signInFragment(started),
    }
  }
  return {
    vaultUrl: started.vaultUrl,
    fragment: `signin=${started.nonce}`,
  }
}

/**
 * Finishes a sign-in return from the vault page (`#code=<code>` or
 * `#code=<code>&ceremony=<ceremony_id>`). Attaches `Type C`
 * `gate.signin_finish` proof when a bound ceremony exists in `sessionStorage`,
 * records the returned `sessionBinding`, and clears the one-use ceremony entry.
 */
export const finishBoundSignIn = async (ceremonyId: string | null, code: string): Promise<void> => {
  const finishSnap = captureSnapshot()
  const tx = ceremonyId !== null ? loadSignInTx(ceremonyId) : null
  const body = ceremonyId !== null && tx !== null ? { ceremony_id: ceremonyId, code } : { code }
  const rawBody = JSON.stringify(body)
  const headers: Record<string, string> = { "content-type": "application/json" }
  if (tx?.signinToken !== undefined && tx.signinToken !== "") {
    headers["X-Scro-SignIn"] = tx.signinToken
  }
  const resolvedVaultOrigin = tx?.vault_origin ?? finishSnap.vaultOrigin

  if (ceremonyId !== null && tx !== null && typeof window !== "undefined") {
    const key = await loadUiDeviceKey()
    if (!isSnapshotCurrent(finishSnap)) {
      throw new StaleSessionError("Sign-in was superseded while loading device key.")
    }
    if (key === null) {
      throw new Error("This browser's sign-in key is missing. Sign in again to bind this browser.")
    }
    const vaultId = tx.vault_id
    if (resolvedVaultOrigin !== null && vaultId !== undefined) {
      const handoffId = await computeHandoffBindingId(ceremonyId, code, tx.signin_tx_binding_id)
      if (!isSnapshotCurrent(finishSnap)) {
        throw new StaleSessionError("Sign-in was superseded before signing finish proof.")
      }
      headers["X-Scro-Device-Proof"] = await signGateHttpHeader(key, {
        purpose: "gate.signin_finish",
        uiOrigin: window.location.origin,
        vaultOrigin: resolvedVaultOrigin,
        vaultId,
        method: "POST",
        pathAndQuery: "/api/signin/finish",
        rawBody,
        enforcementGeneration: tx.enforcement_generation ?? "1",
        deviceRevocationVersion: "0",
        globalSignoutEpoch: "0",
        sessionBindingId: handoffId,
        deviceId: null,
      })
      if (!isSnapshotCurrent(finishSnap)) {
        throw new StaleSessionError("Sign-in was superseded before dispatching finish request.")
      }
    }
  }

  const finished = await read(
    await fetch("/api/signin/finish", { method: "POST", headers, body: rawBody }),
    R21SignInFinishOk,
    "/api/signin/finish",
    finishSnap,
  )
  if (!isSnapshotCurrent(finishSnap)) {
    throw new StaleSessionError("Sign-in was superseded before publishing session binding.")
  }
  if (finished.sessionBinding !== undefined && finished.sessionBinding !== null) {
    observeGateBinding(finished.sessionBinding)
  }
  if (finished.sessionToken !== undefined && finished.sessionToken !== "") {
    await saveCookieFreeSessionToken(finished.sessionToken)
    if (!isSnapshotCurrent(finishSnap)) {
      void clearCookieFreeSessionTokenIfMatches(finished.sessionToken).catch(() => undefined)
      throw new StaleSessionError("Sign-in was superseded while storing session token.")
    }
  }
  sessionEpoch += 1
  authorityResetEpoch += 1
  authorityObserved = false
  activeSignedIn = true
  activeBoundToken =
    finished.sessionToken !== undefined && finished.sessionToken !== "" ? finished.sessionToken : null
  sessionBootstrapInFlight = null
  vaultUrlRead = undefined
  if (resolvedVaultOrigin !== null) {
    if (activeVaultUrl !== null) {
      try {
        if (new URL(activeVaultUrl).origin !== resolvedVaultOrigin) activeVaultUrl = null
      } catch {
        activeVaultUrl = null
      }
    }
    activeVaultOrigin = resolvedVaultOrigin
  }
  if (finished.sessionBinding !== undefined && finished.sessionBinding !== null) {
    activeBinding = finished.sessionBinding
    activeEnvelopeAuthority = {
      present: true,
      vaultId: finished.sessionBinding.vault_id,
      enforcementMode: "enforced",
      enforcementGeneration: finished.sessionBinding.enforcement_generation,
    }
  } else {
    activeBinding = null
    activeEnvelopeAuthority = ABSENT_ENVELOPE_AUTHORITY
  }
  if (ceremonyId !== null) clearSignInTx(ceremonyId)
}

/**
 * A message to show for any failure: what happened and what to do. A failed
 * fetch is a TypeError.
 */
export const errorMessage = (error: unknown): string => {
  if (!(error instanceof Error)) return "Something went wrong. Reload the page and try again."
  if (error instanceof TypeError && /fetch|load failed|network/i.test(error.message)) {
    return "scro did not answer. Check your connection, then try again."
  }
  return error.message
}

/** Parses a vault page URL only when its scheme is `https:` or `http:`. */
export const httpVaultUrl = (vaultUrl: string | null): URL | null => {
  if (vaultUrl === null) return null
  try {
    const url = new URL(vaultUrl)
    return url.protocol === "https:" || url.protocol === "http:" ? url : null
  } catch {
    return null
  }
}

/**
 * The vault page with `fragment`, e.g. `approval=apr_…`: the hand-off of one
 * tap (C3). The fragment never reaches an access log; the id in it is a read
 * capability only. `vaultUrl` is the one `GET /api/session` names.
 */
export const vaultHref = (vaultUrl: string, fragment: string): string => {
  const url = httpVaultUrl(vaultUrl)
  if (url === null) {
    throw new Error("scro refused a vault page address that is not an http or https URL.")
  }
  url.hash = fragment
  return url.href
}

/**
 * This page's path as a return path, `&return=<path>`, for a hand-off whose
 * vault page goes back to the page that sent the person (R8,
 * docs/design/ui-states.md §3): the vault page takes only `/` or segments of
 * letters, digits, `_` and `-`, so a path it would refuse is left out and the
 * vault page goes back to scro's root. A query, such as `?gate=aws`, is not a
 * return path.
 */
export const returnMember = (pathname: string = window.location.pathname): string => {
  const path = pathname.replace(/(.)\/+$/, "$1")
  return /^\/(?:[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*)?$/.test(path) ? `&return=${path}` : ""
}

/** The vault page's address together with the exact authority snapshot that resolved it. */
const vaultUrl = (): Promise<ResolvedVaultUrl> => {
  if (activeVaultUrl !== null) {
    return Promise.resolve({ url: activeVaultUrl, snap: captureSnapshot() })
  }
  const initEpoch = sessionEpoch
  if (vaultUrlRead !== undefined && vaultUrlRead.initEpoch === initEpoch) {
    return vaultUrlRead.promise
  }
  const reqSnap = captureSnapshot()
  const entry: { readonly initEpoch: number; readonly promise: Promise<ResolvedVaultUrl> } = {
    initEpoch,
    promise: readSessionAuthHeaders()
      .then((auth) =>
        fetch("/api/session", { headers: auth.headers }).then((response) =>
          readWithSnapshot(response, SessionStatus, "/api/session", reqSnap, auth.sessionToken),
        ),
      )
      .then(({ value: status, postSnap }) => {
        if (status.vaultUrl === null) {
          throw new Error("scro has no vault page address: set SCRO_GATE_VAULT_URL, then try again.")
        }
        if (!isSnapshotCurrent(postSnap) || activeVaultUrl !== status.vaultUrl) {
          throw new StaleSessionError("Session changed while resolving Vault URL.")
        }
        return { url: status.vaultUrl, snap: postSnap }
      }),
  }
  vaultUrlRead = entry
  entry.promise.catch(() => {
    if (vaultUrlRead === entry) vaultUrlRead = undefined
  })
  return entry.promise
}

/** Reads the vault page's address ahead of a tap, so the hand-off leaves at once (C218). */
export const prefetchVaultUrl = (): void => {
  vaultUrl().catch(() => undefined)
}

/** Opens the vault page for one tap: every passkey ceremony runs there, never on this origin. */
export const handOff = async (fragment: string): Promise<void> => {
  const resolved = await vaultUrl()
  if (!isSnapshotCurrent(resolved.snap) || activeVaultUrl !== resolved.url) {
    throw new StaleSessionError("Session changed before Vault hand-off.")
  }
  window.location.assign(vaultHref(resolved.url, fragment))
}

/**
 * Unlocks the vault on the vault page, which then goes back to `returnPath`
 * on this origin (`#unlock=<return path>`): the vault page takes only a path
 * of letters, digits, `_`, `-` and `/`, and only on its own
 * `SCRO_PROXY_UI_ORIGIN`.
 */
export const unlockOnVault = (returnPath: string): Promise<void> => handOff(`unlock=${returnPath}`)

/** Approve, once or with a grant, on the vault page. */
export const approveOnVault = (approvalId: string, uses?: number): Promise<void> =>
  handOff(uses === undefined ? `approval=${approvalId}` : `approval=${approvalId}&uses=${uses}`)

/** Approve each of an approval group (C487) or generalized batch (`approval.batch`) once, with one tap on the vault page. */
export const approveGroupOnVault = (approvalIds: ReadonlyArray<string>, mode?: "batch"): Promise<void> =>
  handOff(mode === "batch" ? `approvals=${approvalIds.join(",")}&mode=batch` : `approvals=${approvalIds.join(",")}`)

/** Passkey-only scoped approval deny on the vault page from an unconfirmed browser. */
export const scopedDenyOnVault = (approvalId: string): Promise<void> => handOff(`deny=${approvalId}`)

/** Open the known devices list on the vault page. */
export const openVaultDevices = (): Promise<void> => handOff("devices")

/** Stores the draft at `draftPath` and opens the vault page to sign it; its way back is this page. */
export const signOnVault = async (draftPath: string, body: unknown): Promise<void> => {
  const draft = await postJson(draftPath, body, DraftCreated)
  window.location.assign(vaultHref(draft.vaultUrl, `policy=${draft.draftId}${returnMember()}`))
}

const validMachineInstanceId = (id: string | null | undefined): id is string =>
  typeof id === "string" &&
  (/^jwt:[a-z0-9][a-z0-9._-]{0,63}:(?:[A-Za-z0-9._:/@-]{1,128}|h\$[0-9a-f]{32})$/.test(id) ||
    /^fw:[A-Za-z0-9_-]{11}:g_[A-Za-z0-9_-]{4,32}(?:\/(?:m_[A-Za-z0-9_-]{1,32}|\*))?$/.test(id))

/** The vault page's fragment that shows a machine or a cloud job, by its machine name, with an optional instance id and `returnPath` as its way back. */
export const machineFragment = (agentId: string, returnPath?: string, instanceId?: string | null) =>
  `machine=${agentId}${validMachineInstanceId(instanceId) ? `&instance=${instanceId}` : ""}${returnMember(returnPath)}`

const vaultCredentialId = /^[a-z0-9][a-z0-9._-]{0,63}$/

/**
 * The vault page's link to one stored credential (`#credential=<id>`), built
 * strictly from `vaultUrl` (`SCRO_GATE_VAULT_URL`) and a valid credential id;
 * `null` when either is missing or invalid.
 */
export const credentialHref = (vaultUrl: string | null, credentialId: string, returnPath?: string): string | null => {
  if (!vaultCredentialId.test(credentialId)) return null
  const url = httpVaultUrl(vaultUrl)
  if (url === null) return null
  url.hash = `credential=${encodeURIComponent(credentialId)}${returnPath === undefined ? "" : returnMember(returnPath)}`
  return url.href
}

/** Shows the machine or the cloud job on the vault page, where its lock icon lifts its block; its way back is this page. */
export const openMachine = (agentId: string, instanceId?: string | null): Promise<void> =>
  handOff(machineFragment(agentId, undefined, instanceId))

/** Lifts the freeze of a PR's head branch made at `frozenAt` on the vault page; its way back is this page. */
export const liftFreeze = (prRepo: string, pr: number, frozenAt: number): Promise<void> =>
  handOff(`unfreeze=${prRepo}/${pr}/${frozenAt}${returnMember()}`)
