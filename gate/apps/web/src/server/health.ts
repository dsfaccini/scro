import { createHmac, randomBytes } from "node:crypto"
import { lstatSync, readFileSync } from "node:fs"
import { serverScroVersion } from "../lib/version"
import { readAdmissionKeyFile, setConfiguredAdmissionKeyFile } from "./config"
import { isCanonicalB64u, isValidD0 } from "./proxy-devices"

export type GateEnforcementMode = "uninitialized" | "staged" | "enforced" | "reset_pending" | "fenced"

export interface GateHealthSnapshot {
  readonly vaultId: string | null
  readonly mode: GateEnforcementMode
  readonly enforcementGeneration: string
  readonly fenceWitnessHash?: string
}

export const clientCapabilities = {
  choiceCapV1: "choice_cap_v1",
  teardownV1: "teardown_v1",
  grantDurationsV1: "grant_durations_v1",
  grantGroupV1: "grant_group_v1",
} as const

export const advertisedClientCapabilities: ReadonlyArray<string> = [
  clientCapabilities.choiceCapV1,
  clientCapabilities.teardownV1,
  clientCapabilities.grantDurationsV1,
  clientCapabilities.grantGroupV1,
]

const b64u = (buf: Uint8Array): string => Buffer.from(buf).toString("base64url")
const isHex64 = (s: string): boolean => /^[0-9a-f]{64}$/.test(s)

/** Fresh CSPRNG boot_id (B16) per Gate process instance (§2.3). */
export const gateBootId: string = b64u(randomBytes(16))

const initialHealthState: GateHealthSnapshot = {
  vaultId: null,
  mode: "uninitialized",
  enforcementGeneration: "0",
}

export type DurableHealthRead =
  | { readonly kind: "ok"; readonly snapshot: GateHealthSnapshot }
  | { readonly kind: "missing" }
  | { readonly kind: "invalid"; readonly reason: string }

let currentHealthState: GateHealthSnapshot = initialHealthState
let healthRevision = 0
let durableHealthReader: (() => DurableHealthRead) | undefined

interface VaultHealthWatermark {
  readonly maxGen: bigint
  readonly enforcedEver: boolean
  readonly fenced: boolean
}

const pinnedVaultWatermarks = new Map<string, VaultHealthWatermark>()

const isValidSnapshotTuple = (next: GateHealthSnapshot): boolean => {
  if (!isValidD0(next.enforcementGeneration)) return false
  if (next.vaultId !== null && !isHex64(next.vaultId)) return false
  if (next.fenceWitnessHash !== undefined && !isHex64(next.fenceWitnessHash)) return false
  const gen = BigInt(next.enforcementGeneration)
  switch (next.mode) {
    case "uninitialized":
      return next.vaultId === null && gen === 0n
    case "staged":
      return next.vaultId !== null && gen === 0n
    case "enforced":
    case "reset_pending":
      return next.vaultId !== null && gen >= 1n
    case "fenced":
      return gen >= 0n
  }
}

export interface SetGateHealthOptions {
  /** Required to replace an established vaultId with a different verified vaultId. */
  readonly verifiedIdentityTransition?: boolean
  /**
   * Optional monotonic health revision guard: refuses the update if another
   * pause, fence, or generation transition landed since the caller captured it.
   */
  readonly expectedRevision?: number
}

export const getGateHealthRevision = (): number => healthRevision

/** Returns the last snapshot published into memory by `setGateHealthState` (before any durable-reader overlay). */
export const getCachedGateHealthState = (): GateHealthSnapshot => currentHealthState

/**
 * Registers a synchronous durable reader (e.g., read-only SQLite `gate_meta`)
 * consulted directly on every `GET /api/health` admission request so there is
 * zero window between a durable SQLite pause/fence commit and admission ack.
 */
export const registerDurableHealthReader = (
  reader: (() => DurableHealthRead) | undefined,
): (() => void) => {
  durableHealthReader = reader
  return () => {
    if (durableHealthReader === reader) {
      durableHealthReader = undefined
    }
  }
}

/**
 * Updates the live Gate health state reported by `GET /api/health` (wired by gate-sessions at boundary 3).
 * Enforces fail-closed monotonic invariants: rejects inconsistent tuples, refuses dropping a pinned
 * `vaultId` to `null` (including through `uninitialized` or `fenced`), requires an explicit verified
 * identity transition to switch to a different `vaultId`, refuses leaving sticky `fenced` mode for
 * a pinned vault (including same-generation `fenced -> enforced`), enforces optional revision guards,
 * and permanently tracks per-vault high-water marks so `enforced`/`reset_pending -> staged` downgrades
 * and generation regressions always fail closed.
 */
export const setGateHealthState = (next: GateHealthSnapshot, options?: SetGateHealthOptions): void => {
  if (!isValidSnapshotTuple(next)) {
    throw new Error(`invalid GateHealthSnapshot tuple: mode=${next.mode} gen=${next.enforcementGeneration}`)
  }
  if (options?.expectedRevision !== undefined && options.expectedRevision !== healthRevision) {
    throw new Error(
      `refused stale Gate health revision ${options.expectedRevision} (current ${healthRevision})`,
    )
  }
  const cur = currentHealthState
  if (cur.vaultId !== null && next.vaultId === null) {
    throw new Error(`refused clearing pinned Gate vault_id via ${next.mode}`)
  }
  if (cur.vaultId !== null && next.vaultId !== null && cur.vaultId !== next.vaultId && options?.verifiedIdentityTransition !== true) {
    throw new Error("refused unverified Gate vault_id replacement")
  }
  if (next.vaultId !== null) {
    const nextGen = BigInt(next.enforcementGeneration)
    const pin = pinnedVaultWatermarks.get(next.vaultId)
    if (pin !== undefined) {
      if (pin.fenced && next.mode !== "fenced") {
        throw new Error(`refused leaving sticky fenced Gate state to ${next.mode}`)
      }
      if (pin.enforcedEver && (next.mode === "staged" || next.mode === "uninitialized")) {
        throw new Error(`refused Gate health downgrade from pinned enforced vault to ${next.mode}`)
      }
      if (nextGen < pin.maxGen) {
        throw new Error(`refused Gate enforcement_generation regression from ${pin.maxGen.toString()} to ${next.enforcementGeneration}`)
      }
    }
    const maxGen = pin !== undefined && pin.maxGen > nextGen ? pin.maxGen : nextGen
    const enforcedEver = (pin?.enforcedEver ?? false) || next.mode === "enforced" || next.mode === "reset_pending"
    const fenced = (pin?.fenced ?? false) || next.mode === "fenced"
    pinnedVaultWatermarks.set(next.vaultId, { maxGen, enforcedEver, fenced })
  }
  currentHealthState = next
  healthRevision += 1
}

/** Test-only reset helper for unit tests; never call from production handlers. */
export const resetGateHealthStateForTest = (): void => {
  currentHealthState = initialHealthState
  healthRevision = 0
  durableHealthReader = undefined
  pinnedVaultWatermarks.clear()
  cachedAdmissionKey = undefined
  setConfiguredAdmissionKeyFile(undefined)
}

const failClosedFencedSnapshot = (cur: GateHealthSnapshot): GateHealthSnapshot => {
  const pin = cur.vaultId !== null ? pinnedVaultWatermarks.get(cur.vaultId) : undefined
  const gen =
    pin !== undefined && pin.maxGen > BigInt(cur.enforcementGeneration)
      ? pin.maxGen.toString()
      : cur.enforcementGeneration
  return {
    vaultId: cur.vaultId,
    mode: "fenced",
    enforcementGeneration: gen,
    ...(cur.fenceWitnessHash === undefined ? {} : { fenceWitnessHash: cur.fenceWitnessHash }),
  }
}

/**
 * Resolves the authoritative live health snapshot by consulting any registered
 * durable SQLite reader synchronously and merging fail-closed with in-memory
 * watermarks. Missing, unreadable, invalid, Vault-mismatched, or generation-regressed
 * durable state ALWAYS fails closed to `fenced` and NEVER signs `enforced` from cache.
 */
const resolveAuthoritativeHealthState = (): GateHealthSnapshot => {
  const cur = currentHealthState
  if (durableHealthReader === undefined) {
    // NEVER sign or advertise `enforced` without an active durable reader (including after unregistration).
    if (cur.mode === "enforced") {
      return failClosedFencedSnapshot(cur)
    }
    return cur
  }
  let read: DurableHealthRead
  try {
    read = durableHealthReader()
  } catch {
    return failClosedFencedSnapshot(cur)
  }
  if (read.kind !== "ok" || !isValidSnapshotTuple(read.snapshot)) {
    return failClosedFencedSnapshot(cur)
  }
  const durable = read.snapshot

  // Any Vault identity disagreement (different vault_id OR dropped to null) fails closed immediately.
  if (cur.vaultId !== null && durable.vaultId !== cur.vaultId) {
    return failClosedFencedSnapshot(cur)
  }

  const vaultId = durable.vaultId ?? cur.vaultId
  const durableGen = BigInt(durable.enforcementGeneration)
  const curGen = BigInt(cur.enforcementGeneration)
  const pin = vaultId !== null ? pinnedVaultWatermarks.get(vaultId) : undefined
  const maxGen = pin !== undefined && pin.maxGen > durableGen ? pin.maxGen : durableGen
  const isFenced = (pin?.fenced ?? false) || cur.mode === "fenced" || durable.mode === "fenced"

  if (isFenced) {
    const fencedSnap: GateHealthSnapshot = {
      vaultId,
      mode: "fenced",
      enforcementGeneration: maxGen.toString(),
      ...(durable.fenceWitnessHash !== undefined
        ? { fenceWitnessHash: durable.fenceWitnessHash }
        : cur.fenceWitnessHash !== undefined
          ? { fenceWitnessHash: cur.fenceWitnessHash }
          : {}),
    }
    if (
      cur.vaultId !== fencedSnap.vaultId ||
      cur.mode !== fencedSnap.mode ||
      cur.enforcementGeneration !== fencedSnap.enforcementGeneration
    ) {
      try {
        setGateHealthState(fencedSnap)
      } catch {
        // Already at or past this sticky fenced watermark.
      }
    }
    return fencedSnap
  }

  // Never allow an established enforced vault to silently downgrade to staged/uninitialized.
  if (pin?.enforcedEver === true && (durable.mode === "staged" || durable.mode === "uninitialized")) {
    return failClosedFencedSnapshot(cur)
  }

  // Pre-write pause closure in memory (`reset_pending`) immediately closes admission even before SQLite commits.
  if (cur.mode === "reset_pending") {
    const pauseGen = curGen > maxGen ? curGen : maxGen
    return {
      vaultId,
      mode: "reset_pending",
      enforcementGeneration: pauseGen.toString(),
      ...(durable.fenceWitnessHash !== undefined
        ? { fenceWitnessHash: durable.fenceWitnessHash }
        : cur.fenceWitnessHash !== undefined
          ? { fenceWitnessHash: cur.fenceWitnessHash }
          : {}),
    }
  }

  // Any durable generation regression below cached or pinned high-water marks fails closed (never masked via Math.max).
  if (durableGen < curGen || (pin !== undefined && durableGen < pin.maxGen)) {
    return failClosedFencedSnapshot(cur)
  }

  if (durable.mode === "reset_pending") {
    const pauseSnap: GateHealthSnapshot = {
      vaultId,
      mode: "reset_pending",
      enforcementGeneration: durable.enforcementGeneration,
      ...(durable.fenceWitnessHash !== undefined
        ? { fenceWitnessHash: durable.fenceWitnessHash }
        : cur.fenceWitnessHash !== undefined
          ? { fenceWitnessHash: cur.fenceWitnessHash }
          : {}),
    }
    if (
      cur.vaultId !== pauseSnap.vaultId ||
      cur.mode !== pauseSnap.mode ||
      cur.enforcementGeneration !== pauseSnap.enforcementGeneration
    ) {
      try {
        setGateHealthState(pauseSnap)
      } catch {
        return failClosedFencedSnapshot(cur)
      }
    }
    return pauseSnap
  }

  // Only emit `enforced` from an exact, non-regressed, readable durable enforced tuple.
  // Take `fenceWitnessHash` strictly from `durable.fenceWitnessHash` (never inheriting stale
  // in-memory `cur.fenceWitnessHash` after `(1, W) -> (0, NULL)` graduation).
  if (durable.mode === "enforced") {
    const enforcedSnap: GateHealthSnapshot = {
      vaultId,
      mode: "enforced",
      enforcementGeneration: durable.enforcementGeneration,
      ...(durable.fenceWitnessHash !== undefined ? { fenceWitnessHash: durable.fenceWitnessHash } : {}),
    }
    if (
      cur.mode !== "enforced" ||
      cur.enforcementGeneration !== enforcedSnap.enforcementGeneration ||
      cur.vaultId !== vaultId ||
      cur.fenceWitnessHash !== enforcedSnap.fenceWitnessHash
    ) {
      try {
        setGateHealthState(enforcedSnap)
      } catch {
        return failClosedFencedSnapshot(cur)
      }
    }
    return enforcedSnap
  }

  // If cached state believed `enforced` while durable reports staged/uninitialized, fail closed.
  if (cur.mode === "enforced") {
    return failClosedFencedSnapshot(cur)
  }

  return durable
}

export const getGateHealthState = (): GateHealthSnapshot => resolveAuthoritativeHealthState()

/** Parses ONLY raw 32 bytes or canonical unpadded B32 base64url (no ambiguous UTF-8 text). */
const parseAdmissionKeyBytes = (raw: Buffer): Uint8Array | undefined => {
  if (raw.length === 32) return new Uint8Array(raw)
  const trimmed = raw.toString("utf8").trim()
  if (trimmed.length === 43 && isCanonicalB64u(trimmed, 32)) {
    return new Uint8Array(Buffer.from(trimmed, "base64url"))
  }
  return undefined
}

interface CachedAdmissionKey {
  readonly path: string
  readonly ino: number
  readonly mtimeMs: number
  readonly size: number
  readonly key: Uint8Array
}

let cachedAdmissionKey: CachedAdmissionKey | undefined

/**
 * Loads Gate's dedicated admission key file via `WebConfig` (never falling back to Proxy's env var),
 * re-validating regular-file `0600` custody on every call and reloading on inode/mtime/size rotation.
 */
const loadAdmissionKey = (): Uint8Array | undefined => {
  const path = readAdmissionKeyFile()
  if (path === undefined || path === "") {
    cachedAdmissionKey = undefined
    return undefined
  }
  try {
    const info = lstatSync(path)
    if (!info.isFile() || (info.mode & 0o077) !== 0) {
      cachedAdmissionKey = undefined
      return undefined
    }
    if (
      cachedAdmissionKey !== undefined &&
      cachedAdmissionKey.path === path &&
      cachedAdmissionKey.ino === info.ino &&
      cachedAdmissionKey.mtimeMs === info.mtimeMs &&
      cachedAdmissionKey.size === info.size
    ) {
      return cachedAdmissionKey.key
    }
    const parsed = parseAdmissionKeyBytes(readFileSync(path))
    if (parsed === undefined) {
      cachedAdmissionKey = undefined
      return undefined
    }
    cachedAdmissionKey = { path, ino: info.ino, mtimeMs: info.mtimeMs, size: info.size, key: parsed }
    return parsed
  } catch {
    cachedAdmissionKey = undefined
    return undefined
  }
}

export const computeAdmissionAck = (
  admissionKey: Uint8Array,
  role: "proxy" | "gate",
  bootId: string,
  admissionNonce: string,
  enforcementGeneration: string,
  mode: string,
  fenceWitnessHash: string,
): string => {
  const h = createHmac("sha256", admissionKey)
  h.update("scro/v1/admission-ack\0")
  h.update(role)
  h.update("\0")
  h.update(bootId)
  h.update("\0")
  h.update(admissionNonce)
  h.update("\0")
  h.update(enforcementGeneration)
  h.update("\0")
  h.update(mode)
  h.update("\0")
  h.update(fenceWitnessHash)
  return b64u(h.digest())
}

const isValidB16 = (s: string): boolean => s.length === 22 && isCanonicalB64u(s, 16)

/**
 * Cookie-free capability discovery (`GET /api/health`, §2.3).
 * Answers canonical `X-Scro-Admission-Nonce` with `X-Scro-Admission-Ack` when a valid `0600` Gate admission key is configured.
 */
export const health = (ctx?: { readonly request?: Request }): Response => {
  const state = resolveAuthoritativeHealthState()
  const headers = new Headers({
    "cache-control": "no-store",
    pragma: "no-cache",
    "content-type": "application/json",
  })
  const nonce = ctx?.request?.headers.get("x-scro-admission-nonce")
  if (nonce !== null && nonce !== undefined && isValidB16(nonce)) {
    const key = loadAdmissionKey()
    if (key !== undefined) {
      const ack = computeAdmissionAck(
        key,
        "gate",
        gateBootId,
        nonce,
        state.enforcementGeneration,
        state.mode,
        state.fenceWitnessHash ?? "",
      )
      headers.set("x-scro-admission-ack", ack)
    }
  }
  const body = {
    ok: true,
    version: serverScroVersion(),
    r21_device_auth_v1: true,
    choice_cap_v1: true,
    capabilities: advertisedClientCapabilities,
    boot_id: gateBootId,
    vault_id: state.vaultId,
    mode: state.mode,
    enforcement_generation: state.enforcementGeneration,
    ...(state.fenceWitnessHash !== undefined ? { fence_witness_hash: state.fenceWitnessHash } : {}),
  }
  return new Response(JSON.stringify(body), { status: 200, headers })
}
