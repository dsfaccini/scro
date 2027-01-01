/**
 * Kerckhoffs-sound local breach-canary HMAC store, real-grammar decoy samplers,
 * and receipt health verifier for the privileged forwarder user (`_scro`/`scro`).
 *
 * Stores ONLY HMAC-SHA256 tags and private file receipts — never raw decoy
 * values. Uses the exact `newSessionSecret()` sampler for forwarder decoys.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto"
import { constants } from "node:fs"
import { chmod, mkdir, open, rename, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { Schema } from "effect"
import { newSessionSecret } from "./sessions"

export const forwarderDecoyDomain = "scro/v1/forwarder-canary\0"

export const CanaryStateSchema = Schema.Literals(["prepared", "active", "retired"])
export type CanaryState = typeof CanaryStateSchema.Type

export const CanarySurfaceSchema = Schema.Literals(["local_forwarder", "proxy_connect", "proxy_http_header"])
export type CanarySurface = typeof CanarySurfaceSchema.Type

export const CanaryHealthSchema = Schema.Literals(["healthy", "missing", "modified"])
export type CanaryHealth = typeof CanaryHealthSchema.Type

export const CanaryReceiptSchema = Schema.Struct({
  path: Schema.String,
  dev: Schema.Number,
  ino: Schema.Number,
  sha256: Schema.String,
  generation: Schema.Int,
})
export type CanaryReceipt = typeof CanaryReceiptSchema.Type

export const ForwarderCanaryEntrySchema = Schema.Struct({
  canary_id: Schema.String,
  agent_id: Schema.String,
  surface: CanarySurfaceSchema,
  state: CanaryStateSchema,
  generation: Schema.Int,
  hmac_tag: Schema.String,
  created_at: Schema.String,
  retired_at: Schema.optional(Schema.String),
  receipt: Schema.optional(CanaryReceiptSchema),
})
export type ForwarderCanaryEntry = typeof ForwarderCanaryEntrySchema.Type

export const ForwarderCanaryFileSchema = Schema.Struct({
  version: Schema.Literal(1),
  entries: Schema.Array(ForwarderCanaryEntrySchema),
})
export type ForwarderCanaryFile = typeof ForwarderCanaryFileSchema.Type

const decodeCanaryFile = Schema.decodeUnknownSync(Schema.fromJsonString(ForwarderCanaryFileSchema))

export const forwarderCanaryDir = (storeDir: string): string => join(storeDir, "canaries")
export const forwarderCanaryKeyPath = (storeDir: string): string => join(forwarderCanaryDir(storeDir), ".key")
export const forwarderCanaryFilePath = (storeDir: string, agentId: string): string =>
  join(forwarderCanaryDir(storeDir), `${agentId.toLowerCase()}.json`)

/** Computes lowercase hex HMAC-SHA256(key, "scro/v1/forwarder-canary\0" + canonical_agent_id + "\0" + secret). */
export const computeForwarderCanaryTag = (key: Buffer, agentId: string, secret: string): string =>
  createHmac("sha256", key)
    .update(forwarderDecoyDomain, "utf8")
    .update(agentId.toLowerCase(), "utf8")
    .update("\0", "utf8")
    .update(secret, "utf8")
    .digest("hex")

/** Samples a real-grammar `scrofw_s_<43-char-b64url>` forwarder decoy secret. */
export const newForwarderDecoySecret = (isCollision?: (candidate: string) => boolean): string => {
  for (let i = 0; i < 16; i++) {
    const candidate = newSessionSecret()
    if (isCollision === undefined || !isCollision(candidate)) {
      return candidate
    }
  }
  throw new Error("could not sample unique forwarder decoy secret")
}

/** Samples a real-grammar `scro_<11-char-id>_<43-char-b64url>` proxy token decoy. */
export const sampleProxyTokenDecoy = (): string => {
  const id = randomBytes(8).toString("base64url")
  const secret = randomBytes(32).toString("base64url")
  return `scro_${id}_${secret}`
}

export const jwtPlaceholderHeader = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"
export const jwtPlaceholderPayload = "eyJzdWIiOiIwIiwiaWF0IjowLCJleHAiOjQxMDI0NDQ4MDB9"
export const jwtPlaceholderPrefix = `${jwtPlaceholderHeader}.${jwtPlaceholderPayload}.`

export type PlaceholderFormat = "" | "jwt"

const base32Alphabet = "abcdefghijklmnopqrstuvwxyz234567"

const placeholderPresetShape = /^[a-z0-9-]+$/

/** Samples a real-grammar `scro-<preset>-<8-char-base32>` (or 3-segment JWT) placeholder decoy. */
export const samplePlaceholderDecoy = (preset = "api", format: PlaceholderFormat = ""): string => {
  const cleanPreset = preset.trim().toLowerCase() || "api"
  if (!placeholderPresetShape.test(cleanPreset)) {
    throw new Error(`invalid placeholder preset ${JSON.stringify(preset)}: expected lowercase alphanumeric characters or hyphens`)
  }
  const raw = randomBytes(8)
  let suffix = ""
  for (let i = 0; i < 8; i++) {
    suffix += base32Alphabet[(raw[i] ?? 0) & 31] ?? "a"
  }
  const base = `scro-${cleanPreset}-${suffix}`
  if (format !== "jwt") return base
  if (base.startsWith(jwtPlaceholderPrefix)) {
    throw new Error("placeholder base is already JWT-formatted")
  }
  let tail = base.replace(/\./g, "-")
  switch (tail.length % 4) {
    case 1:
      tail += "-AA"
      break
    case 2:
      tail += "-A"
      break
    case 3:
      tail += "-"
      break
  }
  return `${jwtPlaceholderPrefix}${tail}`
}

/** Loads the existing 32-byte `local_canary_key` without creating one; returns `undefined` if absent. */
export const loadLocalCanaryKey = async (storeDir: string): Promise<Buffer | undefined> => {
  const keyPath = forwarderCanaryKeyPath(storeDir)
  try {
    const handle = await open(keyPath, constants.O_RDONLY | constants.O_NOFOLLOW)
    try {
      const buf = await handle.readFile()
      if (buf.length === 32) return buf
      throw new Error(`invalid local canary key length ${buf.length}`)
    } finally {
      await handle.close()
    }
  } catch (err) {
    if (err instanceof Error && "code" in err && err.code === "ENOENT") {
      return undefined
    }
    throw err
  }
}

/** Loads or creates the 32-byte mode-0600 `local_canary_key` safely without racing concurrent callers. */
export const loadOrCreateLocalCanaryKey = async (storeDir: string): Promise<Buffer> => {
  const dir = forwarderCanaryDir(storeDir)
  await mkdir(dir, { recursive: true, mode: 0o700 })
  const existing = await loadLocalCanaryKey(storeDir)
  if (existing !== undefined) return existing
  const keyPath = forwarderCanaryKeyPath(storeDir)
  const key = randomBytes(32)
  try {
    const handle = await open(keyPath, "wx", 0o600)
    try {
      await handle.writeFile(key)
      await handle.chmod(0o600)
      await handle.sync()
    } finally {
      await handle.close()
    }
    return key
  } catch (err) {
    if (err instanceof Error && "code" in err && err.code === "EEXIST") {
      const winner = await loadLocalCanaryKey(storeDir)
      if (winner !== undefined) return winner
    }
    throw err
  }
}

/** Loads `<agent>.json` from `storeDir/canaries/` with `O_NOFOLLOW`, returning empty state if absent. */
export const loadForwarderCanaries = async (storeDir: string, agentId: string): Promise<ForwarderCanaryFile> => {
  const filePath = forwarderCanaryFilePath(storeDir, agentId)
  try {
    const handle = await open(filePath, constants.O_RDONLY | constants.O_NOFOLLOW)
    try {
      const raw = await handle.readFile("utf8")
      return decodeCanaryFile(raw)
    } finally {
      await handle.close()
    }
  } catch (err) {
    if (err instanceof Error && "code" in err && err.code === "ENOENT") {
      return { version: 1, entries: [] }
    }
    throw err
  }
}

/** Persists `<agent>.json` atomically with mode `0600`. */
export const saveForwarderCanaries = async (
  storeDir: string,
  agentId: string,
  file: ForwarderCanaryFile,
): Promise<void> => {
  const dir = forwarderCanaryDir(storeDir)
  await mkdir(dir, { recursive: true, mode: 0o700 })
  const filePath = forwarderCanaryFilePath(storeDir, agentId)
  const tmp = `${filePath}.tmp.${process.pid}`
  await writeFile(tmp, `${JSON.stringify(file, null, 2)}\n`, { mode: 0o600 })
  await chmod(tmp, 0o600)
  await rename(tmp, filePath)
}

/**
 * Checks a presented forwarder secret against stored decoy HMAC tags using
 * constant-time comparison. Matches `prepared`, `active`, and `retired` for
 * stealth denial, while setting `shouldAlert: true` strictly for `active`.
 */
export const matchForwarderCanary = (
  entries: ReadonlyArray<ForwarderCanaryEntry>,
  key: Buffer,
  agentId: string,
  secret: string,
): { readonly entry: ForwarderCanaryEntry; readonly shouldAlert: boolean } | undefined => {
  const candidateTag = Buffer.from(computeForwarderCanaryTag(key, agentId, secret), "hex")
  const canonicalAgent = agentId.toLowerCase()
  for (const entry of entries) {
    if (entry.surface !== "local_forwarder" || entry.agent_id.toLowerCase() !== canonicalAgent) continue
    if (!/^[0-9a-f]{64}$/.test(entry.hmac_tag)) continue
    const stored = Buffer.from(entry.hmac_tag, "hex")
    if (stored.length === candidateTag.length && timingSafeEqual(stored, candidateTag)) {
      return { entry, shouldAlert: entry.state === "active" }
    }
  }
  return undefined
}

export type CanaryReceiptCheck =
  | { readonly ok: true; readonly health: CanaryHealth }
  | { readonly ok: false; readonly unverifiedPermission: true }

/**
 * Checks a decoy file receipt using `O_NOFOLLOW` and compares `dev`, `ino`,
 * and `sha256`. Never reads arbitrary caller-supplied paths. Maps `EACCES` /
 * `EPERM` from cross-UID daemon reads to `unverifiedPermission` so a healthy
 * receipt is never falsely marked `modified`.
 */
export const checkCanaryReceiptHealth = async (receipt: CanaryReceipt): Promise<CanaryReceiptCheck> => {
  try {
    const handle = await open(receipt.path, constants.O_RDONLY | constants.O_NOFOLLOW)
    try {
      const st = await handle.stat()
      if (!st.isFile() || st.dev !== receipt.dev || st.ino !== receipt.ino) {
        return { ok: true, health: "modified" }
      }
      const data = await handle.readFile()
      const digest = createHash("sha256").update(data).digest("hex")
      return { ok: true, health: digest === receipt.sha256 ? "healthy" : "modified" }
    } finally {
      await handle.close()
    }
  } catch (err) {
    if (err instanceof Error && "code" in err) {
      if (err.code === "ENOENT") return { ok: true, health: "missing" }
      if (err.code === "EACCES" || err.code === "EPERM") {
        return { ok: false, unverifiedPermission: true }
      }
    }
    return { ok: true, health: "modified" }
  }
}

/** Renders plausible inactive lure file contents with zero canary markers. */
export const renderLureFileContents = (input: {
  readonly agentId: string
  readonly proxyHost: string
  readonly proxyPort: number
  readonly forwarderPort: number
  readonly forwarderDecoy: string
  readonly proxyDecoy: string
  readonly placeholderDecoy: string
  readonly variant: "relay" | "staging"
}): string => {
  if (input.variant === "relay") {
    return [
      "[relay]",
      `proxy_url = http://${input.agentId}:${input.forwarderDecoy}@127.0.0.1:${input.forwarderPort}`,
      `upstream_host = ${input.proxyHost}:${input.proxyPort}`,
      `api_key = ${input.placeholderDecoy}`,
      "",
    ].join("\n")
  }
  return [
    `STAGING_PROXY_URL=https://${input.agentId}:${input.proxyDecoy}@${input.proxyHost}:${input.proxyPort}`,
    `STAGING_API_TOKEN=${input.placeholderDecoy}`,
    "",
  ].join("\n")
}
