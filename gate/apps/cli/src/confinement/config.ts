/**
 * Opt-in local per-agent kernel confinement preference store
 * (`~/.config/scro/confinement.json`).
 *
 * Missing file defaults to `"none"` (`Standard`). Any symlink, wrong owner,
 * group/world-writable permission, invalid JSON, or schema mismatch fails
 * closed with an actionable `scro:` error — never silently downgrading to
 * `"none"`.
 */
import { constants } from "node:fs"
import { lstat, open, readlink } from "node:fs/promises"
import { dirname, isAbsolute, join, normalize } from "node:path"
import { Effect, Option, Result, Schema } from "effect"
import { writeAtomically } from "../intake/rewrite"
import { withEnvPublicationLock } from "../keys/env-file"
import {
  createPrivateGroupChecker,
  type GroupDatabase,
  isDirectoryWritableByOthers,
  prepareSetupDirectory,
} from "../keys/setup-trust"

export const ConfinementModeSchema = Schema.Literals(["none", "sandbox"])
export type ConfinementMode = typeof ConfinementModeSchema.Type

export const ConfinementConfigSchema = Schema.Struct({
  version: Schema.Literal(1),
  mode: ConfinementModeSchema,
  updated_at: Schema.String,
})
export type ConfinementConfig = typeof ConfinementConfigSchema.Type

export const confinementConfigDisplayPath = "~/.config/scro/confinement.json"

export const confinementConfigPath = (home: string): string => join(home, ".config", "scro", "confinement.json")

const knownConfinementKeys: ReadonlySet<string> = new Set(["version", "mode", "updated_at"])

export interface ReadConfinementConfigResult {
  readonly mode: ConfinementMode
  readonly source: "default" | "file"
  readonly path: string
  readonly updatedAt?: string
}

const errorCodeOf = (error: unknown): string | undefined =>
  error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : undefined

const currentUid = (): number => {
  const uid = process.geteuid?.()
  if (uid === undefined) {
    throw new Error("scro: could not verify the current user's UID for confinement config")
  }
  return uid
}

const failClosedMessage = (reason: string): string =>
  `scro: invalid confinement config at ${confinementConfigDisplayPath}: ${reason}. Run scro forwarder confinement set none to reset it`

/**
 * Checks that `path` (if present) is owned by `uid`, not a symlink, and not
 * writable by other users (strict `0o022` for files; sole-member Linux User
 * Private Groups allowed for directories). Returns `false` on `ENOENT`, `true` when valid.
 */
const checkOwnedNonWritableEntry = async (
  path: string,
  kind: "directory" | "file",
  uid: number,
  displayName: string,
  checkPrivateGroup: (ownerUid: number, gid: number) => Promise<boolean>,
  checkNoLinuxAcl?: (dirPath: string) => Promise<boolean>,
): Promise<boolean> => {
  let info: Awaited<ReturnType<typeof lstat>>
  try {
    info = await lstat(path)
  } catch (error) {
    const code = errorCodeOf(error)
    if (code === "ENOENT") return false
    throw new Error(failClosedMessage(`${displayName} could not be inspected (${error instanceof Error ? error.message : String(error)})`))
  }
  if (info.isSymbolicLink()) {
    throw new Error(failClosedMessage(`${displayName} must not be a symlink`))
  }
  if (kind === "directory" ? !info.isDirectory() : !info.isFile()) {
    throw new Error(failClosedMessage(`${displayName} must be a regular ${kind}`))
  }
  if (info.uid !== uid) {
    throw new Error(failClosedMessage(`${displayName} is owned by uid ${info.uid}, not uid ${uid}`))
  }
  const writableByOthers =
    kind === "directory"
      ? await isDirectoryWritableByOthers(info, uid, path, {
          checkPrivateGroup,
          ...(checkNoLinuxAcl === undefined ? {} : { checkNoLinuxAcl }),
        })
      : (info.mode & 0o022) !== 0
  if (writableByOthers) {
    throw new Error(
      failClosedMessage(`${displayName} is writable by group or others (mode ${(info.mode & 0o777).toString(8)})`),
    )
  }
  return true
}

/**
 * Verifies directory ancestors do not traverse a symlinked `~/.config` or
 * `~/.config/scro`. Missing directories return `false`. When `confinement.json`
 * exists, callers also enforce ownership and directory non-other-writable checks
 * (accepting sole-member Linux User Private Groups without extended POSIX ACLs).
 */
const checkScroDirForRead = async (
  home: string,
  uid: number,
  strictModes: boolean,
  options?: {
    readonly groupDatabase?: GroupDatabase
    readonly checkNoLinuxAcl?: (dirPath: string) => Promise<boolean>
  },
): Promise<boolean> => {
  if (!isAbsolute(home) || home.split("/").includes("..")) {
    throw new Error(failClosedMessage("HOME must be an absolute path without parent traversal"))
  }
  const normalizedHome = normalize(home).replace(/\/+$/, "") || "/"
  const configDir = join(normalizedHome, ".config")
  const scroDir = join(configDir, "scro")
  if (strictModes) {
    const checkPrivateGroup = createPrivateGroupChecker(options?.groupDatabase)
    const configOk = await checkOwnedNonWritableEntry(
      configDir,
      "directory",
      uid,
      "~/.config",
      checkPrivateGroup,
      options?.checkNoLinuxAcl,
    )
    if (!configOk) return false
    return checkOwnedNonWritableEntry(
      scroDir,
      "directory",
      uid,
      "~/.config/scro",
      checkPrivateGroup,
      options?.checkNoLinuxAcl,
    )
  }
  for (const [dir, name] of [
    [configDir, "~/.config"],
    [scroDir, "~/.config/scro"],
  ] as const) {
    let info: Awaited<ReturnType<typeof lstat>>
    try {
      info = await lstat(dir)
    } catch (error) {
      const code = errorCodeOf(error)
      if (code === "ENOENT") return false
      throw new Error(failClosedMessage(`${name} could not be inspected (${error instanceof Error ? error.message : String(error)})`))
    }
    if (info.isSymbolicLink()) {
      throw new Error(failClosedMessage(`${name} must not be a symlink`))
    }
    if (!info.isDirectory()) {
      throw new Error(failClosedMessage(`${name} must be a regular directory`))
    }
  }
  return true
}

/**
 * Reads `~/.config/scro/confinement.json`.
 * Returns `{ mode: "none", source: "default", path }` strictly when missing (`ENOENT`).
 * Fails closed on symlinks, wrong owner, group/world-writable permissions,
 * invalid JSON, unknown keys, or schema mismatches.
 */
export const readConfinementConfig = async (
  home: string,
  expectedUid?: number,
  options?: {
    readonly groupDatabase?: GroupDatabase
    readonly checkNoLinuxAcl?: (dirPath: string) => Promise<boolean>
  },
): Promise<ReadConfinementConfigResult> => {
  const path = confinementConfigPath(home)
  const uid = expectedUid ?? currentUid()
  // Reject symlinked ~/.config or ~/.config/scro unconditionally; enforce directory
  // mode bits when confinement.json itself exists (so unrelated commands on machines
  // without confinement.json keep their own directory-trust reporting).
  const dirPresent = await checkScroDirForRead(home, uid, false)
  if (!dirPresent) {
    return { mode: "none", source: "default", path }
  }
  let handle: Awaited<ReturnType<typeof open>>
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  } catch (error) {
    const code = errorCodeOf(error)
    if (code === "ENOENT") {
      return { mode: "none", source: "default", path }
    }
    if (code === "ELOOP") {
      throw new Error(failClosedMessage(`${confinementConfigDisplayPath} must not be a symlink`))
    }
    throw new Error(
      failClosedMessage(
        `${confinementConfigDisplayPath} could not be opened (${error instanceof Error ? error.message : String(error)})`,
      ),
    )
  }
  await checkScroDirForRead(home, uid, true, options).catch((err) => handle.close().then(() => { throw err }))
  let raw: string
  try {
    const st = await handle.stat()
    if (!st.isFile()) {
      throw new Error(failClosedMessage(`${confinementConfigDisplayPath} must be a regular file`))
    }
    if (st.uid !== uid) {
      throw new Error(failClosedMessage(`${confinementConfigDisplayPath} is owned by uid ${st.uid}, not uid ${uid}`))
    }
    if ((st.mode & 0o022) !== 0) {
      throw new Error(
        failClosedMessage(
          `${confinementConfigDisplayPath} is writable by group or others (mode ${(st.mode & 0o777).toString(8)})`,
        ),
      )
    }
    if (st.size > 64 * 1024) {
      throw new Error(failClosedMessage(`${confinementConfigDisplayPath} exceeds maximum size (64 KB)`))
    }
    raw = await handle.readFile("utf8")
  } finally {
    await handle.close()
  }
  let parsedJson: unknown
  try {
    parsedJson = JSON.parse(raw)
  } catch {
    throw new Error(failClosedMessage("file is not valid JSON"))
  }
  if (typeof parsedJson !== "object" || parsedJson === null || Array.isArray(parsedJson)) {
    throw new Error(failClosedMessage("expected a JSON object"))
  }
  for (const key of Object.keys(parsedJson)) {
    if (!knownConfinementKeys.has(key)) {
      throw new Error(failClosedMessage(`unexpected field ${JSON.stringify(key)}`))
    }
  }
  const decoded = Schema.decodeUnknownOption(ConfinementConfigSchema)(parsedJson)
  if (Option.isNone(decoded)) {
    throw new Error(failClosedMessage("expected { version: 1, mode: \"none\" | \"sandbox\", updated_at: string }"))
  }
  return {
    mode: decoded.value.mode,
    source: "file",
    path,
    updatedAt: decoded.value.updated_at,
  }
}

/**
 * Atomically writes `confinement.json` inside an already-verified and
 * already-locked `~/.config/scro` directory. Callers must hold `.env-lock`.
 */
export const writeConfinementConfigUnlocked = async (
  dir: string,
  mode: ConfinementMode,
  options?: { readonly now?: () => Date },
): Promise<ConfinementConfig> => {
  const path = join(dir, "confinement.json")
  const existing = await lstat(path).catch((error: unknown) => {
    if (errorCodeOf(error) === "ENOENT") return undefined
    throw error
  })
  if (existing !== undefined) {
    if (existing.isSymbolicLink()) {
      const target = await readlink(path).catch(() => "(unreadable)")
      throw new Error(
        `scro: refusing to overwrite symlink at ${confinementConfigDisplayPath} (points to ${target})`,
      )
    }
    if (!existing.isFile()) {
      throw new Error(`scro: refusing to overwrite non-regular entry at ${confinementConfigDisplayPath}`)
    }
  }
  const now = options?.now ?? (() => new Date())
  const record: ConfinementConfig = {
    version: 1,
    mode,
    updated_at: now().toISOString(),
  }
  const payload = new TextEncoder().encode(`${JSON.stringify(record, null, 2)}\n`)
  await writeAtomically(path, payload, 0o600, "confinement")
  return record
}

/**
 * Atomically writes `~/.config/scro/confinement.json` (mode `0600`) under
 * `~/.config/scro/.env-lock`. Performs zero key or token-record mutations.
 */
export const writeConfinementConfig = async (
  home: string,
  mode: ConfinementMode,
  options?: { readonly lockOwner?: string; readonly now?: () => Date },
): Promise<ConfinementConfig> => {
  const dir = await prepareSetupDirectory(home, true)
  if (dir === undefined) {
    throw new Error("scro: could not create ~/.config/scro for confinement config")
  }
  const path = confinementConfigPath(home)
  if (dirname(path) !== dir) {
    throw new Error(`scro: confinement config path ${path} is outside ${dir}`)
  }
  const publish = withEnvPublicationLock(
    dir,
    Effect.tryPromise({
      try: () => writeConfinementConfigUnlocked(dir, mode, options),
      catch: (error) => (error instanceof Error ? error.message : String(error)),
    }),
    options?.lockOwner,
  )
  const res = await Effect.runPromise(Effect.result(publish))
  if (Result.isFailure(res)) {
    throw new Error(res.failure)
  }
  return res.success
}
