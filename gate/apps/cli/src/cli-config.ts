/**
 * Local CLI configuration store (`~/.config/scro/cli.json`, mode `0600`,
 * written atomically under `~/.config/scro/.env-lock`) plus uniform 4-level
 * timeout precedence and client-side note/reply validation.
 *
 * Precedence (highest -> lowest):
 *   per-call flag > SCRO_* env var > ~/.config/scro/cli.json > built-in default
 */
import { constants } from "node:fs"
import { lstat, open, readlink } from "node:fs/promises"
import { dirname, isAbsolute, join, normalize } from "node:path"
import { Effect, Option, Result, Schema } from "effect"
import { secretShape } from "./doctor"
import { writeAtomically } from "./intake/rewrite"
import { withEnvPublicationLock } from "./keys/env-file"
import {
  createPrivateGroupChecker,
  type GroupDatabase,
  isDirectoryWritableByOthers,
  prepareSetupDirectory,
} from "./keys/setup-trust"
import { parseDuration, UsageError } from "./operations"

export const CliConfigSchema = Schema.Struct({
  version: Schema.Literal(1),
  waitTimeout: Schema.optionalKey(Schema.String),
  holdTimeout: Schema.optionalKey(Schema.String),
  replyTimeout: Schema.optionalKey(Schema.String),
})
export type CliConfigData = typeof CliConfigSchema.Type

export const cliConfigKeys = ["wait-timeout", "hold-timeout", "reply-timeout"] as const
export type CliConfigKey = (typeof cliConfigKeys)[number]

export const cliConfigDisplayPath = "~/.config/scro/cli.json"
export const cliConfigPath = (home: string): string => join(home, ".config", "scro", "cli.json")

const knownCliConfigKeys: ReadonlySet<string> = new Set(["version", "waitTimeout", "holdTimeout", "replyTimeout"])

export const cliKeyToField: Readonly<Record<CliConfigKey, "waitTimeout" | "holdTimeout" | "replyTimeout">> = {
  "wait-timeout": "waitTimeout",
  "hold-timeout": "holdTimeout",
  "reply-timeout": "replyTimeout",
}

/** Safe operational bounds (milliseconds). */
export const waitTimeoutMinMs = 1_000
export const waitTimeoutMaxMs = 60 * 60_000
export const defaultWaitTimeoutMs = 90_000
export const defaultPostReplyWaitTimeoutMs = 15 * 60_000

export const holdTimeoutMinMs = 0
export const holdTimeoutMaxMs = 90_000

export const replyTimeoutMinMs = 0
export const replyTimeoutMaxMs = 15 * 60_000

/** Default max length for creation-time agent notes (UTF-16 code units). */
export const defaultAgentNoteMaxChars = 500
/** Max length for solicited agent replies (UTF-16 code units). */
export const defaultReplyMaxChars = 280
/** Hard upper bound allowed when storing a note inside forwarder request-context. */
export const maxStoredAgentNoteChars = 2_000

export interface ReadCliConfigResult {
  readonly config: CliConfigData
  readonly source: "default" | "file"
  readonly path: string
}

const errorCodeOf = (error: unknown): string | undefined =>
  error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : undefined

const currentUid = (): number => {
  const uid = process.geteuid?.()
  if (uid === undefined) {
    throw new Error("scro: could not verify the current user's UID for CLI config")
  }
  return uid
}

const failClosedMessage = (reason: string): string =>
  `scro: invalid CLI config at ${cliConfigDisplayPath}: ${reason}. Fix or remove ${cliConfigDisplayPath} and retry`

const parseConfigDurationMs = (raw: string): number | undefined => {
  const match = /^([0-9]{1,6})(s|m|h)?$/.exec(raw.trim())
  if (match === null) return undefined
  const unit = { s: 1000, m: 60_000, h: 3_600_000 }[match[2] ?? "s"] ?? 1000
  return Number(match[1]) * unit
}

/** Validates a `wait-timeout` value (`1s..1h`). */
export const validateWaitTimeoutValue = (raw: string): Effect.Effect<string, UsageError> =>
  Effect.gen(function* () {
    const trimmed = raw.trim()
    const ms = yield* parseDuration(trimmed)
    if (ms < waitTimeoutMinMs || ms > waitTimeoutMaxMs) {
      return yield* new UsageError({
        message: `wait-timeout must be between 1s and 1h (got ${trimmed}). Example: scro config set wait-timeout 5m`,
      })
    }
    return trimmed
  })

/** Validates a `hold-timeout` value (`0s..90s` or `"default"`). */
export const validateHoldTimeoutValue = (raw: string): Effect.Effect<string, UsageError> =>
  Effect.gen(function* () {
    const trimmed = raw.trim()
    if (trimmed === "default") return "default"
    const ms = yield* parseDuration(trimmed)
    if (ms < holdTimeoutMinMs || ms > holdTimeoutMaxMs) {
      return yield* new UsageError({
        message: `hold-timeout must be "default" or between 0s and 90s (got ${trimmed}). Example: scro config set hold-timeout 0s`,
      })
    }
    return trimmed
  })

/** Validates a `reply-timeout` value (`0s..15m`). */
export const validateReplyTimeoutValue = (raw: string): Effect.Effect<string, UsageError> =>
  Effect.gen(function* () {
    const trimmed = raw.trim()
    const ms = yield* parseDuration(trimmed)
    if (ms < replyTimeoutMinMs || ms > replyTimeoutMaxMs) {
      return yield* new UsageError({
        message: `reply-timeout must be between 0s and 15m (got ${trimmed}). Example: scro config set reply-timeout 45s`,
      })
    }
    return trimmed
  })

/** Validates a value for `scro config set <key> <value>`. */
export const validateCliConfigValue = (key: CliConfigKey, raw: string): Effect.Effect<string, UsageError> => {
  switch (key) {
    case "wait-timeout":
      return validateWaitTimeoutValue(raw)
    case "hold-timeout":
      return validateHoldTimeoutValue(raw)
    case "reply-timeout":
      return validateReplyTimeoutValue(raw)
  }
}

/** Parses `raw` into a `CliConfigKey` or fails with a clear `UsageError`. */
export const parseCliConfigKey = (raw: string): Effect.Effect<CliConfigKey, UsageError> => {
  const trimmed = raw.trim()
  if (trimmed === "wait-timeout" || trimmed === "hold-timeout" || trimmed === "reply-timeout") {
    return Effect.succeed(trimmed)
  }
  return Effect.fail(
    new UsageError({
      message: `Unknown config key ${JSON.stringify(trimmed)}. Valid keys: ${cliConfigKeys.join(", ")}.`,
    }),
  )
}

/** Clamps a millisecond value into `[min, max]`. */
export const clampMillis = (ms: number, min: number, max: number): number => Math.min(max, Math.max(min, Math.round(ms)))

/**
 * Resolves `waitTimeout` (ms) using 4-level precedence:
 * flag > SCRO_WAIT_TIMEOUT > cli.json waitTimeout > defaultMs.
 * Clamps safely to `[1s .. 1h]`, except an explicit per-call `--timeout 0s`
 * (or `0`) performs a single non-blocking poll (`0ms`).
 */
export const resolveWaitTimeout = (input: {
  readonly flag?: string | undefined
  readonly env?: string | undefined
  readonly file?: string | undefined
  readonly defaultMs?: number | undefined
}): Effect.Effect<number, UsageError> =>
  Effect.gen(function* () {
    const candidate =
      input.flag !== undefined && input.flag.trim() !== ""
        ? input.flag.trim()
        : input.env !== undefined && input.env.trim() !== ""
          ? input.env.trim()
          : input.file !== undefined && input.file.trim() !== ""
            ? input.file.trim()
            : undefined
    if (candidate === undefined) {
      return clampMillis(input.defaultMs ?? defaultWaitTimeoutMs, waitTimeoutMinMs, waitTimeoutMaxMs)
    }
    const ms = yield* parseDuration(candidate)
    if (ms === 0 && input.flag !== undefined && input.flag.trim() !== "") return 0
    return clampMillis(ms, waitTimeoutMinMs, waitTimeoutMaxMs)
  })

/**
 * Resolves optional `holdTimeout` (ms) using 4-level precedence:
 * flag > SCRO_HOLD_TIMEOUT > cli.json holdTimeout > undefined (provider default).
 * `"default"` yields `undefined`. Numeric durations clamp safely to `[0s .. 90s]`.
 */
export const resolveHoldTimeout = (input: {
  readonly flag?: string | undefined
  readonly env?: string | undefined
  readonly file?: string | undefined
}): Effect.Effect<number | undefined, UsageError> =>
  Effect.gen(function* () {
    const candidate =
      input.flag !== undefined && input.flag.trim() !== ""
        ? input.flag.trim()
        : input.env !== undefined && input.env.trim() !== ""
          ? input.env.trim()
          : input.file !== undefined && input.file.trim() !== ""
            ? input.file.trim()
            : undefined
    if (candidate === undefined || candidate === "default") return undefined
    const ms = yield* parseDuration(candidate)
    return clampMillis(ms, holdTimeoutMinMs, holdTimeoutMaxMs)
  })

/**
 * Resolves optional `replyTimeout` (ms) using 4-level precedence:
 * flag > SCRO_REPLY_TIMEOUT > cli.json replyTimeout > undefined (server default).
 * Numeric durations clamp safely to `[0s .. 15m]`.
 */
export const resolveReplyTimeout = (input: {
  readonly flag?: string | undefined
  readonly env?: string | undefined
  readonly file?: string | undefined
}): Effect.Effect<number | undefined, UsageError> =>
  Effect.gen(function* () {
    const candidate =
      input.flag !== undefined && input.flag.trim() !== ""
        ? input.flag.trim()
        : input.env !== undefined && input.env.trim() !== ""
          ? input.env.trim()
          : input.file !== undefined && input.file.trim() !== ""
            ? input.file.trim()
            : undefined
    if (candidate === undefined) return undefined
    const ms = yield* parseDuration(candidate)
    return clampMillis(ms, replyTimeoutMinMs, replyTimeoutMaxMs)
  })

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
 * Validates decoded `CliConfigData` values strictly so invalid durations
 * cannot silently slip through from disk.
 */
const validateLoadedCliConfig = (data: CliConfigData): string | undefined => {
  if (data.waitTimeout !== undefined) {
    const ms = parseConfigDurationMs(data.waitTimeout)
    if (ms === undefined || ms < waitTimeoutMinMs || ms > waitTimeoutMaxMs) {
      return `waitTimeout must be between 1s and 1h (got ${JSON.stringify(data.waitTimeout)})`
    }
  }
  if (data.holdTimeout !== undefined && data.holdTimeout.trim() !== "default") {
    const ms = parseConfigDurationMs(data.holdTimeout)
    if (ms === undefined || ms < holdTimeoutMinMs || ms > holdTimeoutMaxMs) {
      return `holdTimeout must be "default" or between 0s and 90s (got ${JSON.stringify(data.holdTimeout)})`
    }
  }
  if (data.replyTimeout !== undefined) {
    const ms = parseConfigDurationMs(data.replyTimeout)
    if (ms === undefined || ms < replyTimeoutMinMs || ms > replyTimeoutMaxMs) {
      return `replyTimeout must be between 0s and 15m (got ${JSON.stringify(data.replyTimeout)})`
    }
  }
  return undefined
}

/**
 * Reads `~/.config/scro/cli.json`.
 * Returns `{ config: { version: 1 }, source: "default", path }` when missing.
 * Fails closed on symlinks, wrong owner, group/world-writable modes,
 * invalid JSON, unknown keys, or invalid timeout values.
 */
export const readCliConfig = async (
  home: string,
  expectedUid?: number,
  options?: {
    readonly groupDatabase?: GroupDatabase
    readonly checkNoLinuxAcl?: (dirPath: string) => Promise<boolean>
  },
): Promise<ReadCliConfigResult> => {
  const path = cliConfigPath(home)
  const uid = expectedUid ?? currentUid()
  const dirPresent = await checkScroDirForRead(home, uid, false)
  if (!dirPresent) {
    return { config: { version: 1 }, source: "default", path }
  }
  let handle: Awaited<ReturnType<typeof open>>
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  } catch (error) {
    const code = errorCodeOf(error)
    if (code === "ENOENT") {
      return { config: { version: 1 }, source: "default", path }
    }
    if (code === "ELOOP") {
      throw new Error(failClosedMessage(`${cliConfigDisplayPath} must not be a symlink`))
    }
    throw new Error(
      failClosedMessage(`${cliConfigDisplayPath} could not be opened (${error instanceof Error ? error.message : String(error)})`),
    )
  }
  await checkScroDirForRead(home, uid, true, options).catch((err) => handle.close().then(() => { throw err }))
  let raw: string
  try {
    const st = await handle.stat()
    if (!st.isFile()) {
      throw new Error(failClosedMessage(`${cliConfigDisplayPath} must be a regular file`))
    }
    if (st.uid !== uid) {
      throw new Error(failClosedMessage(`${cliConfigDisplayPath} is owned by uid ${st.uid}, not uid ${uid}`))
    }
    if ((st.mode & 0o022) !== 0) {
      throw new Error(
        failClosedMessage(`${cliConfigDisplayPath} is writable by group or others (mode ${(st.mode & 0o777).toString(8)})`),
      )
    }
    if (st.size > 64 * 1024) {
      throw new Error(failClosedMessage(`${cliConfigDisplayPath} exceeds maximum size (64 KB)`))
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
    if (!knownCliConfigKeys.has(key)) {
      throw new Error(failClosedMessage(`unexpected field ${JSON.stringify(key)}`))
    }
  }
  const decoded = Schema.decodeUnknownOption(CliConfigSchema)(parsedJson)
  if (Option.isNone(decoded)) {
    throw new Error(
      failClosedMessage('expected { version: 1, waitTimeout?: string, holdTimeout?: string, replyTimeout?: string }'),
    )
  }
  const problem = validateLoadedCliConfig(decoded.value)
  if (problem !== undefined) {
    throw new Error(failClosedMessage(problem))
  }
  return { config: decoded.value, source: "file", path }
}

/**
 * Reads a `CliConfigData` file directly from an already-locked directory.
 * Returns `{ version: 1 }` when missing (`ENOENT`).
 */
const readCliConfigUnlocked = async (path: string): Promise<CliConfigData> => {
  let handle: Awaited<ReturnType<typeof open>>
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  } catch (error) {
    const code = errorCodeOf(error)
    if (code === "ENOENT") return { version: 1 }
    if (code === "ELOOP") throw new Error(failClosedMessage(`${cliConfigDisplayPath} must not be a symlink`))
    throw new Error(failClosedMessage(`${cliConfigDisplayPath} could not be opened (${error instanceof Error ? error.message : String(error)})`))
  }
  let raw: string
  try {
    const st = await handle.stat()
    if (!st.isFile()) throw new Error(failClosedMessage(`${cliConfigDisplayPath} must be a regular file`))
    const uid = currentUid()
    if (st.uid !== uid) throw new Error(failClosedMessage(`${cliConfigDisplayPath} is owned by uid ${st.uid}, not uid ${uid}`))
    if ((st.mode & 0o022) !== 0) {
      throw new Error(failClosedMessage(`${cliConfigDisplayPath} is writable by group or others (mode ${(st.mode & 0o777).toString(8)})`))
    }
    if (st.size > 64 * 1024) throw new Error(failClosedMessage(`${cliConfigDisplayPath} exceeds maximum size (64 KB)`))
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
    if (!knownCliConfigKeys.has(key)) throw new Error(failClosedMessage(`unexpected field ${JSON.stringify(key)}`))
  }
  const decoded = Schema.decodeUnknownOption(CliConfigSchema)(parsedJson)
  if (Option.isNone(decoded)) {
    throw new Error(failClosedMessage('expected { version: 1, waitTimeout?: string, holdTimeout?: string, replyTimeout?: string }'))
  }
  const problem = validateLoadedCliConfig(decoded.value)
  if (problem !== undefined) throw new Error(failClosedMessage(problem))
  return decoded.value
}

/**
 * Parses standing `holdTimeout` / `replyTimeout` durations from `CliConfigData`
 * into integer milliseconds suitable for `POST /_scro/v1/request-context` with
 * `standing: true`.
 */
export const standingRequestOptionsFromConfig = (
  cfg: CliConfigData,
): { readonly hold_millis?: number; readonly reply_timeout_millis?: number } | undefined => {
  const out: { hold_millis?: number; reply_timeout_millis?: number } = {}
  if (cfg.holdTimeout !== undefined && cfg.holdTimeout.trim() !== "default") {
    const ms = parseConfigDurationMs(cfg.holdTimeout)
    if (ms !== undefined) out.hold_millis = clampMillis(ms, holdTimeoutMinMs, holdTimeoutMaxMs)
  }
  if (cfg.replyTimeout !== undefined) {
    const ms = parseConfigDurationMs(cfg.replyTimeout)
    if (ms !== undefined) out.reply_timeout_millis = clampMillis(ms, replyTimeoutMinMs, replyTimeoutMaxMs)
  }
  return out.hold_millis === undefined && out.reply_timeout_millis === undefined ? undefined : out
}

/**
 * Atomically reads, transforms, validates, and writes `~/.config/scro/cli.json`
 * (mode `0600`) under a single `~/.config/scro/.env-lock` acquisition so
 * concurrent `scro config set`/`unset` calls never lose updates.
 */
export const updateCliConfig = async (
  home: string,
  updater: (current: CliConfigData) => CliConfigData,
  options?: { readonly lockOwner?: string },
): Promise<CliConfigData> => {
  const dir = await prepareSetupDirectory(home, true)
  if (dir === undefined) {
    throw new Error("scro: could not create ~/.config/scro for CLI config")
  }
  const path = cliConfigPath(home)
  if (dirname(path) !== dir) {
    throw new Error(`scro: CLI config path ${path} is outside ${dir}`)
  }
  const publish = withEnvPublicationLock(
    dir,
    Effect.tryPromise({
      try: async () => {
        const existing = await lstat(path).catch((error: unknown) => {
          if (errorCodeOf(error) === "ENOENT") return undefined
          throw error
        })
        if (existing !== undefined) {
          if (existing.isSymbolicLink()) {
            const target = await readlink(path).catch(() => "(unreadable)")
            throw new Error(`scro: refusing to overwrite symlink at ${cliConfigDisplayPath} (points to ${target})`)
          }
          if (!existing.isFile()) {
            throw new Error(`scro: refusing to overwrite non-regular entry at ${cliConfigDisplayPath}`)
          }
        }
        const current = await readCliConfigUnlocked(path)
        const next = updater(current)
        const problem = validateLoadedCliConfig(next)
        if (problem !== undefined) throw new Error(`scro: invalid CLI config: ${problem}`)
        const record: CliConfigData = {
          version: 1,
          ...(next.waitTimeout === undefined ? {} : { waitTimeout: next.waitTimeout }),
          ...(next.holdTimeout === undefined ? {} : { holdTimeout: next.holdTimeout }),
          ...(next.replyTimeout === undefined ? {} : { replyTimeout: next.replyTimeout }),
        }
        const payload = new TextEncoder().encode(`${JSON.stringify(record, null, 2)}\n`)
        await writeAtomically(path, payload, 0o600, "cli-config")
        return record
      },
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

/**
 * Atomically writes `~/.config/scro/cli.json` (mode `0600`) under
 * `~/.config/scro/.env-lock`.
 */
export const writeCliConfig = async (
  home: string,
  next: CliConfigData,
  options?: { readonly lockOwner?: string },
): Promise<CliConfigData> => updateCliConfig(home, () => next, options)

const uriWithAuthorityPattern = /\b[a-z][a-z0-9+.-]*:\/\//i
const protocolRelativeUrlPattern = /(?:^|[\s("'<])\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)+/i
const bannedSchemePattern = /\b(?:javascript|data|vbscript|mailto|scro|file):/i
const wwwLinkPattern = /\bwww\.[a-z0-9-]+(?:\.[a-z0-9-]+)+/i
const bareDomainPattern =
  /\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.(?:com|org|net|io|dev|app|ai|co|xyz|me|gg|cloud|sh|uk|de|fr|info|biz|edu|gov|page|site|online|tech)\b/i
const bannedFragmentPattern = /#(?:approval|mint)=/i
const urlFragmentPattern = /\b[a-z0-9._-]+\.[a-z]{2,}(?:\/[^\s#]*)?#[^\s]+/i
/** Returns true when `text` carries disallowed control (C0/DEL/C1), line-separator, bidi, or invisible characters. */
export const hasBannedPlainTextControlChar = (text: string): boolean => {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i)
    if (
      code <= 0x08 ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x034f ||
      (code >= 0x200b && code <= 0x200f) ||
      (code >= 0x2028 && code <= 0x202e) ||
      (code >= 0x2060 && code <= 0x206f) ||
      (code >= 0xfe00 && code <= 0xfe0f) ||
      code === 0xfeff
    ) {
      return true
    }
  }
  return false
}

/**
 * Checks plain-text quarantine rules shared by creation-time agent notes and
 * approval/bundle replies: no secret shapes, no URLs/URI schemes/domains/fragments,
 * no control (C0/DEL/C1) or invisible bidi/combining characters (checked on both
 * raw and NFKC-normalized text).
 */
const checkQuarantinedPlainText = (text: string, label: string): string | undefined => {
  if (hasBannedPlainTextControlChar(text)) {
    return `${label} cannot contain control or invisible formatting characters. Rewrite it as plain text and try again.`
  }
  const normalized = text.normalize("NFKC")
  for (const sample of [text, normalized]) {
    const secret = secretShape(sample)
    if (secret !== undefined) {
      return `${label} appears to contain ${secret}. Remove the secret and write a plain-text explanation only.`
    }
    if (
      uriWithAuthorityPattern.test(sample) ||
      protocolRelativeUrlPattern.test(sample) ||
      bannedSchemePattern.test(sample) ||
      wwwLinkPattern.test(sample) ||
      bareDomainPattern.test(sample) ||
      bannedFragmentPattern.test(sample) ||
      urlFragmentPattern.test(sample)
    ) {
      return `${label} cannot contain URLs, URI schemes, domain links, or #approval=/#mint= fragments. Remove the link and try again.`
    }
  }
  return undefined
}

/**
 * Validates a creation-time `Agent note` (`--note` / `SCRO_NOTE` / `--scro-note`).
 * Returns a plain refusal reason when invalid, or `undefined` when safe.
 */
export const validateAgentNote = (
  note: string,
  maxChars: number = defaultAgentNoteMaxChars,
): string | undefined => {
  if (maxChars <= 0) {
    return "agent notes are disabled (agentNoteMaxChars is 0). Remove --note / SCRO_NOTE and retry."
  }
  const trimmed = note.trim()
  if (trimmed === "") {
    return "agent note cannot be empty. Provide a short plain-text explanation or omit --note."
  }
  if (trimmed.length > maxChars) {
    return `agent note is ${trimmed.length} characters, exceeding the limit of ${maxChars}. Shorten the note and retry.`
  }
  return checkQuarantinedPlainText(trimmed, "agent note")
}

/**
 * Validates an agent reply message for `scro approval reply` / `scro bundle reply`.
 * Returns a plain refusal reason when invalid, or `undefined` when safe.
 */
export const validateReplyMessage = (
  message: string,
  maxChars: number = defaultReplyMaxChars,
): string | undefined => {
  const trimmed = message.trim()
  if (trimmed === "") {
    return "reply message cannot be empty. Pass a short plain-text answer to the person's question."
  }
  if (trimmed.length > maxChars) {
    return `reply message is ${trimmed.length} characters, exceeding the limit of ${maxChars}. Shorten your reply and retry.`
  }
  return checkQuarantinedPlainText(trimmed, "reply message")
}
