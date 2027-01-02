/**
 * `scro self upgrade [--check] [--version <tag>] [--dry-run] [--yes] [--allow-downgrade] [--json]`
 *
 * Safely checks for and installs upgrades of the `scro` CLI without silent
 * downgrades, package-manager overwrites, shadowed binaries, or unsafe archive
 * extraction.
 *
 * Security invariants:
 * - Refuses active confined sandboxes, the root-owned token forwarder binary,
 *   and non-compiled dev invocations before any network request or write.
 * - Uses manual redirect handling (max 5 hops), validating every hop URL for
 *   HTTPS, default port, zero userinfo, zero IP literals, and exact host
 *   allowlists, with minimal `User-Agent: scro` and zero auth/cookie headers.
 * - Streams tarball downloads directly to disk with cumulative byte caps,
 *   cryptographically verifies `SHA256SUMS` against `SHA256SUMS.sigstore.json`
 *   using the embedded Sigstore Public Good trust root before parsing it, and
 *   verifies the archive digest using `timingSafeEqual` before extraction.
 * - Decompresses via streaming `createGunzip()` with a cumulative uncompressed
 *   byte cap and extracts strictly allowlisted flat regular ustar files inside
 *   a mode-`0700` staging directory on the target filesystem.
 * - Strips all `DYLD_*`, `LD_*`, `BUN_*`, and `NODE_*` variables before
 *   executing the staged binary, the upgraded binary's `setup` commands, or any
 *   package manager command, and verifies non-symlink regular files with
 *   `lstat` immediately before swap/backup.
 * - Never invokes `sudo` automatically.
 */
import { spawn } from "node:child_process"
import { createHash, timingSafeEqual } from "node:crypto"
import { constants as fsConstants, createReadStream, createWriteStream } from "node:fs"
import { access, chmod, copyFile, link, lstat, mkdtemp, open, readFile, realpath, rename, rm, stat } from "node:fs/promises"
import { isIP } from "node:net"
import { delimiter, dirname, join, resolve, sep } from "node:path"
import { createGunzip } from "node:zlib"
import { Effect, Result, Schema } from "effect"
import { type CommandResult, type ServiceCheck } from "./gateway/setup"
import { defaultForwarderPaths, type ForwarderPaths, type ForwarderStatus, osUserShape, readForwarderStatus } from "./forwarder/store"
import { readLaptopLaunchConfig } from "./laptop/store"
import { detectActiveConfinedSession, selfArgv } from "./run"
import { compareSemver } from "./setup/skill-refresh"
import { refreshManagedShims, type ShimRefresh } from "./shims/refresh"
import {
  MAX_SIGSTORE_BUNDLE_BYTES,
  SIGSTORE_GITHUB_OIDC_ISSUER,
  SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT,
  type SigstoreTrustedRoot,
  verifySigstoreBundle,
} from "./sigstore-verify"
import { defaultLaptopPaths, type LaptopPaths } from "./system-services"
import { escapeTerminal } from "./terminal"

export const LATEST_MANIFEST_URL = "https://scro.dev/releases/latest.json"
export const LATEST_MANIFEST_HOST = "scro.dev"
export const RELEASE_DOWNLOAD_BASE = "https://github.com/dsfaccini/scro/releases/download"
export const RELEASE_WORKFLOW_IDENTITY_PREFIX =
  "https://github.com/dsfaccini/scro/.github/workflows/cli-release.yml@refs/tags/"
export const RELEASE_INITIAL_HOSTS: ReadonlySet<string> = new Set(["github.com"])
export const RELEASE_REDIRECT_HOSTS: ReadonlySet<string> = new Set([
  "github.com",
  "release-assets.githubusercontent.com",
  "objects.githubusercontent.com",
])

export const MAX_REDIRECTS = 5
export const MAX_MANIFEST_BYTES = 64 * 1024
export const MAX_CHECKSUMS_BYTES = 1024 * 1024
export const MAX_TARBALL_BYTES = 200 * 1024 * 1024
export const MAX_DECOMPRESSED_BYTES = 250 * 1024 * 1024
export const METADATA_TIMEOUT_MS = 15_000
/** How long an upgrade to an explicit `--version` waits for the manifest it can do without. */
export const OPTIONAL_MANIFEST_TIMEOUT_MS = 5_000
export const DOWNLOAD_TIMEOUT_MS = 120_000

const versionFlagRe = /^v?((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-rc\.[1-9][0-9]*)?)$/
const stableSemverRe = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/
const publishedAtRe = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/
const changelogPrefix = "https://scro.dev/docs/reference/changelog/#"
const changelogSlugRe = /^[a-z0-9_-]+$/
const hasControlChar = (value: string): boolean => {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return true
  }
  return false
}
const checksumLineRe = /^([0-9a-f]{64})  ([A-Za-z0-9._-]+)$/
const tarOctalRe = /^[0-7]*$/
const redirectStatuses = new Set([301, 302, 303, 307, 308])
const blockedEnvPrefixes = ["DYLD_", "LD_", "BUN_", "NODE_"] as const
const allowedPmNodeEnvKeys: ReadonlySet<string> = new Set(["NODE_EXTRA_CA_CERTS", "NODE_USE_ENV_PROXY"])
const blockedPmEnvPrefixes = ["NPM_CONFIG_", "UV_INDEX"] as const
const blockedPmEnvExact: ReadonlySet<string> = new Set([
  "UV_DEFAULT_INDEX",
  "UV_FIND_LINKS",
  "UV_CONFIG_FILE",
  "UV_INSECURE_HOST",
  "UV_ALLOW_INSECURE_HOST",
  "PIP_FIND_LINKS",
  "PIP_CONFIG_FILE",
  "PIP_TRUSTED_HOST",
])

const baseArchiveFiles: ReadonlyArray<string> = ["scro", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES"]
const darwinSeLibName = "libscro_se.dylib"

export const allowedArchiveFiles = (platform: ReleasePlatform): ReadonlySet<string> =>
  platform.startsWith("darwin-") ? new Set([...baseArchiveFiles, darwinSeLibName]) : new Set(baseArchiveFiles)

export type ReleasePlatform = "darwin-arm64" | "darwin-x64" | "linux-x64" | "linux-arm64"

export interface ParsedVersion {
  /** Bare version without leading `v`, e.g. `0.15.0` or `0.15.0-rc.1`. */
  readonly bare: string
  /** Git tag with leading `v`, e.g. `v0.15.0` or `v0.15.0-rc.1`. */
  readonly tag: string
  /** Whether this is a `-rc.N` prerelease. */
  readonly prerelease: boolean
}

export const LatestManifestSchema = Schema.Struct({
  v: Schema.Literal(1),
  version: Schema.String,
  publishedAt: Schema.String,
  changelogUrl: Schema.String,
  summary: Schema.String,
  security: Schema.Boolean,
  estimatedDuration: Schema.String,
  noRollback: Schema.Boolean,
})
export type LatestManifest = typeof LatestManifestSchema.Type

const manifestRequiredKeys: ReadonlySet<string> = new Set([
  "v",
  "version",
  "publishedAt",
  "changelogUrl",
  "summary",
  "security",
  "estimatedDuration",
  "noRollback",
])

export type InstallMethod =
  | { readonly kind: "uv-tool"; readonly execReal: string; readonly toolDir: string }
  | { readonly kind: "npm-global"; readonly execReal: string; readonly npmRoot: string; readonly writable: boolean }
  | { readonly kind: "external-pm"; readonly execReal: string; readonly manager: string; readonly reason: string; readonly manualCommand: string }
  | { readonly kind: "standalone"; readonly execReal: string }
  | { readonly kind: "unwritable"; readonly execReal: string; readonly reason: string }
  | { readonly kind: "unknown"; readonly execReal: string; readonly reason: string }

export interface SelfUpgradeOptions {
  readonly check: boolean
  readonly version?: string | undefined
  readonly dryRun: boolean
  readonly yes: boolean
  readonly allowDowngrade: boolean
  readonly json: boolean
}

export interface SelfUpgradePostResult {
  readonly skillRefresh: { readonly ok: boolean; readonly output: ReadonlyArray<string>; readonly warning?: string }
  readonly forwarderWarning?: string
  readonly laptopWarning?: string
  readonly shims: ShimRefresh
  readonly gatewayWarnings: ReadonlyArray<string>
}

export interface SelfUpgradeResult {
  readonly ok: boolean
  readonly exitCode: number
  readonly action:
    | "refused"
    | "up-to-date"
    | "check"
    | "dry-run"
    | "upgraded"
    | "downgraded"
    | "cancelled"
    | "error"
  readonly currentVersion: string
  readonly targetVersion?: string
  readonly targetTag?: string
  readonly installMethod?: InstallMethod["kind"]
  readonly execReal?: string
  readonly manifest?: LatestManifest
  readonly checksum?: string
  readonly plannedAction?: string
  readonly shadowedPaths: ReadonlyArray<string>
  readonly warnings: ReadonlyArray<string>
  readonly lines: ReadonlyArray<string>
  readonly post?: SelfUpgradePostResult
}

/** The laptop deployment on this machine, with its version when the gate's service file names it. */
export interface LaptopDeployment {
  readonly version?: string
}

export interface SelfUpgradeDeps {
  readonly platform: string
  readonly arch: string
  readonly isMuslLinux: () => Promise<boolean>
  readonly execPath: string
  readonly argv: ReadonlyArray<string>
  readonly machine: { readonly home: string; readonly env: Readonly<Record<string, string>> }
  readonly currentVersion: string
  readonly forwarderPaths: ForwarderPaths
  readonly fetchImpl: typeof fetch
  readonly runCommand: (
    cmd: string,
    args: ReadonlyArray<string>,
    opts: { readonly env: Readonly<Record<string, string>>; readonly timeoutMs: number },
  ) => Promise<CommandResult>
  readonly confirm: (message: string) => Promise<boolean>
  readonly isTTY: boolean
  readonly detectConfined: (machine: { readonly home: string; readonly env: Readonly<Record<string, string>> }) => Promise<boolean>
  readonly checkGateway: () => Promise<ReadonlyArray<ServiceCheck>>
  readonly readForwarder: (statusPath: string) => Promise<ForwarderStatus | undefined>
  readonly readLaptop: () => Promise<LaptopDeployment | undefined>
  readonly renameFile: (src: string, dst: string) => Promise<void>
  readonly maxDecompressedBytes: number
  readonly maxTarballBytes: number
  readonly sigstoreTrustedRoot?: SigstoreTrustedRoot
}

export class SelfUpgradeError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SelfUpgradeError"
  }
}

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const errorCodeOf = (error: unknown): string | undefined =>
  error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : undefined

const errorMessageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error))

const isPathWithin = (candidate: string, root: string): boolean => {
  const normRoot = root.endsWith(sep) ? root : `${root}${sep}`
  return candidate.startsWith(normRoot)
}

const isWritable = (path: string): Promise<boolean> =>
  access(path, fsConstants.W_OK).then(() => true, () => false)

const exists = (path: string): Promise<boolean> =>
  lstat(path).then(() => true, () => false)

/** Validates conflicting CLI flag combinations before doing any work. */
export const validateSelfUpgradeFlags = (options: SelfUpgradeOptions): string | undefined => {
  if (options.check && options.dryRun) {
    return "--check and --dry-run cannot be used together"
  }
  if (options.check && options.yes) {
    return "--check cannot be combined with --yes"
  }
  if (options.check && options.allowDowngrade) {
    return "--check cannot be combined with --allow-downgrade"
  }
  return undefined
}

/** Parses and strictly validates `--version <tag>`. */
export const parseVersionTag = (raw: string): ParsedVersion | undefined => {
  const trimmed = raw.trim()
  const match = versionFlagRe.exec(trimmed)
  if (match === null) return undefined
  const bare = match[1]
  if (bare === undefined) return undefined
  return { bare, tag: `v${bare}`, prerelease: bare.includes("-rc.") }
}

/** Converts a validated CLI version to PEP 440 form (`0.15.0-rc.1` -> `0.15.0rc1`). */
export const toPep440Version = (bare: string): string => {
  const parsed = parseVersionTag(bare)
  if (parsed === undefined) throw new SelfUpgradeError(`invalid version ${JSON.stringify(bare)}`)
  return parsed.bare.replace("-rc.", "rc")
}

/** Validates `https://scro.dev/releases/latest.json` against the closed `v: 1` schema. */
export const parseLatestManifest = (text: string): LatestManifest => {
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch {
    throw new SelfUpgradeError("latest.json is not valid JSON")
  }
  if (!isRecord(raw)) {
    throw new SelfUpgradeError("latest.json must be a JSON object")
  }
  const keys = Object.keys(raw)
  const unexpected = keys.filter((k) => !manifestRequiredKeys.has(k))
  if (unexpected.length > 0) {
    throw new SelfUpgradeError(`latest.json contains unexpected fields: ${unexpected.join(", ")}`)
  }
  for (const key of manifestRequiredKeys) {
    if (!Object.prototype.hasOwnProperty.call(raw, key)) {
      throw new SelfUpgradeError(`latest.json is missing required field ${key}`)
    }
  }
  const decoded = Schema.decodeUnknownResult(LatestManifestSchema)(raw)
  if (Result.isFailure(decoded)) {
    throw new SelfUpgradeError("latest.json does not match schema v: 1")
  }
  const manifest = decoded.success
  if (!stableSemverRe.test(manifest.version)) {
    throw new SelfUpgradeError(`latest.json version ${JSON.stringify(manifest.version)} is not bare stable semver X.Y.Z`)
  }
  if (!publishedAtRe.test(manifest.publishedAt)) {
    throw new SelfUpgradeError(`latest.json publishedAt ${JSON.stringify(manifest.publishedAt)} is not a UTC RFC 3339 timestamp`)
  }
  const parsedDate = new Date(manifest.publishedAt)
  if (Number.isNaN(parsedDate.getTime()) || parsedDate.toISOString().replace(".000Z", "Z") !== manifest.publishedAt) {
    throw new SelfUpgradeError(`latest.json publishedAt ${JSON.stringify(manifest.publishedAt)} is not a valid UTC timestamp`)
  }
  if (
    !manifest.changelogUrl.startsWith(changelogPrefix) ||
    hasControlChar(manifest.changelogUrl)
  ) {
    throw new SelfUpgradeError("latest.json changelogUrl must point to https://scro.dev/docs/reference/changelog/#<slug>")
  }
  const slug = manifest.changelogUrl.slice(changelogPrefix.length)
  if (!changelogSlugRe.test(slug)) {
    throw new SelfUpgradeError("latest.json changelogUrl fragment is invalid")
  }
  if (manifest.summary.length === 0 || manifest.summary.length > 200 || hasControlChar(manifest.summary)) {
    throw new SelfUpgradeError("latest.json summary is invalid")
  }
  if (
    manifest.estimatedDuration.length === 0 ||
    manifest.estimatedDuration.length > 64 ||
    hasControlChar(manifest.estimatedDuration)
  ) {
    throw new SelfUpgradeError("latest.json estimatedDuration is invalid")
  }
  return manifest
}

/** Maps `(platform, arch)` to the release archive platform label. */
export const resolveReleasePlatform = async (
  platform: string,
  arch: string,
  isMuslLinux: () => Promise<boolean>,
): Promise<ReleasePlatform> => {
  if (platform === "darwin" && arch === "arm64") return "darwin-arm64"
  if (platform === "darwin" && arch === "x64") return "darwin-x64"
  if (platform === "linux" && (arch === "x64" || arch === "arm64")) {
    if (await isMuslLinux()) {
      throw new SelfUpgradeError(`unsupported platform ${platform}-${arch} (musl Linux is not supported; release binaries require glibc 2.17+)`)
    }
    return arch === "x64" ? "linux-x64" : "linux-arm64"
  }
  throw new SelfUpgradeError(`unsupported platform ${platform}-${arch}; supported platforms are darwin-arm64, darwin-x64, linux-x64, linux-arm64`)
}

/** Best-effort detection of musl-based Linux (where glibc release binaries cannot run). */
export const detectMuslLinux = async (): Promise<boolean> => {
  if (process.platform !== "linux") return false
  if (await exists("/etc/alpine-release")) return true
  const report = typeof process.report?.getReport === "function" ? process.report.getReport() : undefined
  if (isRecord(report) && isRecord(report["header"])) {
    const glibc = report["header"]["glibcVersionRuntime"]
    if (glibc === undefined || glibc === null || glibc === "") return true
  }
  return false
}

const isIpLiteral = (hostname: string): boolean => {
  if (hostname.startsWith("[") || hostname.endsWith("]")) return true
  const unwrapped = hostname.replace(/^\[/, "").replace(/\]$/, "")
  return isIP(unwrapped) !== 0
}

/**
 * Strictly validates every initial and redirect URL:
 * - HTTPS only
 * - Default port only (`""` or `"443"`)
 * - Zero userinfo (`username` and `password` empty)
 * - Zero IP literals (IPv4 or bracketed IPv6)
 * - Exact lowercase host allowlist match (rejects trailing dots and subdomains)
 * - No control characters or backslash in raw location
 */
export const validateFetchUrl = (
  rawUrl: string,
  allowedHosts: ReadonlySet<string>,
  baseUrl?: string,
  rejectFragment = false,
): URL => {
  if (rawUrl.length === 0 || hasControlChar(rawUrl) || rawUrl.includes("\\")) {
    throw new SelfUpgradeError("refusing URL with empty value, control characters, or backslash")
  }
  if (baseUrl !== undefined && /\s/.test(rawUrl)) {
    throw new SelfUpgradeError("refusing redirect Location containing whitespace")
  }
  let parsed: URL
  try {
    parsed = baseUrl === undefined ? new URL(rawUrl) : new URL(rawUrl, baseUrl)
  } catch {
    throw new SelfUpgradeError(`refusing malformed URL ${escapeTerminal(rawUrl)}`)
  }
  if (parsed.protocol !== "https:") {
    throw new SelfUpgradeError(`refusing non-HTTPS URL scheme ${escapeTerminal(parsed.protocol)}`)
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    throw new SelfUpgradeError(`refusing non-default port :${escapeTerminal(parsed.port)} in URL`)
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new SelfUpgradeError("refusing URL with embedded userinfo")
  }
  if (rejectFragment && parsed.hash !== "") {
    throw new SelfUpgradeError("refusing redirect URL containing a fragment")
  }
  const host = parsed.hostname.toLowerCase()
  if (host.length === 0 || isIpLiteral(host)) {
    throw new SelfUpgradeError(`refusing IP literal or empty host ${escapeTerminal(parsed.hostname)}`)
  }
  if (!allowedHosts.has(host)) {
    throw new SelfUpgradeError(`refusing disallowed host ${escapeTerminal(host)}`)
  }
  return parsed
}

const isBlockedEnvKey = (key: string): boolean => {
  const upper = key.toUpperCase()
  return blockedEnvPrefixes.some((prefix) => upper.startsWith(prefix))
}

const isBlockedPmEnvKey = (key: string): boolean => {
  const upper = key.toUpperCase()
  if (blockedPmEnvExact.has(upper)) return true
  if (blockedPmEnvPrefixes.some((prefix) => upper.startsWith(prefix))) return true
  if ((upper.startsWith("PIP_") || upper.startsWith("UV_")) && upper.endsWith("_URL")) return true
  return false
}

/** Minimal sanitized environment for verifying the staged binary. */
export const buildStagedVerifyEnv = (env: Readonly<Record<string, string>>): Record<string, string> => {
  const out: Record<string, string> = {}
  for (const key of ["PATH", "HOME", "USER", "TMPDIR", "LANG", "LC_ALL"]) {
    const value = env[key]
    if (value !== undefined && !isBlockedEnvKey(key)) out[key] = value
  }
  return out
}

/** Sanitized environment for `<upgradedScro> setup skill` (drops all `DYLD_*`, `LD_*`, `BUN_*`, `NODE_*`). */
export const buildSkillExecEnv = (env: Readonly<Record<string, string>>): Record<string, string> => {
  const out: Record<string, string> = {}
  const exact = new Set(["PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL", "TERM", "CLAUDE_CONFIG_DIR"])
  for (const [key, value] of Object.entries(env)) {
    if (isBlockedEnvKey(key)) continue
    if (exact.has(key) || key.startsWith("XDG_") || key.startsWith("SCRO_")) {
      out[key] = value
    }
  }
  return out
}

/** Sanitized environment for package managers (preserves proxy/CA settings, strips loader/runtime overrides). */
export const buildPmEnv = (env: Readonly<Record<string, string>>): Record<string, string> => {
  const out: Record<string, string> = {}
  for (const [key, value] of Object.entries(env)) {
    if (allowedPmNodeEnvKeys.has(key)) {
      out[key] = value
      continue
    }
    if (isBlockedEnvKey(key) || isBlockedPmEnvKey(key)) continue
    out[key] = value
  }
  return out
}

const proxyActiveInEnv = (env: Readonly<Record<string, string>>): boolean =>
  (env["HTTPS_PROXY"] ?? "") !== "" || (env["https_proxy"] ?? "") !== ""

const formatHttpFailure = (url: URL, status: number, env: Readonly<Record<string, string>>): string => {
  const base = `request to ${url.host}${url.pathname} failed with HTTP ${status}`
  if (proxyActiveInEnv(env) && (status === 403 || status === 407 || status === 429 || status === 502)) {
    return `${base} (through HTTPS_PROXY). Check your proxy access/token or run scro self upgrade outside the proxy shell if needed.`
  }
  return base
}

export interface SafeFetchOptions {
  readonly url: string
  readonly initialAllowedHosts: ReadonlySet<string>
  readonly redirectAllowedHosts: ReadonlySet<string>
  readonly maxBytes: number
  readonly timeoutMs: number
  readonly maxRedirects?: number
  readonly fetchImpl: typeof fetch
  readonly env: Readonly<Record<string, string>>
  readonly onChunk: (chunk: Uint8Array) => Promise<void> | void
}

/**
 * Performs an anonymous HTTPS GET with manual redirect handling, strict hop
 * validation, zero auth/cookie headers, streaming byte cap, and timeout.
 */
export const safeFetchStream = async (options: SafeFetchOptions): Promise<{ readonly finalUrl: string; readonly bytesRead: number }> => {
  const maxRedirects = options.maxRedirects ?? MAX_REDIRECTS
  const controller = new AbortController()
  const timer = setTimeout(() => {
    controller.abort(new SelfUpgradeError(`request timed out after ${options.timeoutMs}ms`))
  }, options.timeoutMs)
  try {
    let currentUrl = validateFetchUrl(options.url, options.initialAllowedHosts).toString()
    for (let hop = 0; hop <= maxRedirects; hop++) {
      const allowedHosts = hop === 0 ? options.initialAllowedHosts : options.redirectAllowedHosts
      const parsed = validateFetchUrl(currentUrl, allowedHosts, undefined, hop > 0)
      let response: Response
      try {
        response = await options.fetchImpl(parsed.toString(), {
          method: "GET",
          redirect: "manual",
          credentials: "omit",
          headers: { "User-Agent": "scro" },
          signal: controller.signal,
        })
      } catch (error) {
        if (controller.signal.aborted) {
          throw new SelfUpgradeError(`request to ${parsed.host} timed out after ${options.timeoutMs}ms`)
        }
        const hint = proxyActiveInEnv(options.env)
          ? " (check HTTPS_PROXY, NO_PROXY, and proxy CA settings)"
          : ""
        throw new SelfUpgradeError(`request to ${parsed.host}${parsed.pathname} failed: ${escapeTerminal(errorMessageOf(error))}${hint}`)
      }

      if (redirectStatuses.has(response.status)) {
        await response.body?.cancel().catch(() => undefined)
        if (hop >= maxRedirects) {
          throw new SelfUpgradeError(`too many redirects (exceeded max ${maxRedirects} hops)`)
        }
        const location = response.headers.get("location")
        if (location === null || location.trim().length === 0) {
          throw new SelfUpgradeError(`redirect HTTP ${response.status} from ${parsed.host} is missing Location header`)
        }
        currentUrl = validateFetchUrl(location, options.redirectAllowedHosts, parsed.toString(), true).toString()
        continue
      }

      if (response.status !== 200) {
        await response.body?.cancel().catch(() => undefined)
        throw new SelfUpgradeError(formatHttpFailure(parsed, response.status, options.env))
      }

      const contentLengthRaw = response.headers.get("content-length")
      if (contentLengthRaw !== null) {
        const contentLength = Number(contentLengthRaw)
        if (Number.isFinite(contentLength) && contentLength > options.maxBytes) {
          await response.body?.cancel().catch(() => undefined)
          throw new SelfUpgradeError(`response from ${parsed.host} exceeds max size (${options.maxBytes} bytes)`)
        }
      }

      if (response.body === null) {
        throw new SelfUpgradeError(`response from ${parsed.host} had no body`)
      }

      const reader = response.body.getReader()
      let bytesRead = 0
      try {
        while (true) {
          const { done, value } = await reader.read()
          if (done) break
          if (value === undefined || value.byteLength === 0) continue
          bytesRead += value.byteLength
          if (bytesRead > options.maxBytes) {
            await reader.cancel().catch(() => undefined)
            throw new SelfUpgradeError(`response from ${parsed.host} exceeds max size (${options.maxBytes} bytes)`)
          }
          await options.onChunk(value)
        }
      } finally {
        reader.releaseLock()
      }
      return { finalUrl: parsed.toString(), bytesRead }
    }
    throw new SelfUpgradeError(`too many redirects (exceeded max ${maxRedirects} hops)`)
  } finally {
    clearTimeout(timer)
  }
}

export const safeFetchBytes = async (options: Omit<SafeFetchOptions, "onChunk">): Promise<Uint8Array> => {
  const chunks: Array<Uint8Array> = []
  const { bytesRead } = await safeFetchStream({
    ...options,
    onChunk: (chunk) => {
      chunks.push(chunk)
    },
  })
  const out = new Uint8Array(bytesRead)
  let offset = 0
  for (const chunk of chunks) {
    out.set(chunk, offset)
    offset += chunk.byteLength
  }
  return out
}

/**
 * Strictly parses `SHA256SUMS` lines (`^([0-9a-f]{64})  ([A-Za-z0-9._-]+)$`) and
 * returns the expected 64-hex digest for `targetFilename`.
 */
export const parseSha256Sums = (text: string, targetFilename: string): string => {
  if (text.includes("\r")) {
    throw new SelfUpgradeError("SHA256SUMS contains invalid CR line endings")
  }
  const lines = text.split("\n")
  let found: string | undefined
  for (const line of lines) {
    if (line === "") continue
    const match = checksumLineRe.exec(line)
    if (match === null) {
      throw new SelfUpgradeError("SHA256SUMS contains a malformed line")
    }
    const digest = match[1]
    const filename = match[2]
    if (digest === undefined || filename === undefined) {
      throw new SelfUpgradeError("SHA256SUMS contains a malformed line")
    }
    if (filename === targetFilename) {
      if (found !== undefined) {
        throw new SelfUpgradeError(`SHA256SUMS contains duplicate entries for ${targetFilename}`)
      }
      found = digest
    }
  }
  if (found === undefined) {
    throw new SelfUpgradeError(`SHA256SUMS has no entry for ${targetFilename}`)
  }
  return found
}

/** Constant-time comparison of two lowercase 64-hex SHA-256 digests. */
export const verifySha256Digest = (actualHex: string, expectedHex: string): boolean => {
  if (!/^[0-9a-f]{64}$/.test(actualHex) || !/^[0-9a-f]{64}$/.test(expectedHex)) return false
  return timingSafeEqual(Buffer.from(actualHex, "hex"), Buffer.from(expectedHex, "hex"))
}

const readAsciiField = (header: Uint8Array, start: number, end: number): string => {
  let stop = end
  for (let i = start; i < end; i++) {
    const byte = header[i] ?? 0
    if (byte === 0) {
      stop = i
      break
    }
    if (byte >= 0x80) {
      throw new SelfUpgradeError("archive contains non-ASCII byte in tar header")
    }
  }
  return Buffer.from(header.subarray(start, stop)).toString("ascii")
}

const isAllZero = (block: Uint8Array): boolean => {
  for (let i = 0; i < block.byteLength; i++) {
    if (block[i] !== 0) return false
  }
  return true
}

const parseTarOctal = (raw: string, fieldName: string): number => {
  const trimmed = raw.trim()
  if (trimmed === "") return 0
  if (!tarOctalRe.test(trimmed)) {
    throw new SelfUpgradeError(`invalid octal ${fieldName} field in tar header`)
  }
  const value = Number.parseInt(trimmed, 8)
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new SelfUpgradeError(`out-of-range ${fieldName} field in tar header`)
  }
  return value
}

const verifyTarHeaderChecksum = (header: Uint8Array): boolean => {
  const rawChecksum = readAsciiField(header, 148, 156).trim()
  if (rawChecksum === "" || !tarOctalRe.test(rawChecksum)) return false
  const expected = Number.parseInt(rawChecksum, 8)
  let unsignedSum = 0
  for (let i = 0; i < 512; i++) {
    unsignedSum += i >= 148 && i < 156 ? 0x20 : (header[i] ?? 0)
  }
  return unsignedSum === expected
}

/**
 * Streams a `.tar.gz` file through `zlib.createGunzip()` with a cumulative
 * uncompressed byte cap enforced **during** decompression (never buffering the
 * full payload in memory), and extracts strictly allowlisted flat regular
 * ustar members into `stagingDir`.
 */
export const extractTarGzSafely = async (options: {
  readonly archivePath: string
  readonly stagingDir: string
  readonly allowedFiles: ReadonlySet<string>
  readonly maxDecompressedBytes?: number
}): Promise<ReadonlySet<string>> => {
  const maxBytes = options.maxDecompressedBytes ?? MAX_DECOMPRESSED_BYTES
  const extracted = new Set<string>()
  const headerBuf = Buffer.alloc(512)
  const parser: {
    state: "header" | "data" | "padding" | "eof"
    headerFilled: number
    dataRemaining: number
    padRemaining: number
    totalDecompressed: number
  } = {
    state: "header",
    headerFilled: 0,
    dataRemaining: 0,
    padRemaining: 0,
    totalDecompressed: 0,
  }
  let activeFile: Awaited<ReturnType<typeof open>> | undefined

  const closeActiveFile = async (): Promise<void> => {
    if (activeFile !== undefined) {
      const handle = activeFile
      activeFile = undefined
      await handle.close()
    }
  }

  const processChunk = async (chunk: Buffer): Promise<void> => {
    parser.totalDecompressed += chunk.byteLength
    if (parser.totalDecompressed > maxBytes) {
      throw new SelfUpgradeError(`decompressed archive exceeds max size (${maxBytes} bytes)`)
    }
    let offset = 0
    while (offset < chunk.byteLength) {
      if (parser.state === "eof") {
        if (chunk[offset] !== 0) {
          throw new SelfUpgradeError("archive contains trailing non-zero data after end-of-archive marker")
        }
        offset++
        continue
      }
      if (parser.state === "padding") {
        const take = Math.min(parser.padRemaining, chunk.byteLength - offset)
        offset += take
        parser.padRemaining -= take
        if (parser.padRemaining === 0) parser.state = "header"
        continue
      }
      if (parser.state === "data") {
        const take = Math.min(parser.dataRemaining, chunk.byteLength - offset)
        if (activeFile === undefined) {
          throw new SelfUpgradeError("internal extractor error: missing output file handle")
        }
        let written = 0
        while (written < take) {
          const { bytesWritten } = await activeFile.write(chunk, offset + written, take - written)
          if (bytesWritten <= 0) {
            throw new SelfUpgradeError("internal extractor error: zero-byte write")
          }
          written += bytesWritten
        }
        offset += take
        parser.dataRemaining -= take
        if (parser.dataRemaining === 0) {
          await closeActiveFile()
          if (parser.padRemaining > 0) parser.state = "padding"
          else parser.state = "header"
        }
        continue
      }
      // parser.state === "header"
      const need = 512 - parser.headerFilled
      const take = Math.min(need, chunk.byteLength - offset)
      chunk.copy(headerBuf, parser.headerFilled, offset, offset + take)
      parser.headerFilled += take
      offset += take
      if (parser.headerFilled < 512) continue
      parser.headerFilled = 0

      if (isAllZero(headerBuf)) {
        parser.state = "eof"
        continue
      }
      if (!verifyTarHeaderChecksum(headerBuf)) {
        throw new SelfUpgradeError("archive contains a tar header with an invalid checksum")
      }
      const magic = Buffer.from(headerBuf.subarray(257, 263)).toString("latin1")
      if (magic !== "ustar\0" && magic !== "ustar ") {
        throw new SelfUpgradeError("archive is not a valid ustar tar archive")
      }
      const prefix = readAsciiField(headerBuf, 345, 500)
      if (prefix.length > 0) {
        throw new SelfUpgradeError("archive member uses a disallowed path prefix")
      }
      const name = readAsciiField(headerBuf, 0, 100)
      if (
        name.length === 0 ||
        name.includes("/") ||
        name.includes("\\") ||
        name.includes("\0") ||
        name === "." ||
        name === ".." ||
        name.includes("..") ||
        hasControlChar(name)
      ) {
        throw new SelfUpgradeError(`archive contains disallowed member name ${escapeTerminal(name)}`)
      }
      const typeflag = headerBuf[156] ?? 0
      // Only regular files ('0' = 0x30 or legacy '\0' = 0x00) are permitted.
      if (typeflag !== 0x30 && typeflag !== 0x00) {
        throw new SelfUpgradeError(`archive member ${escapeTerminal(name)} is not a regular file (typeflag 0x${typeflag.toString(16)})`)
      }
      const mode = parseTarOctal(readAsciiField(headerBuf, 100, 108), "mode")
      if ((mode & 0o7000) !== 0) {
        throw new SelfUpgradeError(`archive member ${escapeTerminal(name)} sets disallowed special permission bits`)
      }
      if (!options.allowedFiles.has(name)) {
        throw new SelfUpgradeError(`archive contains unexpected member ${escapeTerminal(name)}`)
      }
      if (extracted.has(name)) {
        throw new SelfUpgradeError(`archive contains duplicate member ${escapeTerminal(name)}`)
      }
      const size = parseTarOctal(readAsciiField(headerBuf, 124, 136), "size")
      if (size > maxBytes) {
        throw new SelfUpgradeError(`archive member ${escapeTerminal(name)} exceeds max size (${maxBytes} bytes)`)
      }
      const targetPath = join(options.stagingDir, name)
      extracted.add(name)
      const handle = await open(targetPath, "wx", 0o600)
      if (size === 0) {
        await handle.close()
        parser.state = "header"
      } else {
        activeFile = handle
        parser.dataRemaining = size
        parser.padRemaining = (512 - (size % 512)) % 512
        parser.state = "data"
      }
    }
  }

  const fileStream = createReadStream(options.archivePath)
  const gunzip = createGunzip()
  fileStream.on("error", (err) => {
    gunzip.destroy(err)
  })
  fileStream.pipe(gunzip)

  try {
    for await (const chunk of gunzip) {
      if (!Buffer.isBuffer(chunk)) {
        throw new SelfUpgradeError("unexpected non-Buffer chunk from gunzip stream")
      }
      await processChunk(chunk)
    }
  } catch (error) {
    fileStream.destroy()
    gunzip.destroy()
    await closeActiveFile().catch(() => undefined)
    if (error instanceof SelfUpgradeError) throw error
    throw new SelfUpgradeError(`failed to decompress archive: ${escapeTerminal(errorMessageOf(error))}`)
  } finally {
    fileStream.destroy()
    gunzip.destroy()
    await closeActiveFile().catch(() => undefined)
  }

  if (parser.state !== "eof" || parser.headerFilled !== 0) {
    throw new SelfUpgradeError("archive ended unexpectedly (truncated tar stream)")
  }
  return extracted
}

/** Scans `PATH` for executable `scro` files and reports paths that shadow or duplicate `execReal`. */
export const findShadowedScroPaths = async (
  execReal: string,
  env: Readonly<Record<string, string>>,
  options?: { readonly excludePaths?: ReadonlySet<string> },
): Promise<ReadonlyArray<string>> => {
  const pathEnv = env["PATH"] ?? ""
  if (pathEnv === "") return []
  const excluded = options?.excludePaths
  const seen = new Set<string>()
  const others: Array<string> = []
  for (const dir of pathEnv.split(delimiter)) {
    if (dir === "") continue
    const candidate = join(dir, "scro")
    const ok = await access(candidate, fsConstants.X_OK).then(() => true, () => false)
    if (!ok) continue
    const st = await stat(candidate).catch(() => undefined)
    if (st === undefined || !st.isFile()) continue
    const real = await realpath(candidate).catch(() => candidate)
    if (excluded !== undefined && (excluded.has(real) || excluded.has(candidate))) continue
    if (real !== execReal && !seen.has(real)) {
      seen.add(real)
      others.push(candidate)
    }
  }
  return others
}

const checkTargetDirSafety = async (targetDir: string): Promise<string | undefined> => {
  const dirStat = await lstat(targetDir).catch(() => undefined)
  if (dirStat === undefined) return `directory ${targetDir} cannot be inspected`
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    return `directory ${targetDir} is not a real directory`
  }
  if ((dirStat.mode & 0o002) !== 0) {
    return `directory ${targetDir} is world-writable (mode ${(dirStat.mode & 0o7777).toString(8)}); refusing standalone self-upgrade`
  }
  return undefined
}

const isNpmPlatformBinaryPath = (execReal: string): boolean =>
  /(?:^|\/)node_modules\/@scro\/cli-(?:darwin|linux)-(?:arm64|x64)\/scro$/.test(execReal.replaceAll("\\", "/"))

const isUvToolPath = (execReal: string, execPath: string, env: Readonly<Record<string, string>>): boolean => {
  const normReal = execReal.replaceAll("\\", "/")
  const normExec = execPath.replaceAll("\\", "/")
  if (normReal.includes("/uv/tools/") || normExec.includes("/uv/tools/")) return true
  const uvToolDirEnv = env["UV_TOOL_DIR"]
  if (uvToolDirEnv !== undefined && uvToolDirEnv !== "") {
    return isPathWithin(execReal, uvToolDirEnv) || isPathWithin(execPath, uvToolDirEnv)
  }
  return false
}

const isUvCachePath = (path: string, env: Readonly<Record<string, string>>): boolean => {
  const norm = path.replaceAll("\\", "/")
  if (
    norm.includes("/.cache/uv/") ||
    norm.includes("/Library/Caches/uv/") ||
    norm.includes("/uv/cache/") ||
    norm.includes("/uv/archive-")
  ) {
    return true
  }
  const xdgCache = env["XDG_CACHE_HOME"]
  if (xdgCache !== undefined && xdgCache !== "") {
    return isPathWithin(path, join(xdgCache, "uv"))
  }
  return false
}

const systemPmDirs: ReadonlySet<string> = new Set(["/usr/bin", "/bin", "/sbin", "/usr/sbin"])

const externalPmHint = (
  execReal: string,
  execPath: string,
  env: Readonly<Record<string, string>>,
  targetVer: string,
): { readonly manager: string; readonly reason: string; readonly manualCommand: string } | undefined => {
  const normReal = execReal.replaceAll("\\", "/")
  const normExec = execPath.replaceAll("\\", "/")
  if (normReal.includes("/_npx/") || normExec.includes("/_npx/")) {
    return {
      manager: "npx",
      reason: "running from an ephemeral npx cache",
      manualCommand: `npm install -g @scro/cli@${targetVer}`,
    }
  }
  if (isUvToolPath(execReal, execPath, env)) {
    const parsedTarget = parseVersionTag(targetVer)
    const manualCommand =
      parsedTarget === undefined
        ? `uv tool install --force scro==${targetVer}`
        : `uv tool install --force ${parsedTarget.prerelease ? "--prerelease=allow " : ""}scro==${toPep440Version(parsedTarget.bare)}`
    return {
      manager: "uv-tool",
      reason: "managed by uv tool (could not confirm uv tool dir)",
      manualCommand,
    }
  }
  if (isUvCachePath(execReal, env) || isUvCachePath(execPath, env)) {
    return {
      manager: "uvx",
      reason: "running from an ephemeral uv cache",
      manualCommand: `uvx scro@${targetVer}`,
    }
  }
  if (normReal.includes("/Cellar/") || normExec.includes("/Cellar/")) {
    return {
      manager: "homebrew",
      reason: "managed by Homebrew",
      manualCommand: "brew upgrade scro",
    }
  }
  if (normReal.startsWith("/nix/store/")) {
    return {
      manager: "nix",
      reason: "managed by Nix",
      manualCommand: "upgrade scro via your Nix profile, flake, or system configuration",
    }
  }
  if (
    normReal.includes("/.local/share/mise/") ||
    normExec.includes("/mise/shims/") ||
    normReal.includes("/.asdf/") ||
    normExec.includes("/asdf/shims/")
  ) {
    return {
      manager: "version-manager",
      reason: "managed by mise or asdf",
      manualCommand: "upgrade scro via mise or asdf",
    }
  }
  if (systemPmDirs.has(dirname(normReal))) {
    return {
      manager: "system-pm",
      reason: `installed in system directory ${dirname(normReal)}`,
      manualCommand: "upgrade scro with your system package manager",
    }
  }
  if (normReal.includes("/node_modules/")) {
    return {
      manager: "local-node-modules",
      reason: "installed in a project-local node_modules directory",
      manualCommand: `npm install @scro/cli@${targetVer}`,
    }
  }
  return undefined
}

/** Deterministically classifies how the active `scro` binary was installed. */
export const detectInstallMethod = async (
  deps: Pick<SelfUpgradeDeps, "execPath" | "machine" | "runCommand">,
  targetVerHint = "<version>",
): Promise<InstallMethod> => {
  const execReal = await realpath(deps.execPath).catch(() => resolve(deps.execPath))
  const pmEnv = buildPmEnv(deps.machine.env)

  // 1. uv-tool
  const uvDirResult = await deps.runCommand("uv", ["tool", "dir"], { env: pmEnv, timeoutMs: 5_000 }).catch(() => ({
    code: 127,
    stdout: "",
    stderr: "",
  }))
  if (uvDirResult.code === 0) {
    const rawUvDir = uvDirResult.stdout.trim()
    if (rawUvDir.length > 0) {
      const uvToolDir = await realpath(rawUvDir).catch(() => resolve(rawUvDir))
      const expectedUvBin = join(uvToolDir, "scro", "bin", "scro")
      const resolvedUvBin = await realpath(expectedUvBin).catch(() => expectedUvBin)
      if (execReal === expectedUvBin || execReal === resolvedUvBin) {
        return { kind: "uv-tool", execReal, toolDir: uvToolDir }
      }
    }
  }

  // 2. npm-global
  if (isNpmPlatformBinaryPath(execReal)) {
    const npmRootResult = await deps.runCommand("npm", ["root", "-g"], { env: pmEnv, timeoutMs: 5_000 }).catch(() => ({
      code: 127,
      stdout: "",
      stderr: "",
    }))
    if (npmRootResult.code === 0) {
      const rawNpmRoot = npmRootResult.stdout.trim()
      if (rawNpmRoot.length > 0) {
        const npmRoot = await realpath(rawNpmRoot).catch(() => resolve(rawNpmRoot))
        if (isPathWithin(execReal, npmRoot)) {
          const writable = (await isWritable(npmRoot)) && (await isWritable(dirname(execReal)))
          return { kind: "npm-global", execReal, npmRoot, writable }
        }
      }
    }
  }

  // 3. external-pm
  const external = externalPmHint(execReal, deps.execPath, deps.machine.env, targetVerHint)
  if (external !== undefined) {
    return { kind: "external-pm", execReal, ...external }
  }

  // 4. Refuse development checkout paths explicitly.
  if (execReal.replaceAll("\\", "/").includes("/gate/apps/cli/")) {
    return {
      kind: "unknown",
      execReal,
      reason: "binary sits inside a source checkout (gate/apps/cli/)",
    }
  }

  // 5. standalone vs unwritable / unknown
  const execStat = await lstat(execReal).catch(() => undefined)
  if (execStat === undefined || !execStat.isFile() || execStat.isSymbolicLink()) {
    return {
      kind: "unknown",
      execReal,
      reason: "running binary is not a regular file",
    }
  }
  const targetDir = dirname(execReal)
  const dirSafetyErr = await checkTargetDirSafety(targetDir)
  if (dirSafetyErr !== undefined) {
    return {
      kind: "unknown",
      execReal,
      reason: dirSafetyErr,
    }
  }
  const dirWritable = await isWritable(targetDir)
  if (!dirWritable) {
    return {
      kind: "unwritable",
      execReal,
      reason: `directory ${dirname(execReal)} is not writable by the current user`,
    }
  }
  return { kind: "standalone", execReal }
}

const manualDownloadLines = (platformLabel: string, ver: string, execReal: string): ReadonlyArray<string> => {
  const archive = `scro-${ver}-${platformLabel}.tar.gz`
  const shaTool = platformLabel.startsWith("darwin-") ? "shasum -a 256 -c" : "sha256sum -c"
  const base = `${RELEASE_DOWNLOAD_BASE}/v${ver}`
  const identity = `${RELEASE_WORKFLOW_IDENTITY_PREFIX}v${ver}`
  return [
    "Manual upgrade:",
    `  curl -fsSLO ${base}/${archive}`,
    `  curl -fsSLO ${base}/SHA256SUMS`,
    `  curl -fsSLO ${base}/SHA256SUMS.sigstore.json`,
    `  cosign verify-blob --bundle SHA256SUMS.sigstore.json --certificate-identity ${identity} --certificate-oidc-issuer ${SIGSTORE_GITHUB_OIDC_ISSUER} SHA256SUMS`,
    `  grep "  ${archive}$" SHA256SUMS | ${shaTool}`,
    `  tar -xzf ${archive} && install -m 0755 scro ${escapeTerminal(execReal)}`,
  ]
}

const assertRegularNonSymlink = async (path: string, label: string): Promise<void> => {
  const st = await lstat(path)
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new SelfUpgradeError(`refusing to replace ${label} (${escapeTerminal(path)}): not a regular non-symlink file`)
  }
}

const versionOutputMatches = (stdout: string, expectedBare: string): boolean => {
  const trimmed = stdout.trim()
  return trimmed === `scro v${expectedBare}` || trimmed === expectedBare
}

const safeCommandUser = (env: Readonly<Record<string, string>>): string => {
  const candidate = env["USER"] ?? env["LOGNAME"] ?? ""
  return osUserShape.test(candidate) ? candidate : "<USER>"
}

/** The `SCRO_VERSION` a systemd unit or a launchd plist sets. */
const serviceVersionRe = /SCRO_VERSION(?:=|<\/key>\s*<string>)v?([0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?)/

/** Finds a laptop deployment from the files `scro setup laptop` leaves readable to every user. */
export const readLaptopDeployment = async (
  paths: Pick<LaptopPaths, "launchConfigPath" | "gateServicePath">,
): Promise<LaptopDeployment | undefined> => {
  if ((await readLaptopLaunchConfig(paths.launchConfigPath)) === undefined) return undefined
  const service = await readFile(paths.gateServicePath, "utf8").catch(() => "")
  const found = serviceVersionRe.exec(service)?.[1]
  return found === undefined ? {} : { version: found }
}

const noRollbackWarning = (tag: string): string =>
  `Warning: scro ${tag} does not support rollback. If it fails, fix forward with a newer release.`

const runPostUpgradeHooks = async (
  deps: SelfUpgradeDeps,
  upgradedScroPath: string,
  targetBareVersion: string,
  isDowngrade: boolean,
): Promise<SelfUpgradePostResult> => {
  // 1. Refresh agent skills using the resolved upgraded binary path with sanitized env.
  const skillEnv = buildSkillExecEnv(deps.machine.env)
  if (skillEnv["HOME"] === undefined && deps.machine.home !== "") {
    skillEnv["HOME"] = deps.machine.home
  }
  const skillRes = await deps
    .runCommand(upgradedScroPath, ["setup", "skill"], {
      env: skillEnv,
      timeoutMs: 30_000,
    })
    .catch((error: unknown): CommandResult => ({
      code: 127,
      stdout: "",
      stderr: errorMessageOf(error),
    }))
  const skillOut = skillRes.stdout
    .split("\n")
    .map((line) => line.trimEnd())
    .filter((line) => line.length > 0)
  const skillWarning =
    skillRes.code === 0
      ? undefined
      : `could not refresh agent skills automatically (${escapeTerminal((skillRes.stderr.trim() || skillRes.stdout.trim() || `exit ${skillRes.code}`))}). Run ${escapeTerminal(upgradedScroPath)} setup skill manually.`

  // 2. Check local token forwarder sync (never run sudo).
  let forwarderWarning: string | undefined
  const status = await deps.readForwarder(deps.forwarderPaths.statusPath).catch(() => undefined)
  if (status !== undefined && status.version !== targetBareVersion) {
    const user = safeCommandUser(deps.machine.env)
    forwarderWarning = [
      `Token forwarder runs scro v${escapeTerminal(status.version)} (CLI is now v${targetBareVersion}).`,
      `Upgrade it with: sudo scro setup forwarder --user ${user} --upgrade`,
    ].join("\n")
  }

  // 3. Check loopback gateway services for moved/missing binary paths.
  const gatewayChecks = await deps.checkGateway().catch((): ReadonlyArray<ServiceCheck> => [])
  const gatewayWarnings = gatewayChecks
    .filter((check) => check.issue.includes("no longer exists"))
    .map((check) => `${check.path}: ${check.issue}. ${check.fix}`)

  // 4. Point at the laptop deployment's own upgrade, which needs root and a staged bundle (never run sudo).
  const laptop = await deps.readLaptop().catch(() => undefined)
  const laptopWarning =
    laptop === undefined || (laptop.version !== undefined && compareSemver(targetBareVersion, laptop.version) !== 1)
      ? undefined
      : [
          laptop.version === undefined
            ? "This leaves the laptop deployment (scro-proxy and scro-gate) as it was."
            : `The laptop deployment runs scro v${laptop.version} (CLI is now v${targetBareVersion}).`,
          "Upgrade it with: sudo scro setup laptop --upgrade --bundle <bundle dir>",
        ].join("\n")

  // 5. Let the upgraded binary rewrite the managed shims it has newer bytes for. An older binary knows no newer shim.
  const shims: ShimRefresh = isDowngrade
    ? { refreshed: [], notes: [], warnings: [] }
    : await refreshManagedShims({
        home: deps.machine.home,
        run: (args) => deps.runCommand(upgradedScroPath, args, { env: skillEnv, timeoutMs: 30_000 }),
      }).catch((error: unknown) => ({
        refreshed: [],
        notes: [],
        warnings: [`could not check managed shims (${errorMessageOf(error)})`],
      }))

  return {
    skillRefresh: {
      ok: skillRes.code === 0,
      output: skillOut,
      ...(skillWarning === undefined ? {} : { warning: skillWarning }),
    },
    ...(forwarderWarning === undefined ? {} : { forwarderWarning }),
    ...(laptopWarning === undefined ? {} : { laptopWarning }),
    shims,
    gatewayWarnings,
  }
}

const formatPostLines = (post: SelfUpgradePostResult): ReadonlyArray<string> => [
  ...post.skillRefresh.output.map(escapeTerminal),
  ...(post.skillRefresh.warning === undefined ? [] : [`Warning: ${post.skillRefresh.warning}`]),
  ...(post.forwarderWarning === undefined ? [] : post.forwarderWarning.split("\n")),
  ...(post.laptopWarning === undefined ? [] : post.laptopWarning.split("\n")),
  ...(post.shims.refreshed.length === 0 ? [] : [`Managed shims up to date: ${post.shims.refreshed.join(", ")}`]),
  ...post.shims.notes.map(escapeTerminal),
  ...post.shims.warnings.map((warning) => `Warning: ${escapeTerminal(warning)}`),
  ...post.gatewayWarnings.map(escapeTerminal),
]

const defaultRunCommand = (
  cmd: string,
  args: ReadonlyArray<string>,
  opts: { readonly env: Readonly<Record<string, string>>; readonly timeoutMs: number },
): Promise<CommandResult> =>
  new Promise((resolvePromise) => {
    const child = spawn(cmd, [...args], {
      stdio: ["ignore", "pipe", "pipe"],
      env: opts.env,
      timeout: opts.timeoutMs,
    })
    const out: Array<Buffer> = []
    const err: Array<Buffer> = []
    let settled = false
    const settle = (code: number) => {
      if (settled) return
      settled = true
      resolvePromise({
        code,
        stdout: Buffer.concat(out).toString("utf8"),
        stderr: Buffer.concat(err).toString("utf8"),
      })
    }
    child.stdout.on("data", (chunk: Buffer) => out.push(chunk))
    child.stderr.on("data", (chunk: Buffer) => err.push(chunk))
    child.on("error", (error: Error) => {
      err.push(Buffer.from(error.message))
      settle(127)
    })
    child.on("close", (code) => settle(code ?? 1))
  })

export const makeDefaultSelfUpgradeDeps = (input: {
  readonly currentVersion: string
  readonly machine: { readonly home: string; readonly env: Readonly<Record<string, string>> }
  readonly platform?: string
  readonly arch?: string
  readonly forwarderPaths?: ForwarderPaths
  readonly confirm: (message: string) => Promise<boolean>
  readonly isTTY: boolean
  readonly checkGateway: () => Promise<ReadonlyArray<ServiceCheck>>
}): SelfUpgradeDeps => {
  const platform = input.platform ?? process.platform
  const arch = input.arch ?? process.arch
  return {
    platform,
    arch,
    isMuslLinux: detectMuslLinux,
    execPath: process.execPath,
    argv: process.argv,
    machine: input.machine,
    currentVersion: input.currentVersion,
    forwarderPaths: input.forwarderPaths ?? defaultForwarderPaths(platform),
    fetchImpl: globalThis.fetch,
    runCommand: defaultRunCommand,
    confirm: input.confirm,
    isTTY: input.isTTY,
    detectConfined: detectActiveConfinedSession,
    checkGateway: input.checkGateway,
    readForwarder: (statusPath) => Effect.runPromise(readForwarderStatus(statusPath)),
    readLaptop: () => readLaptopDeployment(defaultLaptopPaths(platform)),
    renameFile: rename,
    maxDecompressedBytes: MAX_DECOMPRESSED_BYTES,
    maxTarballBytes: MAX_TARBALL_BYTES,
  }
}

const downloadAndHashTarball = async (options: {
  readonly url: string
  readonly destPath: string
  readonly maxBytes: number
  readonly fetchImpl: typeof fetch
  readonly env: Readonly<Record<string, string>>
}): Promise<string> => {
  const hash = createHash("sha256")
  const stream = createWriteStream(options.destPath, { flags: "wx", mode: 0o600 })
  let writeError: Error | undefined
  stream.on("error", (err: Error) => {
    writeError = err
  })
  try {
    await safeFetchStream({
      url: options.url,
      initialAllowedHosts: RELEASE_INITIAL_HOSTS,
      redirectAllowedHosts: RELEASE_REDIRECT_HOSTS,
      maxBytes: options.maxBytes,
      timeoutMs: DOWNLOAD_TIMEOUT_MS,
      fetchImpl: options.fetchImpl,
      env: options.env,
      onChunk: async (chunk) => {
        if (writeError !== undefined) throw writeError
        hash.update(chunk)
        if (!stream.write(chunk)) {
          await new Promise<void>((res, rej) => {
            if (writeError !== undefined) {
              rej(writeError)
              return
            }
            const onDrain = () => {
              stream.off("error", onError)
              res()
            }
            const onError = (err: Error) => {
              stream.off("drain", onDrain)
              rej(err)
            }
            stream.once("drain", onDrain)
            stream.once("error", onError)
          })
        }
        if (writeError !== undefined) throw writeError
      },
    })
    if (writeError !== undefined) throw writeError
    await new Promise<void>((res, rej) => {
      stream.end((err?: Error | null) => {
        if (err) rej(err)
        else if (writeError !== undefined) rej(writeError)
        else res()
      })
    })
  } catch (error) {
    stream.destroy()
    throw error
  }
  return hash.digest("hex")
}

const backupExistingFile = async (sourcePath: string, backupPath: string): Promise<void> => {
  try {
    await link(sourcePath, backupPath)
  } catch {
    await copyFile(sourcePath, backupPath, fsConstants.COPYFILE_EXCL)
  }
}

const performStandaloneSwap = async (options: {
  readonly execReal: string
  readonly platformLabel: ReleasePlatform
  readonly target: ParsedVersion
  readonly expectedDigest: string
  readonly deps: SelfUpgradeDeps
}): Promise<void> => {
  const { execReal, platformLabel, target, expectedDigest, deps } = options
  const archiveName = `scro-${target.bare}-${platformLabel}.tar.gz`
  const archiveUrl = `${RELEASE_DOWNLOAD_BASE}/${target.tag}/${archiveName}`
  const targetDir = dirname(execReal)
  const dirSafetyErr = await checkTargetDirSafety(targetDir)
  if (dirSafetyErr !== undefined) {
    throw new SelfUpgradeError(dirSafetyErr)
  }
  const stagingDir = await mkdtemp(join(targetDir, ".scro-upgrade-"))
  try {
    const archivePath = join(stagingDir, archiveName)
    const actualDigest = await downloadAndHashTarball({
      url: archiveUrl,
      destPath: archivePath,
      maxBytes: deps.maxTarballBytes,
      fetchImpl: deps.fetchImpl,
      env: deps.machine.env,
    })
    if (!verifySha256Digest(actualDigest, expectedDigest)) {
      throw new SelfUpgradeError(
        `SHA-256 mismatch for ${archiveName}: expected ${expectedDigest}, got ${actualDigest}. Refusing to extract.`,
      )
    }

    const allowed = allowedArchiveFiles(platformLabel)
    const extracted = await extractTarGzSafely({
      archivePath,
      stagingDir,
      allowedFiles: allowed,
      maxDecompressedBytes: deps.maxDecompressedBytes,
    })
    if (!extracted.has("scro")) {
      throw new SelfUpgradeError(`archive ${archiveName} is missing required member scro`)
    }

    const dylibTarget = join(targetDir, darwinSeLibName)
    const isDarwin = platformLabel.startsWith("darwin-")
    const currentHasDylib = isDarwin && (await exists(dylibTarget))
    const stagedHasDylib = isDarwin && extracted.has(darwinSeLibName)
    if (currentHasDylib && !stagedHasDylib) {
      throw new SelfUpgradeError(`archive ${archiveName} is missing ${darwinSeLibName} required beside ${escapeTerminal(execReal)}`)
    }

    const stagedScro = join(stagingDir, "scro")
    const stagedDylib = join(stagingDir, darwinSeLibName)
    await chmod(stagedScro, 0o755)
    if (stagedHasDylib) await chmod(stagedDylib, 0o755)

    // Execute the resolved staged binary path directly with a minimal sanitized env.
    const verifyRes = await deps.runCommand(stagedScro, ["--version"], {
      env: buildStagedVerifyEnv(deps.machine.env),
      timeoutMs: 15_000,
    })
    if (verifyRes.code !== 0 || !versionOutputMatches(verifyRes.stdout, target.bare)) {
      throw new SelfUpgradeError(
        `staged binary failed --version check (exit ${verifyRes.code}, stdout: ${escapeTerminal(verifyRes.stdout.trim())})`,
      )
    }

    // Re-check non-symlink regular files immediately before touching live targets.
    await assertRegularNonSymlink(execReal, "scro binary")
    if (stagedHasDylib) {
      const backupDylib = join(stagingDir, `${darwinSeLibName}.bak`)
      let backedUp = false
      const dylibExistsNow = await lstat(dylibTarget).then(
        () => true,
        (error: unknown) => {
          if (errorCodeOf(error) === "ENOENT") return false
          throw error
        },
      )
      if (dylibExistsNow) {
        await assertRegularNonSymlink(dylibTarget, darwinSeLibName)
        await backupExistingFile(dylibTarget, backupDylib)
        backedUp = true
      }
      try {
        await deps.renameFile(stagedDylib, dylibTarget)
        await assertRegularNonSymlink(execReal, "scro binary")
        await deps.renameFile(stagedScro, execReal)
      } catch (swapError) {
        try {
          if (backedUp) {
            await deps.renameFile(backupDylib, dylibTarget)
          } else {
            await rm(dylibTarget, { force: true })
          }
        } catch (rollbackError) {
          throw new SelfUpgradeError(
            `failed to swap scro binary (${errorMessageOf(swapError)}) AND failed to roll back ${darwinSeLibName} (${errorMessageOf(rollbackError)})`,
          )
        }
        throw swapError
      }
    } else {
      await deps.renameFile(stagedScro, execReal)
    }
  } finally {
    await rm(stagingDir, { recursive: true, force: true }).catch(() => undefined)
  }
}

const makeRefusal = (currentVersion: string, line: string, extra?: Partial<SelfUpgradeResult>): SelfUpgradeResult => ({
  ok: false,
  exitCode: 1,
  action: "refused",
  currentVersion,
  shadowedPaths: [],
  warnings: [],
  ...extra,
  lines: [...(extra?.warnings ?? []), line],
})

const fetchLatestManifest = async (
  deps: Pick<SelfUpgradeDeps, "fetchImpl" | "machine">,
  timeoutMs: number,
): Promise<LatestManifest> => {
  const bytes = await safeFetchBytes({
    url: LATEST_MANIFEST_URL,
    initialAllowedHosts: new Set([LATEST_MANIFEST_HOST]),
    redirectAllowedHosts: new Set([LATEST_MANIFEST_HOST]),
    maxBytes: MAX_MANIFEST_BYTES,
    timeoutMs,
    fetchImpl: deps.fetchImpl,
    env: deps.machine.env,
  })
  return parseLatestManifest(new TextDecoder("utf-8", { fatal: true }).decode(bytes))
}

/** Executes `scro self upgrade` end-to-end and returns a structured result. */
export const runSelfUpgrade = async (options: SelfUpgradeOptions, deps: SelfUpgradeDeps): Promise<SelfUpgradeResult> => {
  const flagError = validateSelfUpgradeFlags(options)
  if (flagError !== undefined) {
    return makeRefusal(deps.currentVersion, `scro: ${flagError}`)
  }

  let explicitTarget: ParsedVersion | undefined
  if (options.version !== undefined) {
    explicitTarget = parseVersionTag(options.version)
    if (explicitTarget === undefined) {
      return makeRefusal(
        deps.currentVersion,
        `scro: invalid --version ${escapeTerminal(options.version)}. Expected vX.Y.Z, X.Y.Z, vX.Y.Z-rc.N, or X.Y.Z-rc.N (no leading zeros).`,
      )
    }
  }

  // Mandatory early refusal 1: active confined sandbox.
  const confined = await deps.detectConfined(deps.machine).catch(() => true)
  if (confined) {
    return makeRefusal(
      deps.currentVersion,
      "scro: cannot run self upgrade inside a confined session. Run scro self upgrade outside the sandbox.",
    )
  }

  // Mandatory early refusal 2: root-owned token forwarder binary.
  const execReal = await realpath(deps.execPath).catch(() => resolve(deps.execPath))
  const forwarderReal = await realpath(deps.forwarderPaths.binaryPath).catch(() => deps.forwarderPaths.binaryPath)
  if (execReal === deps.forwarderPaths.binaryPath || execReal === forwarderReal) {
    const user = safeCommandUser(deps.machine.env)
    return makeRefusal(
      deps.currentVersion,
      `scro: refusing to self-upgrade the root-owned token forwarder binary (${escapeTerminal(execReal)}). Upgrade your normal scro binary first, then run: sudo scro setup forwarder --user ${user} --upgrade`,
      { execReal },
    )
  }

  // Mandatory early refusal 3: non-compiled dev invocation.
  if (selfArgv(deps.execPath, deps.argv).length !== 1) {
    return makeRefusal(
      deps.currentVersion,
      "scro: cannot self-upgrade a development checkout invocation (not a compiled binary). Update your checkout manually with git fetch && git rebase origin/main.",
      { execReal },
    )
  }

  let shadowedPaths: ReadonlyArray<string> = []
  const warnings: Array<string> = []

  try {
    // Version discovery (default: scro.dev/releases/latest.json; explicit: --version).
    let manifest: LatestManifest | undefined
    let target: ParsedVersion
    if (explicitTarget !== undefined) {
      target = explicitTarget
      // The manifest describes only the latest release, and a pinned upgrade must work without it.
      const latest = await fetchLatestManifest(deps, OPTIONAL_MANIFEST_TIMEOUT_MS).catch(() => undefined)
      if (latest?.version === target.bare) manifest = latest
    } else {
      manifest = await fetchLatestManifest(deps, METADATA_TIMEOUT_MS)
      target = { bare: manifest.version, tag: `v${manifest.version}`, prerelease: false }
    }

    const cmp = compareSemver(target.bare, deps.currentVersion)
    if (cmp === undefined) {
      return makeRefusal(
        deps.currentVersion,
        `scro: cannot compare installed version ${escapeTerminal(deps.currentVersion)} with target ${target.bare}.`,
        { execReal, shadowedPaths, warnings },
      )
    }

    // Install-method detection runs before PATH shadow scan so npm-global's own launcher.js is excluded.
    const method = await detectInstallMethod(deps, target.bare)
    const excludePaths = new Set<string>()
    if (method.kind === "npm-global") {
      const launcher = join(method.npmRoot, "@scro", "cli", "launcher.js")
      excludePaths.add(launcher)
      const launcherReal = await realpath(launcher).catch(() => launcher)
      excludePaths.add(launcherReal)
    }
    shadowedPaths = await findShadowedScroPaths(execReal, deps.machine.env, { excludePaths })
    if (shadowedPaths.length > 0) {
      warnings.push(
        `Warning: other scro executable(s) exist on PATH (${shadowedPaths.map(escapeTerminal).join(", ")}); upgrading ${escapeTerminal(execReal)}.`,
      )
    }
    const isDowngrade = cmp === -1
    if (cmp === 1 && manifest?.noRollback === true) warnings.push(noRollbackWarning(target.tag))

    if (cmp === 0) {
      const lines =
        explicitTarget !== undefined
          ? [`Already running scro ${target.tag}`]
          : [`scro is already up to date (v${deps.currentVersion}).`]
      return {
        ok: true,
        exitCode: 0,
        action: "up-to-date",
        currentVersion: deps.currentVersion,
        targetVersion: target.bare,
        targetTag: target.tag,
        installMethod: method.kind,
        execReal,
        ...(manifest === undefined ? {} : { manifest }),
        shadowedPaths,
        warnings,
        lines: [...warnings, ...lines],
      }
    }

    if (options.check) {
      const lines: Array<string> = [
        ...warnings,
        `Current version: v${deps.currentVersion}`,
        `Target version:  ${target.tag}${manifest?.security ? " (security release)" : ""}`,
        `Install method:  ${method.kind}`,
        `Binary path:     ${escapeTerminal(execReal)}`,
      ]
      if (manifest !== undefined) {
        lines.push(`Summary:         ${escapeTerminal(manifest.summary)}`)
        lines.push(`Changelog:       ${escapeTerminal(manifest.changelogUrl)}`)
      }
      if (isDowngrade && explicitTarget === undefined) {
        lines.push(`Installed scro v${deps.currentVersion} is newer than latest stable v${target.bare}; refusing to downgrade.`)
      } else if (isDowngrade) {
        lines.push(`Target ${target.tag} is older than installed v${deps.currentVersion} (requires --allow-downgrade to install).`)
      }
      return {
        ok: true,
        exitCode: 0,
        action: "check",
        currentVersion: deps.currentVersion,
        targetVersion: target.bare,
        targetTag: target.tag,
        installMethod: method.kind,
        execReal,
        ...(manifest === undefined ? {} : { manifest }),
        shadowedPaths,
        warnings,
        lines,
      }
    }

    // Downgrade guard for --dry-run and mutating runs.
    if (isDowngrade && explicitTarget === undefined) {
      return makeRefusal(
        deps.currentVersion,
        `Installed scro v${deps.currentVersion} is newer than latest stable v${target.bare}; refusing to downgrade.`,
        { targetVersion: target.bare, targetTag: target.tag, installMethod: method.kind, execReal, shadowedPaths, warnings },
      )
    }
    if (isDowngrade && !options.allowDowngrade) {
      return makeRefusal(
        deps.currentVersion,
        `Refusing to downgrade from v${deps.currentVersion} to v${target.bare}. Re-run with --version ${target.tag} --allow-downgrade to proceed.`,
        { targetVersion: target.bare, targetTag: target.tag, installMethod: method.kind, execReal, shadowedPaths, warnings },
      )
    }

    // Refuse methods that scro must never mutate automatically.
    const manifestExtra = manifest === undefined ? {} : { manifest }
    if (method.kind === "external-pm") {
      return makeRefusal(
        deps.currentVersion,
        `scro: cannot auto-upgrade (${method.reason} at ${escapeTerminal(method.execReal)}). Run manually: ${method.manualCommand}`,
        { targetVersion: target.bare, targetTag: target.tag, installMethod: method.kind, execReal, ...manifestExtra, shadowedPaths, warnings },
      )
    }
    if (method.kind === "npm-global" && !method.writable) {
      return makeRefusal(
        deps.currentVersion,
        `scro: global npm prefix ${escapeTerminal(method.npmRoot)} is not writable. Run manually: sudo npm install -g @scro/cli@${target.bare}`,
        { targetVersion: target.bare, targetTag: target.tag, installMethod: method.kind, execReal, ...manifestExtra, shadowedPaths, warnings },
      )
    }
    if (method.kind === "unwritable" || method.kind === "unknown") {
      const platformLabel = await resolveReleasePlatform(deps.platform, deps.arch, deps.isMuslLinux).catch(() => undefined)
      const manual =
        platformLabel === undefined
          ? ["Download the matching release archive, SHA256SUMS, and SHA256SUMS.sigstore.json from GitHub Releases."]
          : manualDownloadLines(platformLabel, target.bare, execReal)
      return makeRefusal(
        deps.currentVersion,
        [`scro: cannot auto-upgrade ${escapeTerminal(execReal)} (${method.reason}).`, ...manual].join("\n"),
        { targetVersion: target.bare, targetTag: target.tag, installMethod: method.kind, execReal, ...manifestExtra, shadowedPaths, warnings },
      )
    }

    // Compute exact planned action (and checksum for standalone).
    let plannedAction: string
    let expectedChecksum: string | undefined
    let platformLabel: ReleasePlatform | undefined
    let uvArgs: ReadonlyArray<string> | undefined
    let npmArgs: ReadonlyArray<string> | undefined

    if (method.kind === "uv-tool") {
      const pep440 = toPep440Version(target.bare)
      uvArgs = ["tool", "install", "--force", ...(target.prerelease ? ["--prerelease=allow"] : []), `scro==${pep440}`]
      plannedAction = `uv ${uvArgs.join(" ")}`
    } else if (method.kind === "npm-global") {
      npmArgs = ["install", "-g", "--ignore-scripts", `@scro/cli@${target.bare}`]
      plannedAction = `npm ${npmArgs.join(" ")}`
    } else {
      platformLabel = await resolveReleasePlatform(deps.platform, deps.arch, deps.isMuslLinux)
      const archiveName = `scro-${target.bare}-${platformLabel}.tar.gz`
      const sumsUrl = `${RELEASE_DOWNLOAD_BASE}/${target.tag}/SHA256SUMS`
      const bundleUrl = `${RELEASE_DOWNLOAD_BASE}/${target.tag}/SHA256SUMS.sigstore.json`
      const [sumsBytes, bundleBytes] = await Promise.all([
        safeFetchBytes({
          url: sumsUrl,
          initialAllowedHosts: RELEASE_INITIAL_HOSTS,
          redirectAllowedHosts: RELEASE_REDIRECT_HOSTS,
          maxBytes: MAX_CHECKSUMS_BYTES,
          timeoutMs: METADATA_TIMEOUT_MS,
          fetchImpl: deps.fetchImpl,
          env: deps.machine.env,
        }),
        safeFetchBytes({
          url: bundleUrl,
          initialAllowedHosts: RELEASE_INITIAL_HOSTS,
          redirectAllowedHosts: RELEASE_REDIRECT_HOSTS,
          maxBytes: MAX_SIGSTORE_BUNDLE_BYTES,
          timeoutMs: METADATA_TIMEOUT_MS,
          fetchImpl: deps.fetchImpl,
          env: deps.machine.env,
        }),
      ])
      verifySigstoreBundle({
        artifact: sumsBytes,
        bundleBytes,
        expectedIdentity: `${RELEASE_WORKFLOW_IDENTITY_PREFIX}${target.tag}`,
        expectedIssuer: SIGSTORE_GITHUB_OIDC_ISSUER,
        trustedRoot: deps.sigstoreTrustedRoot ?? SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT,
      })
      const sumsText = new TextDecoder("utf-8", { fatal: true }).decode(sumsBytes)
      expectedChecksum = parseSha256Sums(sumsText, archiveName)
      plannedAction = `download ${RELEASE_DOWNLOAD_BASE}/${target.tag}/${archiveName} (sha256 ${expectedChecksum}) and atomic-swap ${escapeTerminal(execReal)}`
    }

    if (options.dryRun) {
      return {
        ok: true,
        exitCode: 0,
        action: "dry-run",
        currentVersion: deps.currentVersion,
        targetVersion: target.bare,
        targetTag: target.tag,
        installMethod: method.kind,
        execReal,
        ...(manifest === undefined ? {} : { manifest }),
        ...(expectedChecksum === undefined ? {} : { checksum: expectedChecksum }),
        plannedAction,
        shadowedPaths,
        warnings,
        lines: [
          ...warnings,
          `Dry run: would ${isDowngrade ? "downgrade" : "upgrade"} scro v${deps.currentVersion} -> ${target.tag} (${method.kind})`,
          `Action: ${plannedAction}`,
        ],
      }
    }

    // Confirmation prompt (required in non-TTY or --json runs unless --yes).
    if (!options.yes) {
      if (!deps.isTTY || options.json) {
        return makeRefusal(
          deps.currentVersion,
          options.json
            ? "scro: --json self upgrade requires --yes."
            : "scro: non-interactive self upgrade requires --yes.",
          { targetVersion: target.bare, targetTag: target.tag, installMethod: method.kind, execReal, ...manifestExtra, shadowedPaths, warnings },
        )
      }
      const question = `${isDowngrade ? "Downgrade" : "Upgrade"} scro from v${deps.currentVersion} to ${target.tag} (${method.kind})?`
      const prompt = !isDowngrade && manifest?.noRollback === true ? `${noRollbackWarning(target.tag)}\n${question}` : question
      const accepted = await deps.confirm(prompt)
      if (!accepted) {
        return {
          ok: true,
          exitCode: 0,
          action: "cancelled",
          currentVersion: deps.currentVersion,
          targetVersion: target.bare,
          targetTag: target.tag,
          installMethod: method.kind,
          execReal,
          ...manifestExtra,
          shadowedPaths,
          warnings,
          lines: [...warnings, "Upgrade cancelled."],
        }
      }
    }

    // Perform upgrade according to install method.
    let upgradedScroPath = execReal
    if (method.kind === "uv-tool" && uvArgs !== undefined) {
      const res = await deps.runCommand("uv", uvArgs, { env: buildPmEnv(deps.machine.env), timeoutMs: DOWNLOAD_TIMEOUT_MS })
      if (res.code !== 0) {
        throw new SelfUpgradeError(`uv tool install failed (exit ${res.code}): ${escapeTerminal((res.stderr || res.stdout).trim())}`)
      }
      const expectedUvBin = join(method.toolDir, "scro", "bin", "scro")
      upgradedScroPath = await realpath(expectedUvBin).catch(() => execReal)
    } else if (method.kind === "npm-global" && npmArgs !== undefined) {
      const res = await deps.runCommand("npm", npmArgs, { env: buildPmEnv(deps.machine.env), timeoutMs: DOWNLOAD_TIMEOUT_MS })
      if (res.code !== 0) {
        throw new SelfUpgradeError(`npm install -g failed (exit ${res.code}): ${escapeTerminal((res.stderr || res.stdout).trim())}`)
      }
      upgradedScroPath = await realpath(execReal).catch(() => execReal)
    } else if (platformLabel !== undefined && expectedChecksum !== undefined) {
      await performStandaloneSwap({
        execReal,
        platformLabel,
        target,
        expectedDigest: expectedChecksum,
        deps,
      })
      upgradedScroPath = execReal
    }

    const post = await runPostUpgradeHooks(deps, upgradedScroPath, target.bare, isDowngrade)
    const verb = isDowngrade ? "Downgraded" : "Upgraded"
    const lines = [
      ...warnings,
      `${verb} scro from v${deps.currentVersion} to ${target.tag} (${method.kind}).`,
      ...formatPostLines(post),
    ]
    return {
      ok: true,
      exitCode: 0,
      action: isDowngrade ? "downgraded" : "upgraded",
      currentVersion: deps.currentVersion,
      targetVersion: target.bare,
      targetTag: target.tag,
      installMethod: method.kind,
      execReal,
      ...(manifest === undefined ? {} : { manifest }),
      ...(expectedChecksum === undefined ? {} : { checksum: expectedChecksum }),
      shadowedPaths,
      warnings,
      lines,
      post,
    }
  } catch (error) {
    return {
      ok: false,
      exitCode: 1,
      action: "error",
      currentVersion: deps.currentVersion,
      execReal,
      shadowedPaths,
      warnings,
      lines: [...warnings, `scro: ${escapeTerminal(errorMessageOf(error))}`],
    }
  }
}
