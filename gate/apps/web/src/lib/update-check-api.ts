import { Schema } from "effect"

/** Canonical static release manifest URL (schema v: 1). */
export const releaseManifestUrl = "https://scro.dev/releases/latest.json"
/** Allowed prefix for `changelogUrl` in a validated release manifest. */
export const changelogUrlPrefix = "https://scro.dev/docs/reference/changelog/#"
export const maxSummaryLen = 200
export const maxDurationLen = 64

const stableVersionRe = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/
const runningDescribeRe = /^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([1-9][0-9]*)-g[0-9a-f]+)?$/
const publishedAtRe = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/
const slugRe = /^[a-z0-9_-]+$/

const hasControlChar = (value: string): boolean => {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return true
  }
  return false
}

const requiredManifestKeys = [
  "v",
  "version",
  "publishedAt",
  "changelogUrl",
  "summary",
  "security",
  "estimatedDuration",
  "noRollback",
] as const

const requiredKeySet: ReadonlySet<string> = new Set(requiredManifestKeys)

/** Validated `releases/latest.json` v: 1 manifest. */
export const ReleaseManifest = Schema.Struct({
  v: Schema.Literal(1),
  version: Schema.String,
  publishedAt: Schema.String,
  changelogUrl: Schema.String,
  summary: Schema.String,
  security: Schema.Boolean,
  estimatedDuration: Schema.String,
  noRollback: Schema.Boolean,
})
export type ReleaseManifest = typeof ReleaseManifest.Type

/**
 * Compact update notice shared by `GET /api/waiting` (`updateNotice` top-level
 * field, leaving `items` untouched for older iOS clients) and `GET /api/update`.
 */
export const UpdateNotice = Schema.Struct({
  version: Schema.String,
  publishedAt: Schema.String,
  changelogUrl: Schema.String,
  summary: Schema.String,
  security: Schema.Boolean,
  estimatedDuration: Schema.String,
  noRollback: Schema.Boolean,
})
export type UpdateNotice = typeof UpdateNotice.Type

/** `GET /api/update`: full self-hosted update check state for Settings and `/update`. */
export const UpdateStatusResponse = Schema.Struct({
  runningVersion: Schema.String,
  autoCheck: Schema.Boolean,
  lockedByEnv: Schema.Boolean,
  checkedAt: Schema.NullOr(Schema.Number),
  lastError: Schema.NullOr(Schema.String),
  dismissedVersion: Schema.NullOr(Schema.String),
  latest: Schema.NullOr(UpdateNotice),
  updateAvailable: Schema.Boolean,
  noticeVisible: Schema.Boolean,
})
export type UpdateStatusResponse = typeof UpdateStatusResponse.Type

/** `POST /api/update/settings`: toggles automatic daily update checks. */
export const UpdateSettingsRequest = Schema.Struct({
  autoCheck: Schema.Boolean,
})
export type UpdateSettingsRequest = typeof UpdateSettingsRequest.Type

/** `POST /api/update/dismiss`: dismisses a routine update notice for `version` across all devices. */
export const UpdateDismissRequest = Schema.Struct({
  version: Schema.String,
})
export type UpdateDismissRequest = typeof UpdateDismissRequest.Type

/** Parsed bare stable semver triple. */
export type Semver = readonly [number, number, number]

/** Parses bare stable semver `X.Y.Z` (rejects `v` prefix, prereleases, build metadata, leading zeros). */
export const parseStableSemver = (version: unknown): Semver | null => {
  if (typeof version !== "string") return null
  const match = stableVersionRe.exec(version)
  if (match === null) return null
  const [, major = "0", minor = "0", patch = "0"] = match
  return [Number(major), Number(minor), Number(patch)]
}

/**
 * Parses a running build version from `scroVersion` (`0.14.0`, `v0.14.0`, or
 * `git archive` describe output like `v0.14.0-4-g92077e7`). Returns `null`
 * for `dev`, bare commit hashes, or prerelease strings.
 */
export const parseRunningSemver = (
  version: string,
): { readonly semver: Semver; readonly aheadOfTag: boolean } | null => {
  const match = runningDescribeRe.exec(version.trim())
  if (match === null) return null
  const [, major = "0", minor = "0", patch = "0", commits] = match
  return {
    semver: [Number(major), Number(minor), Number(patch)],
    aheadOfTag: commits !== undefined,
  }
}

/** Compares two semver triples: `< 0` when `a < b`, `0` when equal, `> 0` when `a > b`. */
export const compareSemver = (a: Semver, b: Semver): number =>
  a[0] !== b[0] ? a[0] - b[0] : a[1] !== b[1] ? a[1] - b[1] : a[2] - b[2]

/** Whether `latestVersion` (bare stable `X.Y.Z`) is strictly newer than `runningVersion`. */
export const isNewerRelease = (runningVersion: string, latestVersion: string): boolean => {
  const latest = parseStableSemver(latestVersion)
  if (latest === null) return false
  const running = parseRunningSemver(runningVersion)
  if (running === null) return false
  return compareSemver(latest, running.semver) > 0
}

const isValidUtcTimestamp = (value: unknown): value is string => {
  if (typeof value !== "string" || !publishedAtRe.test(value)) return false
  const ms = Date.parse(value)
  if (Number.isNaN(ms)) return false
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z") === value
}

const isValidSingleLine = (value: unknown, maxLen: number): value is string => {
  if (typeof value !== "string") return false
  if (value.length === 0 || value.length > maxLen) return false
  if (value.trim() !== value) return false
  if (hasControlChar(value)) return false
  return true
}

const hasDuplicateTopLevelKeys = (text: string): boolean => {
  let depth = 0
  let inString = false
  let escaped = false
  let expectingKey = false
  let currentKey = ""
  let readingKey = false
  const seen = new Set<string>()
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (inString) {
      if (escaped) {
        if (readingKey) currentKey += ch
        escaped = false
      } else if (ch === "\\") {
        if (readingKey) currentKey += ch
        escaped = true
      } else if (ch === '"') {
        inString = false
        if (readingKey) {
          readingKey = false
          if (seen.has(currentKey)) return true
          seen.add(currentKey)
          currentKey = ""
          expectingKey = false
        }
      } else if (readingKey) {
        currentKey += ch
      }
      continue
    }
    if (ch === "{") {
      depth++
      if (depth === 1) expectingKey = true
    } else if (ch === "}") {
      depth--
    } else if (ch === ",") {
      if (depth === 1) expectingKey = true
    } else if (ch === '"') {
      inString = true
      if (depth === 1 && expectingKey) {
        readingKey = true
        currentKey = ""
      }
    }
  }
  return false
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value)

/**
 * Validates a decoded JSON value against `releases/latest.json` schema `v: 1`
 * (`gate/apps/cli/packaging/release_manifest.py`). Returns `null` on any mismatch.
 */
export const validateReleaseManifest = (raw: unknown): ReleaseManifest | null => {
  if (!isRecord(raw)) return null
  const keys = Object.keys(raw)
  if (keys.length !== requiredKeySet.size) return null
  for (const key of keys) {
    if (!requiredKeySet.has(key)) return null
  }
  if (raw["v"] !== 1) return null
  const version = raw["version"]
  if (parseStableSemver(version) === null || typeof version !== "string") return null
  const publishedAt = raw["publishedAt"]
  if (!isValidUtcTimestamp(publishedAt)) return null
  const changelogUrl = raw["changelogUrl"]
  if (typeof changelogUrl !== "string" || !changelogUrl.startsWith(changelogUrlPrefix)) return null
  const slug = changelogUrl.slice(changelogUrlPrefix.length)
  if (slug.length === 0 || !slugRe.test(slug)) return null
  const summary = raw["summary"]
  if (!isValidSingleLine(summary, maxSummaryLen)) return null
  const security = raw["security"]
  if (typeof security !== "boolean") return null
  const estimatedDuration = raw["estimatedDuration"]
  if (!isValidSingleLine(estimatedDuration, maxDurationLen)) return null
  const noRollback = raw["noRollback"]
  if (typeof noRollback !== "boolean") return null
  return {
    v: 1,
    version,
    publishedAt,
    changelogUrl,
    summary,
    security,
    estimatedDuration,
    noRollback,
  }
}

/** Parses and strictly validates raw `releases/latest.json` text. Returns `null` on any error. */
export const parseReleaseManifestText = (text: string): ReleaseManifest | null => {
  let parsed: unknown
  try {
    if (hasDuplicateTopLevelKeys(text)) return null
    parsed = JSON.parse(text)
  } catch {
    return null
  }
  return validateReleaseManifest(parsed)
}

/** Converts a validated manifest into the compact notice shape exposed over the API. */
export const manifestToNotice = (manifest: ReleaseManifest): UpdateNotice => ({
  version: manifest.version,
  publishedAt: manifest.publishedAt,
  changelogUrl: manifest.changelogUrl,
  summary: manifest.summary,
  security: manifest.security,
  estimatedDuration: manifest.estimatedDuration,
  noRollback: manifest.noRollback,
})

/**
 * Exact deploy-bundle upgrade command sequence from `gate/docs/deploy/vm.md`
 * for target bare stable version `version` (e.g. `0.14.1`).
 */
export const upgradeCommandFor = (version: string): string => {
  const tag = `v${version}`
  return [
    `SCRO_VERSION=${tag}`,
    `H="scroadmin@<your-vm-ip>"`,
    `BUNDLE="scro-deploy-$SCRO_VERSION.tar.gz"`,
    `URL="https://github.com/dsfaccini/scro/releases/download/$SCRO_VERSION/$BUNDLE"`,
    `curl -fL --remote-name-all "$URL" "$URL.sha256"`,
    `shasum -a 256 -c "$BUNDLE.sha256" || rm -f "$BUNDLE"`,
    `gzip -dc "$BUNDLE" | ssh "$H" sudo scro-host upgrade`,
    `ssh -t "$H" sudo scro-host upgrade --apply`,
  ].join("\n")
}

/** Exact rollback command from `gate/docs/deploy/vm.md`. */
export const rollbackCommand = `ssh -t "scroadmin@<your-vm-ip>" sudo scro-host upgrade --rollback`
