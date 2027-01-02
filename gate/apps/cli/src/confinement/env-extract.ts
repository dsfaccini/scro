/**
 * Trusted parent-side environment extraction, atomic `ca-bundle.pem`
 * materialization, and child environment scrubbing for confined runs.
 *
 * The sandboxed child never receives open fd 3 to `~/.config/scro/env` and
 * never executes `/bin/sh` to source the env file.
 */
import { realpathSync, statSync } from "node:fs"
import { readFile, stat } from "node:fs/promises"
import { basename, dirname, isAbsolute, join, normalize } from "node:path"
import { writeAtomically } from "../intake/rewrite"
import { proxyUrlOf } from "../keys/env-file"

export const CONFINEMENT_ACTIVE_ENV = "SCRO_CONFINEMENT_ACTIVE"
export const CONFINEMENT_PROFILE_ENV = "SCRO_CONFINEMENT_PROFILE"
export const CONFINEMENT_AGENT_ID_ENV = "SCRO_CONFINEMENT_AGENT_ID"
export const CONFINEMENT_RO_BINDS_ENV = "SCRO_CONFINEMENT_RO_BINDS"
export const SANDBOX_TEMP_DIR_ENV = "SCRO_SANDBOX_TEMP_DIR"
/** Names the SSH agent of a `scro run` session, which goes before the machine's own. */
export const SESSION_SSH_SOCKET_ENV = "SCRO_SSH_AUTH_SOCK"

/**
 * Parses `SCRO_CONFINEMENT_RO_BINDS` (JSON array of absolute runtime read-only
 * bind paths recorded by `scro run --confinement=whole-agent`) for diagnostic
 * parity in `scro forwarder confinement why`. Ignores malformed or relative
 * entries.
 */
export const parseConfinementRoBindsFromEnv = (
  env: Readonly<Record<string, string | undefined>>,
): ReadonlyArray<string> => {
  const raw = env[CONFINEMENT_RO_BINDS_ENV]
  if (raw === undefined || raw.trim() === "") return []
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return []
  }
  if (!Array.isArray(parsed)) return []
  const out: Array<string> = []
  const seen = new Set<string>()
  for (const item of parsed) {
    if (typeof item !== "string" || item === "" || !isAbsolute(item) || item.split("/").includes("..")) {
      continue
    }
    if (!seen.has(item)) {
      seen.add(item)
      out.push(item)
    }
  }
  return out
}

/**
 * Returns the active macOS whole-agent sandbox temp directory from
 * `SCRO_SANDBOX_TEMP_DIR`, or derives it when `HOME` is `<dir>/home` and
 * `TMPDIR` is `<dir>/tmp`.
 */
export const deriveSandboxTempDirFromEnv = (
  env: Readonly<Record<string, string>>,
): string | undefined => {
  const explicit = env[SANDBOX_TEMP_DIR_ENV]
  if (explicit !== undefined && explicit !== "" && isAbsolute(explicit)) {
    return explicit
  }
  const home = env["HOME"]
  const tmp = env["TMPDIR"]
  if (home !== undefined && home !== "" && isAbsolute(home) && tmp !== undefined && tmp !== "" && isAbsolute(tmp)) {
    const normalizedHome = home.replace(/\/+$/, "") || "/"
    const normalizedTmp = tmp.replace(/\/+$/, "") || "/"
    const parent = dirname(normalizedHome)
    if (basename(normalizedHome) === "home" && normalizedTmp === join(parent, "tmp")) {
      return parent
    }
  }
  return undefined
}

const WHOLE_AGENT_ALLOWED_ENV_NAMES: ReadonlySet<string> = new Set([
  "USER",
  "LOGNAME",
  "TERM",
  "COLORTERM",
  "LANG",
  "TZ",
  "SCRO_WAIT_TIMEOUT",
])

const safeLocaleKeyPattern =
  /^LC_(ALL|CTYPE|NUMERIC|TIME|COLLATE|MONETARY|MESSAGES|PAPER|NAME|ADDRESS|TELEPHONE|MEASUREMENT|IDENTIFICATION)$/

const systemRootCandidates = ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem"]

const caVarNames = new Set([
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "REQUESTS_CA_BUNDLE",
  "NODE_EXTRA_CA_CERTS",
  "NODE_USE_ENV_PROXY",
])

export const STRIPPED_CHILD_ENV_NAMES: ReadonlySet<string> = new Set([
  // Existing proxy, agent socket, and multiplexer vars
  "HTTPS_PROXY",
  "https_proxy",
  "HTTP_PROXY",
  "http_proxy",
  "ALL_PROXY",
  "all_proxy",
  "NO_PROXY",
  "no_proxy",
  "SSH_AUTH_SOCK",
  SESSION_SSH_SOCKET_ENV,
  "GPG_AGENT_INFO",
  "TMUX",
  "TMUX_PANE",
  "HERDR_SOCKET",
  "SCRO_ENV_FILE_LOADED",
  "SCRO_SESSION_PROXY_OVERRIDE",
  CONFINEMENT_ACTIVE_ENV,
  CONFINEMENT_PROFILE_ENV,
  CONFINEMENT_AGENT_ID_ENV,
  CONFINEMENT_RO_BINDS_ENV,
  SANDBOX_TEMP_DIR_ENV,
  // Shell, runtime injection, GUI/IPC, and gate override vars
  "BASH_ENV",
  "ENV",
  "CDPATH",
  "GLOBIGNORE",
  "PROMPT_COMMAND",
  "SHELLOPTS",
  "BASHOPTS",
  "PS4",
  "IFS",
  "ZDOTDIR",
  "PYTHONSTARTUP",
  "PYTHONPATH",
  "PYTHONHOME",
  "NODE_OPTIONS",
  "NODE_PATH",
  "BUN_OPTIONS",
  "PERL5OPT",
  "PERL5LIB",
  "RUBYOPT",
  "RUBYLIB",
  "GEM_PATH",
  "GEM_HOME",
  "JAVA_TOOL_OPTIONS",
  "_JAVA_OPTIONS",
  "DOTNET_STARTUP_HOOKS",
  "GOFLAGS",
  "GCONV_PATH",
  "HOSTALIASES",
  "SCRO_GATE_URL",
  "DISPLAY",
  "WAYLAND_DISPLAY",
  "XAUTHORITY",
  "DBUS_SESSION_BUS_ADDRESS",
  "XDG_RUNTIME_DIR",
  "SSH_AGENT_PID",
  "SCREENDIR",
  "STY",
  "ZELLIJ",
  "ZELLIJ_SESSION_NAME",
  "KITTY_LISTEN_ON",
  "WEZTERM_UNIX_SOCKET",
])

export const STRIPPED_CHILD_ENV_PREFIXES: ReadonlyArray<string> = [
  "LD_",
  "DYLD_",
  "BASH_FUNC_",
  "OP_",
]

export const isStrippedChildEnvName = (name: string): boolean => {
  if (STRIPPED_CHILD_ENV_NAMES.has(name)) return true
  for (const prefix of STRIPPED_CHILD_ENV_PREFIXES) {
    if (name.startsWith(prefix)) return true
  }
  return false
}

const isWithinDir = (child: string, parent: string): boolean =>
  parent === "/" ? child.startsWith("/") : child === parent || child.startsWith(`${parent}/`)

const exportAssignPattern = /^export ([A-Za-z_][A-Za-z0-9_]{0,63})=(.*)$/

const unquoteSimple = (raw: string): string => {
  const trimmed = raw.trim()
  if (trimmed.length >= 2) {
    const first = trimmed[0]
    const last = trimmed[trimmed.length - 1]
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return trimmed.slice(1, -1)
    }
  }
  return trimmed
}

const expandKnownVars = (value: string, vars: Readonly<Record<string, string>>, home: string): string => {
  const useEnvProxyDefault = /^\$\{NODE_USE_ENV_PROXY:-([^}]*)\}$/.exec(value)
  if (useEnvProxyDefault !== null) {
    return vars["NODE_USE_ENV_PROXY"] ?? useEnvProxyDefault[1] ?? "1"
  }
  return value.replace(/\$([A-Za-z_][A-Za-z0-9_]*)|\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (match, g1: string | undefined, g2: string | undefined) => {
    const name = g1 ?? g2 ?? ""
    if (name === "HOME") return home
    return vars[name] ?? match
  })
}

export interface ExtractedEnvSettings {
  readonly proxyUrl?: string
  readonly noProxy?: string
  readonly caVars: Readonly<Record<string, string>>
  readonly placeholders: Readonly<Record<string, string>>
}

/**
 * Parses a trusted scro env file in parent memory without running a shell.
 * Extracts the active `HTTPS_PROXY` URL, `NO_PROXY`, public CA variables, and
 * `export NAME=...` placeholder assignments.
 */
export const extractEnvFileSettings = (
  envText: string,
  home: string,
  parentEnv: Readonly<Record<string, string>> = {},
): ExtractedEnvSettings => {
  const proxyUrl = proxyUrlOf(envText)
  const resolved: Record<string, string> = {}
  if (parentEnv["NODE_USE_ENV_PROXY"] !== undefined && parentEnv["NODE_USE_ENV_PROXY"] !== "") {
    resolved["NODE_USE_ENV_PROXY"] = parentEnv["NODE_USE_ENV_PROXY"]
  }
  const caVars: Record<string, string> = {}
  const placeholders: Record<string, string> = {}
  let noProxy: string | undefined

  for (const rawLine of envText.split("\n")) {
    const line = rawLine.trim()
    if (line === "" || line.startsWith("#")) continue
    const match = exportAssignPattern.exec(line)
    if (match === null) continue
    const name = match[1] ?? ""
    const rawValue = unquoteSimple(match[2] ?? "")
    const value = expandKnownVars(rawValue, resolved, home)
    const upper = name.toUpperCase()
    if (upper === "HTTPS_PROXY") continue
    if (name === "NO_PROXY") {
      noProxy = value
      resolved[name] = value
      continue
    }
    if (name === "no_proxy") {
      if (noProxy === undefined) noProxy = value
      resolved[name] = value
      continue
    }
    if (caVarNames.has(name)) {
      caVars[name] = value
      resolved[name] = value
      continue
    }
    placeholders[name] = value
    resolved[name] = value
  }

  return {
    ...(proxyUrl === undefined ? {} : { proxyUrl }),
    ...(noProxy === undefined ? {} : { noProxy }),
    caVars,
    placeholders,
  }
}

/**
 * Returns the `git` credential-helper reset parameter matching `proxyUrl`,
 * mirroring `gitCredentialLines` in `keys/env-file.ts`.
 */
export const gitCredentialResetForProxy = (proxyUrl: string): string | undefined => {
  const schemeIdx = proxyUrl.indexOf("://")
  const atIdx = proxyUrl.lastIndexOf("@")
  if (schemeIdx <= 0 || atIdx <= schemeIdx + 3) return undefined
  const scheme = proxyUrl.slice(0, schemeIdx)
  const hostPart = proxyUrl.slice(atIdx + 1)
  if (hostPart === "") return undefined
  return `'credential.${scheme}://${hostPart}.helper='`
}

/** Appends `+$label` to the proxy URL username, replacing any existing `+label` while preserving any `~suffix`. */
export const applyLabelToProxyUrl = (proxyUrl: string, label: string | undefined): string => {
  if (label === undefined || label === "") return proxyUrl
  const schemeIdx = proxyUrl.indexOf("://")
  if (schemeIdx === -1) return proxyUrl
  const scheme = proxyUrl.slice(0, schemeIdx)
  const rest = proxyUrl.slice(schemeIdx + 3)
  const slashIdx = rest.indexOf("/")
  const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx)
  const atIdx = authority.lastIndexOf("@")
  if (atIdx === -1) return proxyUrl
  const userInfo = authority.slice(0, atIdx)
  const colonIdx = userInfo.indexOf(":")
  if (colonIdx === -1) return proxyUrl
  const rawUser = userInfo.slice(0, colonIdx)
  const tildeIdx = rawUser.indexOf("~")
  const beforeTilde = tildeIdx === -1 ? rawUser : rawUser.slice(0, tildeIdx)
  const tildeSuffix = tildeIdx === -1 ? "" : rawUser.slice(tildeIdx)
  const plusIdx = beforeTilde.indexOf("+")
  const baseUser = plusIdx === -1 ? beforeTilde : beforeTilde.slice(0, plusIdx)
  const afterUser = rest.slice(colonIdx)
  return `${scheme}://${baseUser}+${label}${tildeSuffix}${afterUser}`
}

/**
 * Materializes `~/.config/scro/ca-bundle.pem` (`0644`) atomically in the
 * trusted parent process by combining the host system roots with
 * `~/.config/scro/ca.pem`, so the sandboxed child never needs write access to
 * `~/.config/scro`.
 */
export const materializeCaBundle = async (
  home: string,
  options?: { readonly systemRootCandidates?: ReadonlyArray<string> },
): Promise<string> => {
  const scroDir = join(home, ".config", "scro")
  const caPath = join(scroDir, "ca.pem")
  const bundlePath = join(scroDir, "ca-bundle.pem")
  const caBytes = await readFile(caPath).catch((error: unknown) => {
    throw new Error(
      `scro: could not read proxy CA at ${caPath}: ${error instanceof Error ? error.message : String(error)}`,
    )
  })
  if (caBytes.length === 0) {
    throw new Error(`scro: proxy CA at ${caPath} is empty`)
  }
  const candidates = options?.systemRootCandidates ?? systemRootCandidates
  let rootBytes: Uint8Array | undefined
  for (const candidate of candidates) {
    const info = await stat(candidate).catch(() => undefined)
    if (info?.isFile() !== true) continue
    rootBytes = await readFile(candidate).catch(() => undefined)
    if (rootBytes !== undefined && rootBytes.length > 0) break
  }
  const combined =
    rootBytes === undefined
      ? caBytes
      : Buffer.concat([rootBytes, rootBytes[rootBytes.length - 1] === 0x0a ? Buffer.alloc(0) : Buffer.from("\n"), caBytes])
  await writeAtomically(bundlePath, new Uint8Array(combined), 0o644, "ca-bundle")
  return bundlePath
}

const capabilityTokenPattern = /scro_[A-Za-z0-9_-]{8,}_[A-Za-z0-9_-]{16,}|scro_[A-Za-z0-9_-]{24,}/
const rootForwarderSecretPattern = /scrofw_(?!s_)[A-Za-z0-9_-]{16,}/

const holdsRootForwarderOrCapabilitySecret = (value: string): boolean =>
  capabilityTokenPattern.test(value) || rootForwarderSecretPattern.test(value)

const shouldStripChildEnvValue = (name: string, value: string): boolean => {
  if (name === "PATH") {
    return value.includes("://") || rootForwarderSecretPattern.test(value)
  }
  return holdsRootForwarderOrCapabilitySecret(value)
}

/**
 * Validates that `PWD` (when set and non-empty) resolves via `realpath` to the
 * same directory as `cwd` (handling `/tmp` ↔ `/private/tmp` symlinks).
 * Returns canonical `realCwd` or throws an actionable `scro:` error.
 */
export const validatePwdMatchesCwd = (envPwd: string | undefined, cwd: string): string => {
  let realCwd: string
  try {
    realCwd = realpathSync(cwd)
  } catch (error) {
    throw new Error(
      `scro: cannot resolve current working directory (${cwd}): ${error instanceof Error ? error.message : String(error)}`,
    )
  }
  if (envPwd === undefined || envPwd === "") {
    return realCwd
  }
  if (!isAbsolute(envPwd)) {
    throw new Error(
      `scro: PWD (${envPwd}) must be an absolute path matching the current working directory (${realCwd}). Unset PWD or cd to a canonical directory`,
    )
  }
  let realPwd: string
  try {
    realPwd = realpathSync(envPwd)
  } catch (error) {
    throw new Error(
      `scro: PWD (${envPwd}) could not be resolved to match current working directory (${realCwd}): ${error instanceof Error ? error.message : String(error)}`,
    )
  }
  if (realPwd !== realCwd) {
    throw new Error(
      `scro: PWD (${realPwd}) does not match current working directory (${realCwd}). Unset PWD or cd to a canonical directory before running confined`,
    )
  }
  return realCwd
}

const canonicalRootOrNormalized = (root: string): string => {
  try {
    return realpathSync(root)
  } catch {
    return normalize(root).replace(/\/+$/, "") || "/"
  }
}

const resolveDeepestExistingAncestorSync = (
  absPath: string,
): { readonly canonical: string; readonly ancestor: string; readonly exists: boolean } => {
  const norm = normalize(absPath)
  const suffix: Array<string> = []
  let cursor = norm
  while (true) {
    try {
      const real = realpathSync(cursor)
      const canonical = suffix.length === 0 ? real : join(real, ...suffix.reverse())
      return { canonical, ancestor: real, exists: suffix.length === 0 }
    } catch {
      const parent = dirname(cursor)
      if (parent === cursor) {
        return { canonical: norm, ancestor: norm, exists: false }
      }
      suffix.push(basename(cursor))
      cursor = parent
    }
  }
}

/**
 * Sanitizes `PATH` for confined execution:
 * - drops empty segments,
 * - drops relative entries (non-absolute, leading `//`, or containing `..`),
 * - drops entries containing URL schemes or root forwarder secrets,
 * - canonicalizes existing and nonexistent segments via the deepest existing
 *   ancestor's `realpath`, dropping any path inside a sandbox-writable root
 *   (`checkoutRoot`, `/tmp`, `/private/tmp`, etc.) or whose directory (or
 *   deepest existing ancestor) is world-writable (`0o002`, regardless of sticky bit).
 */
export const sanitizePathForSandbox = (
  rawPath: string | undefined,
  writableRoots: ReadonlyArray<string>,
): string => {
  if (rawPath === undefined || rawPath === "") return ""
  const canonicalRoots = writableRoots.map(canonicalRootOrNormalized)
  const kept: Array<string> = []
  const seen = new Set<string>()
  for (const segment of rawPath.split(":")) {
    if (segment === "") continue
    if (!isAbsolute(segment) || segment.startsWith("//") || segment.split("/").includes("..")) continue
    if (segment.includes("://") || rootForwarderSecretPattern.test(segment)) continue
    const { canonical, ancestor, exists } = resolveDeepestExistingAncestorSync(segment)
    if (canonicalRoots.some((root) => isWithinDir(canonical, root))) continue
    let ancestorStat: ReturnType<typeof statSync>
    try {
      ancestorStat = statSync(ancestor)
    } catch {
      continue
    }
    if (!ancestorStat.isDirectory()) continue
    // Drop any world-writable directory (regardless of sticky bit, e.g. /var/tmp 01777).
    // Group-writable directories (e.g. macOS /opt/homebrew/bin 0775, Linux UPG 0775) are kept
    // unless they fall inside a sandbox-writable root.
    if ((ancestorStat.mode & 0o002) !== 0) continue
    if (!exists && segment !== normalize(segment)) continue
    if (!seen.has(segment)) {
      seen.add(segment)
      kept.push(segment)
    }
  }
  return kept.join(":")
}

const stripSchemeAndPortFromNoProxy = (entry: string): string => {
  let rest = entry
  const hadScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(rest)
  if (hadScheme) {
    rest = rest.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "")
    const slashIdx = rest.indexOf("/")
    if (slashIdx !== -1) rest = rest.slice(0, slashIdx)
  }
  if (rest.startsWith("[")) {
    const closeIdx = rest.indexOf("]")
    return closeIdx === -1 ? rest : rest.slice(1, closeIdx)
  }
  const firstColon = rest.indexOf(":")
  const lastColon = rest.lastIndexOf(":")
  if (firstColon !== -1 && firstColon === lastColon) {
    const maybePort = rest.slice(lastColon + 1)
    if (maybePort === "" || /^\d+$/.test(maybePort)) {
      return rest.slice(0, lastColon)
    }
  }
  return rest
}

const wildcardMatches = (pattern: string, value: string): boolean => {
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replaceAll("*", ".*")
  return new RegExp(`^${escaped}$`).test(value)
}

/**
 * Strips wildcard `*` / `**`, `scro.agent`, `.scro.agent`, `..scro.agent`,
 * `agent`, `.agent`, `..agent`, `*scro.agent`, `*agent`, `*.agent`, or any
 * suffix/wildcard matching `agentHost` (case-insensitive, stripping optional
 * `scheme://` and `:port` / bare trailing `:`) from a `NO_PROXY` / `no_proxy` value.
 */
export const sanitizeNoProxyForAgentHost = (
  raw: string | undefined,
  agentHost = "scro.agent",
): string => {
  if (raw === undefined || raw === "") return ""
  const targetHost = agentHost.trim().toLowerCase().replace(/\.+$/, "")
  const kept: Array<string> = []
  for (const part of raw.split(",")) {
    const trimmed = part.trim()
    if (trimmed === "") continue
    const bare = stripSchemeAndPortFromNoProxy(trimmed).toLowerCase().replace(/\.+$/, "")
    if (bare === "" || /^\*+$/.test(bare)) continue
    const stripped = bare.replace(/^[*.]+/, "")
    if (stripped === "" || stripped === "agent" || targetHost === stripped || targetHost.endsWith(`.${stripped}`)) {
      continue
    }
    if (bare.includes("*") && (wildcardMatches(bare, targetHost) || wildcardMatches(bare, `.${targetHost}`))) {
      continue
    }
    kept.push(trimmed)
  }
  return kept.join(",")
}

export interface ConfinedChildEnvInput {
  readonly parentEnv: Readonly<Record<string, string>>
  readonly extracted: ExtractedEnvSettings
  readonly sessionProxyUrl: string
  readonly home: string
  readonly caBundlePath: string
  readonly agentId?: string
  readonly label?: string
  readonly isLinuxBwrap: boolean
  readonly certsDirExists?: boolean
  readonly cwd?: string
  readonly writableRoots?: ReadonlyArray<string>
}

/**
 * Builds the scrubbed child environment for a confined run:
 * - preserves standard developer env vars (`HOME`, `TERM`, `LANG`, project vars),
 * - sanitizes `PATH` against relative entries and sandbox-writable roots,
 * - validates `$PWD == realpath(cwd)` and pins `PWD` to canonical `realCwd`,
 * - strips root `scro_`/`scrofw_` values, dangerous shell/runtime/GUI/IPC vars,
 *   `LD_`/`DYLD_`/`BASH_FUNC_`/`OP_` prefixes, and `SCRO_GATE_URL`,
 * - sanitizes `NO_PROXY`/`no_proxy` so `scro.agent` is never bypassed,
 * - injects the minted session proxy URL, CA vars, placeholders,
 *   `GIT_CONFIG_PARAMETERS` reset, optional `SCRO_SESSION_LABEL`, and
 *   `SCRO_CONFINEMENT_ACTIVE=1`.
 */
export const buildConfinedChildEnv = (input: ConfinedChildEnvInput): Record<string, string> => {
  const child: Record<string, string> = {}
  for (const [k, v] of Object.entries(input.parentEnv)) {
    if (isStrippedChildEnvName(k)) continue
    if (shouldStripChildEnvValue(k, v)) continue
    child[k] = v
  }

  if (child["PATH"] !== undefined) {
    const sanitizedPath = sanitizePathForSandbox(child["PATH"], input.writableRoots ?? [])
    if (sanitizedPath === "") delete child["PATH"]
    else child["PATH"] = sanitizedPath
  }

  if (input.cwd !== undefined) {
    child["PWD"] = validatePwdMatchesCwd(input.parentEnv["PWD"], input.cwd)
  }

  const effectiveProxy = applyLabelToProxyUrl(input.sessionProxyUrl, input.label)
  child["HTTPS_PROXY"] = effectiveProxy
  child["https_proxy"] = effectiveProxy

  const sanitizedNoProxy = sanitizeNoProxyForAgentHost(input.extracted.noProxy)
  if (sanitizedNoProxy !== "") {
    child["NO_PROXY"] = sanitizedNoProxy
    child["no_proxy"] = sanitizedNoProxy
  }

  const reset = gitCredentialResetForProxy(effectiveProxy)
  if (reset !== undefined) {
    const existing = child["GIT_CONFIG_PARAMETERS"] ?? ""
    if (!existing.split(" ").includes(reset)) {
      child["GIT_CONFIG_PARAMETERS"] = existing === "" ? reset : `${existing} ${reset}`
    }
  }

  // Always inject public CA env vars pointing at the trusted parent's materialized bundle.
  child["SSL_CERT_FILE"] = input.extracted.caVars["SSL_CERT_FILE"] ?? input.caBundlePath
  child["REQUESTS_CA_BUNDLE"] = input.extracted.caVars["REQUESTS_CA_BUNDLE"] ?? child["SSL_CERT_FILE"]
  child["NODE_EXTRA_CA_CERTS"] = input.extracted.caVars["NODE_EXTRA_CA_CERTS"] ?? join(input.home, ".config", "scro", "ca.pem")
  child["NODE_USE_ENV_PROXY"] = input.extracted.caVars["NODE_USE_ENV_PROXY"] ?? child["NODE_USE_ENV_PROXY"] ?? "1"
  const sslCertDir = input.extracted.caVars["SSL_CERT_DIR"]
  if (sslCertDir !== undefined || input.certsDirExists === true) {
    child["SSL_CERT_DIR"] = sslCertDir ?? join(input.home, ".config", "scro", "certs")
  }

  for (const [name, value] of Object.entries(input.extracted.placeholders)) {
    if (name === "PATH" || name === "PWD") continue
    if (isStrippedChildEnvName(name)) continue
    if (holdsRootForwarderOrCapabilitySecret(value)) continue
    child[name] = value
  }

  if (input.label !== undefined && input.label !== "") {
    child["SCRO_SESSION_LABEL"] = input.label
  }
  child[CONFINEMENT_ACTIVE_ENV] = "1"
  child[CONFINEMENT_PROFILE_ENV] = "command"
  if (input.agentId !== undefined && input.agentId !== "") {
    child[CONFINEMENT_AGENT_ID_ENV] = input.agentId
  }

  if (input.isLinuxBwrap) {
    child["TMPDIR"] = "/tmp"
    if (child["XDG_CACHE_HOME"] === undefined || child["XDG_CACHE_HOME"] === "") {
      child["XDG_CACHE_HOME"] = "/tmp/.cache"
    }
  }

  return child
}

export interface WholeAgentChildEnvInput {
  readonly parentEnv: Readonly<Record<string, string>>
  readonly extracted: ExtractedEnvSettings
  readonly sessionProxyUrl: string
  readonly realHome: string
  readonly realCwd: string
  readonly caBundlePath: string
  readonly agentId?: string
  readonly label?: string
  readonly certsDirExists?: boolean
  readonly writableRoots?: ReadonlyArray<string>
  readonly sandboxTempDir?: string
  readonly sandboxHome?: string
  readonly sandboxTmpDir?: string
  readonly xcrunCachePath?: string
  readonly extraPathPrefix?: ReadonlyArray<string>
  /** The socket of the session's SSH agent, where the sandbox sees it. */
  readonly sshAuthSock?: string
}

const WHOLE_AGENT_RESERVED_PLACEHOLDER_NAMES: ReadonlySet<string> = new Set([
  "PATH",
  "PWD",
  "HOME",
  "TMPDIR",
  "XDG_CACHE_HOME",
  "XDG_CONFIG_HOME",
  "XDG_DATA_HOME",
  "XCRUN_CACHE_PATH",
  "GIT_CONFIG_PARAMETERS",
  "SCRO_SESSION_LABEL",
  "SCRO_WAIT_TIMEOUT",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "REQUESTS_CA_BUNDLE",
  "NODE_EXTRA_CA_CERTS",
  "NODE_USE_ENV_PROXY",
  CONFINEMENT_ACTIVE_ENV,
  CONFINEMENT_PROFILE_ENV,
  CONFINEMENT_AGENT_ID_ENV,
  CONFINEMENT_RO_BINDS_ENV,
  SANDBOX_TEMP_DIR_ENV,
])

/**
 * Builds the strict allowlist child environment for whole-agent confinement:
 * - copies ONLY `PATH` (sanitized), `USER`, `LOGNAME`, `TERM`, `COLORTERM`,
 *   `LANG`, `TZ`, and safe `LC_*` keys from `parentEnv`,
 * - pins `HOME`, `PWD`, `TMPDIR`, and isolated XDG dirs (using `sandboxHome`
 *   and `sandboxTmpDir` when supplied for macOS whole-agent),
 * - injects the proxy URL, sanitized `NO_PROXY`/`no_proxy` (excluding
 *   `scro.agent`), CA vars pointing at `realHome`, safe placeholders,
 *   `GIT_CONFIG_PARAMETERS`, `SCRO_CONFINEMENT_ACTIVE=1`, and
 *   `SCRO_CONFINEMENT_PROFILE=whole-agent`.
 */
export const buildWholeAgentChildEnv = (input: WholeAgentChildEnvInput): Record<string, string> => {
  const child: Record<string, string> = {}

  for (const [k, v] of Object.entries(input.parentEnv)) {
    if (!WHOLE_AGENT_ALLOWED_ENV_NAMES.has(k) && !safeLocaleKeyPattern.test(k)) continue
    if (isStrippedChildEnvName(k)) continue
    if (holdsRootForwarderOrCapabilitySecret(v)) continue
    child[k] = v
  }

  const rawPath = input.parentEnv["PATH"]
  const sanitizedParentPath =
    rawPath !== undefined && rawPath !== "" && !shouldStripChildEnvValue("PATH", rawPath)
      ? sanitizePathForSandbox(rawPath, input.writableRoots ?? [])
      : ""
  const sanitizedPrefix =
    input.extraPathPrefix !== undefined && input.extraPathPrefix.length > 0
      ? sanitizePathForSandbox(input.extraPathPrefix.join(":"), input.writableRoots ?? [])
      : ""
  const combinedPathSegments: Array<string> = []
  const seenPathSegments = new Set<string>()
  for (const seg of [...sanitizedPrefix.split(":"), ...sanitizedParentPath.split(":")]) {
    if (seg === "" || seenPathSegments.has(seg)) continue
    seenPathSegments.add(seg)
    combinedPathSegments.push(seg)
  }
  if (combinedPathSegments.length > 0) child["PATH"] = combinedPathSegments.join(":")

  const effectiveHome = input.sandboxHome ?? input.realHome
  const effectiveTmp = input.sandboxTmpDir ?? "/tmp"
  child["HOME"] = effectiveHome
  child["TMPDIR"] = effectiveTmp
  child["XDG_CACHE_HOME"] = join(effectiveHome, ".cache")
  child["XDG_CONFIG_HOME"] = join(effectiveHome, ".config")
  child["XDG_DATA_HOME"] = join(effectiveHome, ".local", "share")
  if (input.xcrunCachePath !== undefined && input.xcrunCachePath !== "") {
    child["XCRUN_CACHE_PATH"] = input.xcrunCachePath
  }
  if (input.sandboxTempDir !== undefined && input.sandboxTempDir !== "") {
    child[SANDBOX_TEMP_DIR_ENV] = input.sandboxTempDir
  } else if (
    input.sandboxHome !== undefined &&
    input.sandboxTmpDir !== undefined &&
    basename(input.sandboxHome) === "home" &&
    input.sandboxTmpDir === join(dirname(input.sandboxHome), "tmp")
  ) {
    child[SANDBOX_TEMP_DIR_ENV] = dirname(input.sandboxHome)
  }
  child["PWD"] = validatePwdMatchesCwd(input.parentEnv["PWD"], input.realCwd)

  const effectiveProxy = applyLabelToProxyUrl(input.sessionProxyUrl, input.label)
  child["HTTPS_PROXY"] = effectiveProxy
  child["https_proxy"] = effectiveProxy

  const sanitizedNoProxy = sanitizeNoProxyForAgentHost(input.extracted.noProxy)
  if (sanitizedNoProxy !== "") {
    child["NO_PROXY"] = sanitizedNoProxy
    child["no_proxy"] = sanitizedNoProxy
  }

  const reset = gitCredentialResetForProxy(effectiveProxy)
  if (reset !== undefined) {
    child["GIT_CONFIG_PARAMETERS"] = reset
  }

  child["SSL_CERT_FILE"] = input.extracted.caVars["SSL_CERT_FILE"] ?? input.caBundlePath
  child["REQUESTS_CA_BUNDLE"] = input.extracted.caVars["REQUESTS_CA_BUNDLE"] ?? child["SSL_CERT_FILE"]
  child["NODE_EXTRA_CA_CERTS"] =
    input.extracted.caVars["NODE_EXTRA_CA_CERTS"] ?? join(input.realHome, ".config", "scro", "ca.pem")
  child["NODE_USE_ENV_PROXY"] = input.extracted.caVars["NODE_USE_ENV_PROXY"] ?? "1"
  const sslCertDir = input.extracted.caVars["SSL_CERT_DIR"]
  if (sslCertDir !== undefined || input.certsDirExists === true) {
    child["SSL_CERT_DIR"] = sslCertDir ?? join(input.realHome, ".config", "scro", "certs")
  }

  for (const [name, value] of Object.entries(input.extracted.placeholders)) {
    if (WHOLE_AGENT_RESERVED_PLACEHOLDER_NAMES.has(name)) continue
    if (isStrippedChildEnvName(name)) continue
    if (holdsRootForwarderOrCapabilitySecret(value)) continue
    child[name] = value
  }

  if (input.label !== undefined && input.label !== "") {
    child["SCRO_SESSION_LABEL"] = input.label
  }
  child[CONFINEMENT_ACTIVE_ENV] = "1"
  child[CONFINEMENT_PROFILE_ENV] = "whole-agent"
  if (input.sshAuthSock !== undefined) {
    child["SSH_AUTH_SOCK"] = input.sshAuthSock
    child[SESSION_SSH_SOCKET_ENV] = input.sshAuthSock
  }
  if (input.agentId !== undefined && input.agentId !== "") {
    child[CONFINEMENT_AGENT_ID_ENV] = input.agentId
  }

  return child
}
