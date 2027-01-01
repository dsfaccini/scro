/**
 * Trusted parent-side environment extraction, atomic `ca-bundle.pem`
 * materialization, and child environment scrubbing for confined runs.
 *
 * The sandboxed child never receives open fd 3 to `~/.config/scro/env` and
 * never executes `/bin/sh` to source the env file.
 */
import { readFile, stat } from "node:fs/promises"
import { join } from "node:path"
import { writeAtomically } from "../intake/rewrite"
import { proxyUrlOf } from "../keys/env-file"

export const CONFINEMENT_ACTIVE_ENV = "SCRO_CONFINEMENT_ACTIVE"

const systemRootCandidates = ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem"]

const caVarNames = new Set([
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "REQUESTS_CA_BUNDLE",
  "NODE_EXTRA_CA_CERTS",
  "NODE_USE_ENV_PROXY",
])

const strippedChildEnvNames = new Set([
  "HTTPS_PROXY",
  "https_proxy",
  "HTTP_PROXY",
  "http_proxy",
  "ALL_PROXY",
  "all_proxy",
  "NO_PROXY",
  "no_proxy",
  "SSH_AUTH_SOCK",
  "GPG_AGENT_INFO",
  "TMUX",
  "TMUX_PANE",
  "HERDR_SOCKET",
  "SCRO_ENV_FILE_LOADED",
  "SCRO_SESSION_PROXY_OVERRIDE",
])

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

export interface ConfinedChildEnvInput {
  readonly parentEnv: Readonly<Record<string, string>>
  readonly extracted: ExtractedEnvSettings
  readonly sessionProxyUrl: string
  readonly home: string
  readonly caBundlePath: string
  readonly label?: string
  readonly isLinuxBwrap: boolean
  readonly certsDirExists?: boolean
}

/**
 * Builds the scrubbed child environment for a confined run:
 * - preserves standard developer env vars (`PATH`, `HOME`, `TERM`, `LANG`, project vars),
 * - strips root `scro_`/`scrofw_` proxy values and multiplexer/agent socket vars,
 * - injects the minted session proxy URL, CA vars, `NO_PROXY`, placeholders,
 *   `GIT_CONFIG_PARAMETERS` reset, optional `SCRO_SESSION_LABEL`, and
 *   `SCRO_CONFINEMENT_ACTIVE=1`.
 */
export const buildConfinedChildEnv = (input: ConfinedChildEnvInput): Record<string, string> => {
  const child: Record<string, string> = {}
  for (const [k, v] of Object.entries(input.parentEnv)) {
    if (strippedChildEnvNames.has(k)) continue
    if (shouldStripChildEnvValue(k, v)) continue
    child[k] = v
  }

  const effectiveProxy = applyLabelToProxyUrl(input.sessionProxyUrl, input.label)
  child["HTTPS_PROXY"] = effectiveProxy
  child["https_proxy"] = effectiveProxy

  if (input.extracted.noProxy !== undefined && input.extracted.noProxy !== "") {
    child["NO_PROXY"] = input.extracted.noProxy
    child["no_proxy"] = input.extracted.noProxy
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
    if (strippedChildEnvNames.has(name)) continue
    if (holdsRootForwarderOrCapabilitySecret(value)) continue
    child[name] = value
  }

  if (input.label !== undefined && input.label !== "") {
    child["SCRO_SESSION_LABEL"] = input.label
  }
  child[CONFINEMENT_ACTIVE_ENV] = "1"

  if (input.isLinuxBwrap) {
    child["TMPDIR"] = "/tmp"
    if (child["XDG_CACHE_HOME"] === undefined || child["XDG_CACHE_HOME"] === "") {
      child["XDG_CACHE_HOME"] = "/tmp/.cache"
    }
  }

  return child
}
