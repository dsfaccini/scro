/**
 * Laptop deployment configuration schemas, origin/port/tailnet validation, and
 * endpoint helpers (`docs/design/laptop-mode.md` §2.2, §4.1–§4.4).
 */
import { readFile } from "node:fs/promises"
import { BlockList, isIP } from "node:net"
import { Option, Schema } from "effect"

export const defaultLaptopProxyPort = 8080
export const defaultLaptopVaultPort = 8443
export const defaultLaptopUiPort = 8444
export const magicDnsUiHost = "scro-gate.localhost"

export const LaptopModeSchema = Schema.Literals(["two-domain", "magicdns"])
export type LaptopMode = typeof LaptopModeSchema.Type

export const LaptopConfigSchema = Schema.Struct({
  version: Schema.Literal(1),
  mode: Schema.optionalKey(LaptopModeSchema),
  user: Schema.String,
  ui_origin: Schema.String,
  vault_origin: Schema.String,
  proxy_port: Schema.Int,
  vault_port: Schema.Int,
  ui_port: Schema.Int,
  tailnet_ip: Schema.optionalKey(Schema.String),
  gate_runtime: Schema.optionalKey(Schema.String),
  max_proxy_state_version: Schema.optionalKey(Schema.Int),
  proxy_sha256: Schema.optionalKey(Schema.String),
  proxy_binary_sha256: Schema.String,
  gate_entry_sha256: Schema.String,
  installed_at: Schema.String,
})
export type LaptopConfig = typeof LaptopConfigSchema.Type

export const LaptopLaunchConfigSchema = Schema.Struct({
  version: Schema.Literal(1),
  mode: Schema.optionalKey(LaptopModeSchema),
  proxy_url_base: Schema.String,
  agent_host: Schema.Literal("scro.agent"),
  ca_path: Schema.String,
  ui_origin: Schema.String,
  vault_origin: Schema.String,
  proxy_port: Schema.Int,
})
export type LaptopLaunchConfig = typeof LaptopLaunchConfigSchema.Type

export type ValidOrigin = {
  readonly ok: true
  readonly origin: string
  readonly host: string
  readonly port: number
}

export type ValidationFailure = {
  readonly ok: false
  readonly error: string
}

const stripIpv6Brackets = (host: string): string =>
  host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host

const normalizeHost = (host: string): string => stripIpv6Brackets(host).toLowerCase()

const parseOriginStrict = (
  raw: string,
  flagName: string,
  allowedScheme: "https:" | "http:",
): ValidOrigin | ValidationFailure => {
  const trimmed = raw.trim()
  if (trimmed === "") {
    return { ok: false, error: `${flagName} must be an ${allowedScheme}// origin` }
  }
  if (trimmed.includes("?") || trimmed.includes("#")) {
    return { ok: false, error: `${flagName} must be scheme://host[:port] with no user, path, query or fragment` }
  }
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    return { ok: false, error: `${flagName} must be an ${allowedScheme}// origin` }
  }
  if (parsed.protocol !== allowedScheme) {
    return { ok: false, error: `${flagName} scheme must be ${allowedScheme.slice(0, -1)}` }
  }
  if (parsed.username !== "" || parsed.password !== "" || (parsed.pathname !== "" && parsed.pathname !== "/")) {
    return { ok: false, error: `${flagName} must be scheme://host[:port] with no user, path, query or fragment` }
  }
  const rawHost = stripIpv6Brackets(parsed.hostname)
  if (rawHost === "") {
    return { ok: false, error: `${flagName} must include a valid host` }
  }
  if (rawHost.endsWith(".")) {
    return { ok: false, error: `${flagName} host must not end with a trailing dot (got ${rawHost})` }
  }
  const host = normalizeHost(rawHost)
  const defaultPort = allowedScheme === "https:" ? 443 : 80
  const port = parsed.port === "" ? defaultPort : Number(parsed.port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: `${flagName} port must be between 1 and 65535` }
  }
  return { ok: true, origin: parsed.origin, host, port }
}

/**
 * Validates the vault HTTPS origin matching proxy D41 (`parseOrigin` in
 * `proxy/internal/config/config.go`): rejects non-HTTPS schemes, userinfo,
 * path/query/fragment, trailing dots, `localhost`, `*.localhost`, IP literals,
 * and single-label hosts.
 */
export const validateVaultOrigin = (raw: string): ValidOrigin | ValidationFailure => {
  const parsed = parseOriginStrict(raw, "--vault-origin", "https:")
  if (!parsed.ok) return parsed
  if (
    isIP(parsed.host) !== 0 ||
    parsed.host === "localhost" ||
    parsed.host.endsWith(".localhost") ||
    !parsed.host.includes(".")
  ) {
    return {
      ok: false,
      error: "--vault-origin host must be a dedicated DNS name, not localhost, *.localhost, an IP address or a single label",
    }
  }
  if (parsed.host.split(".").some((label) => label === "" || label.startsWith("-"))) {
    return { ok: false, error: "--vault-origin host must not have an empty label or a label that starts with a hyphen" }
  }
  return parsed
}

/**
 * Validates the vault origin in `--magicdns` mode: must pass D41 and be a
 * Tailscale MagicDNS hostname (`<machine>.<tailnet>.ts.net`, at least 4 labels).
 */
export const validateMagicDnsVaultOrigin = (raw: string): ValidOrigin | ValidationFailure => {
  const parsed = validateVaultOrigin(raw)
  if (!parsed.ok) return parsed
  const labels = parsed.host.split(".")
  if (!parsed.host.endsWith(".ts.net") || labels.length < 4 || labels.some((l) => l === "")) {
    return {
      ok: false,
      error: "--vault-origin with --magicdns must be an https:// MagicDNS name ending in .ts.net (for example https://<machine>.<tailnet>.ts.net)",
    }
  }
  return parsed
}

/**
 * Validates the UI HTTPS origin matching C3: must be `https:` with no userinfo,
 * path, query, fragment, or trailing dot, and must not equal the vault host or
 * sit as a subdomain beneath it.
 */
export const validateUiOrigin = (raw: string, vaultHost: string): ValidOrigin | ValidationFailure => {
  const parsed = parseOriginStrict(raw, "--ui-origin", "https:")
  if (!parsed.ok) return parsed
  const normalizedVault = normalizeHost(vaultHost).replace(/\.$/, "")
  if (parsed.host === normalizedVault || parsed.host.endsWith(`.${normalizedVault}`)) {
    return {
      ok: false,
      error: `--ui-origin host ${parsed.host} must not be the vault host ${normalizedVault} or a subdomain of it`,
    }
  }
  return parsed
}

/**
 * Validates the UI origin in `--magicdns` mode: must be strictly
 * `http://scro-gate.localhost:<uiPort>` with an explicit port matching `uiPort`.
 */
export const validateMagicDnsUiOrigin = (raw: string, uiPort: number): ValidOrigin | ValidationFailure => {
  const parsed = parseOriginStrict(raw, "--ui-origin", "http:")
  if (!parsed.ok) return parsed
  if (parsed.host !== magicDnsUiHost) {
    return {
      ok: false,
      error: `--ui-origin with --magicdns must be http://${magicDnsUiHost}:${uiPort} (got host ${parsed.host})`,
    }
  }
  let rawUrl: URL
  try {
    rawUrl = new URL(raw.trim())
  } catch {
    return { ok: false, error: `--ui-origin with --magicdns must be http://${magicDnsUiHost}:${uiPort}` }
  }
  if (rawUrl.port === "" || parsed.port !== uiPort) {
    return {
      ok: false,
      error: `--ui-origin with --magicdns must explicitly specify port ${uiPort} (http://${magicDnsUiHost}:${uiPort})`,
    }
  }
  return parsed
}

const isValidBrowserPort = (port: number): boolean =>
  Number.isInteger(port) && (port === 443 || (port >= 1024 && port <= 65535))

/**
 * Validates laptop listener ports: proxy port must be `1024..65535`, browser
 * ports (`vaultPort`, `uiPort`) may be `443` or `1024..65535`, and all three
 * ports must be distinct.
 */
export const validateLaptopPorts = (ports: {
  readonly proxyPort: number
  readonly vaultPort: number
  readonly uiPort: number
}): { readonly ok: true } | ValidationFailure => {
  if (!Number.isInteger(ports.proxyPort) || ports.proxyPort < 1024 || ports.proxyPort > 65535) {
    return { ok: false, error: `--proxy-port must be between 1024 and 65535 (got ${ports.proxyPort})` }
  }
  if (!isValidBrowserPort(ports.vaultPort)) {
    return { ok: false, error: `--vault-port must be 443 or between 1024 and 65535 (got ${ports.vaultPort})` }
  }
  if (!isValidBrowserPort(ports.uiPort)) {
    return { ok: false, error: `--ui-port must be 443 or between 1024 and 65535 (got ${ports.uiPort})` }
  }
  if (ports.proxyPort === ports.vaultPort || ports.proxyPort === ports.uiPort) {
    return { ok: false, error: `--proxy-port (${ports.proxyPort}) must differ from --vault-port (${ports.vaultPort}) and --ui-port (${ports.uiPort})` }
  }
  if (ports.vaultPort === ports.uiPort) {
    return { ok: false, error: `--vault-port (${ports.vaultPort}) and --ui-port (${ports.uiPort}) must be distinct` }
  }
  return { ok: true }
}

const forbiddenTailnetAddresses = new BlockList()
forbiddenTailnetAddresses.addSubnet("127.0.0.0", 8, "ipv4")
forbiddenTailnetAddresses.addAddress("0.0.0.0", "ipv4")
forbiddenTailnetAddresses.addAddress("::1", "ipv6")
forbiddenTailnetAddresses.addAddress("::", "ipv6")
forbiddenTailnetAddresses.addSubnet("::ffff:127.0.0.0", 104, "ipv6")
forbiddenTailnetAddresses.addAddress("::ffff:0.0.0.0", "ipv6")

/** Validates an optional `--tailnet-ip` literal (IPv4/IPv6, never loopback or unspecified). */
export const validateTailnetIp = (raw: string): { readonly ok: true; readonly ip: string } | ValidationFailure => {
  const trimmed = stripIpv6Brackets(raw.trim())
  if (trimmed === "" || trimmed.includes("%")) {
    return { ok: false, error: `--tailnet-ip must be a plain IPv4 or IPv6 address literal (got ${JSON.stringify(raw)})` }
  }
  const family = isIP(trimmed)
  if (family !== 4 && family !== 6) {
    return { ok: false, error: `--tailnet-ip must be an IPv4 or IPv6 address literal (got ${JSON.stringify(raw)})` }
  }
  if (forbiddenTailnetAddresses.check(trimmed, family === 4 ? "ipv4" : "ipv6")) {
    return { ok: false, error: `--tailnet-ip cannot be a loopback or unspecified address (got ${trimmed})` }
  }
  return { ok: true, ip: trimmed }
}

/** Formats an IP literal plus port as `IP:port` or `[IPv6]:port`. */
export const formatIpPort = (ip: string, port: number): string =>
  ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`

/**
 * Formats `SCRO_PROXY_BLOCKED_ENDPOINTS` (`IP:port` list accepted by
 * `parseBlockedEndpoints` in `proxy/internal/config/config.go`) blocking the
 * proxy from dialing the local vault and gate UI listeners.
 */
export const formatBlockedEndpoints = (input: {
  readonly vaultPort: number
  readonly uiPort: number
  readonly tailnetIp?: string | undefined
}): string => {
  const entries = [
    formatIpPort("127.0.0.1", input.vaultPort),
    formatIpPort("::1", input.vaultPort),
    formatIpPort("127.0.0.1", input.uiPort),
    formatIpPort("::1", input.uiPort),
  ]
  if (input.tailnetIp !== undefined) {
    entries.push(formatIpPort(input.tailnetIp, input.vaultPort))
    entries.push(formatIpPort(input.tailnetIp, input.uiPort))
  }
  return entries.join(",")
}

/** Reads and decodes `laptop.json`, returning `undefined` when missing or invalid. */
export const readLaptopConfig = async (path: string): Promise<LaptopConfig | undefined> => {
  const raw = await readFile(path, "utf8").catch(() => undefined)
  if (raw === undefined) return undefined
  return Option.getOrUndefined(Schema.decodeUnknownOption(Schema.fromJsonString(LaptopConfigSchema))(raw))
}

/** Reads and decodes `laptop-launch.json`, returning `undefined` when missing or invalid. */
export const readLaptopLaunchConfig = async (path: string): Promise<LaptopLaunchConfig | undefined> => {
  const raw = await readFile(path, "utf8").catch(() => undefined)
  if (raw === undefined) return undefined
  return Option.getOrUndefined(Schema.decodeUnknownOption(Schema.fromJsonString(LaptopLaunchConfigSchema))(raw))
}
