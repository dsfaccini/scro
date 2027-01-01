import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync } from "node:fs"
import { isAbsolute, join, posix } from "node:path"
import { deployments, networks } from "@scro/core/telemetry"
import { Config, ConfigProvider, Context, Effect, Layer, Option, Redacted, Schema } from "effect"
import { isCookieFreeOriginUrl } from "../lib/cookie-free"

export class InvalidWebConfig extends Schema.TaggedError<InvalidWebConfig>()("InvalidWebConfig", {
  message: Schema.String,
}) {}

/** Maximum UTF-8 byte length for a Unix domain socket path across macOS/Linux (`sun_path`). */
export const maxUnixSocketPathBytes = 103

/** How the gate process reaches the proxy process's seam/fetch listener. */
export type BrokerFetchTarget =
  | { readonly _tag: "Tcp"; readonly url: string }
  | { readonly _tag: "Unix"; readonly socketPath: string }

/** Native TLS certificate and private key loaded from `SCRO_GATE_TLS_CERT` and `SCRO_GATE_TLS_KEY`. */
export interface WebTlsConfig {
  readonly certPath: string
  readonly keyPath: string
  readonly cert: string
  readonly key: Redacted.Redacted<string>
}

/** Validates an absolute, cleaned Unix domain socket path (<= 103 UTF-8 bytes, no `..`, not `/`, no trailing `/`). */
export const validateSocketPath = (socketPath: string, name: string): Effect.Effect<string, InvalidWebConfig> => {
  if (
    socketPath === "" ||
    socketPath.includes("\0") ||
    !isAbsolute(socketPath) ||
    socketPath === "/" ||
    socketPath.endsWith("/") ||
    posix.normalize(socketPath) !== socketPath ||
    socketPath.split("/").includes("..")
  ) {
    return Effect.fail(
      new InvalidWebConfig({
        message: `${name} must be a cleaned absolute path with no '..', not '/', and no trailing '/'`,
      }),
    )
  }
  if (Buffer.byteLength(socketPath, "utf8") > maxUnixSocketPathBytes) {
    return Effect.fail(
      new InvalidWebConfig({
        message: `${name} must be at most ${maxUnixSocketPathBytes} UTF-8 bytes`,
      }),
    )
  }
  return Effect.succeed(socketPath)
}

/**
 * The publisher's push relay, by a name the publisher owns, so a move of
 * the relay to another host needs no gate release (`native-app.md` §5.4).
 */
export const defaultPushRelayUrl = "https://push.scro.dev"

/**
 * What `SCRO_GATE_TELEMETRY` may say (`docs/design/telemetry.md` §4.6): `off`
 * counts nothing; `local` writes each week's report to the telemetry log and
 * never sends one; `ask` is off until a person answers the telemetry
 * question; `on` asks only an install placed in the EU.
 */
export const telemetrySettings = ["off", "local", "ask", "on"] as const
export type TelemetrySetting = (typeof telemetrySettings)[number]

/** The setting `value` names. Unset is `off`, and so is any other value, so a typo never sends. */
export const telemetrySettingOf = (value: string | undefined): TelemetrySetting =>
  telemetrySettings.find((setting) => setting === value) ?? "off"

/**
 * Whether `SCRO_UPDATE_CHECK` disables automatic update checks and manual
 * checks (case-insensitive `off`, `0`, or `false`). Unset keeps the default ON.
 */
export const isUpdateCheckDisabledByEnv = (value: string | undefined): boolean => {
  if (value === undefined) return false
  const normalized = value.trim().toLowerCase()
  return normalized === "off" || normalized === "0" || normalized === "false"
}

const isKnownUpdateCheckValue = (value: string): boolean => {
  const normalized = value.trim().toLowerCase()
  return (
    normalized === "off" ||
    normalized === "0" ||
    normalized === "false" ||
    normalized === "on" ||
    normalized === "1" ||
    normalized === "true"
  )
}

export type Deployment = (typeof deployments)[number]
export type HostNetwork = (typeof networks)[number]

export interface WebConfigValues {
  /** The UI origin: the exact origin the approver device loads the gate process's pages from. It never calls WebAuthn. */
  readonly origin: string
  readonly databasePath: string
  /**
   * The shared bearer token the proxy process sends on `/v1/authorize`.
   * Without a seam secret, `/v1/authorize` answers 503 and the proxy process
   * denies every request it sends there.
   */
  readonly seamSecret?: Redacted.Redacted<string>
  /** An ntfy topic URL that also receives approval notifications. */
  readonly ntfyUrl?: string
  /**
   * An ntfy access token (`SCRO_GATE_NTFY_TOKEN`), sent as `Authorization:
   * Bearer` with each post, for a topic whose server lets only that token
   * write. Needs an https `ntfyUrl`.
   */
  readonly ntfyToken?: Redacted.Redacted<string>
  /**
   * How the gate process reaches the proxy process's fetch listener, over
   * either TCP (`SCRO_GATE_PROXY_FETCH_URL`) or a private Unix domain socket
   * (`SCRO_GATE_PROXY_FETCH_SOCKET`). Unset, every read-through lookup fails.
   */
  readonly brokerFetch?: BrokerFetchTarget
  /**
   * Legacy TCP base URL alias for `brokerFetch` (`{ _tag: "Tcp", url }`).
   * Normalized into `brokerFetch` by `WebConfig.make`, and set on `WebConfig`
   * only when `brokerFetch?._tag === "Tcp"`.
   */
  readonly brokerFetchUrl?: string
  /**
   * Optional private Unix domain socket path (`SCRO_GATE_SEAM_SOCKET`) serving
   * only `/v1/*` and `GET /api/health`.
   */
  readonly seamSocket?: string
  /**
   * When true (`SCRO_GATE_UI_ONLY`), the UI listener answers `404` for `/v1`
   * and `/v1/*` before static middleware or routing. Defaults to `true` when
   * `SCRO_GATE_SEAM_SOCKET` is set, `false` otherwise.
   */
  readonly uiOnly?: boolean
  /**
   * Native TLS certificate and private key (`SCRO_GATE_TLS_CERT` and
   * `SCRO_GATE_TLS_KEY`), served with TLS 1.3 and HSTS.
   */
  readonly tls?: WebTlsConfig
  /**
   * Whether `clientAddress` trusts the rightmost `X-Forwarded-For` entry
   * (`SCRO_GATE_TRUST_PROXY`). Defaults to `false` when `SCRO_GATE_SEAM_SOCKET`
   * is set, `true` otherwise.
   */
  readonly trustProxy?: boolean
  /**
   * Whether browser sessions use header transport (`X-Scro-Session` /
   * `X-Scro-SignIn`, zero cookies) instead of `Cookie` / `Set-Cookie`
   * (`SCRO_GATE_COOKIE_FREE_SESSION`). Supported only on
   * `http://scro-gate.localhost[:PORT]`, where it defaults to `true` and
   * cannot be `false`; defaults to `false` elsewhere and cannot be `true` on
   * any other origin. Requires R21 enforced mode (`enforcementGeneration >= 1`).
   */
  readonly cookieFreeSession?: boolean
  /**
   * The credential read-through fetches read with while the policy maps no
   * credential (D185). Unset, they read with the one credential with the
   * GitHub gate the proxy process holds (C149,
   * `github/read-through/fallback.ts`).
   */
  readonly brokerCredentialId?: string
  /**
   * The vault page (`SCRO_GATE_VAULT_URL`): where every passkey ceremony
   * runs (C3), so the UI hands off to it, and where the person locks the
   * vault. Its origin is the one `/v1/vault/*` accepts in
   * `X-Scro-Vault-Origin` and every assertion's `clientDataJSON.origin`, and
   * its host is the RP ID. Unset, no ceremony can finish.
   */
  readonly vaultUrl?: string
  /**
   * The push relay (`SCRO_GATE_PUSH_RELAY_URL`), an https URL with no
   * trailing slash: the scro app's APNs devices get each notice through its
   * `/v1/send` (`docs/design/push-relay.md` §4). Unset, the publisher's,
   * `defaultPushRelayUrl`; set to `off`, none: the gate process refuses an APNs
   * device and sends nothing to a relay (`native-app.md` §5.4).
   */
  readonly pushRelayUrl?: string
  /**
   * How long a session lasts without a request (`SCRO_GATE_SESSION_IDLE`):
   * from 1 min to `sessionMaxMillis`, `defaultSessionIdleMillis` unless set (F3).
   */
  readonly sessionIdleMillis?: number
  /**
   * Path to the external signed-notice launch/restore fence marker file
   * (`SCRO_GATE_NOTICE_FENCE`), kept outside SQLite and backups.
   * When unset or invalid, signed detailed notices and versioned Waiting
   * effects stay fenced.
   */
  readonly noticeFencePath?: string
  /** `SCRO_GATE_TELEMETRY`; `off` unless set. */
  readonly telemetry?: TelemetrySetting
  /** How scro was deployed (`SCRO_GATE_DEPLOYMENT`), for the telemetry report; any value off the list is `other`. */
  readonly deployment?: Deployment
  /** The host's network model (`SCRO_HOST_NETWORK`), for the telemetry report; any value off the list is `unknown`. */
  readonly hostNetwork?: HostNetwork
  /** Whether `SCRO_GATE_SEAM_SECRET_FILE` gave the seam secret. */
  readonly seamSecretFromFile?: boolean
  /** Path to Gate's dedicated mode-0600 admission key file (`SCRO_GATE_ADMISSION_KEY_FILE`). */
  readonly admissionKeyFile?: string
  /** Whether `SCRO_UPDATE_CHECK` disabled update checks (`off`, `0`, or `false`). */
  readonly updateCheckDisabled?: boolean
}

/** A session ends this long after the passkey assertion that started it, however busy. */
export const sessionMaxMillis = 7 * 24 * 60 * 60 * 1000
/** A session ends this long after its last request unless `SCRO_GATE_SESSION_IDLE` says otherwise. */
export const defaultSessionIdleMillis = 24 * 60 * 60 * 1000

/** Milliseconds of a duration written as `SCRO_PROXY_MAX_WINDOW` is, such as `24h`, `90m` or `1h30m`; `undefined` when it does not parse. */
export const parseConfigDuration = (text: string): number | undefined => {
  const match = /^(?:(\d{1,6})h)?(?:(\d{1,6})m)?(?:(\d{1,6})s)?$/.exec(text.trim())
  if (match === null || match[0] === "") return undefined
  const [, h = "0", m = "0", s = "0"] = match
  return ((Number(h) * 60 + Number(m)) * 60 + Number(s)) * 1000
}

/** The vault page's origin and host, from `SCRO_GATE_VAULT_URL`. */
export interface VaultSite {
  readonly origin: string
  /** The RP ID of every passkey (proxy D41). */
  readonly host: string
}

/** Hosts where the vault page may use plain http, as the proxy process allows for its own origins. */
const loopbackHosts: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"])

/** The proxy process refuses a shorter seam secret. */
export const minSeamSecretLength = 32

const maxSeamSecretFileBytes = 4096

const readSeamSecretFile = (path: string): string => {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const stat = fstatSync(fd)
    if (!stat.isFile() || (stat.mode & 0o7777) !== 0o600 || stat.size > maxSeamSecretFileBytes) {
      throw new Error("invalid seam secret file metadata")
    }
    const bytes = Buffer.alloc(maxSeamSecretFileBytes + 1)
    let size = 0
    while (size < bytes.length) {
      const read = readSync(fd, bytes, size, bytes.length - size, null)
      if (read === 0) break
      size += read
    }
    if (size > maxSeamSecretFileBytes) throw new Error("seam secret file is too large")
    return bytes.toString("latin1", 0, size).replace(/\r?\n$/, "")
  } finally {
    closeSync(fd)
  }
}

const maxPemFileBytes = 128 * 1024

const readPemFile = (path: string, requirePrivateMode: boolean, label: string): string => {
  if (requirePrivateMode) {
    const lstat = lstatSync(path)
    const euid = process.geteuid?.()
    if (!lstat.isFile() || (lstat.mode & 0o7777) !== 0o600 || euid === undefined || lstat.uid !== euid) {
      throw new Error(`${label} must name a regular mode-0600 file owned by the current user and must not be a symlink`)
    }
  }
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const stat = fstatSync(fd)
    const euid = process.geteuid?.()
    if (!stat.isFile() || stat.size > maxPemFileBytes) {
      throw new Error(`${label} must name a readable regular file of at most ${maxPemFileBytes} bytes and must not be a symlink`)
    }
    if (requirePrivateMode && ((stat.mode & 0o7777) !== 0o600 || euid === undefined || stat.uid !== euid)) {
      throw new Error(`${label} must name a regular mode-0600 file owned by the current user and must not be a symlink`)
    }
    const bytes = Buffer.alloc(maxPemFileBytes + 1)
    let size = 0
    while (size < bytes.length) {
      const read = readSync(fd, bytes, size, bytes.length - size, null)
      if (read === 0) break
      size += read
    }
    if (size > maxPemFileBytes) throw new Error(`${label} is too large`)
    const text = bytes.toString("utf8", 0, size)
    if (!text.includes("-----BEGIN ")) {
      throw new Error(`${label} must contain PEM data`)
    }
    return text
  } finally {
    closeSync(fd)
  }
}

const parseBooleanOption = (name: string, option: Option.Option<string>): Effect.Effect<boolean | undefined, InvalidWebConfig> => {
  if (Option.isNone(option)) return Effect.succeed(undefined)
  if (option.value === "true") return Effect.succeed(true)
  if (option.value === "false") return Effect.succeed(false)
  return Effect.fail(new InvalidWebConfig({ message: `${name} must be "true" or "false"` }))
}

const splitRawParent = (
  filePath: string,
): { readonly rawParent: string; readonly baseName: string } | undefined => {
  const idx = filePath.lastIndexOf("/")
  if (idx === -1) return undefined
  const baseName = filePath.slice(idx + 1)
  if (baseName === "" || baseName === "." || baseName === "..") return undefined
  let end = idx
  while (end > 0 && filePath[end - 1] === "/") end -= 1
  const rawParent = end === 0 ? "/" : filePath.slice(0, end)
  return { rawParent, baseName }
}

/**
 * Loads a TLS certificate and private key pair. When both paths share the exact
 * same uncleaned parent directory path, resolves `realpath` of that parent
 * directory once (preserving symlink + `..` traversal semantics) into an
 * immutable directory path before opening both basenames so a concurrent
 * `<surface>-current` symlink switch never mixes generations.
 */
export const loadTlsKeyPair = (
  certPath: string,
  keyPath: string,
  hooks?: {
    readonly onAfterResolveDir?: (() => void) | undefined
    readonly onAfterReadCert?: (() => void) | undefined
  },
): { readonly cert: string; readonly key: string } => {
  const certSplit = splitRawParent(certPath)
  const keySplit = splitRawParent(keyPath)
  let resolvedCertPath = certPath
  let resolvedKeyPath = keyPath
  if (certSplit !== undefined && keySplit !== undefined && certSplit.rawParent === keySplit.rawParent) {
    const resolvedDir = realpathSync.native(certSplit.rawParent)
    hooks?.onAfterResolveDir?.()
    resolvedCertPath = join(resolvedDir, certSplit.baseName)
    resolvedKeyPath = join(resolvedDir, keySplit.baseName)
  }
  const cert = readPemFile(resolvedCertPath, false, "SCRO_GATE_TLS_CERT")
  hooks?.onAfterReadCert?.()
  const key = readPemFile(resolvedKeyPath, true, "SCRO_GATE_TLS_KEY")
  return { cert, key }
}

const loadTlsConfig = Effect.gen(function* () {
  const certOpt = yield* Config.option(Config.String("SCRO_GATE_TLS_CERT"))
  const keyOpt = yield* Config.option(Config.String("SCRO_GATE_TLS_KEY"))
  const certEmpty = Option.isNone(certOpt) && process.env.SCRO_GATE_TLS_CERT === ""
  const keyEmpty = Option.isNone(keyOpt) && process.env.SCRO_GATE_TLS_KEY === ""
  if (certEmpty || keyEmpty) {
    return yield* new InvalidWebConfig({ message: "SCRO_GATE_TLS_CERT and SCRO_GATE_TLS_KEY must not be empty" })
  }
  if (Option.isNone(certOpt) && Option.isNone(keyOpt)) return Option.none<WebTlsConfig>()
  if (Option.isNone(certOpt) || Option.isNone(keyOpt)) {
    return yield* new InvalidWebConfig({ message: "Set both SCRO_GATE_TLS_CERT and SCRO_GATE_TLS_KEY together" })
  }
  const certPath = certOpt.value
  const keyPath = keyOpt.value
  if (!isAbsolute(certPath) || !isAbsolute(keyPath)) {
    return yield* new InvalidWebConfig({ message: "SCRO_GATE_TLS_CERT and SCRO_GATE_TLS_KEY must be absolute paths" })
  }
  const pair = yield* Effect.try({
    try: () => loadTlsKeyPair(certPath, keyPath),
    catch: (cause) =>
      new InvalidWebConfig({
        message: cause instanceof Error ? cause.message : "SCRO_GATE_TLS_CERT or SCRO_GATE_TLS_KEY cannot be read",
      }),
  })
  return Option.some<WebTlsConfig>({ certPath, keyPath, cert: pair.cert, key: Redacted.make(pair.key) })
})

const loadSeamSecret = Effect.gen(function* () {
  const value = yield* Config.option(Config.Redacted("SCRO_GATE_SEAM_SECRET"))
  const file = yield* Config.option(Config.String("SCRO_GATE_SEAM_SECRET_FILE"))
  // The default config provider treats empty strings as missing.
  if (Option.isNone(file) && process.env.SCRO_GATE_SEAM_SECRET_FILE !== "") return value
  if (Option.isSome(value) || process.env.SCRO_GATE_SEAM_SECRET === "") {
    return yield* new InvalidWebConfig({ message: "Set only one of SCRO_GATE_SEAM_SECRET_FILE and SCRO_GATE_SEAM_SECRET" })
  }
  const path = Option.getOrElse(file, () => "")
  if (!isAbsolute(path)) {
    return yield* new InvalidWebConfig({ message: "SCRO_GATE_SEAM_SECRET_FILE must be an absolute path" })
  }
  const secret = yield* Effect.try({
    try: () => readSeamSecretFile(path),
    catch: () => new InvalidWebConfig({
      message: `SCRO_GATE_SEAM_SECRET_FILE must name a readable regular mode-0600 file of at most ${maxSeamSecretFileBytes} bytes and must not be a symlink`,
    }),
  })
  if (secret.length < minSeamSecretLength || secret.trim() !== secret || /[^ -~]/.test(secret)) {
    return yield* new InvalidWebConfig({
      message: `SCRO_GATE_SEAM_SECRET_FILE must contain at least ${minSeamSecretLength} printable ASCII characters without surrounding whitespace`,
    })
  }
  return Option.some(Redacted.make(secret))
})

/**
 * Every variable named `CRAM_…`, the names from before cram became scro
 * (C147). The gate process refuses to start while one is set, as the proxy
 * process does, so an old setting never goes unread.
 */
const cramNames = (
  provider: ConfigProvider.ConfigProvider,
  path: ReadonlyArray<string> = ["CRAM"],
): Effect.Effect<ReadonlyArray<string>, ConfigProvider.SourceError> =>
  Effect.gen(function* () {
    const node = yield* provider.load(path)
    if (node === undefined) return []
    const here = path.length > 1 && (node._tag === "Value" || node.value !== undefined) ? [path.join("_")] : []
    const children =
      node._tag === "Record" ? [...node.keys] : node._tag === "Array" ? Array.from({ length: node.length }, (_, i) => String(i)) : []
    const below = yield* Effect.forEach(children, (key) => cramNames(provider, [...path, key]))
    return [...here, ...below.flat()]
  })


/**
 * Single owner of `SCRO_GATE_ADMISSION_KEY_FILE` resolution across the gate
 * server. `undefined` defers to the process env var (for unit tests that omit
 * `WebConfig.layer`), `null` explicitly disables it, and a string selects that
 * path authoritatively.
 */
let configuredAdmissionKeyFile: string | null | undefined

export const setConfiguredAdmissionKeyFile = (path: string | null | undefined): void => {
  configuredAdmissionKeyFile = path
}

export const readAdmissionKeyFile = (): string | undefined =>
  configuredAdmissionKeyFile !== undefined
    ? (configuredAdmissionKeyFile ?? undefined)
    : process.env.SCRO_GATE_ADMISSION_KEY_FILE

export class WebConfig extends Context.Service<
  WebConfig,
  WebConfigValues & {
    readonly secureCookies: boolean
    readonly vault?: VaultSite
    readonly sessionIdleMillis: number
    readonly uiOnly: boolean
    readonly trustProxy: boolean
    readonly cookieFreeSession: boolean
  }
>()("@scro/web/server/config/WebConfig") {
  static readonly make = (values: WebConfigValues) =>
    Effect.gen(function* () {
      const url = yield* Effect.try({
        try: () => new URL(values.origin),
        catch: () => new InvalidWebConfig({ message: `SCRO_GATE_ORIGIN is not a URL: ${values.origin}` }),
      })
      const { hostname } = url
      const lowerHostname = hostname.toLowerCase()
      const localhost = lowerHostname === "localhost"
      const magicDnsLocalhost = lowerHostname === "scro-gate.localhost"
      if (!localhost && !magicDnsLocalhost && url.protocol !== "https:") {
        return yield* new InvalidWebConfig({ message: "SCRO_GATE_ORIGIN must use https outside localhost" })
      }
      const isHttpMagicDnsLocalhost = isCookieFreeOriginUrl(url.origin)
      const cookieFreeSession = values.cookieFreeSession ?? isHttpMagicDnsLocalhost
      if (isHttpMagicDnsLocalhost && values.cookieFreeSession === false) {
        return yield* new InvalidWebConfig({
          message: "SCRO_GATE_COOKIE_FREE_SESSION cannot be false on http://scro-gate.localhost",
        })
      }
      if (values.cookieFreeSession === true && !isHttpMagicDnsLocalhost) {
        return yield* new InvalidWebConfig({
          message: "SCRO_GATE_COOKIE_FREE_SESSION is only supported on http://scro-gate.localhost",
        })
      }
      if (values.brokerFetch !== undefined && values.brokerFetchUrl !== undefined) {
        return yield* new InvalidWebConfig({
          message: "Set only one of SCRO_GATE_PROXY_FETCH_URL and SCRO_GATE_PROXY_FETCH_SOCKET",
        })
      }
      const brokerFetch: BrokerFetchTarget | undefined =
        values.brokerFetch !== undefined
          ? values.brokerFetch
          : values.brokerFetchUrl !== undefined
            ? { _tag: "Tcp", url: values.brokerFetchUrl }
            : undefined
      if (brokerFetch?._tag === "Unix") {
        yield* validateSocketPath(brokerFetch.socketPath, "SCRO_GATE_PROXY_FETCH_SOCKET")
      }
      if (brokerFetch !== undefined && values.seamSecret === undefined) {
        return yield* new InvalidWebConfig({
          message:
            brokerFetch._tag === "Unix"
              ? "SCRO_GATE_PROXY_FETCH_SOCKET needs SCRO_GATE_SEAM_SECRET or SCRO_GATE_SEAM_SECRET_FILE"
              : "SCRO_GATE_PROXY_FETCH_URL needs SCRO_GATE_SEAM_SECRET or SCRO_GATE_SEAM_SECRET_FILE",
        })
      }
      if (
        values.seamSecret !== undefined &&
        Redacted.value(values.seamSecret).length < minSeamSecretLength
      ) {
        return yield* new InvalidWebConfig({
          message: `SCRO_GATE_SEAM_SECRET must be at least ${minSeamSecretLength} characters`,
        })
      }
      if (values.seamSocket !== undefined) {
        yield* validateSocketPath(values.seamSocket, "SCRO_GATE_SEAM_SOCKET")
      }
      if (values.tls !== undefined) {
        if (!isAbsolute(values.tls.certPath) || !isAbsolute(values.tls.keyPath)) {
          return yield* new InvalidWebConfig({
            message: "SCRO_GATE_TLS_CERT and SCRO_GATE_TLS_KEY must be absolute paths",
          })
        }
      }
      if (values.ntfyUrl !== undefined && !URL.parse(values.ntfyUrl)?.protocol.startsWith("http")) {
        return yield* new InvalidWebConfig({ message: "SCRO_GATE_NTFY_URL must be an http or https URL" })
      }
      if (values.ntfyToken !== undefined) {
        if (values.ntfyUrl === undefined || URL.parse(values.ntfyUrl)?.protocol !== "https:") {
          return yield* new InvalidWebConfig({ message: "SCRO_GATE_NTFY_TOKEN needs an https SCRO_GATE_NTFY_URL" })
        }
        // It goes in a header: printable ASCII, no space.
        if (!/^[!-~]+$/.test(Redacted.value(values.ntfyToken))) {
          return yield* new InvalidWebConfig({ message: "SCRO_GATE_NTFY_TOKEN must be an ntfy access token, such as tk_ and 29 letters and digits" })
        }
      }
      const relay = values.pushRelayUrl === undefined ? undefined : URL.parse(values.pushRelayUrl)
      if (relay === null || (relay !== undefined && (relay.protocol !== "https:" || relay.search !== "" || relay.hash !== ""))) {
        return yield* new InvalidWebConfig({ message: "SCRO_GATE_PUSH_RELAY_URL must be an https URL with no query or fragment, such as https://relay.example.com" })
      }
      const sessionIdleMillis = values.sessionIdleMillis ?? defaultSessionIdleMillis
      if (sessionIdleMillis < 60_000 || sessionIdleMillis > sessionMaxMillis) {
        return yield* new InvalidWebConfig({ message: "SCRO_GATE_SESSION_IDLE must be from 1m to 168h, such as 24h" })
      }
      if (values.admissionKeyFile !== undefined && values.admissionKeyFile === "") {
        return yield* new InvalidWebConfig({ message: "SCRO_GATE_ADMISSION_KEY_FILE must not be empty" })
      }
      const vault = values.vaultUrl === undefined ? undefined : yield* vaultSite(values.vaultUrl, hostname)
      const uiOnly = values.uiOnly ?? values.seamSocket !== undefined
      const trustProxy = values.trustProxy ?? values.seamSocket === undefined
      const brokerFetchUrl = brokerFetch?._tag === "Tcp" ? brokerFetch.url : undefined
      return WebConfig.of({
        ...values,
        origin: url.origin,
        secureCookies: !localhost && !isHttpMagicDnsLocalhost,
        sessionIdleMillis,
        uiOnly,
        trustProxy,
        cookieFreeSession,
        ...(brokerFetch === undefined ? {} : { brokerFetch }),
        ...(brokerFetchUrl === undefined ? {} : { brokerFetchUrl }),
        updateCheckDisabled: values.updateCheckDisabled === true,
        ...(relay === undefined ? {} : { pushRelayUrl: `${relay.origin}${relay.pathname.replace(/\/+$/, "")}` }),
        ...(vault === undefined ? {} : { vault }),
      })
    })

  static readonly layer = Layer.effect(
    WebConfig,
    Effect.gen(function* () {
      const old = yield* cramNames(yield* ConfigProvider.ConfigProvider).pipe(
        Effect.mapError((error) => new InvalidWebConfig({ message: `the environment cannot be read: ${error.message}` })),
      )
      if (old.length > 0) {
        return yield* new InvalidWebConfig({
          message: old.map((name) => `${name}: an old name, refused since cram became scro; set SCRO_${name.slice(5)} instead`).join("; "),
        })
      }
      // The default config provider treats empty strings as missing.
      const rawAdmissionKeyEnv = process.env.SCRO_GATE_ADMISSION_KEY_FILE
      if (rawAdmissionKeyEnv === "") {
        return yield* new InvalidWebConfig({ message: "SCRO_GATE_ADMISSION_KEY_FILE must not be empty" })
      }
      const admissionKeyFileOpt = yield* Config.option(Config.String("SCRO_GATE_ADMISSION_KEY_FILE"))
      const admissionKeyFile = Option.getOrUndefined(admissionKeyFileOpt)
      const origin = yield* Config.String("SCRO_GATE_ORIGIN").pipe(Config.withDefault("http://localhost:3000"))
      const databasePath = yield* Config.String("SCRO_GATE_DATABASE").pipe(Config.withDefault("scro.db"))
      const seamSecret = yield* loadSeamSecret
      const ntfyUrl = yield* Config.option(Config.String("SCRO_GATE_NTFY_URL"))
      // Empty is unset, as for SCRO_GATE_PROXY_CREDENTIAL_ID.
      const ntfyToken = Option.filter(yield* Config.option(Config.Redacted("SCRO_GATE_NTFY_TOKEN")), (token) => Redacted.value(token) !== "")
      if (process.env.SCRO_GATE_PROXY_FETCH_SOCKET === "") {
        return yield* new InvalidWebConfig({ message: "SCRO_GATE_PROXY_FETCH_SOCKET must not be empty" })
      }
      if (process.env.SCRO_GATE_SEAM_SOCKET === "") {
        return yield* new InvalidWebConfig({ message: "SCRO_GATE_SEAM_SOCKET must not be empty" })
      }
      const brokerFetchUrl = yield* Config.option(Config.String("SCRO_GATE_PROXY_FETCH_URL"))
      const brokerFetchSocket = yield* Config.option(Config.String("SCRO_GATE_PROXY_FETCH_SOCKET"))
      if (Option.isSome(brokerFetchUrl) && Option.isSome(brokerFetchSocket)) {
        return yield* new InvalidWebConfig({
          message: "Set only one of SCRO_GATE_PROXY_FETCH_URL and SCRO_GATE_PROXY_FETCH_SOCKET",
        })
      }
      const brokerFetch: BrokerFetchTarget | undefined = Option.isSome(brokerFetchSocket)
        ? { _tag: "Unix", socketPath: brokerFetchSocket.value }
        : Option.isSome(brokerFetchUrl)
          ? { _tag: "Tcp", url: brokerFetchUrl.value }
          : undefined
      const seamSocket = yield* Config.option(Config.String("SCRO_GATE_SEAM_SOCKET"))
      const uiOnly = yield* parseBooleanOption("SCRO_GATE_UI_ONLY", yield* Config.option(Config.String("SCRO_GATE_UI_ONLY")))
      const trustProxy = yield* parseBooleanOption("SCRO_GATE_TRUST_PROXY", yield* Config.option(Config.String("SCRO_GATE_TRUST_PROXY")))
      const cookieFreeSession = yield* parseBooleanOption(
        "SCRO_GATE_COOKIE_FREE_SESSION",
        yield* Config.option(Config.String("SCRO_GATE_COOKIE_FREE_SESSION")),
      )
      const tls = yield* loadTlsConfig
      // Empty is unset: compose passes `${SCRO_GATE_PROXY_CREDENTIAL_ID:-}` from a .env that names none (C149).
      const brokerCredentialId = Option.filter(yield* Config.option(Config.String("SCRO_GATE_PROXY_CREDENTIAL_ID")), (id) => id !== "")
      const vaultUrl = yield* Config.option(Config.String("SCRO_GATE_VAULT_URL"))
      // Unset or empty is the publisher's relay, since the provider reads an empty value as unset; `off` turns notices to the scro app off.
      const pushRelayUrl = Option.match(yield* Config.option(Config.String("SCRO_GATE_PUSH_RELAY_URL")), {
        onNone: () => Option.some(defaultPushRelayUrl),
        onSome: (url) => (url === "off" ? Option.none() : Option.some(url)),
      })
      const sessionIdle = Option.filter(yield* Config.option(Config.String("SCRO_GATE_SESSION_IDLE")), (text) => text !== "")
      const sessionIdleMillis = Option.isSome(sessionIdle) ? parseConfigDuration(sessionIdle.value) : undefined
      if (Option.isSome(sessionIdle) && sessionIdleMillis === undefined) {
        return yield* new InvalidWebConfig({ message: "SCRO_GATE_SESSION_IDLE is not a duration such as 24h, 90m or 1h30m" })
      }
      const noticeFencePath = Option.filter(yield* Config.option(Config.String("SCRO_GATE_NOTICE_FENCE")), (p) => p !== "")
      const telemetry = Option.getOrUndefined(yield* Config.option(Config.String("SCRO_GATE_TELEMETRY")))
      if (telemetry !== undefined && telemetry !== "" && telemetrySettingOf(telemetry) !== telemetry) {
        yield* Effect.logWarning(`SCRO_GATE_TELEMETRY is none of ${telemetrySettings.join(", ")}, so telemetry is off`)
      }
      const deployment = Option.getOrUndefined(yield* Config.option(Config.String("SCRO_GATE_DEPLOYMENT")))
      const hostNetwork = Option.getOrUndefined(yield* Config.option(Config.String("SCRO_HOST_NETWORK")))
      const seamSecretFile = yield* Config.option(Config.String("SCRO_GATE_SEAM_SECRET_FILE"))
      const updateCheckEnv = Option.getOrUndefined(yield* Config.option(Config.String("SCRO_UPDATE_CHECK")))
      if (updateCheckEnv !== undefined && updateCheckEnv.trim() !== "" && !isKnownUpdateCheckValue(updateCheckEnv)) {
        yield* Effect.logWarning("SCRO_UPDATE_CHECK is not one of on, off, true, false, 1, 0; keeping default (on)")
      }
      const built = yield* WebConfig.make({
        origin,
        databasePath,
        telemetry: telemetrySettingOf(telemetry),
        deployment: deployments.find((d) => d === deployment) ?? "other",
        hostNetwork: networks.find((n) => n === hostNetwork) ?? "unknown",
        seamSecretFromFile: Option.isSome(seamSecretFile),
        updateCheckDisabled: isUpdateCheckDisabledByEnv(updateCheckEnv),
        ...(admissionKeyFile === undefined ? {} : { admissionKeyFile }),
        ...Option.match(seamSecret, { onNone: () => ({}), onSome: (secret) => ({ seamSecret: secret }) }),
        ...Option.match(ntfyUrl, { onNone: () => ({}), onSome: (url) => ({ ntfyUrl: url }) }),
        ...Option.match(ntfyToken, { onNone: () => ({}), onSome: (token) => ({ ntfyToken: token }) }),
        ...(brokerFetch === undefined ? {} : { brokerFetch }),
        ...Option.match(seamSocket, { onNone: () => ({}), onSome: (path) => ({ seamSocket: path }) }),
        ...(uiOnly === undefined ? {} : { uiOnly }),
        ...(trustProxy === undefined ? {} : { trustProxy }),
        ...(cookieFreeSession === undefined ? {} : { cookieFreeSession }),
        ...Option.match(tls, { onNone: () => ({}), onSome: (t) => ({ tls: t }) }),
        ...Option.match(brokerCredentialId, { onNone: () => ({}), onSome: (id) => ({ brokerCredentialId: id }) }),
        ...Option.match(vaultUrl, { onNone: () => ({}), onSome: (url) => ({ vaultUrl: url }) }),
        ...Option.match(pushRelayUrl, { onNone: () => ({}), onSome: (url) => ({ pushRelayUrl: url }) }),
        ...Option.match(noticeFencePath, { onNone: () => ({}), onSome: (p) => ({ noticeFencePath: p }) }),
        ...(sessionIdleMillis === undefined ? {} : { sessionIdleMillis }),
      })
      const previousAdmissionKeyFile = configuredAdmissionKeyFile
      setConfiguredAdmissionKeyFile(built.admissionKeyFile ?? null)
      yield* Effect.addFinalizer(() =>
        Effect.sync(() => {
          setConfiguredAdmissionKeyFile(previousAdmissionKeyFile)
        }),
      )
      return built
    }),
  )
}

/**
 * The vault page's origin and host. `https`, or `http` on a loopback host. The
 * UI origin's host must not be the vault host or below it, where it could
 * claim the vault's RP ID (C3, `proxy/docs/design/ui-merge.md` §5).
 */
const vaultSite = (vaultUrl: string, uiHost: string) =>
  Effect.gen(function* () {
    const url = URL.parse(vaultUrl)
    if (url === null || !(url.protocol === "https:" || (url.protocol === "http:" && loopbackHosts.has(url.hostname)))) {
      return yield* new InvalidWebConfig({ message: "SCRO_GATE_VAULT_URL must be an https URL, or http on a loopback host" })
    }
    if (uiHost === url.hostname || uiHost.endsWith(`.${url.hostname}`)) {
      return yield* new InvalidWebConfig({
        message: `SCRO_GATE_ORIGIN host ${uiHost} must not be the vault host ${url.hostname} or below it`,
      })
    }
    const site: VaultSite = { origin: url.origin, host: url.hostname }
    return site
  })
