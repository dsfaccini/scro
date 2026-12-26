import { X509Certificate, randomBytes } from "node:crypto"
import { request as httpsRequest } from "node:https"
import { isIP } from "node:net"
import { TLSSocket, connect as connectTls, type DetailedPeerCertificate } from "node:tls"
import { Context, Effect, Layer, Option, Schema } from "effect"
import { VerificationError, sha256 } from "./encoding"
import {
  type AttestationResult,
  type AttestationVerification,
  isLowerHex64,
  isValidAttestationNonce,
  verifyAttestationWithBindings,
} from "./verify"

const requestTimeoutMillis = 15_000
const probeTimeoutMillis = 10_000
const maxBundleResponseBytes = 256 * 1024

const ApiErrorBody = Schema.Struct({
  error: Schema.optionalKey(Schema.String),
  message: Schema.optionalKey(Schema.String),
})

export interface LiveBundleResponse {
  readonly bundleJson: string
  readonly vaultTlsSpkiSha256: string
}

export interface LiveAttestationTransportOptions {
  readonly ca?: ReadonlyArray<string | Buffer> | undefined
  readonly generateChallenge?: (() => string) | undefined
}

export interface LiveAttestationInput {
  readonly vaultUrl: string
  readonly manifestJson: string
  readonly uiUrl?: string | undefined
  readonly proxyEndpoint?: { readonly host: string; readonly port: number } | undefined
  readonly proxyCaSha256?: string | undefined
  readonly settingsSha256?: string | undefined
  readonly vaultTlsSpkiSha256?: string | undefined
  readonly uiTlsSpkiSha256?: string | undefined
}

export interface SetupAttestationOptions {
  readonly vaultUrl: string
  readonly manifestJson: string
  readonly uiUrl?: string | undefined
  readonly settingsSha256?: string | undefined
  readonly vaultTlsSpkiSha256?: string | undefined
  readonly uiTlsSpkiSha256?: string | undefined
}

export const generateAttestationChallenge = (): string => randomBytes(32).toString("base64url")

/** Strips RFC 3986 brackets around IPv6 literals from `URL.hostname`. */
const bareHost = (hostname: string): string =>
  hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname

/** Parses a strict `https://` origin (no credentials, path, query or hash). */
export const parseAttestationHttpsOrigin = (raw: string, label: string): URL => {
  let parsed: URL
  try {
    parsed = new URL(raw)
  } catch {
    throw new VerificationError(`${label} must be a valid https:// origin URL.`)
  }
  if (parsed.protocol !== "https:") {
    throw new VerificationError(`${label} must use https:// so the peer TLS leaf SPKI can be verified.`)
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new VerificationError(`${label} must not include credentials.`)
  }
  if ((parsed.pathname !== "" && parsed.pathname !== "/") || parsed.search !== "" || parsed.hash !== "") {
    throw new VerificationError(`${label} must be an origin URL without a path, query string, or fragment.`)
  }
  return parsed
}

/** Parses `HOST:PORT` (or `[IPv6]:PORT`), rejecting schemes, paths, and credentials. */
export const parseAttestationProxyHostPort = (raw: string, label = "--proxy"): { readonly host: string; readonly port: number } => {
  const trimmed = raw.trim()
  if (trimmed === "" || trimmed.includes("://") || trimmed.includes("@") || trimmed.includes("/") || /\s/.test(trimmed)) {
    throw new VerificationError(`${label} must be HOST:PORT without a scheme, path, or credentials.`)
  }
  let host: string
  let portText: string
  if (trimmed.startsWith("[")) {
    const close = trimmed.indexOf("]")
    if (close <= 1 || trimmed[close + 1] !== ":") {
      throw new VerificationError(`${label} must be [IPv6]:PORT, such as [::1]:8080.`)
    }
    host = trimmed.slice(1, close)
    portText = trimmed.slice(close + 2)
    if (isIP(host) !== 6) {
      throw new VerificationError(`${label} contains an invalid IPv6 host.`)
    }
  } else {
    const colon = trimmed.lastIndexOf(":")
    if (colon <= 0) {
      throw new VerificationError(`${label} must be HOST:PORT, such as proxy.example:8080.`)
    }
    host = trimmed.slice(0, colon)
    portText = trimmed.slice(colon + 1)
    if (host.includes(":") || !/^[A-Za-z0-9.-]{1,253}$/.test(host)) {
      throw new VerificationError(`${label} contains an invalid host.`)
    }
  }
  if (!/^\d{1,5}$/.test(portText)) {
    throw new VerificationError(`${label} port must be an integer between 1 and 65535.`)
  }
  const port = Number(portText)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new VerificationError(`${label} port must be an integer between 1 and 65535.`)
  }
  return { host, port }
}

const spkiSha256OfDer = (der: Buffer, label: string): string => {
  try {
    const cert = new X509Certificate(der)
    const spki = cert.publicKey.export({ format: "der", type: "spki" })
    return sha256(spki).toString("hex")
  } catch {
    throw new VerificationError(`${label} presented an unreadable TLS leaf certificate.`)
  }
}

const peerLeafSpkiSha256 = (socket: TLSSocket, label: string): string => {
  if (!socket.authorized) {
    throw new VerificationError(`${label} TLS certificate could not be verified: ${socket.authorizationError?.message ?? "untrusted peer"}.`)
  }
  const cert = socket.getPeerCertificate(false)
  if (!Buffer.isBuffer(cert.raw) || cert.raw.length === 0) {
    throw new VerificationError(`${label} did not present a TLS leaf certificate.`)
  }
  return spkiSha256OfDer(cert.raw, label)
}

const issuerOf = (leaf: DetailedPeerCertificate): DetailedPeerCertificate | undefined => {
  const issuer = leaf.issuerCertificate
  if (issuer === undefined || !Buffer.isBuffer(issuer.raw) || issuer.raw.length === 0) return undefined
  return issuer
}

const formatHttpError = (status: number, bodyText: string, retryAfter: string | undefined): string => {
  const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(ApiErrorBody))(bodyText)
  const rawDetail =
    decoded._tag === "Some" && decoded.value.message !== undefined && decoded.value.message.trim() !== ""
      ? decoded.value.message
      : bodyText
  const detail = rawDetail.trim().slice(0, 200)
  if (status === 429) {
    const wait = retryAfter !== undefined && /^\d+$/.test(retryAfter.trim()) ? ` Retry after ${retryAfter.trim()}s.` : ""
    return `Attestation endpoint rate-limited the request (HTTP 429)${detail !== "" ? `: ${detail}` : ""}.${wait}`
  }
  if (status >= 300 && status < 400) {
    return `Attestation endpoint returned HTTP ${status} redirect; redirects are refused during attestation verification.`
  }
  return `Attestation endpoint returned HTTP ${status}${detail !== "" ? `: ${detail}` : ""}.`
}

const fetchLiveBundle = (
  vaultUrl: string,
  challenge: string,
  ca?: ReadonlyArray<string | Buffer>,
): Effect.Effect<LiveBundleResponse, VerificationError> =>
  Effect.callback<LiveBundleResponse, VerificationError>((resume) => {
    let parsed: URL
    try {
      parsed = parseAttestationHttpsOrigin(vaultUrl, "Vault origin")
    } catch (error) {
      resume(
        Effect.fail(
          error instanceof VerificationError ? error : new VerificationError("Vault origin must be a valid https:// URL."),
        ),
      )
      return
    }
    if (!isValidAttestationNonce(challenge)) {
      resume(Effect.fail(new VerificationError("Attestation challenge must be 1 to 128 URL-safe characters.")))
      return
    }

    const host = bareHost(parsed.hostname)
    const port = parsed.port === "" ? 443 : Number(parsed.port)
    let settled = false
    let observedSpki: string | undefined
    const finish = (outcome: Effect.Effect<LiveBundleResponse, VerificationError>) => {
      if (settled) return
      settled = true
      clearTimeout(deadline)
      resume(outcome)
    }

    const req = httpsRequest(
      {
        host,
        port,
        path: `/v1/attestation?nonce=${encodeURIComponent(challenge)}`,
        method: "GET",
        ...(isIP(host) === 0 ? { servername: host } : {}),
        ...(ca === undefined ? {} : { ca: [...ca] }),
        rejectUnauthorized: true,
        agent: false,
        headers: {
          host: parsed.host,
          accept: "application/json",
          connection: "close",
        },
        timeout: requestTimeoutMillis,
      },
      (res) => {
        if (observedSpki === undefined && res.socket instanceof TLSSocket) {
          try {
            observedSpki = peerLeafSpkiSha256(res.socket, "Vault origin")
          } catch (error) {
            res.destroy()
            finish(
              Effect.fail(
                error instanceof VerificationError
                  ? error
                  : new VerificationError("Could not read vault TLS leaf SPKI."),
              ),
            )
            return
          }
        }
        const chunks: Array<Buffer> = []
        let total = 0
        let ended = false
        res.on("data", (chunk: Buffer) => {
          total += chunk.length
          if (total > maxBundleResponseBytes) {
            req.destroy()
            finish(Effect.fail(new VerificationError("Attestation response exceeded the maximum allowed size.")))
            return
          }
          chunks.push(chunk)
        })
        res.on("end", () => {
          ended = true
          const status = res.statusCode ?? 0
          const text = Buffer.concat(chunks).toString("utf8")
          if (status !== 200) {
            const retryHeader = res.headers["retry-after"]
            const retryAfter = typeof retryHeader === "string" ? retryHeader : undefined
            finish(Effect.fail(new VerificationError(formatHttpError(status, text, retryAfter))))
            return
          }
          if (observedSpki === undefined) {
            finish(Effect.fail(new VerificationError("Could not verify vault TLS peer leaf SPKI.")))
            return
          }
          finish(Effect.succeed({ bundleJson: text, vaultTlsSpkiSha256: observedSpki }))
        })
        res.on("close", () => {
          if (!ended) {
            finish(Effect.fail(new VerificationError(`Attestation response from ${parsed.origin} closed prematurely.`)))
          }
        })
        res.on("error", (error: Error) => {
          finish(Effect.fail(new VerificationError(`Could not read attestation response from ${parsed.origin}: ${error.message}`)))
        })
      },
    )

    const deadline = setTimeout(() => {
      req.destroy()
      finish(Effect.fail(new VerificationError(`Attestation request to ${parsed.origin} timed out.`)))
    }, requestTimeoutMillis)

    req.on("socket", (socket) => {
      if (socket instanceof TLSSocket) {
        socket.once("secureConnect", () => {
          try {
            observedSpki = peerLeafSpkiSha256(socket, "Vault origin")
          } catch (error) {
            req.destroy()
            finish(
              Effect.fail(
                error instanceof VerificationError
                  ? error
                  : new VerificationError("Could not read vault TLS leaf SPKI."),
              ),
            )
          }
        })
      }
    })
    req.on("timeout", () => {
      req.destroy()
      finish(Effect.fail(new VerificationError(`Attestation request to ${parsed.origin} timed out.`)))
    })
    req.on("error", (error: Error) => {
      finish(Effect.fail(new VerificationError(`Could not reach ${parsed.origin} for attestation: ${error.message}`)))
    })
    req.end()
    return Effect.sync(() => {
      settled = true
      clearTimeout(deadline)
      req.destroy()
    })
  })

const probeTlsLeafSpki = (
  url: string,
  label: string,
  ca?: ReadonlyArray<string | Buffer>,
): Effect.Effect<string, VerificationError> =>
  Effect.callback<string, VerificationError>((resume) => {
    let parsed: URL
    try {
      parsed = parseAttestationHttpsOrigin(url, label)
    } catch (error) {
      resume(
        Effect.fail(
          error instanceof VerificationError ? error : new VerificationError(`${label} must be a valid https:// URL.`),
        ),
      )
      return
    }
    const host = bareHost(parsed.hostname)
    const port = parsed.port === "" ? 443 : Number(parsed.port)
    let settled = false
    const finish = (outcome: Effect.Effect<string, VerificationError>) => {
      if (settled) return
      settled = true
      clearTimeout(deadline)
      socket.destroy()
      resume(outcome)
    }
    const socket = connectTls({
      host,
      port,
      ...(isIP(host) === 0 ? { servername: host } : {}),
      ...(ca === undefined ? {} : { ca: [...ca] }),
      rejectUnauthorized: true,
      ALPNProtocols: ["http/1.1"],
    })
    const deadline = setTimeout(
      () =>
        finish(
          Effect.fail(
            new VerificationError(`${label} at ${parsed.origin} did not finish TLS within ${probeTimeoutMillis / 1000}s.`),
          ),
        ),
      probeTimeoutMillis,
    )
    socket.setTimeout(probeTimeoutMillis, () =>
      finish(Effect.fail(new VerificationError(`${label} at ${parsed.origin} did not finish TLS within ${probeTimeoutMillis / 1000}s.`))),
    )
    socket.on("error", (error: Error) =>
      finish(Effect.fail(new VerificationError(`Could not verify TLS peer for ${label} at ${parsed.origin}: ${error.message}`))),
    )
    socket.on("secureConnect", () => {
      try {
        finish(Effect.succeed(peerLeafSpkiSha256(socket, label)))
      } catch (error) {
        finish(
          Effect.fail(
            error instanceof VerificationError
              ? error
              : new VerificationError(`Could not read TLS leaf SPKI for ${label}.`),
          ),
        )
      }
    })
    return Effect.sync(() => {
      settled = true
      clearTimeout(deadline)
      socket.destroy()
    })
  })

const isWithinCertValidity = (cert: X509Certificate, now: number): boolean => {
  const from = Date.parse(cert.validFrom)
  const to = Date.parse(cert.validTo)
  return Number.isFinite(from) && Number.isFinite(to) && from <= now && now <= to
}

const probeProxyCaSha256 = (host: string, port: number): Effect.Effect<string, VerificationError> =>
  Effect.callback<string, VerificationError>((resume) => {
    const where = `${host}:${port}`
    let settled = false
    const finish = (outcome: Effect.Effect<string, VerificationError>) => {
      if (settled) return
      settled = true
      clearTimeout(deadline)
      socket.destroy()
      resume(outcome)
    }
    const socket = connectTls({
      host,
      port,
      ...(isIP(host) === 0 ? { servername: host } : {}),
      // The proxy listener uses its self-signed proxy CA; we verify leaf->CA linkage,
      // issuer, roles, validity, and host/IP here, then bind CA DER SHA-256 to REPORT_DATA.
      rejectUnauthorized: false,
      ALPNProtocols: ["http/1.1"],
    })
    const deadline = setTimeout(
      () =>
        finish(
          Effect.fail(new VerificationError(`Proxy listener at ${where} did not finish TLS within ${probeTimeoutMillis / 1000}s.`)),
        ),
      probeTimeoutMillis,
    )
    socket.setTimeout(probeTimeoutMillis, () =>
      finish(Effect.fail(new VerificationError(`Proxy listener at ${where} did not finish TLS within ${probeTimeoutMillis / 1000}s.`))),
    )
    socket.on("error", (error: Error) =>
      finish(Effect.fail(new VerificationError(`Could not reach proxy listener at ${where}: ${error.message}`))),
    )
    socket.on("secureConnect", () => {
      const leaf = socket.getPeerCertificate(true)
      if (!Buffer.isBuffer(leaf.raw) || leaf.raw.length === 0) {
        return finish(Effect.fail(new VerificationError(`Proxy listener at ${where} sent no TLS certificate.`)))
      }
      const issuer = issuerOf(leaf)
      if (issuer === undefined || issuer.raw.equals(leaf.raw)) {
        return finish(Effect.fail(new VerificationError(`Proxy listener at ${where} sent no proxy CA after its leaf certificate.`)))
      }
      try {
        const ca = new X509Certificate(issuer.raw)
        const cert = new X509Certificate(leaf.raw)
        const now = Date.now()
        const named = isIP(host) === 0 ? cert.checkHost(host) !== undefined : cert.checkIP(host) !== undefined
        if (!ca.ca || cert.ca || !cert.checkIssued(ca) || !cert.verify(ca.publicKey) || !named) {
          return finish(
            Effect.fail(
              new VerificationError(`Proxy listener at ${where} sent a certificate that its CA did not issue for ${host}.`),
            ),
          )
        }
        if (!isWithinCertValidity(ca, now) || !isWithinCertValidity(cert, now)) {
          return finish(
            Effect.fail(
              new VerificationError(`Proxy listener at ${where} sent an expired or not-yet-valid certificate chain.`),
            ),
          )
        }
        finish(Effect.succeed(sha256(issuer.raw).toString("hex")))
      } catch {
        finish(Effect.fail(new VerificationError(`Proxy listener at ${where} sent an unreadable certificate chain.`)))
      }
    })
    return Effect.sync(() => {
      settled = true
      clearTimeout(deadline)
      socket.destroy()
    })
  })

export const makeLiveAttestationTransport = (options: LiveAttestationTransportOptions = {}) =>
  AttestationTransport.of({
    generateChallenge: options.generateChallenge ?? generateAttestationChallenge,
    fetchBundle: (vaultUrl, challenge) => fetchLiveBundle(vaultUrl, challenge, options.ca),
    probeTlsLeafSpki: (url, label) => probeTlsLeafSpki(url, label, options.ca),
    probeProxyCaSha256,
  })

export class AttestationTransport extends Context.Service<
  AttestationTransport,
  {
    readonly generateChallenge: () => string
    readonly fetchBundle: (vaultUrl: string, challenge: string) => Effect.Effect<LiveBundleResponse, VerificationError>
    readonly probeTlsLeafSpki: (url: string, label: string) => Effect.Effect<string, VerificationError>
    readonly probeProxyCaSha256: (host: string, port: number) => Effect.Effect<string, VerificationError>
  }
>()("@scro/cli/attestation/AttestationTransport") {
  static readonly layer = Layer.sync(AttestationTransport, () => makeLiveAttestationTransport())
}

const requireHexIfSet = (value: string | undefined, name: string): Effect.Effect<void, VerificationError> =>
  value !== undefined && !isLowerHex64(value)
    ? Effect.fail(new VerificationError(`Expected ${name} must be a 64-character lowercase hex SHA-256 digest.`))
    : Effect.void

const tryParseOrigin = (raw: string, label: string): Effect.Effect<URL, VerificationError> =>
  Effect.try({
    try: () => parseAttestationHttpsOrigin(raw, label),
    catch: (error) =>
      error instanceof VerificationError ? error : new VerificationError(`${label} must be a valid https:// origin URL.`),
  })

const runLiveAttestation = (
  input: LiveAttestationInput,
  deferProxyCaPin: boolean,
): Effect.Effect<AttestationVerification> =>
  Effect.gen(function* () {
    const transport = Option.getOrElse(
      yield* Effect.serviceOption(AttestationTransport),
      () => makeLiveAttestationTransport(),
    )
    const vaultOrigin = (yield* tryParseOrigin(input.vaultUrl, "Vault origin")).origin
    const uiOrigin = input.uiUrl === undefined ? undefined : (yield* tryParseOrigin(input.uiUrl, "UI origin")).origin
    yield* requireHexIfSet(input.proxyCaSha256, "proxy_ca_sha256")
    yield* requireHexIfSet(input.settingsSha256, "settings_sha256")
    yield* requireHexIfSet(input.vaultTlsSpkiSha256, "vault_tls_spki_sha256")
    yield* requireHexIfSet(input.uiTlsSpkiSha256, "ui_tls_spki_sha256")

    const challenge = transport.generateChallenge()
    if (!isValidAttestationNonce(challenge)) {
      return yield* Effect.fail(new VerificationError("Generated attestation challenge is invalid."))
    }

    const fetched = yield* transport.fetchBundle(vaultOrigin, challenge)
    if (!isLowerHex64(fetched.vaultTlsSpkiSha256)) {
      return yield* Effect.fail(new VerificationError("Observed vault_tls_spki_sha256 is not a valid SHA-256 digest."))
    }
    if (input.vaultTlsSpkiSha256 !== undefined && fetched.vaultTlsSpkiSha256 !== input.vaultTlsSpkiSha256) {
      return yield* Effect.fail(
        new VerificationError("Live vault TLS leaf SPKI does not match the expected vault_tls_spki_sha256 digest."),
      )
    }

    let resolvedUiSpki = input.uiTlsSpkiSha256
    if (uiOrigin !== undefined) {
      const observedUiSpki = yield* transport.probeTlsLeafSpki(uiOrigin, "UI origin")
      if (!isLowerHex64(observedUiSpki)) {
        return yield* Effect.fail(new VerificationError("Observed ui_tls_spki_sha256 is not a valid SHA-256 digest."))
      }
      if (input.uiTlsSpkiSha256 !== undefined && observedUiSpki !== input.uiTlsSpkiSha256) {
        return yield* Effect.fail(
          new VerificationError("Live UI TLS leaf SPKI does not match the expected ui_tls_spki_sha256 digest."),
        )
      }
      resolvedUiSpki = observedUiSpki
    }

    let resolvedProxyCa = input.proxyCaSha256
    if (input.proxyEndpoint !== undefined) {
      const observedProxyCa = yield* transport.probeProxyCaSha256(input.proxyEndpoint.host, input.proxyEndpoint.port)
      if (!isLowerHex64(observedProxyCa)) {
        return yield* Effect.fail(new VerificationError("Observed proxy_ca_sha256 is not a valid SHA-256 digest."))
      }
      if (input.proxyCaSha256 !== undefined && observedProxyCa !== input.proxyCaSha256) {
        return yield* Effect.fail(
          new VerificationError("Live proxy listener CA does not match the expected proxy_ca_sha256 digest."),
        )
      }
      resolvedProxyCa = observedProxyCa
    }

    return verifyAttestationWithBindings(fetched.bundleJson, input.manifestJson, {
      challenge,
      live: true,
      observedVaultTlsSpkiSha256: fetched.vaultTlsSpkiSha256,
      vaultTlsSpkiSha256: input.vaultTlsSpkiSha256,
      uiTlsSpkiSha256: resolvedUiSpki,
      proxyCaSha256: resolvedProxyCa,
      settingsSha256: input.settingsSha256,
      ...(deferProxyCaPin ? { deferProxyCaPin: true } : {}),
    })
  }).pipe(
    Effect.catch((error: unknown) =>
      Effect.succeed<AttestationVerification>({
        result: {
          status: "fail",
          message: error instanceof VerificationError ? error.message : "Live attestation evidence could not be verified.",
          warnings: [],
        },
      }),
    ),
  )

export const verifyLiveAttestation = (
  input: LiveAttestationInput,
): Effect.Effect<AttestationResult> => Effect.map(runLiveAttestation(input, false), (verified) => verified.result)

/**
 * Pre-enrollment live attestation for `--enroll --vault <origin>` before a machine offer is opened.
 * Verifies the manifest, SNP report, cert chain, live challenge, Vault/UI TLS leaf SPKIs, and
 * `settings_sha256`, and returns the SNP-bound `proxy_ca_sha256` to pin against enrollment admission.
 */
export const verifyPreEnrollAttestation = (
  input: SetupAttestationOptions,
): Effect.Effect<AttestationVerification> => runLiveAttestation(input, true)
