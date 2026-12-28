import { constants, verify } from "node:crypto"
import { verifyCertificateChain } from "./certificates"
import { VerificationError, decodeBase64, decodeUtf8, publicKey, requireEvidence, sha256 } from "./encoding"
import { type MaaTrust, readBundle, readMaaClaims, readMaaHeader, readManifest, readRuntimeData, readSignedManifest } from "./schema"
import { type SnpReport, firmwareWarnings, readSnpReport, verifySnpReport } from "./snp"

export interface AttestationResult {
  status: "pass" | "warn" | "fail"
  tier?: "Endorsed" | "Attested"
  message: string
  warnings: string[]
}

export interface AttestationVerification {
  readonly result: AttestationResult
  readonly proxyCaSha256?: string | undefined
}

export interface ExpectedAttestationBindings {
  challenge?: string | undefined
  proxyCaSha256?: string | undefined
  settingsSha256?: string | undefined
  vaultTlsSpkiSha256?: string | undefined
  uiTlsSpkiSha256?: string | undefined
  observedVaultTlsSpkiSha256?: string | undefined
  live?: boolean | undefined
  /**
   * Internal pre-enrollment mode: requires `proxy_ca_sha256` to be present in AWS
   * `REPORT_DATA` and returns its verified value so the caller can pin it against
   * the enrollment admission before writing any local state.
   */
  deferProxyCaPin?: boolean | undefined
}

export type AttestationProvider = "aws" | "azure"
export type RuntimeBindingKey =
  | "proxy_ca_sha256"
  | "settings_sha256"
  | "vault_tls_spki_sha256"
  | "ui_tls_spki_sha256"

const ALL_RUNTIME_BINDINGS: ReadonlyArray<RuntimeBindingKey> = [
  "proxy_ca_sha256",
  "settings_sha256",
  "vault_tls_spki_sha256",
  "ui_tls_spki_sha256",
]

export const REQUIRED_RUNTIME_BINDINGS: Record<AttestationProvider, ReadonlyArray<RuntimeBindingKey>> = {
  aws: ALL_RUNTIME_BINDINGS,
  azure: ALL_RUNTIME_BINDINGS,
}

export const isLowerHex64 = (value: string) => /^[0-9a-f]{64}$/.test(value)
export const isValidAttestationNonce = (value: string) => /^[A-Za-z0-9._~-]{1,128}$/.test(value)

function verifyRuntimeBindings(
  provider: AttestationProvider,
  bundleNonce: string,
  runtime: {
    nonce: string
    proxy_ca_sha256?: string
    settings_sha256?: string
    vault_tls_spki_sha256?: string
    ui_tls_spki_sha256?: string
  },
  expected?: ExpectedAttestationBindings,
): void {
  if (expected?.live === true) {
    requireEvidence(expected.challenge !== undefined, "Live attestation requires a caller-generated challenge.")
    requireEvidence(
      expected.observedVaultTlsSpkiSha256 !== undefined,
      "Live attestation requires the observed vault_tls_spki_sha256 digest.",
    )
  }
  if (expected?.challenge !== undefined) {
    requireEvidence(isValidAttestationNonce(expected.challenge), "Expected challenge must be 1 to 128 URL-safe characters.")
    requireEvidence(
      bundleNonce === expected.challenge && runtime.nonce === expected.challenge,
      "Attestation bundle nonce does not match the expected challenge.",
    )
  }
  if (expected?.observedVaultTlsSpkiSha256 !== undefined) {
    requireEvidence(
      isLowerHex64(expected.observedVaultTlsSpkiSha256),
      "Observed vault_tls_spki_sha256 must be a 64-character lowercase hex SHA-256 digest.",
    )
    if (expected.vaultTlsSpkiSha256 !== undefined) {
      requireEvidence(
        isLowerHex64(expected.vaultTlsSpkiSha256),
        "Expected vault_tls_spki_sha256 must be a 64-character lowercase hex SHA-256 digest.",
      )
      requireEvidence(
        expected.observedVaultTlsSpkiSha256 === expected.vaultTlsSpkiSha256,
        "Live vault TLS leaf SPKI does not match the expected vault_tls_spki_sha256 digest.",
      )
    }
  }
  const expectedVaultSpki = expected?.vaultTlsSpkiSha256 ?? expected?.observedVaultTlsSpkiSha256
  const fieldByKey: Record<
    RuntimeBindingKey,
    {
      actual: string | undefined
      want: string | undefined
      deferred?: boolean
    }
  > = {
    proxy_ca_sha256: {
      actual: runtime.proxy_ca_sha256,
      want: expected?.proxyCaSha256,
      deferred: expected?.deferProxyCaPin === true && expected.proxyCaSha256 === undefined,
    },
    settings_sha256: { actual: runtime.settings_sha256, want: expected?.settingsSha256 },
    vault_tls_spki_sha256: { actual: runtime.vault_tls_spki_sha256, want: expectedVaultSpki },
    ui_tls_spki_sha256: { actual: runtime.ui_tls_spki_sha256, want: expected?.uiTlsSpkiSha256 },
  }
  const required = REQUIRED_RUNTIME_BINDINGS[provider]
  const providerLabel = provider === "aws" ? "AWS" : "Azure"
  for (const name of required) {
    const field = fieldByKey[name]
    requireEvidence(field.actual !== undefined, `SNP runtime data is missing required ${name} binding.`)
    if (field.deferred !== true) {
      requireEvidence(field.want !== undefined, `${providerLabel} attestation verification requires an expected ${name} digest.`)
    }
  }
  for (const name of ALL_RUNTIME_BINDINGS) {
    const field = fieldByKey[name]
    if (field.want !== undefined) {
      requireEvidence(isLowerHex64(field.want), `Expected ${name} must be a 64-character lowercase hex SHA-256 digest.`)
      requireEvidence(field.actual === field.want, `SNP runtime data ${name} does not match the expected digest.`)
    }
  }
}

function manifestTime(value: string): number {
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,3}))?Z$/.exec(value)
  requireEvidence(match, "Release manifest date must use UTC ISO format.")
  const instant = Date.parse(value)
  const millis = (match[2] ?? "").padEnd(3, "0")
  requireEvidence(Number.isFinite(instant) && new Date(instant).toISOString() === `${match[1]}.${millis}Z`, "Release manifest date is invalid.")
  return instant
}

function verifyManifest(json: string, now: number) {
  const manifest = readSignedManifest(json)
  const pin = process.env.SCRO_ATTEST_MANIFEST_KEY_SHA256
  requireEvidence(pin && /^[0-9a-f]{64}$/.test(pin), "Set SCRO_ATTEST_MANIFEST_KEY_SHA256 to the trusted release signing key's SHA-256 SPKI digest.")
  const spki = decodeBase64(manifest.publicKey, "Release manifest signing key")
  requireEvidence(sha256(spki).toString("hex") === pin, "Release manifest signing key does not match the trusted pin.")
  const key = publicKey(spki, "Release manifest signing key")
  requireEvidence(key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails?.namedCurve === "secp384r1", "Release manifest signing key must be P-384.")
  const payload = decodeBase64(manifest.payload, "Release manifest payload")
  const signature = decodeBase64(manifest.signature, "Release manifest signature")
  requireEvidence(verify("sha384", payload, key, signature), "Release manifest signature is invalid.")
  const decoded = readManifest(decodeUtf8(payload, "Release manifest payload"))
  const issuedAt = manifestTime(decoded.issuedAt)
  const expiresAt = manifestTime(decoded.expiresAt)
  requireEvidence(issuedAt < expiresAt && issuedAt <= now && now < expiresAt, "Release manifest is expired or outside its validity period.")
  return decoded
}

function verifyMaaToken(token: string, trust: MaaTrust, report: SnpReport, now: number): void {
  const [encodedHeader, encodedClaims, encodedSignature, ...extra] = token.split(".")
  requireEvidence(encodedHeader && encodedClaims && encodedSignature && extra.length === 0, "Azure MAA token must be a compact signed JWT.")
  const header = readMaaHeader(decodeUtf8(decodeBase64(encodedHeader, "Azure MAA token header", "base64url"), "Azure MAA token header"))
  requireEvidence(header.kid === trust.keyId && header.crit === undefined && header.b64 === undefined, "Azure MAA token header does not match the trusted signing key or uses unsupported extensions.")
  const key = publicKey(decodeBase64(trust.publicKey, "Azure MAA signing key"), "Azure MAA signing key")
  requireEvidence(key.asymmetricKeyType === "rsa" && (key.asymmetricKeyDetails?.modulusLength ?? 0) >= 2048, "Azure MAA signing key must be RSA with at least 2048 bits.")
  const signature = decodeBase64(encodedSignature, "Azure MAA token signature", "base64url")
  requireEvidence(
    verify("sha256", Buffer.from(`${encodedHeader}.${encodedClaims}`, "ascii"), { key, padding: constants.RSA_PKCS1_PADDING }, signature),
    "Azure MAA token signature is invalid.",
  )
  const claims = readMaaClaims(decodeUtf8(decodeBase64(encodedClaims, "Azure MAA token claims", "base64url"), "Azure MAA token claims"))
  requireEvidence(claims.iss === trust.issuer, "Azure MAA token issuer does not match the release.")
  const nowSeconds = Math.floor(now / 1000)
  requireEvidence(0 <= claims.iat && 0 <= claims.nbf && claims.iat <= nowSeconds && claims.nbf <= nowSeconds && nowSeconds < claims.exp, "Azure MAA token is expired or outside its validity period.")
  requireEvidence(
    claims["x-ms-sevsnpvm-hostdata"] === report.hostData.toString("hex") &&
      claims["x-ms-sevsnpvm-launchmeasurement"] === report.measurement.toString("hex") &&
      claims["x-ms-sevsnpvm-uvm-endorsement"]["x-ms-sevsnpvm-launchmeasurement"] === report.measurement.toString("hex") &&
      claims["x-ms-sevsnpvm-reportdata"] === report.reportData.toString("hex") &&
      claims["x-ms-sevsnpvm-reportid"] === report.reportId.toString("hex") &&
      claims["x-ms-sevsnpvm-vmpl"] === report.vmpl &&
      claims["x-ms-sevsnpvm-guestsvn"] === report.guestSvn &&
      claims["x-ms-sevsnpvm-bootloader-svn"] === report.reportedTcb.bootloader &&
      claims["x-ms-sevsnpvm-tee-svn"] === report.reportedTcb.tee &&
      claims["x-ms-sevsnpvm-snpfw-svn"] === report.reportedTcb.snp &&
      claims["x-ms-sevsnpvm-microcode-svn"] === report.reportedTcb.microcode,
    "Azure MAA claims do not match the SNP report.",
  )
}

export function verifyAttestationWithBindings(
  bundleJson: string,
  manifestJson: string,
  expected?: ExpectedAttestationBindings,
): AttestationVerification {
  try {
    const now = Date.now()
    const manifest = verifyManifest(manifestJson, now)
    const bundle = readBundle(bundleJson)
    const report = readSnpReport(bundle.report)
    const releases = manifest.releases.filter((release) => release.provider === bundle.provider && release.measurement === report.measurement.toString("hex"))
    requireEvidence(releases.length > 0, "SNP launch measurement is not listed for this provider in the release manifest.")
    const matching = releases.filter((release) => release.hostData === report.hostData.toString("hex"))
    const [release] = matching
    requireEvidence(release && matching.length === 1, "SNP HOST_DATA does not identify a unique release.")
    const leaf = verifyCertificateChain(bundle.certificates, release, now)
    const allowedCspIds =
      release.provider === "aws"
        ? "cspIds" in release
          ? release.cspIds
          : [release.cspId]
        : undefined
    verifySnpReport(report, leaf, release.product, allowedCspIds)

    const runtimeData = decodeBase64(bundle.runtimeData, "SNP runtime data")
    const expectedReportData = Buffer.concat([sha256(runtimeData), Buffer.alloc(32)])
    requireEvidence(report.reportData.equals(expectedReportData), "SNP REPORT_DATA does not bind the bundle's runtime data.")
    const runtime = readRuntimeData(decodeUtf8(runtimeData, "SNP runtime data"))
    requireEvidence(runtime.nonce === bundle.nonce, "Bundle nonce does not match the SNP runtime nonce.")
    verifyRuntimeBindings(bundle.provider, bundle.nonce, runtime, expected)

    if (bundle.provider === "azure") {
      requireEvidence(release.provider === "azure", "Release is missing Azure MAA trust.")
      const policy = decodeBase64(bundle.ccePolicy, "Azure CCE policy")
      requireEvidence(sha256(policy).equals(report.hostData), "Azure CCE policy hash does not match SNP HOST_DATA.")
      verifyMaaToken(bundle.maaToken, release.maa, report, now)
    }

    const warnings = firmwareWarnings(report, release.product)
    const caveat =
      expected?.live === true
        ? "Freshness was verified against a live challenge; certificate revocation is unverified."
        : expected?.challenge !== undefined
          ? "Challenge matched; offline verification leaves certificate revocation unverified."
          : "Offline verification leaves freshness and certificate revocation unverified."
    const status = warnings.length > 0 ? "warn" : "pass"
    if (bundle.provider === "azure") {
      return {
        result: {
          status,
          tier: "Endorsed",
          message: `Verified the AMD SEV-SNP report and Microsoft's endorsement of the Azure utility VM. Chip provenance relies on Microsoft. ${caveat}`,
          warnings,
        },
        ...(runtime.proxy_ca_sha256 === undefined ? {} : { proxyCaSha256: runtime.proxy_ca_sha256 }),
      }
    }
    return {
      result: {
        status,
        tier: "Attested",
        message: `Verified the AMD SEV-SNP report and VLEK certificate chain. The VLEK certificate's signed provider ID matches the AWS identity in the release manifest. ${caveat}`,
        warnings,
      },
      ...(runtime.proxy_ca_sha256 === undefined ? {} : { proxyCaSha256: runtime.proxy_ca_sha256 }),
    }
  } catch (error) {
    const message = error instanceof VerificationError ? error.message : "Attestation evidence could not be verified."
    return { result: { status: "fail", message, warnings: [] } }
  }
}

export function verifyAttestation(
  bundleJson: string,
  manifestJson: string,
  expected?: Omit<ExpectedAttestationBindings, "deferProxyCaPin">,
): AttestationResult {
  return verifyAttestationWithBindings(bundleJson, manifestJson, expected).result
}
