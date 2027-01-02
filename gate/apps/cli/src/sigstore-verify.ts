/**
 * Offline Sigstore bundle (v0.1 / v0.2 / v0.3) cryptographic verifier using
 * `node:crypto` and an embedded Sigstore Public Good trust root.
 *
 * Security invariants:
 * - Zero external binaries (`cosign` not required) and zero network / TUF fetches.
 * - Rejects oversized, malformed, or ambiguous bundles (fail closed).
 * - Verifies the Fulcio X.509 leaf certificate chains to a pinned Fulcio root
 *   CA (with CA BasicConstraints, signature verification, and validity window
 *   checked at the Rekor `integratedTime`, never wall clock alone).
 * - Verifies Extended Key Usage includes Code Signing (`1.3.6.1.5.5.7.3.3`)
 *   when present, exact single SAN URI matches the expected GitHub Actions
 *   workflow ref identity, and Fulcio OIDC issuer extension(s)
 *   (`1.3.6.1.4.1.57264.1.1` / `1.3.6.1.4.1.57264.1.8`) equal the expected
 *   issuer.
 * - Verifies the message signature over the raw artifact bytes (and optional
 *   `messageDigest` in constant time).
 * - Verifies at least one Rekor transparency log entry from a pinned tlog key
 *   binds to the exact artifact SHA-256, signature bytes, and leaf certificate
 *   DER, with a valid Rekor SET (`inclusionPromise.signedEntryTimestamp`) and,
 *   whenever present, a valid RFC 6962 Merkle `inclusionProof` + signed
 *   checkpoint envelope.
 */
import { createHash, createPublicKey, timingSafeEqual, verify, X509Certificate } from "node:crypto"

export const MAX_SIGSTORE_BUNDLE_BYTES = 128 * 1024
export const SIGSTORE_GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com"

const BUNDLE_MEDIA_TYPES: ReadonlySet<string> = new Set([
  "application/vnd.dev.sigstore.bundle+json;version=0.1",
  "application/vnd.dev.sigstore.bundle+json;version=0.2",
  "application/vnd.dev.sigstore.bundle.v0.3+json",
])

const OID_KEY_USAGE = "2.5.29.15"
const OID_BASIC_CONSTRAINTS = "2.5.29.19"
const OID_SAN = "2.5.29.17"
const OID_EKU = "2.5.29.37"
const OID_EKU_CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
const OID_FULCIO_ISSUER_V1 = "1.3.6.1.4.1.57264.1.1"
const OID_FULCIO_ISSUER_V2 = "1.3.6.1.4.1.57264.1.8"
const MAX_CHAIN_DEPTH = 4
const ALLOWED_EC_CURVES: ReadonlySet<string> = new Set(["prime256v1", "secp384r1"])

export interface SigstoreTrustedCA {
  readonly uri: string
  /** Base64-free PEM certificates ordered leafward -> root (root last). */
  readonly certChainPem: ReadonlyArray<string>
  readonly validFromMs?: number
  readonly validToMs?: number
}

export interface SigstoreTrustedTlog {
  readonly baseUrl: string
  /** Base64-encoded Rekor `logId.keyId`. */
  readonly logIdBase64: string
  readonly keyDetails: "PKIX_ECDSA_P256_SHA_256" | "PKIX_ED25519"
  readonly publicKeyPem: string
  readonly validFromMs?: number
  readonly validToMs?: number
}

export interface SigstoreTrustedRoot {
  readonly certificateAuthorities: ReadonlyArray<SigstoreTrustedCA>
  readonly tlogs: ReadonlyArray<SigstoreTrustedTlog>
}

/**
 * Embedded Sigstore Public Good trust root sourced from `sigstore/root-signing`
 * commit `54546dd038357c281cc15dbdd974863a48038bb8` (`targets/trusted_root.json`).
 */
export const SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT: SigstoreTrustedRoot = {
  certificateAuthorities: [
    {
      uri: "https://fulcio.sigstore.dev",
      validFromMs: Date.parse("2022-04-13T20:06:15Z"),
      certChainPem: [
        [
          "-----BEGIN CERTIFICATE-----",
          "MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn/UnfaQwCgYIKoZIzj0EAwMwKjEVMBMGA1UE",
          "ChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0yMjA0MTMyMDA2MTVaFw0zMTEw",
          "MDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjEeMBwGA1UEAxMVc2lnc3RvcmUtaW50",
          "ZXJtZWRpYXRlMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE8RVS/ysH+NOvuDZyPIZtilgUF9NlarYp",
          "Ad9HP1vBBH1U5CV77LSS7s0ZiH4nE7Hv7ptS6LvvR/STk798LVgMzLlJ4HeIfF3tHSaexLcYpSAS",
          "r1kS0N/RgBJz/9jWCiXno3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYBBQUHAwMw",
          "EgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU39Ppz1YkEZb5qNjpKFWixi4YZD8wHwYDVR0j",
          "BBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZIzj0EAwMDZwAwZAIwPCsQK4DYiZYDPIaD",
          "i5HFKnfxXx6ASSVmERfsynYBiX2X6SJRnZU84/9DZdnFvvxmAjBOt6QpBlc4J/0DxvkTCqpclvzi",
          "L6BCCPnjdlIB3Pu3BxsPmygUY7Ii2zbdCdliiow=",
          "-----END CERTIFICATE-----",
        ].join("\n"),
        [
          "-----BEGIN CERTIFICATE-----",
          "MIIB9zCCAXygAwIBAgIUALZNAPFdxHPwjeDloDwyYChAO/4wCgYIKoZIzj0EAwMwKjEVMBMGA1UE",
          "ChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0yMTEwMDcxMzU2NTlaFw0zMTEw",
          "MDUxMzU2NThaMCoxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjERMA8GA1UEAxMIc2lnc3RvcmUwdjAQ",
          "BgcqhkjOPQIBBgUrgQQAIgNiAAT7XeFT4rb3PQGwS4IajtLk3/OlnpgangaBclYpsYBr5i+4ynB0",
          "7ceb3LP0OIOZdxexX69c5iVuyJRQ+Hz05yi+UF3uBWAlHpiS5sh0+H2GHE7SXrk1EC5m1Tr19L9g",
          "g92jYzBhMA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBRYwB5fkUWl",
          "Zql6zJChkyLQKsXF+jAfBgNVHSMEGDAWgBRYwB5fkUWlZql6zJChkyLQKsXF+jAKBggqhkjOPQQD",
          "AwNpADBmAjEAj1nHeXZp+13NWBNa+EDsDP8G1WWg1tCMWP/WHPqpaVo0jhsweNFZgSs0eE7wYI4q",
          "AjEA2WB9ot98sIkoF3vZYdd3/VtWB5b9TNMea7Ix/stJ5TfcLLeABLE4BNJOsQ4vnBHJ",
          "-----END CERTIFICATE-----",
        ].join("\n"),
      ],
    },
  ],
  tlogs: [
    {
      baseUrl: "https://rekor.sigstore.dev",
      logIdBase64: "wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0=",
      keyDetails: "PKIX_ECDSA_P256_SHA_256",
      validFromMs: Date.parse("2021-01-12T11:53:27Z"),
      publicKeyPem: [
        "-----BEGIN PUBLIC KEY-----",
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwrkBbmLSGtks4L",
        "3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==",
        "-----END PUBLIC KEY-----",
      ].join("\n"),
    },
    {
      baseUrl: "https://log2025-1.rekor.sigstore.dev",
      logIdBase64: "zxGZFVvd0FEmjR8WrFwMdcAJ9vtaY/QXf44Y1wUeP6A=",
      keyDetails: "PKIX_ED25519",
      validFromMs: Date.parse("2025-09-23T00:00:00Z"),
      publicKeyPem: [
        "-----BEGIN PUBLIC KEY-----",
        "MCowBQYDK2VwAyEAt8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244=",
        "-----END PUBLIC KEY-----",
      ].join("\n"),
    },
  ],
}

export class SigstoreVerifyError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SigstoreVerifyError"
  }
}

export interface VerifySigstoreBundleInput {
  readonly artifact: Uint8Array
  readonly bundleBytes: Uint8Array
  readonly expectedIdentity: string
  readonly expectedIssuer: string
  readonly trustedRoot?: SigstoreTrustedRoot
}

export interface VerifiedSigstoreBundle {
  readonly integratedTimeSec: number
  readonly logIndex: number
  readonly logIdBase64: string
  readonly identity: string
  readonly issuer: string
  readonly mediaType: string
}

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const base64Re = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
const nonNegIntRe = /^(?:0|[1-9][0-9]*)$/
const sha256HexRe = /^[0-9a-f]{64}$/

const decodeBase64Strict = (raw: unknown, label: string): Buffer => {
  if (typeof raw !== "string" || raw.length === 0 || !base64Re.test(raw)) {
    throw new SigstoreVerifyError(`Sigstore bundle field ${label} is not valid base64`)
  }
  const out = Buffer.from(raw, "base64")
  if (out.byteLength === 0) {
    throw new SigstoreVerifyError(`Sigstore bundle field ${label} decoded to empty bytes`)
  }
  return out
}

const parseStrictNonNegInt = (raw: unknown, label: string): number => {
  let num: number
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      throw new SigstoreVerifyError(`Sigstore bundle field ${label} must be a non-negative integer`)
    }
    num = raw
  } else if (typeof raw === "string") {
    if (!nonNegIntRe.test(raw)) {
      throw new SigstoreVerifyError(`Sigstore bundle field ${label} must be a non-negative integer string`)
    }
    num = Number(raw)
    if (!Number.isSafeInteger(num) || num < 0) {
      throw new SigstoreVerifyError(`Sigstore bundle field ${label} is out of safe integer range`)
    }
  } else {
    throw new SigstoreVerifyError(`Sigstore bundle field ${label} must be an integer`)
  }
  return num
}

const bytesEqualConstTime = (a: Uint8Array, b: Uint8Array): boolean => {
  if (a.byteLength !== b.byteLength) return false
  return timingSafeEqual(a, b)
}

interface DerNode {
  readonly tag: number
  readonly contentStart: number
  readonly contentEnd: number
  readonly end: number
}

const readDerNode = (buf: Uint8Array, offset: number, limit: number): DerNode => {
  if (offset >= limit) throw new SigstoreVerifyError("malformed DER: truncated tag")
  const tag = buf[offset]
  if (tag === undefined) throw new SigstoreVerifyError("malformed DER: missing tag byte")
  if ((tag & 0x1f) === 0x1f) throw new SigstoreVerifyError("malformed DER: high-tag-number form unsupported")
  if (offset + 1 >= limit) throw new SigstoreVerifyError("malformed DER: truncated length")
  const lenByte = buf[offset + 1]
  if (lenByte === undefined) throw new SigstoreVerifyError("malformed DER: missing length byte")
  let contentStart = offset + 2
  let length = 0
  if (lenByte < 0x80) {
    length = lenByte
  } else {
    const numOctets = lenByte & 0x7f
    if (numOctets === 0 || numOctets > 4) {
      throw new SigstoreVerifyError("malformed DER: invalid length encoding")
    }
    if (offset + 2 + numOctets > limit) {
      throw new SigstoreVerifyError("malformed DER: truncated multi-byte length")
    }
    for (let i = 0; i < numOctets; i++) {
      const octet = buf[offset + 2 + i]
      if (octet === undefined) throw new SigstoreVerifyError("malformed DER: missing length octet")
      if (i === 0 && octet === 0) throw new SigstoreVerifyError("malformed DER: non-minimal length")
      length = length * 256 + octet
    }
    if (length < 0x80) throw new SigstoreVerifyError("malformed DER: non-minimal long length")
    contentStart = offset + 2 + numOctets
  }
  const contentEnd = contentStart + length
  if (contentEnd > limit) throw new SigstoreVerifyError("malformed DER: element exceeds buffer")
  return { tag, contentStart, contentEnd, end: contentEnd }
}

const decodeDerOid = (buf: Uint8Array, start: number, end: number): string => {
  if (start >= end) throw new SigstoreVerifyError("malformed DER: empty OID")
  const first = buf[start]
  if (first === undefined) throw new SigstoreVerifyError("malformed DER: missing OID byte")
  const parts: Array<number> = [Math.min(2, Math.floor(first / 40)), first >= 80 ? first - 80 : first % 40]
  let i = start + 1
  while (i < end) {
    let val = 0
    let firstArcByte = true
    while (true) {
      if (i >= end) throw new SigstoreVerifyError("malformed DER: truncated OID subidentifier")
      const b = buf[i]
      if (b === undefined) throw new SigstoreVerifyError("malformed DER: missing OID subidentifier byte")
      if (firstArcByte && b === 0x80) throw new SigstoreVerifyError("malformed DER: non-minimal OID subidentifier")
      firstArcByte = false
      i++
      val = val * 128 + (b & 0x7f)
      if (!Number.isSafeInteger(val)) throw new SigstoreVerifyError("malformed DER: OID subidentifier overflow")
      if ((b & 0x80) === 0) break
    }
    parts.push(val)
  }
  return parts.join(".")
}

interface ParsedCertExtensions {
  readonly isCa: boolean
  readonly pathLenConstraint?: number
  readonly keyUsageDigitalSignature?: boolean
  readonly keyUsageKeyCertSign?: boolean
  readonly sanUris: ReadonlyArray<string>
  readonly ekuOids?: ReadonlyArray<string>
  readonly fulcioIssuersV1: ReadonlyArray<string>
  readonly fulcioIssuersV2: ReadonlyArray<string>
}

const parseDerBooleanStrict = (buf: Uint8Array, node: DerNode, label: string): boolean => {
  if (node.tag !== 0x01 || node.contentEnd - node.contentStart !== 1) {
    throw new SigstoreVerifyError(`malformed DER BOOLEAN in ${label}`)
  }
  const value = buf[node.contentStart]
  if (value === 0x00) return false
  if (value === 0xff) return true
  throw new SigstoreVerifyError(`non-canonical DER BOOLEAN in ${label}`)
}

const parseDerNonNegIntStrict = (buf: Uint8Array, node: DerNode, label: string): number => {
  if (node.tag !== 0x02 || node.contentEnd <= node.contentStart) {
    throw new SigstoreVerifyError(`malformed DER INTEGER in ${label}`)
  }
  const first = buf[node.contentStart]
  if (first === undefined || (first & 0x80) !== 0) {
    throw new SigstoreVerifyError(`negative DER INTEGER in ${label}`)
  }
  if (node.contentEnd - node.contentStart > 1) {
    const second = buf[node.contentStart + 1]
    if (first === 0x00 && second !== undefined && (second & 0x80) === 0) {
      throw new SigstoreVerifyError(`non-minimal DER INTEGER in ${label}`)
    }
  }
  let val = 0
  for (let i = node.contentStart; i < node.contentEnd; i++) {
    const b = buf[i]
    if (b === undefined) throw new SigstoreVerifyError(`truncated DER INTEGER in ${label}`)
    val = val * 256 + b
    if (!Number.isSafeInteger(val)) throw new SigstoreVerifyError(`overflow DER INTEGER in ${label}`)
  }
  return val
}

const parseCertificateExtensions = (der: Uint8Array): ParsedCertExtensions => {
  let isCa = false
  let pathLenConstraint: number | undefined
  let keyUsageDigitalSignature: boolean | undefined
  let keyUsageKeyCertSign: boolean | undefined
  const sanUris: Array<string> = []
  let ekuOids: Array<string> | undefined
  const fulcioIssuersV1: Array<string> = []
  const fulcioIssuersV2: Array<string> = []
  const seenOids = new Set<string>()

  const certSeq = readDerNode(der, 0, der.byteLength)
  if (certSeq.tag !== 0x30 || certSeq.end !== der.byteLength) {
    throw new SigstoreVerifyError("certificate is not a valid DER SEQUENCE")
  }
  const tbs = readDerNode(der, certSeq.contentStart, certSeq.contentEnd)
  if (tbs.tag !== 0x30) throw new SigstoreVerifyError("certificate TBSCertificate is not a SEQUENCE")

  // Walk TBSCertificate children to find optional extensions [3] EXPLICIT (must be final element).
  let pos = tbs.contentStart
  let extWrapper: DerNode | undefined
  while (pos < tbs.contentEnd) {
    const child = readDerNode(der, pos, tbs.contentEnd)
    if (child.tag === 0xa3) {
      if (child.end !== tbs.contentEnd) {
        throw new SigstoreVerifyError("certificate extensions wrapper is not the final TBSCertificate element")
      }
      extWrapper = child
      break
    }
    pos = child.end
  }
  if (extWrapper === undefined) {
    return { isCa, sanUris, fulcioIssuersV1, fulcioIssuersV2 }
  }
  const extSeq = readDerNode(der, extWrapper.contentStart, extWrapper.contentEnd)
  if (extSeq.tag !== 0x30 || extSeq.end !== extWrapper.contentEnd) {
    throw new SigstoreVerifyError("certificate extensions wrapper is malformed")
  }

  let ePos = extSeq.contentStart
  while (ePos < extSeq.contentEnd) {
    const ext = readDerNode(der, ePos, extSeq.contentEnd)
    if (ext.tag !== 0x30) throw new SigstoreVerifyError("certificate extension entry is malformed")
    const oidNode = readDerNode(der, ext.contentStart, ext.contentEnd)
    if (oidNode.tag !== 0x06) throw new SigstoreVerifyError("certificate extension OID is malformed")
    const oid = decodeDerOid(der, oidNode.contentStart, oidNode.contentEnd)
    if (seenOids.has(oid)) {
      throw new SigstoreVerifyError(`certificate contains duplicate extension OID ${oid}`)
    }
    seenOids.add(oid)

    let vPos = oidNode.end
    const nextNode = readDerNode(der, vPos, ext.contentEnd)
    let valueNode = nextNode
    if (nextNode.tag === 0x01) {
      // Optional critical BOOLEAN (strict DER: 0x00 or 0xff).
      parseDerBooleanStrict(der, nextNode, `extension ${oid} critical flag`)
      vPos = nextNode.end
      valueNode = readDerNode(der, vPos, ext.contentEnd)
    }
    if (valueNode.tag !== 0x04 || valueNode.end !== ext.contentEnd) {
      throw new SigstoreVerifyError(`certificate extension ${oid} value is not an OCTET STRING`)
    }
    const extVal = der.subarray(valueNode.contentStart, valueNode.contentEnd)

    if (oid === OID_BASIC_CONSTRAINTS) {
      const bcSeq = readDerNode(extVal, 0, extVal.byteLength)
      if (bcSeq.tag !== 0x30 || bcSeq.end !== extVal.byteLength) {
        throw new SigstoreVerifyError("certificate basicConstraints extension is malformed")
      }
      let bPos = bcSeq.contentStart
      if (bPos < bcSeq.contentEnd) {
        const first = readDerNode(extVal, bPos, bcSeq.contentEnd)
        if (first.tag === 0x01) {
          isCa = parseDerBooleanStrict(extVal, first, "basicConstraints.cA")
          bPos = first.end
        }
      }
      if (bPos < bcSeq.contentEnd) {
        const pathLenNode = readDerNode(extVal, bPos, bcSeq.contentEnd)
        pathLenConstraint = parseDerNonNegIntStrict(extVal, pathLenNode, "basicConstraints.pathLenConstraint")
        bPos = pathLenNode.end
      }
      if (bPos !== bcSeq.contentEnd) {
        throw new SigstoreVerifyError("certificate basicConstraints contains trailing fields")
      }
    } else if (oid === OID_KEY_USAGE) {
      const kuNode = readDerNode(extVal, 0, extVal.byteLength)
      if (kuNode.tag !== 0x03 || kuNode.end !== extVal.byteLength || kuNode.contentEnd - kuNode.contentStart < 2) {
        throw new SigstoreVerifyError("certificate keyUsage extension is malformed")
      }
      const unusedBits = extVal[kuNode.contentStart]
      const firstFlags = extVal[kuNode.contentStart + 1]
      if (unusedBits === undefined || unusedBits > 7 || firstFlags === undefined) {
        throw new SigstoreVerifyError("certificate keyUsage BIT STRING is invalid")
      }
      const bitCount = (kuNode.contentEnd - kuNode.contentStart - 1) * 8 - unusedBits
      keyUsageDigitalSignature = bitCount > 0 && (firstFlags & 0x80) !== 0
      keyUsageKeyCertSign = bitCount > 5 && (firstFlags & 0x04) !== 0
    } else if (oid === OID_SAN) {
      const sanSeq = readDerNode(extVal, 0, extVal.byteLength)
      if (sanSeq.tag !== 0x30 || sanSeq.end !== extVal.byteLength) {
        throw new SigstoreVerifyError("certificate SAN extension is malformed")
      }
      let gPos = sanSeq.contentStart
      while (gPos < sanSeq.contentEnd) {
        const gn = readDerNode(extVal, gPos, sanSeq.contentEnd)
        // GeneralName [6] IMPLICIT IA5String is uniformResourceIdentifier (tag 0x86).
        if (gn.tag === 0x86) {
          const uriBytes = extVal.subarray(gn.contentStart, gn.contentEnd)
          for (let bi = 0; bi < uriBytes.byteLength; bi++) {
            const b = uriBytes[bi]
            if (b === undefined || b >= 0x80) {
              throw new SigstoreVerifyError("certificate SAN URI contains non-ASCII byte")
            }
          }
          sanUris.push(Buffer.from(uriBytes).toString("utf8"))
        }
        gPos = gn.end
      }
    } else if (oid === OID_EKU) {
      const ekuSeq = readDerNode(extVal, 0, extVal.byteLength)
      if (ekuSeq.tag !== 0x30 || ekuSeq.end !== extVal.byteLength) {
        throw new SigstoreVerifyError("certificate EKU extension is malformed")
      }
      const list: Array<string> = []
      let kPos = ekuSeq.contentStart
      while (kPos < ekuSeq.contentEnd) {
        const k = readDerNode(extVal, kPos, ekuSeq.contentEnd)
        if (k.tag !== 0x06) throw new SigstoreVerifyError("certificate EKU entry is not an OID")
        list.push(decodeDerOid(extVal, k.contentStart, k.contentEnd))
        kPos = k.end
      }
      ekuOids = list
    } else if (oid === OID_FULCIO_ISSUER_V1) {
      fulcioIssuersV1.push(new TextDecoder("utf-8", { fatal: true }).decode(extVal))
    } else if (oid === OID_FULCIO_ISSUER_V2) {
      const strNode = readDerNode(extVal, 0, extVal.byteLength)
      if (strNode.tag !== 0x0c || strNode.end !== extVal.byteLength) {
        throw new SigstoreVerifyError("Fulcio OIDC issuer v2 extension is not a DER UTF8String")
      }
      fulcioIssuersV2.push(new TextDecoder("utf-8", { fatal: true }).decode(extVal.subarray(strNode.contentStart, strNode.contentEnd)))
    }
    ePos = ext.end
  }

  return {
    isCa,
    ...(pathLenConstraint === undefined ? {} : { pathLenConstraint }),
    ...(keyUsageDigitalSignature === undefined ? {} : { keyUsageDigitalSignature }),
    ...(keyUsageKeyCertSign === undefined ? {} : { keyUsageKeyCertSign }),
    sanUris,
    ...(ekuOids === undefined ? {} : { ekuOids }),
    fulcioIssuersV1,
    fulcioIssuersV2,
  }
}

const isCertValidAt = (cert: X509Certificate, timestampMs: number): boolean => {
  const from = Date.parse(cert.validFrom)
  const to = Date.parse(cert.validTo)
  if (!Number.isFinite(from) || !Number.isFinite(to)) return false
  return timestampMs >= from && timestampMs <= to
}

const decodePemCertificate = (pem: string): Buffer => {
  const match = /-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----/.exec(pem)
  if (match === null || match[1] === undefined) {
    throw new SigstoreVerifyError("Rekor entry publicKey.content does not contain a valid PEM certificate")
  }
  const compact = match[1].replace(/\s+/g, "")
  return decodeBase64Strict(compact, "tlog.publicKey.cert")
}

const verifyCertificateChain = (
  leaf: X509Certificate,
  bundleIntermediates: ReadonlyArray<X509Certificate>,
  trustedRoot: SigstoreTrustedRoot,
  integratedTimeMs: number,
): void => {
  if (leaf.ca) {
    throw new SigstoreVerifyError("Fulcio leaf certificate must not have BasicConstraints CA=true")
  }
  if (!isCertValidAt(leaf, integratedTimeMs)) {
    throw new SigstoreVerifyError("Fulcio leaf certificate was not valid at Rekor integratedTime")
  }

  // Collect candidate CA certificates from pinned trust root and bundle intermediates.
  // Chains terminate strictly at pinned root certificates (the last entry of each CA chain).
  const pinnedCerts: Array<X509Certificate> = []
  const pinnedRootFingerprints = new Set<string>()
  for (const ca of trustedRoot.certificateAuthorities) {
    if (ca.validFromMs !== undefined && integratedTimeMs < ca.validFromMs) continue
    if (ca.validToMs !== undefined && integratedTimeMs > ca.validToMs) continue
    const chain = ca.certChainPem.map((pem) => new X509Certificate(pem))
    if (chain.length === 0) continue
    for (const c of chain) {
      pinnedCerts.push(c)
    }
    const root = chain[chain.length - 1]
    if (root !== undefined) pinnedRootFingerprints.add(root.fingerprint256)
  }
  if (pinnedRootFingerprints.size === 0) {
    throw new SigstoreVerifyError("no pinned Fulcio root CA is valid for the Rekor integratedTime")
  }

  const allCandidates: Array<X509Certificate> = [...pinnedCerts, ...bundleIntermediates]
  const seen = new Set<string>([leaf.fingerprint256])

  const walkToPinnedRoot = (current: X509Certificate, depth: number, pathLenUsed: number): boolean => {
    if (depth > MAX_CHAIN_DEPTH) return false
    for (const issuer of allCandidates) {
      if (!issuer.ca) continue
      if (issuer.subject !== current.issuer) continue
      if (!current.checkIssued(issuer)) continue
      if (!isCertValidAt(issuer, integratedTimeMs)) continue
      const issuerExts = parseCertificateExtensions(issuer.raw)
      if (!issuerExts.isCa) continue
      if (issuerExts.keyUsageKeyCertSign === false) continue
      if (issuerExts.keyUsageKeyCertSign === undefined) continue
      if (issuerExts.pathLenConstraint !== undefined && pathLenUsed > issuerExts.pathLenConstraint) continue
      if (!current.verify(issuer.publicKey)) continue
      if (pinnedRootFingerprints.has(issuer.fingerprint256)) {
        const isSelfSigned = issuer.subject === issuer.issuer && issuer.verify(issuer.publicKey)
        if (isSelfSigned) return true
      }
      if (seen.has(issuer.fingerprint256)) continue
      seen.add(issuer.fingerprint256)
      const nextPathLenUsed = issuer.subject === issuer.issuer ? pathLenUsed : pathLenUsed + 1
      if (walkToPinnedRoot(issuer, depth + 1, nextPathLenUsed)) return true
      seen.delete(issuer.fingerprint256)
    }
    return false
  }

  if (!walkToPinnedRoot(leaf, 0, 0)) {
    throw new SigstoreVerifyError("Fulcio leaf certificate does not chain to a pinned trusted Fulcio root CA")
  }
}

const verifySignatureWithKey = (
  keyPemOrObject: X509Certificate["publicKey"],
  message: Uint8Array,
  signature: Uint8Array,
  keyDetails?: "PKIX_ECDSA_P256_SHA_256" | "PKIX_ED25519",
): boolean => {
  try {
    if (keyDetails === "PKIX_ED25519" || keyPemOrObject.asymmetricKeyType === "ed25519") {
      return verify(null, message, keyPemOrObject, signature)
    }
    return verify("sha256", message, keyPemOrObject, signature)
  } catch {
    return false
  }
}

const rfc6962HashLeaf = (data: Uint8Array): Buffer =>
  createHash("sha256").update(Buffer.from([0x00])).update(data).digest()

const rfc6962HashChildren = (left: Uint8Array, right: Uint8Array): Buffer =>
  createHash("sha256").update(Buffer.from([0x01])).update(left).update(right).digest()

const verifyMerkleInclusionProof = (
  leafBytes: Uint8Array,
  logIndex: number,
  treeSize: number,
  expectedRootHash: Uint8Array,
  proofHashes: ReadonlyArray<Uint8Array>,
): boolean => {
  if (treeSize <= 0 || logIndex < 0 || logIndex >= treeSize) return false
  if (expectedRootHash.byteLength !== 32) return false
  let fn = logIndex
  let sn = treeSize - 1
  let r: Uint8Array = rfc6962HashLeaf(leafBytes)
  for (const h of proofHashes) {
    if (h.byteLength !== 32) return false
    if (sn === 0) return false
    if ((fn & 1) === 1 || fn === sn) {
      r = rfc6962HashChildren(h, r)
      while (fn > 0 && (fn & 1) === 0) {
        fn = Math.floor(fn / 2)
        sn = Math.floor(sn / 2)
      }
    } else {
      r = rfc6962HashChildren(r, h)
    }
    fn = Math.floor(fn / 2)
    sn = Math.floor(sn / 2)
  }
  if (sn !== 0) return false
  return bytesEqualConstTime(r, expectedRootHash)
}

const verifySignedCheckpoint = (
  envelope: string,
  expectedTreeSize: number,
  expectedRootHash: Uint8Array,
  tlog: SigstoreTrustedTlog,
): boolean => {
  const splitIdx = envelope.indexOf("\n\n")
  if (splitIdx <= 0) return false
  const body = envelope.slice(0, splitIdx + 1)
  const lines = body.slice(0, -1).split("\n")
  if (lines.length < 3) return false
  const treeSizeLine = lines[1]
  const rootHashLine = lines[2]
  if (treeSizeLine === undefined || !nonNegIntRe.test(treeSizeLine)) return false
  if (Number(treeSizeLine) !== expectedTreeSize) return false
  if (rootHashLine === undefined || !base64Re.test(rootHashLine)) return false
  const rootHash = Buffer.from(rootHashLine, "base64")
  if (!bytesEqualConstTime(rootHash, expectedRootHash)) return false

  const sigSection = envelope.slice(splitIdx + 2)
  const sigLines = sigSection.split("\n").filter((l) => l.length > 0)
  const key = createPublicKey(tlog.publicKeyPem)
  const bodyBytes = Buffer.from(body, "utf8")
  for (const sigLine of sigLines) {
    if (!sigLine.startsWith("\u2014 ")) continue
    const lastSpace = sigLine.lastIndexOf(" ")
    if (lastSpace <= 2) continue
    const rawSigB64 = sigLine.slice(lastSpace + 1)
    if (!base64Re.test(rawSigB64)) continue
    const rawSig = Buffer.from(rawSigB64, "base64")
    // Signed note format prepends a 4-byte key hash hint before the signature.
    if (rawSig.byteLength <= 4) continue
    const sigBytes = rawSig.subarray(4)
    if (verifySignatureWithKey(key, bodyBytes, sigBytes, tlog.keyDetails)) {
      return true
    }
  }
  return false
}

const verifyTlogEntry = (
  entry: unknown,
  artifactSha256: Buffer,
  artifactSha256Hex: string,
  signatureBytes: Buffer,
  leafCertDer: Buffer,
  trustedRoot: SigstoreTrustedRoot,
): { readonly integratedTimeSec: number; readonly logIndex: number; readonly logIdBase64: string } => {
  if (!isRecord(entry)) {
    throw new SigstoreVerifyError("tlog entry must be a JSON object")
  }
  const logIdObj = entry["logId"]
  if (!isRecord(logIdObj) || typeof logIdObj["keyId"] !== "string") {
    throw new SigstoreVerifyError("tlog entry is missing logId.keyId")
  }
  const logIdBase64 = logIdObj["keyId"]
  const tlog = trustedRoot.tlogs.find((candidate) => candidate.logIdBase64 === logIdBase64)
  if (tlog === undefined) {
    throw new SigstoreVerifyError("tlog entry logId does not match any pinned Rekor transparency log")
  }
  const integratedTimeSec = parseStrictNonNegInt(entry["integratedTime"], "tlogEntries[].integratedTime")
  if (integratedTimeSec <= 0) {
    throw new SigstoreVerifyError("tlog entry integratedTime must be positive")
  }
  const integratedTimeMs = integratedTimeSec * 1000
  if (tlog.validFromMs !== undefined && integratedTimeMs < tlog.validFromMs) {
    throw new SigstoreVerifyError("tlog entry integratedTime precedes Rekor key validity window")
  }
  if (tlog.validToMs !== undefined && integratedTimeMs > tlog.validToMs) {
    throw new SigstoreVerifyError("tlog entry integratedTime exceeds Rekor key validity window")
  }
  const logIndex = parseStrictNonNegInt(entry["logIndex"], "tlogEntries[].logIndex")
  const canonicalizedBodyB64 = entry["canonicalizedBody"]
  const canonicalizedBodyBytes = decodeBase64Strict(canonicalizedBodyB64, "tlogEntries[].canonicalizedBody")

  let bodyJson: unknown
  try {
    bodyJson = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(canonicalizedBodyBytes))
  } catch {
    throw new SigstoreVerifyError("tlog canonicalizedBody is not valid UTF-8 JSON")
  }
  if (!isRecord(bodyJson)) {
    throw new SigstoreVerifyError("tlog canonicalizedBody must be a JSON object")
  }
  const kind = bodyJson["kind"]
  const apiVersion = bodyJson["apiVersion"]
  const spec = bodyJson["spec"]
  if (kind !== "hashedrekord" || !isRecord(spec)) {
    throw new SigstoreVerifyError("tlog entry kind must be hashedrekord")
  }

  if (apiVersion === "0.0.1") {
    const data = spec["data"]
    const sig = spec["signature"]
    if (!isRecord(data) || !isRecord(data["hash"]) || !isRecord(sig) || !isRecord(sig["publicKey"])) {
      throw new SigstoreVerifyError("tlog hashedrekord v0.0.1 spec is malformed")
    }
    const alg = data["hash"]["algorithm"]
    const val = data["hash"]["value"]
    if (alg !== "sha256" || typeof val !== "string" || !sha256HexRe.test(val)) {
      throw new SigstoreVerifyError("tlog hashedrekord v0.0.1 hash must be lowercase sha256 hex")
    }
    if (!bytesEqualConstTime(Buffer.from(val, "hex"), artifactSha256)) {
      throw new SigstoreVerifyError("tlog entry artifact digest does not match SHA256SUMS")
    }
    const entrySigBytes = decodeBase64Strict(sig["content"], "tlog.spec.signature.content")
    if (!bytesEqualConstTime(entrySigBytes, signatureBytes)) {
      throw new SigstoreVerifyError("tlog entry signature does not match bundle messageSignature")
    }
    const pubKeyPem = new TextDecoder("utf-8", { fatal: true }).decode(
      decodeBase64Strict(sig["publicKey"]["content"], "tlog.spec.signature.publicKey.content"),
    )
    const entryCertDer = decodePemCertificate(pubKeyPem)
    if (!bytesEqualConstTime(entryCertDer, leafCertDer)) {
      throw new SigstoreVerifyError("tlog entry certificate does not match bundle leaf certificate")
    }
    // Sanity check unused hex variable stays consistent.
    if (val !== artifactSha256Hex) {
      throw new SigstoreVerifyError("tlog entry artifact digest mismatch")
    }
  } else if (apiVersion === "0.0.2") {
    const v2 = spec["hashedRekordV002"]
    if (!isRecord(v2) || !isRecord(v2["data"]) || !isRecord(v2["signature"]) || !isRecord(v2["signature"]["verifier"])) {
      throw new SigstoreVerifyError("tlog hashedrekord v0.0.2 spec is malformed")
    }
    if (v2["data"]["algorithm"] !== "SHA2_256") {
      throw new SigstoreVerifyError("tlog hashedrekord v0.0.2 algorithm must be SHA2_256")
    }
    const digest = decodeBase64Strict(v2["data"]["digest"], "tlog.spec.hashedRekordV002.data.digest")
    if (!bytesEqualConstTime(digest, artifactSha256)) {
      throw new SigstoreVerifyError("tlog entry artifact digest does not match SHA256SUMS")
    }
    const entrySigBytes = decodeBase64Strict(v2["signature"]["content"], "tlog.spec.hashedRekordV002.signature.content")
    if (!bytesEqualConstTime(entrySigBytes, signatureBytes)) {
      throw new SigstoreVerifyError("tlog entry signature does not match bundle messageSignature")
    }
    const x509 = v2["signature"]["verifier"]["x509Certificate"]
    if (!isRecord(x509)) {
      throw new SigstoreVerifyError("tlog hashedrekord v0.0.2 verifier is missing x509Certificate")
    }
    const entryCertDer = decodeBase64Strict(x509["rawBytes"], "tlog.spec.hashedRekordV002.verifier.x509Certificate.rawBytes")
    if (!bytesEqualConstTime(entryCertDer, leafCertDer)) {
      throw new SigstoreVerifyError("tlog entry certificate does not match bundle leaf certificate")
    }
  } else {
    throw new SigstoreVerifyError(`unsupported hashedrekord apiVersion ${String(apiVersion)}`)
  }

  const inclusionPromise = entry["inclusionPromise"]
  const inclusionProof = entry["inclusionProof"]
  const tlogKey = createPublicKey(tlog.publicKeyPem)
  let verifiedSet = false

  if (inclusionPromise !== undefined) {
    if (!isRecord(inclusionPromise)) {
      throw new SigstoreVerifyError("tlog inclusionPromise must be a JSON object")
    }
    const setBytes = decodeBase64Strict(inclusionPromise["signedEntryTimestamp"], "tlog.inclusionPromise.signedEntryTimestamp")
    const logIdHex = decodeBase64Strict(logIdBase64, "tlog.logId.keyId").toString("hex")
    const setPayload = JSON.stringify({
      body: canonicalizedBodyB64,
      integratedTime: integratedTimeSec,
      logID: logIdHex,
      logIndex,
    })
    if (!verifySignatureWithKey(tlogKey, Buffer.from(setPayload, "utf8"), setBytes, tlog.keyDetails)) {
      throw new SigstoreVerifyError("Rekor signedEntryTimestamp (SET) signature verification failed")
    }
    verifiedSet = true
  }

  if (inclusionProof !== undefined) {
    if (!isRecord(inclusionProof)) {
      throw new SigstoreVerifyError("tlog inclusionProof must be a JSON object")
    }
    const proofLogIndex = parseStrictNonNegInt(inclusionProof["logIndex"], "tlog.inclusionProof.logIndex")
    const treeSize = parseStrictNonNegInt(inclusionProof["treeSize"], "tlog.inclusionProof.treeSize")
    // Rekor v1 is sharded across Trillian trees: tlogEntries[].logIndex is the global virtual
    // index covered by the SET, while inclusionProof.logIndex is the shard-local index (< treeSize <= logIndex).
    if (proofLogIndex > logIndex || proofLogIndex >= treeSize) {
      throw new SigstoreVerifyError("tlog inclusionProof.logIndex is out of bounds for shard treeSize and global logIndex")
    }
    const rootHash = decodeBase64Strict(inclusionProof["rootHash"], "tlog.inclusionProof.rootHash")
    const hashesRaw = inclusionProof["hashes"]
    if (!Array.isArray(hashesRaw)) {
      throw new SigstoreVerifyError("tlog inclusionProof.hashes must be an array")
    }
    const hashes = hashesRaw.map((h, i) => decodeBase64Strict(h, `tlog.inclusionProof.hashes[${i}]`))
    if (!verifyMerkleInclusionProof(canonicalizedBodyBytes, proofLogIndex, treeSize, rootHash, hashes)) {
      throw new SigstoreVerifyError("Rekor Merkle inclusionProof verification failed")
    }
    const checkpoint = inclusionProof["checkpoint"]
    if (!isRecord(checkpoint) || typeof checkpoint["envelope"] !== "string") {
      throw new SigstoreVerifyError("tlog inclusionProof is missing checkpoint.envelope")
    }
    if (!verifySignedCheckpoint(checkpoint["envelope"], treeSize, rootHash, tlog)) {
      throw new SigstoreVerifyError("Rekor inclusionProof signed checkpoint verification failed")
    }
  }

  // Require a SET-signed integratedTime so certificate validity is never checked against an unsigned timestamp.
  if (!verifiedSet) {
    throw new SigstoreVerifyError("tlog entry is missing a Rekor signedEntryTimestamp (inclusionPromise)")
  }

  return { integratedTimeSec, logIndex, logIdBase64 }
}

/**
 * Cryptographically verifies a Sigstore bundle (v0.1, v0.2, or v0.3) against
 * raw artifact bytes using the pinned Sigstore Public Good trust root.
 */
export const verifySigstoreBundle = (input: VerifySigstoreBundleInput): VerifiedSigstoreBundle => {
  const trustedRoot = input.trustedRoot ?? SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT
  if (input.bundleBytes.byteLength === 0) {
    throw new SigstoreVerifyError("Sigstore bundle is empty")
  }
  if (input.bundleBytes.byteLength > MAX_SIGSTORE_BUNDLE_BYTES) {
    throw new SigstoreVerifyError(`Sigstore bundle exceeds max size (${MAX_SIGSTORE_BUNDLE_BYTES} bytes)`)
  }
  let bundle: unknown
  try {
    bundle = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(input.bundleBytes))
  } catch {
    throw new SigstoreVerifyError("Sigstore bundle is not valid UTF-8 JSON")
  }
  if (!isRecord(bundle)) {
    throw new SigstoreVerifyError("Sigstore bundle must be a JSON object")
  }
  const mediaType = bundle["mediaType"]
  if (typeof mediaType !== "string" || !BUNDLE_MEDIA_TYPES.has(mediaType)) {
    throw new SigstoreVerifyError(`unsupported Sigstore bundle mediaType ${typeof mediaType === "string" ? mediaType : "(missing)"}`)
  }

  const vm = bundle["verificationMaterial"]
  if (!isRecord(vm)) {
    throw new SigstoreVerifyError("Sigstore bundle is missing verificationMaterial")
  }

  // Extract leaf certificate and optional intermediate chain (v0.3 `certificate` vs v0.1/v0.2 `x509CertificateChain`).
  const singleCert = vm["certificate"]
  const certChain = vm["x509CertificateChain"]
  if (singleCert !== undefined && certChain !== undefined) {
    throw new SigstoreVerifyError("Sigstore bundle must not specify both certificate and x509CertificateChain")
  }
  let leafCertDer: Buffer
  const bundleIntermediates: Array<X509Certificate> = []
  if (singleCert !== undefined) {
    if (!isRecord(singleCert)) {
      throw new SigstoreVerifyError("Sigstore bundle certificate must be an object")
    }
    leafCertDer = decodeBase64Strict(singleCert["rawBytes"], "verificationMaterial.certificate.rawBytes")
  } else if (certChain !== undefined) {
    if (!isRecord(certChain) || !Array.isArray(certChain["certificates"]) || certChain["certificates"].length === 0) {
      throw new SigstoreVerifyError("Sigstore bundle x509CertificateChain is empty or malformed")
    }
    const certs = certChain["certificates"]
    const first = certs[0]
    if (!isRecord(first)) {
      throw new SigstoreVerifyError("Sigstore bundle leaf certificate entry is malformed")
    }
    leafCertDer = decodeBase64Strict(first["rawBytes"], "verificationMaterial.x509CertificateChain.certificates[0].rawBytes")
    for (let i = 1; i < certs.length; i++) {
      const c = certs[i]
      if (!isRecord(c)) {
        throw new SigstoreVerifyError(`Sigstore bundle intermediate certificate[${i}] is malformed`)
      }
      const der = decodeBase64Strict(c["rawBytes"], `verificationMaterial.x509CertificateChain.certificates[${i}].rawBytes`)
      try {
        bundleIntermediates.push(new X509Certificate(der))
      } catch {
        throw new SigstoreVerifyError(`Sigstore bundle intermediate certificate[${i}] is not a valid X.509 certificate`)
      }
    }
  } else {
    throw new SigstoreVerifyError("Sigstore bundle is missing certificate material")
  }

  let leafCert: X509Certificate
  try {
    leafCert = new X509Certificate(leafCertDer)
  } catch {
    throw new SigstoreVerifyError("Sigstore bundle leaf certificate is not a valid X.509 certificate")
  }

  // Allowlist ECDSA P-256/P-384 and Ed25519 leaf keys only.
  const leafKeyType = leafCert.publicKey.asymmetricKeyType
  const leafCurve = leafCert.publicKey.asymmetricKeyDetails?.namedCurve
  const isAllowedLeafKey =
    leafKeyType === "ed25519" ||
    (leafKeyType === "ec" && leafCurve !== undefined && ALLOWED_EC_CURVES.has(leafCurve))
  if (!isAllowedLeafKey) {
    throw new SigstoreVerifyError(`unsupported Fulcio leaf key algorithm (${leafKeyType ?? "unknown"}${leafCurve === undefined ? "" : `/${leafCurve}`})`)
  }

  // Extract message signature and verify optional messageDigest.
  const msgSig = bundle["messageSignature"]
  if (!isRecord(msgSig)) {
    throw new SigstoreVerifyError("Sigstore bundle is missing messageSignature")
  }
  const signatureBytes = decodeBase64Strict(msgSig["signature"], "messageSignature.signature")
  const artifactSha256 = createHash("sha256").update(input.artifact).digest()
  const artifactSha256Hex = artifactSha256.toString("hex")
  const msgDigest = msgSig["messageDigest"]
  if (msgDigest !== undefined) {
    if (!isRecord(msgDigest)) {
      throw new SigstoreVerifyError("Sigstore bundle messageSignature.messageDigest must be an object")
    }
    if (msgDigest["algorithm"] !== "SHA2_256") {
      throw new SigstoreVerifyError("Sigstore bundle messageDigest.algorithm must be SHA2_256")
    }
    const digestBytes = decodeBase64Strict(msgDigest["digest"], "messageSignature.messageDigest.digest")
    if (!bytesEqualConstTime(digestBytes, artifactSha256)) {
      throw new SigstoreVerifyError("Sigstore bundle messageDigest does not match SHA256SUMS")
    }
  }

  // Verify the leaf certificate's signature over the raw artifact bytes.
  if (!verifySignatureWithKey(leafCert.publicKey, input.artifact, signatureBytes)) {
    throw new SigstoreVerifyError("Sigstore bundle signature over SHA256SUMS is invalid")
  }

  // Verify at least one Rekor transparency log entry (binding artifact, signature, leaf cert, and signed integratedTime).
  const tlogEntries = vm["tlogEntries"]
  if (!Array.isArray(tlogEntries) || tlogEntries.length === 0) {
    throw new SigstoreVerifyError("Sigstore bundle is missing Rekor transparency log entries")
  }
  let verifiedTlog: { readonly integratedTimeSec: number; readonly logIndex: number; readonly logIdBase64: string } | undefined
  let lastTlogError: string | undefined
  for (const entry of tlogEntries) {
    try {
      verifiedTlog = verifyTlogEntry(entry, artifactSha256, artifactSha256Hex, signatureBytes, leafCertDer, trustedRoot)
      break
    } catch (error) {
      lastTlogError = error instanceof Error ? error.message : String(error)
    }
  }
  if (verifiedTlog === undefined) {
    throw new SigstoreVerifyError(lastTlogError ?? "no Rekor transparency log entry verified")
  }

  // Verify Fulcio certificate chain and validity at the SET-signed Rekor integratedTime.
  verifyCertificateChain(leafCert, bundleIntermediates, trustedRoot, verifiedTlog.integratedTimeSec * 1000)

  // Verify leaf certificate extensions: not CA, KeyUsage digitalSignature, required EKU Code Signing, exact single SAN URI, and Fulcio OIDC issuer extension(s).
  const exts = parseCertificateExtensions(leafCertDer)
  if (exts.isCa) {
    throw new SigstoreVerifyError("Fulcio leaf certificate must not have BasicConstraints CA=true")
  }
  if (exts.keyUsageDigitalSignature !== true) {
    throw new SigstoreVerifyError("Fulcio leaf certificate KeyUsage must include digitalSignature")
  }
  if (exts.ekuOids === undefined || !exts.ekuOids.includes(OID_EKU_CODE_SIGNING)) {
    throw new SigstoreVerifyError("Fulcio leaf certificate Extended Key Usage must include Code Signing")
  }
  if (exts.sanUris.length !== 1 || exts.sanUris[0] !== input.expectedIdentity) {
    throw new SigstoreVerifyError(
      `Sigstore certificate identity mismatch: expected ${input.expectedIdentity}, got ${exts.sanUris.join(", ") || "(none)"}`,
    )
  }
  const allIssuers = [...exts.fulcioIssuersV1, ...exts.fulcioIssuersV2]
  if (allIssuers.length === 0) {
    throw new SigstoreVerifyError("Fulcio leaf certificate is missing OIDC issuer extension")
  }
  for (const iss of allIssuers) {
    if (iss !== input.expectedIssuer) {
      throw new SigstoreVerifyError(
        `Sigstore certificate OIDC issuer mismatch: expected ${input.expectedIssuer}, got ${iss}`,
      )
    }
  }

  return {
    integratedTimeSec: verifiedTlog.integratedTimeSec,
    logIndex: verifiedTlog.logIndex,
    logIdBase64: verifiedTlog.logIdBase64,
    identity: input.expectedIdentity,
    issuer: input.expectedIssuer,
    mediaType,
  }
}
