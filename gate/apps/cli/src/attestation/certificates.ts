import { X509Certificate } from "node:crypto"
import { VerificationError, decodeBase64, requireEvidence, sha256 } from "./encoding"

interface Certificates {
  readonly leaf: string
  readonly intermediate: string
  readonly root: string
}

interface CertificatePins {
  readonly rootSha256: string
  readonly intermediateSha256: string
}

export function verifyCertificateChain(certificates: Certificates, pins: CertificatePins, now: number): X509Certificate {
  const root = decodeCertificate(certificates.root, "AMD root certificate", now)
  const intermediate = decodeCertificate(certificates.intermediate, "AMD intermediate certificate", now)
  const leaf = decodeCertificate(certificates.leaf, "AMD endorsement certificate", now)
  requireEvidence(
    sha256(root.raw).toString("hex") === pins.rootSha256 &&
      sha256(intermediate.raw).toString("hex") === pins.intermediateSha256,
    "AMD certificate chain does not match the release pins.",
  )
  requireEvidence(
    root.ca && intermediate.ca && !leaf.ca && !root.raw.equals(intermediate.raw) &&
      root.checkIssued(root) && root.verify(root.publicKey) &&
      intermediate.checkIssued(root) && intermediate.verify(root.publicKey) &&
      leaf.checkIssued(intermediate) && leaf.verify(intermediate.publicKey),
    "AMD certificate chain signatures or certificate roles are invalid.",
  )
  return leaf
}

function decodeCertificate(value: string, field: string, now: number): X509Certificate {
  const der = decodeBase64(value, field)
  let cert: X509Certificate
  try {
    cert = new X509Certificate(der)
  } catch {
    throw new VerificationError(`${field} is not valid X.509 DER.`)
  }
  requireEvidence(cert.raw.equals(der), `${field} is not canonical X.509 DER.`)
  requireEvidence(Date.parse(cert.validFrom) <= now && now <= Date.parse(cert.validTo), `${field} is outside its validity period.`)
  return cert
}

// Node's X509Certificate does not expose AMD's extensions. Walk the DER
// TBSCertificate extensions by tag and compare the encoded OIDs.
const amdOidPrefix = "2b060104019c7801" // 1.3.6.1.4.1.3704.1
const invalidExtension = "AMD endorsement certificate has invalid extensions."

function derValue(input: Buffer, offset: number) {
  requireEvidence(offset + 2 <= input.length, invalidExtension)
  const tag = input.readUInt8(offset)
  const firstLength = input.readUInt8(offset + 1)
  const lengthBytes = firstLength & 0x80 ? firstLength & 0x7f : 0
  let start = offset + 2
  let length = firstLength
  if (firstLength & 0x80) {
    requireEvidence(lengthBytes > 0 && lengthBytes <= 4 && start + lengthBytes <= input.length && input.readUInt8(start) !== 0, invalidExtension)
    length = input.readUIntBE(start, lengthBytes)
    requireEvidence(length >= 128, invalidExtension)
    start += lengthBytes
  }
  const end = start + length
  requireEvidence((tag & 0x1f) !== 0x1f && end <= input.length, invalidExtension)
  return { tag, bytes: input.subarray(start, end), end }
}

function derValues(input: Buffer) {
  const values = []
  for (let offset = 0; offset < input.length;) {
    const value = derValue(input, offset)
    values.push(value)
    offset = value.end
  }
  return values
}

function derContent(input: Buffer, tag: number): Buffer {
  const value = derValue(input, 0)
  requireEvidence(value.tag === tag && value.end === input.length, invalidExtension)
  return value.bytes
}

export function amdExtensions(leaf: X509Certificate) {
  const [tbs] = derValues(derContent(leaf.raw, 0x30))
  requireEvidence(tbs?.tag === 0x30, invalidExtension)
  const [wrapper, ...extra] = derValues(tbs.bytes).filter((value) => value.tag === 0xa3)
  requireEvidence(wrapper && extra.length === 0, invalidExtension)
  const extensions = new Map<string, Buffer>()
  for (const extension of derValues(derContent(wrapper.bytes, 0x30))) {
    requireEvidence(extension.tag === 0x30, invalidExtension)
    const [oid, criticalOrValue, value] = derValues(extension.bytes)
    requireEvidence(oid?.tag === 0x06 && criticalOrValue, invalidExtension)
    const oidHex = oid.bytes.toString("hex")
    // Basic constraints are checked through X509Certificate.ca. AMD leaves
    // do not require any other critical extension except key usage.
    if (criticalOrValue.tag === 0x01) {
      requireEvidence(criticalOrValue.bytes.equals(Buffer.from([0xff])) && (oidHex === "551d13" || oidHex === "551d0f"), invalidExtension)
    }
    const content = value ?? criticalOrValue
    requireEvidence(content.tag === 0x04 && Boolean(value) === (criticalOrValue.tag === 0x01) && content.end === extension.bytes.length, invalidExtension)
    requireEvidence(!extensions.has(oidHex), invalidExtension)
    extensions.set(oidHex, content.bytes)
  }
  const keyUsage = extensions.get("551d0f")
  if (keyUsage) {
    const bits = derContent(keyUsage, 0x03)
    requireEvidence(bits.length >= 2 && (bits.readUInt8(1) & 0x80) !== 0, "AMD endorsement certificate does not permit digital signatures.")
  }

  function extension(suffix: string): Buffer {
    const bytes = extensions.get(amdOidPrefix + suffix)
    requireEvidence(bytes, "AMD endorsement certificate is missing a required extension.")
    return bytes
  }

  return {
    has(suffix: string) {
      return extensions.has(amdOidPrefix + suffix)
    },
    integer(suffix: string) {
      const bytes = derContent(extension(suffix), 0x02)
      requireEvidence(bytes.length >= 1 && bytes.length <= 2, invalidExtension)
      const number = bytes.readIntBE(0, bytes.length)
      requireEvidence(number >= 0 && number <= 255 && (bytes.length === 1 || number >= 128), invalidExtension)
      return number
    },
    ia5String(suffix: string) {
      const bytes = derContent(extension(suffix), 0x16)
      requireEvidence(bytes.length > 0 && bytes.every((byte) => byte >= 0x20 && byte <= 0x7e), invalidExtension)
      return bytes.toString("ascii")
    },
    hardwareId() {
      const bytes = extension("04")
      // AMD has shipped VCEKs with HWID in both encodings.
      return bytes.length === 64 ? bytes : derContent(bytes, 0x04)
    },
  }
}
