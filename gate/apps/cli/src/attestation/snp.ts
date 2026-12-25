import { type X509Certificate, verify } from "node:crypto"
import { amdExtensions } from "./certificates"
import { decodeBase64, requireEvidence } from "./encoding"

// AMD 56860 ATTESTATION_REPORT. The signed portion ends before SIGNATURE.
const signedLength = 0x2a0
const debugPolicy = 1 << 19
const maskChipKey = 1 << 1
const signatureComponentSize = 72
const signatureIntegerSize = 48
const rmpInitializationMitigation = 1n << 1n

function tcb(bytes: Buffer, offset: number) {
  requireEvidence(bytes.readUInt32LE(offset + 2) === 0, "SNP report TCB uses an unsupported format.")
  return {
    bootloader: bytes.readUInt8(offset),
    tee: bytes.readUInt8(offset + 1),
    snp: bytes.readUInt8(offset + 6),
    microcode: bytes.readUInt8(offset + 7),
  }
}

export function readSnpReport(value: string) {
  const bytes = decodeBase64(value, "SNP report")
  requireEvidence(bytes.length === 0x4a0, "SNP report must be exactly 1184 bytes.")
  const version = bytes.readUInt32LE(0)
  requireEvidence(version === 3 || version === 5, "SNP report version must be 3 or 5.")
  requireEvidence(bytes.readUInt32LE(0x34) === 1, "SNP report signature algorithm must be ECDSA P-384 with SHA-384.")
  return {
    bytes,
    version,
    guestSvn: bytes.readUInt32LE(4),
    debug: (bytes.readUInt32LE(8) & debugPolicy) !== 0,
    vmpl: bytes.readUInt32LE(0x30),
    signingKey: bytes.readUInt32LE(0x48),
    reportData: bytes.subarray(0x50, 0x90),
    measurement: bytes.subarray(0x90, 0xc0),
    hostData: bytes.subarray(0xc0, 0xe0),
    reportId: bytes.subarray(0x140, 0x160),
    currentTcb: tcb(bytes, 0x38),
    reportedTcb: tcb(bytes, 0x180),
    launchTcb: tcb(bytes, 0x1f0),
    family: bytes.readUInt8(0x188),
    model: bytes.readUInt8(0x189),
    stepping: bytes.readUInt8(0x18a),
    chipId: bytes.subarray(0x1a0, 0x1e0),
    currentFirmware: bytes.readUIntLE(0x1e8, 3),
  }
}

export type SnpReport = ReturnType<typeof readSnpReport>

export function verifySnpReport(report: SnpReport, leaf: X509Certificate, product: "Milan" | "Genoa", cspIds?: readonly string[]): void {
  const key = leaf.publicKey
  requireEvidence(key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails?.namedCurve === "secp384r1", "AMD endorsement key must be P-384.")
  const { bytes, signingKey } = report
  const r = bytes.subarray(signedLength, signedLength + signatureIntegerSize)
  const sOffset = signedLength + signatureComponentSize
  const s = bytes.subarray(sOffset, sOffset + signatureIntegerSize)
  const signature = Buffer.concat([Buffer.from(r).reverse(), Buffer.from(s).reverse()])
  requireEvidence(
    bytes.subarray(signedLength + signatureIntegerSize, sOffset).every((byte) => byte === 0) &&
      bytes.subarray(sOffset + signatureIntegerSize).every((byte) => byte === 0) &&
      verify("sha384", bytes.subarray(0, signedLength), { key, dsaEncoding: "ieee-p1363" }, signature),
    "SNP report signature is invalid.",
  )
  requireEvidence((signingKey & maskChipKey) === 0 && signingKey <= 0x1f, "SNP report signing key information is invalid.")
  const signer = (signingKey >> 2) & 7
  const extensions = amdExtensions(leaf)
  const productName = extensions.ia5String("02")
  requireEvidence(extensions.integer("01") === 0 && (productName === product || productName.startsWith(`${product}-`)), "AMD endorsement certificate product or version does not match the release.")
  if (cspIds !== undefined) {
    requireEvidence(cspIds.length > 0 && new Set(cspIds).size === cspIds.length, "AWS release manifest cspIds must be non-empty and unique.")
    requireEvidence(signer === 1 && extensions.has("05") && !extensions.has("04"), "AWS attestation requires an AMD VLEK signing key.")
    requireEvidence(cspIds.includes(extensions.ia5String("05")), "AMD VLEK cloud provider ID does not match the release.")
  } else {
    requireEvidence(signer === 0 && extensions.has("04") && !extensions.has("05"), "Azure attestation requires an AMD VCEK signing key.")
    requireEvidence(report.chipId.some((byte) => byte !== 0) && extensions.hardwareId().equals(report.chipId), "AMD VCEK hardware ID does not match the SNP report chip ID.")
  }
  const { reportedTcb, currentTcb } = report
  requireEvidence(
    extensions.integer("0301") === reportedTcb.bootloader &&
      extensions.integer("0302") === reportedTcb.tee &&
      extensions.integer("0303") === reportedTcb.snp &&
      extensions.integer("0308") === reportedTcb.microcode,
    "AMD endorsement certificate TCB does not match the reported SNP TCB.",
  )
  requireEvidence(
    reportedTcb.bootloader <= currentTcb.bootloader && reportedTcb.tee <= currentTcb.tee &&
      reportedTcb.snp <= currentTcb.snp && reportedTcb.microcode <= currentTcb.microcode,
    "SNP reported TCB exceeds the current TCB.",
  )
  requireEvidence(!report.debug && report.vmpl === 0, "SNP report must come from VMPL 0 with debugging disabled.")
}

export function firmwareWarnings(report: SnpReport, product: "Milan" | "Genoa"): string[] {
  // AMD-SB-3020 publishes the SEV firmware version in hexadecimal.
  // AMD-SB-3027 publishes the microcode SPL by processor variant.
  const baseline = product === "Milan"
    ? { model: 0x01, build: 0x23, microcode: 0xde }
    : { model: 0x11, build: 0x31, microcode: 0x56 }
  requireEvidence(report.family === 0x19 && report.model === baseline.model && report.stepping === 1, "SNP processor is outside the release's supported Milan or Genoa stepping.")
  const warnings: string[] = []
  const firmwareFloor = 0x013700 + baseline.build
  if (report.currentFirmware < firmwareFloor) warnings.push(`Current ${product} SEV firmware is below AMD-SB-3020's 1.37.${baseline.build.toString(16)} minimum.`)
  const lowestSnp = Math.min(report.currentTcb.snp, report.reportedTcb.snp, report.launchTcb.snp)
  const lowestMicrocode = Math.min(report.currentTcb.microcode, report.reportedTcb.microcode, report.launchTcb.microcode)
  if (lowestSnp < 0x1b) warnings.push(`${product} SNP security patch level is below AMD-SB-3020's 0x1B minimum.`)
  if (lowestMicrocode < baseline.microcode) warnings.push(`${product} microcode security patch level is below AMD-SB-3020 and AMD-SB-3027's 0x${baseline.microcode.toString(16).toUpperCase()} minimum.`)
  if (report.version === 3) {
    warnings.push("SNP report version 3 cannot show whether the AMD-SB-3020 mitigation was active at launch and report time.")
  } else {
    const launchMitigations = report.bytes.readBigUInt64LE(0x1f8)
    const currentMitigations = report.bytes.readBigUInt64LE(0x200)
    if ((launchMitigations & currentMitigations & rmpInitializationMitigation) === 0n) {
      warnings.push("SNP mitigation vectors do not show the AMD-SB-3020 mitigation active at launch and report time.")
    }
  }
  return warnings
}
