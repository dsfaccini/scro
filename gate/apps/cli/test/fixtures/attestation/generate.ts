// Regenerate the synthetic corpus with bun run generate.ts and OpenSSL 3.4+.
import { execFileSync } from "node:child_process"
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const hash = (bytes: Buffer) => createHash("sha256").update(bytes).digest()
const jsonBytes = (value: object) => Buffer.from(JSON.stringify(value), "utf8")
const derKey = (key: KeyObject) => key.export({ type: "spki", format: "der" })
const ecKey = () => generateKeyPairSync("ec", { namedCurve: "secp384r1" })
const rsaKey = () => generateKeyPairSync("rsa", { modulusLength: 3072 })
const oid = "1.3.6.1.4.1.3704.1"
const issuedAt = "2025-01-01T00:00:00Z"
const expiresAt = "2040-01-01T00:00:00Z"
const issuedSeconds = Date.parse(issuedAt) / 1000
const expiresSeconds = Date.parse(expiresAt) / 1000
const cspId = "synthetic-aws"
const maaIssuer = "https://maa.example.invalid"
const maaKeyId = "synthetic-maa"

interface Tcb {
  bootloader: number
  tee: number
  snp: number
  microcode: number
}

interface Signer {
  privateKey: KeyObject
  publicKey: KeyObject
}

interface CertificateSigner extends Signer {
  der: Buffer
}

const writeTcb = (report: Buffer, offset: number, tcb: Tcb) => {
  report.writeUInt8(tcb.bootloader, offset)
  report.writeUInt8(tcb.tee, offset + 1)
  report.writeUInt8(tcb.snp, offset + 6)
  report.writeUInt8(tcb.microcode, offset + 7)
}

const certificate = (
  dir: string,
  subject: string,
  key: Signer,
  issuer: CertificateSigner | undefined,
  extensions: string[],
): Buffer => {
  const keyPath = join(dir, "issuer.key")
  const caPath = join(dir, "issuer.der")
  const publicPath = join(dir, "subject.pem")
  const configPath = join(dir, "extensions.cnf")
  writeFileSync(keyPath, (issuer ?? key).privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 })
  writeFileSync(publicPath, key.publicKey.export({ type: "spki", format: "pem" }))
  writeFileSync(configPath, extensions.join("\n") + "\n")
  if (issuer) writeFileSync(caPath, issuer.der)
  return execFileSync("openssl", [
    "x509", "-new", "-subj", `/O=scro synthetic attestation/CN=${subject}`,
    "-force_pubkey", publicPath, "-extfile", configPath, "-sha384",
    "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest",
    "-not_before", "20250101000000Z", "-not_after", "20410101000000Z", "-outform", "DER",
    ...(issuer ? ["-CA", caPath, "-CAkey", keyPath] : ["-key", keyPath]),
  ])
}

const ca = (dir: string, subject: string, issuer?: CertificateSigner): CertificateSigner => {
  const signer = rsaKey()
  return {
    ...signer,
    der: certificate(dir, subject, signer, issuer, [
      `basicConstraints=critical,CA:TRUE,pathlen:${issuer ? 0 : 1}`,
      "keyUsage=critical,keyCertSign,cRLSign",
      "subjectKeyIdentifier=hash",
    ]),
  }
}

const leaf = (
  dir: string,
  issuer: CertificateSigner,
  signer: Signer,
  product: string,
  tcb: Tcb,
  identity: { chipId: Buffer } | { cspId: string },
) => {
  const platformId = "cspId" in identity
    ? `${oid}.5=ASN1:IA5STRING:${identity.cspId}`
    : `${oid}.4=DER:${identity.chipId.toString("hex")}`
  return certificate(dir, "cspId" in identity ? "SEV-VLEK" : "SEV-VCEK", signer, issuer, [
    "basicConstraints=critical,CA:FALSE",
    "keyUsage=critical,digitalSignature",
    `${oid}.1=ASN1:INTEGER:0`,
    `${oid}.2=ASN1:IA5STRING:${product}`,
    `${oid}.3.1=ASN1:INTEGER:${tcb.bootloader}`,
    `${oid}.3.2=ASN1:INTEGER:${tcb.tee}`,
    `${oid}.3.3=ASN1:INTEGER:${tcb.snp}`,
    `${oid}.3.8=ASN1:INTEGER:${tcb.microcode}`,
    platformId,
  ])
}

interface ReportFields {
  provider: "aws" | "azure"
  runtimeData: Buffer
  measurement: Buffer
  hostData: Buffer
  chipId: Buffer
  tcb: Tcb
  build: number
  reportId: number
  version?: 3 | 5
  launchMitigations?: bigint
}

const report = (fields: ReportFields, key: KeyObject) => {
  const bytes = Buffer.alloc(1184)
  const version = fields.version ?? 5
  bytes.writeUInt32LE(version, 0)
  bytes.writeUInt32LE(1, 4)
  bytes.writeUInt32LE(0x20000, 8)
  bytes.writeUInt32LE(1, 0x34)
  writeTcb(bytes, 0x38, fields.tcb)
  bytes.writeUInt32LE(fields.provider === "aws" ? 4 : 0, 0x48)
  hash(fields.runtimeData).copy(bytes, 0x50)
  fields.measurement.copy(bytes, 0x90)
  fields.hostData.copy(bytes, 0xc0)
  bytes.fill(fields.reportId, 0x140, 0x160)
  writeTcb(bytes, 0x180, fields.tcb)
  bytes.set([0x19, fields.provider === "aws" ? 0x01 : 0x11, 0x01], 0x188)
  fields.chipId.copy(bytes, 0x1a0)
  writeTcb(bytes, 0x1e0, fields.tcb)
  bytes.set([fields.build, 0x37, 1, 0, fields.build, 0x37, 1], 0x1e8)
  writeTcb(bytes, 0x1f0, fields.tcb)
  if (version === 5) {
    bytes.writeBigUInt64LE(fields.launchMitigations ?? 2n, 0x1f8)
    bytes.writeBigUInt64LE(2n, 0x200)
  }

  // SNP uses 72-byte little-endian fields for the P-384 signature's r and s.
  const signature = sign("sha384", bytes.subarray(0, 672), { key, dsaEncoding: "ieee-p1363" })
  signature.subarray(0, 48).reverse().copy(bytes, 672)
  signature.subarray(48).reverse().copy(bytes, 744)
  return bytes
}

const maaClaims = (bytes: Buffer) => ({
  iss: maaIssuer,
  iat: issuedSeconds,
  nbf: issuedSeconds,
  exp: expiresSeconds,
  "x-ms-attestation-type": "sevsnpvm",
  "x-ms-compliance-status": "azure-compliant-uvm",
  "x-ms-sevsnpvm-hostdata": bytes.subarray(0xc0, 0xe0).toString("hex"),
  "x-ms-sevsnpvm-reportdata": bytes.subarray(0x50, 0x90).toString("hex"),
  "x-ms-sevsnpvm-launchmeasurement": bytes.subarray(0x90, 0xc0).toString("hex"),
  "x-ms-sevsnpvm-reportid": bytes.subarray(0x140, 0x160).toString("hex"),
  "x-ms-sevsnpvm-is-debuggable": false,
  "x-ms-sevsnpvm-vmpl": 0,
  "x-ms-sevsnpvm-bootloader-svn": bytes.readUInt8(0x180),
  "x-ms-sevsnpvm-tee-svn": bytes.readUInt8(0x181),
  "x-ms-sevsnpvm-snpfw-svn": bytes.readUInt8(0x186),
  "x-ms-sevsnpvm-microcode-svn": bytes.readUInt8(0x187),
  "x-ms-sevsnpvm-guestsvn": bytes.readUInt32LE(4),
  "x-ms-sevsnpvm-uvm-endorsement": {
    "x-ms-sevsnpvm-launchmeasurement": bytes.subarray(0x90, 0xc0).toString("hex"),
  },
})

const maaToken = (key: KeyObject, claims: ReturnType<typeof maaClaims>) => {
  const header = jsonBytes({ alg: "RS256", kid: maaKeyId }).toString("base64url")
  const body = jsonBytes(claims).toString("base64url")
  const input = `${header}.${body}`
  return `${input}.${sign("sha256", Buffer.from(input), key).toString("base64url")}`
}

const envelope = (key: Signer, payload: object) => {
  const bytes = jsonBytes(payload)
  return {
    version: 1,
    publicKey: derKey(key.publicKey).toString("base64"),
    payload: bytes.toString("base64"),
    signature: sign("sha384", bytes, key.privateKey).toString("base64"),
  }
}

const write = (name: string, value: object) => {
  writeFileSync(new URL(name, import.meta.url), JSON.stringify(value, null, 2) + "\n")
}

const generate = (dir: string) => {
  const nonce = "synthetic-challenge"
  const awsBindings = {
    proxy_ca_sha256: "11".repeat(32),
    settings_sha256: "22".repeat(32),
    vault_tls_spki_sha256: "33".repeat(32),
    ui_tls_spki_sha256: "44".repeat(32),
  }
  const awsRuntimeData = jsonBytes({ nonce, ...awsBindings })
  const runtimeData = jsonBytes({ nonce, ...awsBindings })
  const ccePolicy = Buffer.from("synthetic CCE policy\n")
  const maaKey = rsaKey()
  const manifestKey = ecKey()
  const awsRoot = ca(dir, "ARK-Milan")
  const awsIntermediate = ca(dir, "ASVK-Milan", awsRoot)
  const azureRoot = ca(dir, "ARK-Genoa")
  const azureIntermediate = ca(dir, "ASK-Genoa", azureRoot)
  const awsKey = ecKey()
  const azureKey = ecKey()
  const awsFields: ReportFields = {
    provider: "aws",
    runtimeData: awsRuntimeData,
    measurement: Buffer.alloc(48, 0x1a),
    hostData: Buffer.alloc(32, 0x2a),
    chipId: Buffer.alloc(64),
    tcb: { bootloader: 4, tee: 0, snp: 0x1b, microcode: 0xde },
    build: 0x23,
    reportId: 0x3a,
  }
  const azureFields: ReportFields = {
    provider: "azure",
    runtimeData,
    measurement: Buffer.alloc(48, 0x1b),
    hostData: hash(ccePolicy),
    chipId: Buffer.alloc(64, 0x2b),
    tcb: { bootloader: 4, tee: 0, snp: 0x1b, microcode: 0x56 },
    build: 0x31,
    reportId: 0x3b,
  }
  const lowFirmware = {
    ...azureFields,
    tcb: { ...azureFields.tcb, snp: 0x1a, microcode: 0x55 },
    build: 0x30,
    reportId: 0x4b,
  }
  const awsLeaf = (fields: ReportFields, identity: { chipId: Buffer } | { cspId: string } = { cspId }) =>
    leaf(dir, awsIntermediate, awsKey, "Milan", fields.tcb, identity)
  const awsReport = (fields: ReportFields) => report(fields, awsKey.privateKey).toString("base64")
  const azureReport = report(azureFields, azureKey.privateKey)
  const azureLeaf = (fields: ReportFields, chipId = fields.chipId) =>
    leaf(dir, azureIntermediate, azureKey, "Genoa-B1", fields.tcb, { chipId })
  const claims = maaClaims(azureReport)
  const certificates = (root: CertificateSigner, intermediate: CertificateSigner, leafDer: Buffer) => ({
    root: root.der.toString("base64"),
    intermediate: intermediate.der.toString("base64"),
    leaf: leafDer.toString("base64"),
  })
  const release = (fields: ReportFields, root: CertificateSigner, intermediate: CertificateSigner) => ({
    provider: fields.provider,
    measurement: fields.measurement.toString("hex"),
    hostData: fields.hostData.toString("hex"),
    rootSha256: hash(root.der).toString("hex"),
    intermediateSha256: hash(intermediate.der).toString("hex"),
  })
  const manifest = {
    version: 1,
    issuedAt,
    expiresAt,
    releases: [
      { ...release(awsFields, awsRoot, awsIntermediate), product: "Milan", cspId },
      {
        ...release(azureFields, azureRoot, azureIntermediate),
        product: "Genoa",
        maa: { issuer: maaIssuer, keyId: maaKeyId, publicKey: derKey(maaKey.publicKey).toString("base64") },
      },
    ],
  }
  const bundle = { version: 1, nonce, runtimeData: runtimeData.toString("base64") }
  const awsBundle = (fields: ReportFields) => ({
    ...bundle,
    runtimeData: fields.runtimeData.toString("base64"),
    provider: "aws",
    certificates: certificates(awsRoot, awsIntermediate, awsLeaf(fields)),
    report: awsReport(fields),
  })
  const azureBundle = (fields: ReportFields, bytes: Buffer) => ({
    ...bundle,
    provider: "azure",
    certificates: certificates(azureRoot, azureIntermediate, azureLeaf(fields)),
    report: bytes.toString("base64"),
    maaToken: maaToken(maaKey.privateKey, maaClaims(bytes)),
    ccePolicy: ccePolicy.toString("base64"),
  })
  write("aws.json", awsBundle(awsFields))
  write("azure.json", azureBundle(azureFields, azureReport))
  write("low-firmware.json", azureBundle(lowFirmware, report(lowFirmware, azureKey.privateKey)))
  write("manifest.json", envelope(manifestKey, manifest))
  writeFileSync(new URL("manifest-key.sha256", import.meta.url), hash(derKey(manifestKey.publicKey)).toString("hex") + "\n")

  // Keep the signatures valid to isolate each replacement's failed check.
  const awsWithRuntime = (rd: object) => {
    const rdBytes = jsonBytes(rd)
    return {
      runtimeData: rdBytes.toString("base64"),
      report: awsReport({ ...awsFields, runtimeData: rdBytes }),
    }
  }
  write("signed-negatives.json", {
    wrongMeasurementReport: awsReport({ ...awsFields, measurement: Buffer.alloc(48, 0x5a) }),
    wrongHostDataReport: awsReport({ ...awsFields, hostData: Buffer.alloc(32, 0x5b) }),
    versionThreeReport: awsReport({ ...awsFields, version: 3 }),
    noLaunchMitigationReport: awsReport({ ...awsFields, launchMitigations: 0n }),
    missingProxyCa: awsWithRuntime({ nonce, settings_sha256: awsBindings.settings_sha256, vault_tls_spki_sha256: awsBindings.vault_tls_spki_sha256, ui_tls_spki_sha256: awsBindings.ui_tls_spki_sha256 }),
    missingSettings: awsWithRuntime({ nonce, proxy_ca_sha256: awsBindings.proxy_ca_sha256, vault_tls_spki_sha256: awsBindings.vault_tls_spki_sha256, ui_tls_spki_sha256: awsBindings.ui_tls_spki_sha256 }),
    missingVaultSpki: awsWithRuntime({ nonce, proxy_ca_sha256: awsBindings.proxy_ca_sha256, settings_sha256: awsBindings.settings_sha256, ui_tls_spki_sha256: awsBindings.ui_tls_spki_sha256 }),
    missingUiSpki: awsWithRuntime({ nonce, proxy_ca_sha256: awsBindings.proxy_ca_sha256, settings_sha256: awsBindings.settings_sha256, vault_tls_spki_sha256: awsBindings.vault_tls_spki_sha256 }),
    excessRuntimeProperty: awsWithRuntime({ nonce, ...awsBindings, extra: "unexpected" }),
    vcekUnderAwsIntermediate: awsLeaf(awsFields, { chipId: awsFields.chipId }).toString("base64"),
    wrongCspLeaf: awsLeaf(awsFields, { cspId: "synthetic-other-cloud" }).toString("base64"),
    wrongTcbLeaf: awsLeaf({ ...awsFields, tcb: { ...awsFields.tcb, snp: 0x1c } }).toString("base64"),
    wrongChipIdLeaf: azureLeaf(azureFields, Buffer.alloc(64, 0x5d)).toString("base64"),
    wrongMaaIssuer: maaToken(maaKey.privateKey, { ...claims, iss: "https://other.example.invalid" }),
    wrongMaaReportData: maaToken(maaKey.privateKey, { ...claims, "x-ms-sevsnpvm-reportdata": Buffer.alloc(64, 0x5c).toString("hex") }),
    wrongMaaEndorsement: maaToken(maaKey.privateKey, {
      ...claims,
      "x-ms-sevsnpvm-uvm-endorsement": { "x-ms-sevsnpvm-launchmeasurement": Buffer.alloc(48, 0x5d).toString("hex") },
    }),
    expiredManifest: envelope(manifestKey, { ...manifest, issuedAt: "2020-01-01T00:00:00Z", expiresAt: "2021-01-01T00:00:00Z" }),
    untrustedManifest: envelope(ecKey(), manifest),
  })
}

const temp = mkdtempSync(join(tmpdir(), "scro-attestation-"))
try {
  generate(temp)
} finally {
  rmSync(temp, { recursive: true, force: true })
}
