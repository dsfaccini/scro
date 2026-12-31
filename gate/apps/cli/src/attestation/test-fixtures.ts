/**
 * Synthetic attestation test harness: builds valid AMD Milan VLEK (AWS) and
 * Genoa VCEK + MAA (Azure) evidence bundles dynamically for any live challenge
 * and expected runtime bindings, plus scoped loopback HTTPS servers.
 */
import { execFileSync } from "node:child_process"
import { X509Certificate, createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { type IncomingMessage, type ServerResponse } from "node:http"
import { createServer as createHttpsServer } from "node:https"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"

const hash = (bytes: Buffer) => createHash("sha256").update(bytes).digest()
const jsonBytes = (value: object) => Buffer.from(JSON.stringify(value), "utf8")
const derKey = (key: KeyObject) => key.export({ type: "spki", format: "der" })
const ecKey = () => generateKeyPairSync("ec", { namedCurve: "secp384r1" })
const rsaKey = () => generateKeyPairSync("rsa", { modulusLength: 2048 })
const oid = "1.3.6.1.4.1.3704.1"
const issuedAt = "2025-01-01T00:00:00Z"
const expiresAt = "2040-01-01T00:00:00Z"
const issuedSeconds = Date.parse(issuedAt) / 1000
const expiresSeconds = Date.parse(expiresAt) / 1000
const cspId = "synthetic-aws"
const maaIssuer = "https://maa.example.invalid"
const maaKeyId = "synthetic-maa"

interface Tcb {
  readonly bootloader: number
  readonly tee: number
  readonly snp: number
  readonly microcode: number
}

interface Signer {
  readonly privateKey: KeyObject
  readonly publicKey: KeyObject
}

interface CertificateSigner extends Signer {
  readonly der: Buffer
}

const writeTcb = (report: Buffer, offset: number, tcb: Tcb) => {
  report.writeUInt8(tcb.bootloader, offset)
  report.writeUInt8(tcb.tee, offset + 1)
  report.writeUInt8(tcb.snp, offset + 6)
  report.writeUInt8(tcb.microcode, offset + 7)
}

const createCert = (
  dir: string,
  subject: string,
  key: Signer,
  issuer: CertificateSigner | undefined,
  extensions: ReadonlyArray<string>,
): Buffer => {
  const keyPath = join(dir, "issuer.key")
  const caPath = join(dir, "issuer.der")
  const publicPath = join(dir, "subject.pem")
  const configPath = join(dir, "extensions.cnf")
  writeFileSync(keyPath, (issuer ?? key).privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 })
  writeFileSync(publicPath, key.publicKey.export({ type: "spki", format: "pem" }))
  writeFileSync(configPath, `${extensions.join("\n")}\n`)
  if (issuer !== undefined) writeFileSync(caPath, issuer.der)
  return execFileSync("openssl", [
    "x509",
    "-new",
    "-subj",
    `/O=scro synthetic attestation/CN=${subject}`,
    "-force_pubkey",
    publicPath,
    "-extfile",
    configPath,
    "-sha384",
    "-sigopt",
    "rsa_padding_mode:pss",
    "-sigopt",
    "rsa_pss_saltlen:digest",
    "-not_before",
    "20250101000000Z",
    "-not_after",
    "20410101000000Z",
    "-outform",
    "DER",
    ...(issuer !== undefined ? ["-CA", caPath, "-CAkey", keyPath] : ["-key", keyPath]),
  ])
}

const createCa = (dir: string, subject: string, issuer?: CertificateSigner): CertificateSigner => {
  const signer = rsaKey()
  return {
    ...signer,
    der: createCert(dir, subject, signer, issuer, [
      `basicConstraints=critical,CA:TRUE,pathlen:${issuer !== undefined ? 0 : 1}`,
      "keyUsage=critical,keyCertSign,cRLSign",
      "subjectKeyIdentifier=hash",
    ]),
  }
}

const createLeaf = (
  dir: string,
  issuer: CertificateSigner,
  signer: Signer,
  product: string,
  tcb: Tcb,
  identity: { readonly chipId: Buffer } | { readonly cspId: string },
): Buffer => {
  const platformId = "cspId" in identity ? `${oid}.5=ASN1:IA5STRING:${identity.cspId}` : `${oid}.4=DER:${identity.chipId.toString("hex")}`
  return createCert(dir, "cspId" in identity ? "SEV-VLEK" : "SEV-VCEK", signer, issuer, [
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

const signReport = (
  fields: {
    readonly provider: "aws" | "azure"
    readonly runtimeData: Buffer
    readonly measurement: Buffer
    readonly hostData: Buffer
    readonly chipId: Buffer
    readonly tcb: Tcb
    readonly build: number
    readonly reportId: number
    readonly version?: 3 | 5
  },
  key: KeyObject,
): Buffer => {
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
    bytes.writeBigUInt64LE(2n, 0x1f8)
    bytes.writeBigUInt64LE(2n, 0x200)
  }
  const signature = sign("sha384", bytes.subarray(0, 672), { key, dsaEncoding: "ieee-p1363" })
  signature.subarray(0, 48).reverse().copy(bytes, 672)
  signature.subarray(48).reverse().copy(bytes, 744)
  return bytes
}

const signMaaToken = (key: KeyObject, reportBytes: Buffer): string => {
  const header = jsonBytes({ alg: "RS256", kid: maaKeyId }).toString("base64url")
  const claims = {
    iss: maaIssuer,
    iat: issuedSeconds,
    nbf: issuedSeconds,
    exp: expiresSeconds,
    "x-ms-attestation-type": "sevsnpvm",
    "x-ms-compliance-status": "azure-compliant-uvm",
    "x-ms-sevsnpvm-hostdata": reportBytes.subarray(0xc0, 0xe0).toString("hex"),
    "x-ms-sevsnpvm-reportdata": reportBytes.subarray(0x50, 0x90).toString("hex"),
    "x-ms-sevsnpvm-launchmeasurement": reportBytes.subarray(0x90, 0xc0).toString("hex"),
    "x-ms-sevsnpvm-reportid": reportBytes.subarray(0x140, 0x160).toString("hex"),
    "x-ms-sevsnpvm-is-debuggable": false,
    "x-ms-sevsnpvm-vmpl": 0,
    "x-ms-sevsnpvm-bootloader-svn": reportBytes.readUInt8(0x180),
    "x-ms-sevsnpvm-tee-svn": reportBytes.readUInt8(0x181),
    "x-ms-sevsnpvm-snpfw-svn": reportBytes.readUInt8(0x186),
    "x-ms-sevsnpvm-microcode-svn": reportBytes.readUInt8(0x187),
    "x-ms-sevsnpvm-guestsvn": reportBytes.readUInt32LE(4),
    "x-ms-sevsnpvm-uvm-endorsement": {
      "x-ms-sevsnpvm-launchmeasurement": reportBytes.subarray(0x90, 0xc0).toString("hex"),
    },
  }
  const body = jsonBytes(claims).toString("base64url")
  const input = `${header}.${body}`
  return `${input}.${sign("sha256", Buffer.from(input), key).toString("base64url")}`
}

export const certSpkiSha256 = (pem: string): string =>
  hash(new X509Certificate(pem).publicKey.export({ format: "der", type: "spki" })).toString("hex")

export interface SyntheticAttestationAuthority {
  readonly manifestJson: string
  readonly manifestKeySha256: string
  readonly buildAwsBundle: (input: {
    readonly nonce: string
    readonly proxyCaSha256: string
    readonly settingsSha256: string
    readonly vaultTlsSpkiSha256: string
    readonly uiTlsSpkiSha256: string
    readonly version?: 3 | 5
    readonly bundleNonce?: string
  }) => string
  readonly buildAzureBundle: (input: {
    readonly nonce: string
    readonly bundleNonce?: string
    readonly proxyCaSha256?: string
    readonly settingsSha256?: string
    readonly vaultTlsSpkiSha256?: string
    readonly uiTlsSpkiSha256?: string
    readonly maaForDifferentReport?: boolean
  }) => string
  readonly buildAzureSidecarFixture: (options?: {
    readonly endorsementsFormat?: "thim-json" | "pem"
  }) => {
    readonly ccePolicyBase64: string
    readonly combinedResponse: (runtimeDataBase64: string) => {
      readonly evidence: string
      readonly endorsements: string
      readonly endorsed_tcb: string
      readonly uvm_endorsements: string
      readonly reportBytes: Buffer
    }
    readonly maaResponse: (reportBytes: Buffer) => { readonly token: string }
  }
}

const derToPem = (der: Buffer): string => {
  const b64 = der.toString("base64")
  const lines: Array<string> = []
  for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64))
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`
}

export const createSyntheticAuthority = (): SyntheticAttestationAuthority => {
  const dir = mkdtempSync(join(tmpdir(), "scro-live-attest-"))
  try {
    const ccePolicy = Buffer.from("synthetic live CCE policy\n")
    const maaKey = rsaKey()
    const manifestKey = ecKey()
    const awsRoot = createCa(dir, "ARK-Milan")
    const awsIntermediate = createCa(dir, "ASVK-Milan", awsRoot)
    const azureRoot = createCa(dir, "ARK-Genoa")
    const azureIntermediate = createCa(dir, "ASK-Genoa", azureRoot)
    const awsKey = ecKey()
    const azureKey = ecKey()

    const awsTcb: Tcb = { bootloader: 4, tee: 0, snp: 0x1b, microcode: 0xde }
    const azureTcb: Tcb = { bootloader: 4, tee: 0, snp: 0x1b, microcode: 0x56 }
    const awsMeasurement = Buffer.alloc(48, 0x1a)
    const awsHostData = Buffer.alloc(32, 0x2a)
    const azureMeasurement = Buffer.alloc(48, 0x1b)
    const azureHostData = hash(ccePolicy)
    const azureChipId = Buffer.alloc(64, 0x2b)

    const awsLeafDer = createLeaf(dir, awsIntermediate, awsKey, "Milan", awsTcb, { cspId })
    const azureLeafDer = createLeaf(dir, azureIntermediate, azureKey, "Genoa-B1", azureTcb, { chipId: azureChipId })

    const manifestPayload = jsonBytes({
      version: 1,
      issuedAt,
      expiresAt,
      releases: [
        {
          provider: "aws",
          product: "Milan",
          measurement: awsMeasurement.toString("hex"),
          hostData: awsHostData.toString("hex"),
          rootSha256: hash(awsRoot.der).toString("hex"),
          intermediateSha256: hash(awsIntermediate.der).toString("hex"),
          cspId,
        },
        {
          provider: "azure",
          product: "Genoa",
          measurement: azureMeasurement.toString("hex"),
          hostData: azureHostData.toString("hex"),
          rootSha256: hash(azureRoot.der).toString("hex"),
          intermediateSha256: hash(azureIntermediate.der).toString("hex"),
          maa: {
            issuer: maaIssuer,
            keyId: maaKeyId,
            publicKey: derKey(maaKey.publicKey).toString("base64"),
          },
        },
      ],
    })
    const manifestJson = JSON.stringify({
      version: 1,
      publicKey: derKey(manifestKey.publicKey).toString("base64"),
      payload: manifestPayload.toString("base64"),
      signature: sign("sha384", manifestPayload, manifestKey.privateKey).toString("base64"),
    })
    const manifestKeySha256 = hash(derKey(manifestKey.publicKey)).toString("hex")

    const awsCertificates = {
      root: awsRoot.der.toString("base64"),
      intermediate: awsIntermediate.der.toString("base64"),
      leaf: awsLeafDer.toString("base64"),
    }
    const azureCertificates = {
      root: azureRoot.der.toString("base64"),
      intermediate: azureIntermediate.der.toString("base64"),
      leaf: azureLeafDer.toString("base64"),
    }

    return {
      manifestJson,
      manifestKeySha256,
      buildAwsBundle: (input) => {
        const runtimeData = jsonBytes({
          nonce: input.nonce,
          proxy_ca_sha256: input.proxyCaSha256,
          settings_sha256: input.settingsSha256,
          vault_tls_spki_sha256: input.vaultTlsSpkiSha256,
          ui_tls_spki_sha256: input.uiTlsSpkiSha256,
        })
        const rep = signReport(
          {
            provider: "aws",
            runtimeData,
            measurement: awsMeasurement,
            hostData: awsHostData,
            chipId: Buffer.alloc(64),
            tcb: awsTcb,
            build: 0x23,
            reportId: 0x3a,
            ...(input.version === undefined ? {} : { version: input.version }),
          },
          awsKey.privateKey,
        )
        return JSON.stringify({
          version: 1,
          provider: "aws",
          report: rep.toString("base64"),
          certificates: awsCertificates,
          nonce: input.bundleNonce ?? input.nonce,
          runtimeData: runtimeData.toString("base64"),
        })
      },
      buildAzureBundle: (input) => {
        const runtimeObj: Record<string, string> = { nonce: input.nonce }
        if (input.proxyCaSha256 !== undefined) runtimeObj["proxy_ca_sha256"] = input.proxyCaSha256
        if (input.settingsSha256 !== undefined) runtimeObj["settings_sha256"] = input.settingsSha256
        if (input.vaultTlsSpkiSha256 !== undefined) runtimeObj["vault_tls_spki_sha256"] = input.vaultTlsSpkiSha256
        if (input.uiTlsSpkiSha256 !== undefined) runtimeObj["ui_tls_spki_sha256"] = input.uiTlsSpkiSha256
        const runtimeData = jsonBytes(runtimeObj)
        const rep = signReport(
          {
            provider: "azure",
            runtimeData,
            measurement: azureMeasurement,
            hostData: azureHostData,
            chipId: azureChipId,
            tcb: azureTcb,
            build: 0x31,
            reportId: 0x3b,
          },
          azureKey.privateKey,
        )
        const maaReport =
          input.maaForDifferentReport === true
            ? signReport(
                {
                  provider: "azure",
                  runtimeData: jsonBytes({ nonce: `${input.nonce}-other-report` }),
                  measurement: azureMeasurement,
                  hostData: azureHostData,
                  chipId: azureChipId,
                  tcb: azureTcb,
                  build: 0x31,
                  reportId: 0x3c,
                },
                azureKey.privateKey,
              )
            : rep
        return JSON.stringify({
          version: 1,
          provider: "azure",
          report: rep.toString("base64"),
          certificates: azureCertificates,
          nonce: input.bundleNonce ?? input.nonce,
          runtimeData: runtimeData.toString("base64"),
          maaToken: signMaaToken(maaKey.privateKey, maaReport),
          ccePolicy: ccePolicy.toString("base64"),
        })
      },
      buildAzureSidecarFixture: (options) => {
        const format = options?.endorsementsFormat ?? "thim-json"
        const vcekPem = derToPem(azureLeafDer)
        const askPem = derToPem(azureIntermediate.der)
        const arkPem = derToPem(azureRoot.der)
        const endorsements =
          format === "pem"
            ? Buffer.from(`${vcekPem}${askPem}${arkPem}`, "utf8").toString("base64")
            : Buffer.from(
                JSON.stringify({
                  vcekCert: vcekPem,
                  certificateChain: `${askPem}${arkPem}`,
                  tcbm: "0000000000000000",
                  cacheControl: "86400",
                }),
                "utf8",
              ).toString("base64")
        return {
          ccePolicyBase64: ccePolicy.toString("base64"),
          combinedResponse: (runtimeDataBase64) => {
            const runtimeData = Buffer.from(runtimeDataBase64, "base64")
            const reportBytes = signReport(
              {
                provider: "azure",
                runtimeData,
                measurement: azureMeasurement,
                hostData: azureHostData,
                chipId: azureChipId,
                tcb: azureTcb,
                build: 0x31,
                reportId: 0x3b,
              },
              azureKey.privateKey,
            )
            return {
              evidence: reportBytes.toString("base64"),
              endorsements,
              endorsed_tcb: "0000000000000000",
              uvm_endorsements: Buffer.from("synthetic-uvm-endorsement").toString("base64"),
              reportBytes,
            }
          },
          maaResponse: (reportBytes) => ({
            token: signMaaToken(maaKey.privateKey, reportBytes),
          }),
        }
      },
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** Scoped loopback HTTPS server presenting `leaf` for `127.0.0.1`, returning its origin URL and leaf SPKI SHA-256. */
export const serveHttpsEndpoint = (
  leaf: { readonly key: string; readonly cert: string },
  caPem: string,
  handler: (req: IncomingMessage, res: ServerResponse) => void = (_req, res) => {
    res.writeHead(200, { "content-type": "text/plain" })
    res.end("ok")
  },
) =>
  Effect.acquireRelease(
    Effect.callback<{ readonly url: string; readonly port: number; readonly spkiSha256: string; readonly close: () => void }>((resume) => {
      const server = createHttpsServer({ key: leaf.key, cert: `${leaf.cert}${caPem}` }, handler)
      const spkiSha256 = certSpkiSha256(leaf.cert)
      server.listen(0, "127.0.0.1", () => {
        const address = server.address()
        const port = typeof address === "object" && address !== null ? address.port : 0
        resume(Effect.succeed({ url: `https://127.0.0.1:${port}`, port, spkiSha256, close: () => server.close() }))
      })
    }),
    (srv) => Effect.sync(srv.close),
  )
