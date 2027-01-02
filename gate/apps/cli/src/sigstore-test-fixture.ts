/**
 * Test-only ephemeral Fulcio PKI + Rekor bundle generator backed by `openssl`.
 * Never imported by production code.
 */
import { execFileSync } from "node:child_process"
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, X509Certificate } from "node:crypto"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { SigstoreTrustedRoot } from "./sigstore-verify"

export interface TestSigstorePki {
  readonly trustedRoot: SigstoreTrustedRoot
  readonly rekorPrivateKeyPem: string
  readonly rekorLogIdBase64: string
  readonly rootCertPem: string
  readonly intermediateCertPem: string
  readonly rootKeyPem: string
  readonly intermediateKeyPem: string
  readonly cleanup: () => void
  readonly issueLeaf: (opts: {
    readonly sanUri: string
    readonly issuerV1?: string | undefined
    readonly issuerV2?: string | undefined
    readonly notBeforeOffsetSec?: number
    readonly notAfterOffsetSec?: number
    readonly includeCodeSigningEku?: boolean
    readonly keyUsageOverride?: string
    readonly useUntrustedChain?: boolean
    readonly multipleSanUris?: ReadonlyArray<string>
    readonly asCa?: boolean
    readonly rawOidOverride?: string
  }) => { readonly certDer: Buffer; readonly certPem: string; readonly privateKeyPem: string }
  readonly signBundle: (opts: {
    readonly artifact: Uint8Array
    readonly sanUri: string
    readonly issuerV1?: string | undefined
    readonly issuerV2?: string | undefined
    readonly mediaType?: string
    readonly integratedTimeSec?: number
    readonly logIndex?: number
    readonly proofLogIndex?: number
    readonly leafNotBeforeOffsetSec?: number
    readonly leafNotAfterOffsetSec?: number
    readonly includeCodeSigningEku?: boolean
    readonly keyUsageOverride?: string
    readonly useUntrustedChain?: boolean
    readonly multipleSanUris?: ReadonlyArray<string>
    readonly asCa?: boolean
    readonly includeMessageDigest?: boolean
    readonly includeInclusionProof?: boolean
    readonly includeInclusionPromise?: boolean
    readonly tamperSet?: boolean
    readonly tamperLogId?: boolean
    readonly tamperArtifactDigest?: boolean
    readonly tamperEntryCert?: boolean
    readonly tamperMessageDigest?: boolean
    readonly useLegacyChain?: boolean
    readonly bundleIntermediates?: boolean
    readonly omitTlogEntries?: boolean
    readonly rawOidOverride?: string
  }) => { readonly bundleBytes: Buffer; readonly leafCertDer: Buffer; readonly signatureBytes: Buffer }
}

const openssl = (args: ReadonlyArray<string>, cwd: string): Buffer =>
  execFileSync("openssl", [...args], { cwd, stdio: ["ignore", "pipe", "pipe"] })

const rfc6962Leaf = (data: Uint8Array): Buffer =>
  createHash("sha256").update(Buffer.from([0x00])).update(data).digest()

const rfc6962Children = (left: Uint8Array, right: Uint8Array): Buffer =>
  createHash("sha256").update(Buffer.from([0x01])).update(left).update(right).digest()

const formatAsn1Time = (unixSec: number): string => {
  const d = new Date(unixSec * 1000)
  const pad = (n: number) => String(n).padStart(2, "0")
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`
}

const encodeDerUtf8String = (value: string): string => {
  const raw = Buffer.from(value, "utf8")
  if (raw.byteLength < 0x80) {
    return `DER:0c${raw.byteLength.toString(16).padStart(2, "0")}${raw.toString("hex")}`
  }
  const lenHex = raw.byteLength.toString(16).padStart(2, "0")
  return `DER:0c81${lenHex}${raw.toString("hex")}`
}

const encodeDerRawAscii = (value: string): string => `DER:${Buffer.from(value, "utf8").toString("hex")}`

export const createTestSigstorePki = (baseTimeSec = Math.floor(Date.now() / 1000)): TestSigstorePki => {
  const dir = mkdtempSync(join(tmpdir(), "scro-sigstore-pki-"))
  const cleanup = () => rmSync(dir, { recursive: true, force: true })

  // Root CA (ECDSA P-384)
  const rootKeyPath = join(dir, "root.key")
  const rootCertPath = join(dir, "root.pem")
  const rootConf = join(dir, "root.cnf")
  writeFileSync(
    rootConf,
    [
      "[req]",
      "distinguished_name = dn",
      "x509_extensions = v3_ca",
      "prompt = no",
      "[dn]",
      "O = sigstore-test.dev",
      "CN = sigstore-test",
      "[v3_ca]",
      "basicConstraints = critical,CA:TRUE",
      "keyUsage = critical,keyCertSign,cRLSign",
      "subjectKeyIdentifier = hash",
      "authorityKeyIdentifier = keyid:always",
    ].join("\n"),
  )
  openssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", rootKeyPath], dir)
  openssl(["req", "-new", "-x509", "-sha384", "-key", rootKeyPath, "-config", rootConf, "-days", "3650", "-out", rootCertPath], dir)

  // Intermediate CA (ECDSA P-384)
  const intKeyPath = join(dir, "int.key")
  const intCsrPath = join(dir, "int.csr")
  const intCertPath = join(dir, "int.pem")
  const intConf = join(dir, "int.cnf")
  writeFileSync(
    intConf,
    [
      "[req]",
      "distinguished_name = dn",
      "prompt = no",
      "[dn]",
      "O = sigstore-test.dev",
      "CN = sigstore-test-intermediate",
      "[v3_int]",
      "basicConstraints = critical,CA:TRUE",
      "keyUsage = critical,keyCertSign,cRLSign",
      "extendedKeyUsage = codeSigning",
      "subjectKeyIdentifier = hash",
      "authorityKeyIdentifier = keyid:always",
    ].join("\n"),
  )
  openssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", intKeyPath], dir)
  openssl(["req", "-new", "-sha384", "-key", intKeyPath, "-config", intConf, "-out", intCsrPath], dir)
  openssl(
    [
      "x509",
      "-req",
      "-in",
      intCsrPath,
      "-CA",
      rootCertPath,
      "-CAkey",
      rootKeyPath,
      "-CAcreateserial",
      "-sha384",
      "-days",
      "3650",
      "-extfile",
      intConf,
      "-extensions",
      "v3_int",
      "-out",
      intCertPath,
    ],
    dir,
  )

  // Untrusted CA (ECDSA P-384)
  const badRootKeyPath = join(dir, "bad-root.key")
  const badRootCertPath = join(dir, "bad-root.pem")
  openssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", badRootKeyPath], dir)
  openssl(["req", "-new", "-x509", "-sha384", "-key", badRootKeyPath, "-config", rootConf, "-days", "3650", "-out", badRootCertPath], dir)

  // Rekor ECDSA P-256 key
  const rekorPair = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const rekorPrivateKeyPem = rekorPair.privateKey.export({ type: "pkcs8", format: "pem" }).toString()
  const rekorPublicKeyPem = rekorPair.publicKey.export({ type: "spki", format: "pem" }).toString()
  const rekorSpkiDer = rekorPair.publicKey.export({ type: "spki", format: "der" })
  const rekorLogIdBase64 = createHash("sha256").update(rekorSpkiDer).digest("base64")

  const rootCertPem = readFileSync(rootCertPath, "utf8")
  const intermediateCertPem = readFileSync(intCertPath, "utf8")
  const rootKeyPem = readFileSync(rootKeyPath, "utf8")
  const intermediateKeyPem = readFileSync(intKeyPath, "utf8")

  const trustedRoot: SigstoreTrustedRoot = {
    certificateAuthorities: [
      {
        uri: "https://fulcio.sigstore-test.dev",
        certChainPem: [intermediateCertPem, rootCertPem],
        validFromMs: (baseTimeSec - 86400 * 365) * 1000,
      },
    ],
    tlogs: [
      {
        baseUrl: "https://rekor.sigstore-test.dev",
        logIdBase64: rekorLogIdBase64,
        keyDetails: "PKIX_ECDSA_P256_SHA_256",
        publicKeyPem: rekorPublicKeyPem,
        validFromMs: (baseTimeSec - 86400 * 365) * 1000,
      },
    ],
  }

  let seq = 0
  const issueLeaf: TestSigstorePki["issueLeaf"] = (opts) => {
    seq++
    const leafKeyPath = join(dir, `leaf-${seq}.key`)
    const leafCsrPath = join(dir, `leaf-${seq}.csr`)
    const leafCertPath = join(dir, `leaf-${seq}.pem`)
    const leafConfPath = join(dir, `leaf-${seq}.cnf`)
    const dbDir = join(dir, `ca-${seq}`)
    execFileSync("mkdir", ["-p", dbDir])
    writeFileSync(join(dbDir, "index.txt"), "")
    writeFileSync(join(dbDir, "serial"), `${(1000 + seq).toString(16).padStart(8, "0")}\n`)

    const sanList = opts.multipleSanUris ?? [opts.sanUri]
    const ku = opts.keyUsageOverride ?? (opts.asCa ? "keyCertSign,cRLSign" : "digitalSignature")
    const extLines: Array<string> = [
      `basicConstraints = critical,${opts.asCa ? "CA:TRUE" : "CA:FALSE"}`,
      `keyUsage = critical,${ku}`,
      "subjectKeyIdentifier = hash",
      "authorityKeyIdentifier = keyid",
      `subjectAltName = ${sanList.map((u) => `URI:${u}`).join(",")}`,
    ]
    if (opts.includeCodeSigningEku !== false) {
      extLines.push("extendedKeyUsage = codeSigning")
    }
    if (opts.issuerV1 !== undefined) {
      extLines.push(`1.3.6.1.4.1.57264.1.1 = ${encodeDerRawAscii(opts.issuerV1)}`)
    }
    if (opts.issuerV2 !== undefined) {
      extLines.push(`1.3.6.1.4.1.57264.1.8 = ${encodeDerUtf8String(opts.issuerV2)}`)
    }
    if (opts.rawOidOverride !== undefined) {
      extLines.push(opts.rawOidOverride)
    }

    const caCert = opts.useUntrustedChain ? badRootCertPath : intCertPath
    const caKey = opts.useUntrustedChain ? badRootKeyPath : intKeyPath
    writeFileSync(
      leafConfPath,
      [
        "[ca]",
        "default_ca = ca_def",
        "[ca_def]",
        `dir = ${dbDir}`,
        `database = ${join(dbDir, "index.txt")}`,
        `serial = ${join(dbDir, "serial")}`,
        `new_certs_dir = ${dbDir}`,
        `certificate = ${caCert}`,
        `private_key = ${caKey}`,
        "default_md = sha384",
        "policy = policy_any",
        "x509_extensions = v3_leaf",
        "copy_extensions = none",
        "unique_subject = no",
        "[policy_any]",
        "commonName = optional",
        "[req]",
        "distinguished_name = dn",
        "prompt = no",
        "[dn]",
        "CN = fulcio-test",
        "[v3_leaf]",
        ...extLines,
      ].join("\n"),
    )

    openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", leafKeyPath], dir)
    openssl(["req", "-new", "-sha256", "-key", leafKeyPath, "-config", leafConfPath, "-out", leafCsrPath], dir)
    const startSec = baseTimeSec + (opts.notBeforeOffsetSec ?? -60)
    const endSec = baseTimeSec + (opts.notAfterOffsetSec ?? 600)
    openssl(
      [
        "ca",
        "-batch",
        "-notext",
        "-config",
        leafConfPath,
        "-startdate",
        formatAsn1Time(startSec),
        "-enddate",
        formatAsn1Time(endSec),
        "-in",
        leafCsrPath,
        "-out",
        leafCertPath,
      ],
      dir,
    )
    const certPem = readFileSync(leafCertPath, "utf8")
    const certDer = Buffer.from(new X509Certificate(certPem).raw)
    const privateKeyPem = readFileSync(leafKeyPath, "utf8")
    return { certDer, certPem, privateKeyPem }
  }

  const signBundle: TestSigstorePki["signBundle"] = (opts) => {
    const leaf = issueLeaf({
      sanUri: opts.sanUri,
      issuerV1: opts.issuerV1 === undefined && opts.issuerV2 === undefined ? "https://token.actions.githubusercontent.com" : opts.issuerV1,
      issuerV2: opts.issuerV1 === undefined && opts.issuerV2 === undefined ? "https://token.actions.githubusercontent.com" : opts.issuerV2,
      ...(opts.leafNotBeforeOffsetSec === undefined ? {} : { notBeforeOffsetSec: opts.leafNotBeforeOffsetSec }),
      ...(opts.leafNotAfterOffsetSec === undefined ? {} : { notAfterOffsetSec: opts.leafNotAfterOffsetSec }),
      ...(opts.includeCodeSigningEku === undefined ? {} : { includeCodeSigningEku: opts.includeCodeSigningEku }),
      ...(opts.keyUsageOverride === undefined ? {} : { keyUsageOverride: opts.keyUsageOverride }),
      ...(opts.useUntrustedChain === undefined ? {} : { useUntrustedChain: opts.useUntrustedChain }),
      ...(opts.multipleSanUris === undefined ? {} : { multipleSanUris: opts.multipleSanUris }),
      ...(opts.asCa === undefined ? {} : { asCa: opts.asCa }),
      ...(opts.rawOidOverride === undefined ? {} : { rawOidOverride: opts.rawOidOverride }),
    })

    const leafPriv = createPrivateKey(leaf.privateKeyPem)
    const signatureBytes = sign("sha256", opts.artifact, leafPriv)
    const artifactDigest = createHash("sha256").update(opts.artifact).digest()
    const digestHex = opts.tamperArtifactDigest ? "0".repeat(64) : artifactDigest.toString("hex")
    const entryCertPem = opts.tamperEntryCert ? intermediateCertPem : leaf.certPem
    const integratedTimeSec = opts.integratedTimeSec ?? baseTimeSec
    const logIndex = opts.logIndex ?? 1

    const bodyJson = {
      apiVersion: "0.0.1",
      kind: "hashedrekord",
      spec: {
        data: { hash: { algorithm: "sha256", value: digestHex } },
        signature: {
          content: signatureBytes.toString("base64"),
          publicKey: { content: Buffer.from(entryCertPem, "utf8").toString("base64") },
        },
      },
    }
    const bodyBytes = Buffer.from(JSON.stringify(bodyJson), "utf8")
    const bodyB64 = bodyBytes.toString("base64")
    const logIdB64 = opts.tamperLogId
      ? Buffer.alloc(32, 0xaa).toString("base64")
      : rekorLogIdBase64
    const logIdHex = Buffer.from(logIdB64, "base64").toString("hex")

    const rekorPriv = createPrivateKey(rekorPrivateKeyPem)
    const setPayload = JSON.stringify({
      body: bodyB64,
      integratedTime: integratedTimeSec,
      logID: logIdHex,
      logIndex,
    })
    const setSig = Buffer.from(sign("sha256", Buffer.from(setPayload, "utf8"), rekorPriv))
    if (opts.tamperSet) setSig[setSig.byteLength - 1] = (setSig[setSig.byteLength - 1] ?? 0) ^ 0xff

    const tlogEntry: Record<string, unknown> = {
      logIndex: String(logIndex),
      logId: { keyId: logIdB64 },
      kindVersion: { kind: "hashedrekord", version: "0.0.1" },
      integratedTime: String(integratedTimeSec),
      canonicalizedBody: bodyB64,
    }
    if (opts.includeInclusionPromise !== false) {
      tlogEntry["inclusionPromise"] = { signedEntryTimestamp: setSig.toString("base64") }
    }
    if (opts.includeInclusionProof) {
      // Build a 2-leaf Merkle tree where our entry sits at shard-local proofLogIndex (default: logIndex).
      // Supports sharded Rekor v1 tests where global logIndex >= treeSize > proofLogIndex.
      const shardIdx = opts.proofLogIndex ?? logIndex
      const peer = createHash("sha256").update("peer-leaf").digest()
      const leafHash = rfc6962Leaf(bodyBytes)
      const rootHash = shardIdx === 0 ? rfc6962Children(leafHash, peer) : rfc6962Children(peer, leafHash)
      const checkpointBody = `rekor.sigstore-test.dev - 1\n2\n${rootHash.toString("base64")}\n`
      const cpSig = sign("sha256", Buffer.from(checkpointBody, "utf8"), rekorPriv)
      const hint = createPublicKey(rekorPriv).export({ type: "spki", format: "der" }).subarray(0, 4)
      const cpSigB64 = Buffer.concat([hint, cpSig]).toString("base64")
      tlogEntry["inclusionProof"] = {
        logIndex: String(shardIdx),
        rootHash: rootHash.toString("base64"),
        treeSize: "2",
        hashes: [peer.toString("base64")],
        checkpoint: { envelope: `${checkpointBody}\n\u2014 rekor.sigstore-test.dev ${cpSigB64}\n` },
      }
    }

    const useChain = opts.useLegacyChain || opts.mediaType?.includes("version=0.1") || opts.mediaType?.includes("version=0.2")
    const verificationMaterial: Record<string, unknown> = useChain
      ? {
          x509CertificateChain: {
            certificates: [
              { rawBytes: leaf.certDer.toString("base64") },
              ...(opts.bundleIntermediates === false
                ? []
                : [{ rawBytes: Buffer.from(new X509Certificate(intermediateCertPem).raw).toString("base64") }]),
            ],
          },
          tlogEntries: opts.omitTlogEntries ? [] : [tlogEntry],
        }
      : {
          certificate: { rawBytes: leaf.certDer.toString("base64") },
          tlogEntries: opts.omitTlogEntries ? [] : [tlogEntry],
        }

    const messageSignature: Record<string, unknown> = {
      signature: signatureBytes.toString("base64"),
    }
    if (opts.includeMessageDigest !== false) {
      const digestBytes = opts.tamperMessageDigest ? Buffer.alloc(32, 0x11) : artifactDigest
      messageSignature["messageDigest"] = { algorithm: "SHA2_256", digest: digestBytes.toString("base64") }
    }

    const bundle = {
      mediaType: opts.mediaType ?? "application/vnd.dev.sigstore.bundle.v0.3+json",
      verificationMaterial,
      messageSignature,
    }
    return {
      bundleBytes: Buffer.from(JSON.stringify(bundle), "utf8"),
      leafCertDer: leaf.certDer,
      signatureBytes,
    }
  }

  return {
    trustedRoot,
    rekorPrivateKeyPem,
    rekorLogIdBase64,
    rootCertPem,
    intermediateCertPem,
    rootKeyPem,
    intermediateKeyPem,
    cleanup,
    issueLeaf,
    signBundle,
  }
}
