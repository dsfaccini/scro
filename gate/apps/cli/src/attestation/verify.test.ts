import { createHash, generateKeyPairSync, sign } from "node:crypto"
import { readFileSync } from "node:fs"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import aws from "../../test/fixtures/attestation/aws.json"
import azure from "../../test/fixtures/attestation/azure.json"
import lowFirmware from "../../test/fixtures/attestation/low-firmware.json"
import manifest from "../../test/fixtures/attestation/manifest.json"
import signed from "../../test/fixtures/attestation/signed-negatives.json"
import { readManifest } from "./schema.js"
import { type ExpectedAttestationBindings, verifyAttestation, verifyAttestationWithBindings } from "./verify.js"

const pinName = "SCRO_ATTEST_MANIFEST_KEY_SHA256"
const pin = readFileSync(new URL("../../test/fixtures/attestation/manifest-key.sha256", import.meta.url), "utf8").trim()
const testManifestKey = generateKeyPairSync("ec", { namedCurve: "secp384r1" })
const testManifestSpki = testManifestKey.publicKey.export({ type: "spki", format: "der" })
const testManifestPin = createHash("sha256").update(testManifestSpki).digest("hex")
const baseManifest = readManifest(Buffer.from(manifest.payload, "base64").toString("utf8"))
const baseAwsRelease = baseManifest.releases.find((release) => release.provider === "aws")
if (!baseAwsRelease) throw new Error("Missing synthetic AWS release fixture")

const signManifest = (releases: ReadonlyArray<object>) => {
  const payload = Buffer.from(JSON.stringify({ ...baseManifest, releases }), "utf8")
  return {
    version: 1,
    publicKey: testManifestSpki.toString("base64"),
    payload: payload.toString("base64"),
    signature: sign("sha384", payload, testManifestKey.privateKey).toString("base64"),
  }
}

const awsReleaseWithoutCsp = {
  provider: baseAwsRelease.provider,
  product: baseAwsRelease.product,
  measurement: baseAwsRelease.measurement,
  hostData: baseAwsRelease.hostData,
  rootSha256: baseAwsRelease.rootSha256,
  intermediateSha256: baseAwsRelease.intermediateSha256,
}

const verify = (bundle: object, releaseManifest: object = manifest, expected?: ExpectedAttestationBindings) =>
  verifyAttestation(JSON.stringify(bundle), JSON.stringify(releaseManifest), expected)

const awsExpected: ExpectedAttestationBindings = {
  proxyCaSha256: "11".repeat(32),
  settingsSha256: "22".repeat(32),
  vaultTlsSpkiSha256: "33".repeat(32),
  uiTlsSpkiSha256: "44".repeat(32),
}

const flipByte = (value: string, offset: number, encoding: "base64" | "base64url" = "base64") => {
  const bytes = Buffer.from(value, encoding)
  const index = offset >= 0 ? offset : bytes.length + offset
  bytes.writeUInt8(bytes.readUInt8(index) ^ 1, index)
  return bytes.toString(encoding)
}

describe("offline attestation verification", () => {
  beforeEach(() => {
    vi.stubEnv(pinName, pin)
    vi.useFakeTimers({ toFake: ["Date"] })
    vi.setSystemTime(new Date("2026-12-01T00:00:00Z"))
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllEnvs()
  })

  it("passes the Microsoft-endorsed Azure evidence at the inclusive Genoa firmware floors", () => {
    expect(verify(azure)).toMatchObject({ status: "pass", tier: "Endorsed", warnings: [] })
  })

  it("passes the AWS VLEK evidence at the inclusive Milan firmware floors", () => {
    expect(verify(aws, manifest, awsExpected)).toMatchObject({ status: "pass", tier: "Attested", warnings: [] })
  })

  it.each([
    ["missing proxy_ca_sha256", signed.missingProxyCa, /proxy_ca_sha256/i],
    ["missing settings_sha256", signed.missingSettings, /settings_sha256/i],
    ["missing vault_tls_spki_sha256", signed.missingVaultSpki, /vault_tls_spki_sha256/i],
    ["missing ui_tls_spki_sha256", signed.missingUiSpki, /ui_tls_spki_sha256/i],
    ["excess runtimeData property", signed.excessRuntimeProperty, /runtime data/i],
  ])("rejects AWS bundle with %s", (_label, replacement, message) => {
    expect(verify({ ...aws, ...replacement }, manifest, awsExpected)).toMatchObject({
      status: "fail",
      message: expect.stringMatching(message),
    })
  })

  it.each([
    ["missing expected proxy_ca_sha256", { ...awsExpected, proxyCaSha256: undefined }, /requires an expected proxy_ca_sha256/i],
    ["missing expected settings_sha256", { ...awsExpected, settingsSha256: undefined }, /requires an expected settings_sha256/i],
    ["missing expected vault_tls_spki_sha256", { ...awsExpected, vaultTlsSpkiSha256: undefined }, /requires an expected vault_tls_spki_sha256/i],
    ["missing expected ui_tls_spki_sha256", { ...awsExpected, uiTlsSpkiSha256: undefined }, /requires an expected ui_tls_spki_sha256/i],
    ["omitted expected bindings object", undefined, /requires an expected proxy_ca_sha256/i],
  ])("fails closed on AWS bundle when %s rather than checking presence alone", (_label, expected, message) => {
    expect(verify(aws, manifest, expected)).toMatchObject({
      status: "fail",
      message: expect.stringMatching(message),
    })
  })

  it.each([
    ["proxy_ca_sha256", { ...awsExpected, proxyCaSha256: "ff".repeat(32) }, /proxy_ca_sha256/i],
    ["settings_sha256", { ...awsExpected, settingsSha256: "ff".repeat(32) }, /settings_sha256/i],
    ["vault_tls_spki_sha256", { ...awsExpected, vaultTlsSpkiSha256: "ff".repeat(32) }, /vault_tls_spki_sha256/i],
    ["ui_tls_spki_sha256", { ...awsExpected, uiTlsSpkiSha256: "ff".repeat(32) }, /ui_tls_spki_sha256/i],
    ["uppercase expected digest", { ...awsExpected, settingsSha256: "AA".repeat(32) }, /lowercase hex/i],
  ])("rejects mismatched or malformed expected %s on AWS bundle", (_label, expected, message) => {
    expect(verify(aws, manifest, expected)).toMatchObject({
      status: "fail",
      message: expect.stringMatching(message),
    })
  })

  it("enforces caller-supplied expected challenge on AWS and Azure bundles", () => {
    expect(verify(aws, manifest, { ...awsExpected, challenge: aws.nonce })).toMatchObject({
      status: "pass",
      tier: "Attested",
      warnings: [],
    })
    expect(verify(azure, manifest, { challenge: azure.nonce })).toMatchObject({
      status: "pass",
      tier: "Endorsed",
      warnings: [],
    })
    expect(verify(aws, manifest, { ...awsExpected, challenge: "stale-or-different-challenge" })).toMatchObject({
      status: "fail",
      message: expect.stringMatching(/expected challenge/i),
    })
    expect(verify(azure, manifest, { challenge: "stale-or-different-challenge" })).toMatchObject({
      status: "fail",
      message: expect.stringMatching(/expected challenge/i),
    })
    expect(verify(azure, manifest, { challenge: "invalid challenge with spaces" })).toMatchObject({
      status: "fail",
      message: expect.stringMatching(/URL-safe/i),
    })
    expect(verify(aws, manifest, { ...awsExpected, live: true })).toMatchObject({
      status: "fail",
      message: expect.stringMatching(/caller-generated challenge/i),
    })
    expect(verify(aws, manifest, { ...awsExpected, challenge: aws.nonce, live: true })).toMatchObject({
      status: "fail",
      message: expect.stringMatching(/observed vault_tls_spki_sha256/i),
    })
  })

  it("keeps runtime digest bindings optional on offline Azure bundles unless pinned or live-observed", () => {
    expect(verify(azure)).toMatchObject({ status: "pass", tier: "Endorsed", warnings: [] })
    expect(verify(azure, manifest, { settingsSha256: "22".repeat(32) })).toMatchObject({
      status: "fail",
      message: expect.stringMatching(/settings_sha256/i),
    })
    expect(verify(azure, manifest, { observedVaultTlsSpkiSha256: "33".repeat(32) })).toMatchObject({
      status: "fail",
      message: expect.stringMatching(/vault_tls_spki_sha256/i),
    })
    expect(
      verifyAttestationWithBindings(JSON.stringify(azure), JSON.stringify(manifest), {
        deferProxyCaPin: true,
      }).result,
    ).toMatchObject({
      status: "fail",
      message: expect.stringMatching(/proxy_ca_sha256/i),
    })
  })

  it("warns when Genoa firmware, SNP and microcode are below their floors", () => {
    const result = verify(lowFirmware)
    expect(result).toMatchObject({ status: "warn", tier: "Endorsed" })
    expect(result.warnings).toEqual([
      expect.stringMatching(/firmware.*AMD-SB-3020/i),
      expect.stringMatching(/SNP.*AMD-SB-3020/i),
      expect.stringMatching(/microcode.*AMD-SB-3027/i),
    ])
  })

  it.each([
    ["version 3", signed.versionThreeReport],
    ["missing launch mitigation", signed.noLaunchMitigationReport],
  ])("warns when the mitigations are unconfirmed due to %s", (_label, report) => {
    expect(verify({ ...aws, report }, manifest, awsExpected)).toMatchObject({
      status: "warn",
      tier: "Attested",
      warnings: [expect.stringMatching(/AMD-SB-3020 mitigation/i)],
    })
  })

  it.each([
    ["changed SNP report byte", { ...aws, report: flipByte(aws.report, 4) }, /SNP report signature/i],
    ["changed SNP signature padding", { ...aws, report: flipByte(aws.report, -1) }, /SNP report signature/i],
    ["unapproved measurement", { ...aws, report: signed.wrongMeasurementReport }, /measurement/i],
    ["unapproved host data", { ...aws, report: signed.wrongHostDataReport }, /host.?data/i],
    ["changed CCE policy", { ...azure, ccePolicy: flipByte(azure.ccePolicy, 0) }, /CCE policy/i],
    ["mismatched nonce", { ...azure, nonce: "different-nonce" }, /nonce/i],
    [
      "runtime data with the same nonce but different bytes",
      { ...azure, runtimeData: Buffer.from(JSON.stringify({ nonce: azure.nonce, other: true })).toString("base64") },
      /report.?data/i,
    ],
    [
      "VCEK presented as AWS evidence under the pinned intermediate",
      { ...aws, certificates: { ...aws.certificates, leaf: signed.vcekUnderAwsIntermediate } },
      /VLEK signing key/i,
    ],
    [
      "a VLEK from the wrong provider",
      { ...aws, certificates: { ...aws.certificates, leaf: signed.wrongCspLeaf } },
      /provider ID/i,
    ],
    [
      "an endorsement certificate from a different TCB",
      { ...aws, certificates: { ...aws.certificates, leaf: signed.wrongTcbLeaf } },
      /certificate TCB/i,
    ],
    [
      "a VCEK certificate from a different chip",
      { ...azure, certificates: { ...azure.certificates, leaf: signed.wrongChipIdLeaf } },
      /hardware ID/i,
    ],
    ["a certificate chain from the wrong trust roots", { ...aws, certificates: azure.certificates }, /release pins/i],
    [
      "an altered leaf certificate signature",
      { ...aws, certificates: { ...aws.certificates, leaf: flipByte(aws.certificates.leaf, -1) } },
      /certificate chain signatures/i,
    ],
    ["a signed MAA token from a different issuer", { ...azure, maaToken: signed.wrongMaaIssuer }, /issuer/i],
    ["a signed MAA token for different report data", { ...azure, maaToken: signed.wrongMaaReportData }, /MAA claims.*SNP report/i],
    ["a signed MAA token endorsing another measurement", { ...azure, maaToken: signed.wrongMaaEndorsement }, /MAA claims.*SNP report/i],
  ])("rejects %s", (_label, evidence, message) => {
    expect(verify(evidence)).toMatchObject({ status: "fail", message: expect.stringMatching(message) })
  })

  it("rejects an altered MAA signature", () => {
    const [header, claims, signature] = azure.maaToken.split(".")
    if (!header || !claims || !signature) throw new Error("Missing synthetic MAA token segment")
    const maaToken = `${header}.${claims}.${flipByte(signature, 0, "base64url")}`
    expect(verify({ ...azure, maaToken })).toMatchObject({ status: "fail", message: expect.stringMatching(/MAA.*signature/i) })
  })

  it.each([
    ["expired", signed.expiredManifest, /expired|validity/i],
    ["incorrectly signed", { ...manifest, signature: flipByte(manifest.signature, -1) }, /manifest.*signature/i],
    ["validly signed by a different key", signed.untrustedManifest, /manifest.*pin|fingerprint/i],
  ])("rejects a manifest that is %s", (_label, releaseManifest, message) => {
    expect(verify(aws, releaseManifest)).toMatchObject({ status: "fail", message: expect.stringMatching(message) })
  })

  it("requires the manifest key pin from outside the bundle and manifest", () => {
    vi.stubEnv(pinName, undefined)
    expect(verify(aws)).toMatchObject({ status: "fail", message: expect.stringMatching(/SCRO_ATTEST_MANIFEST_KEY_SHA256/) })
  })

  describe("multi-region AWS cspIds", () => {
    beforeEach(() => {
      vi.stubEnv(pinName, testManifestPin)
    })

    it("accepts either approved VLEK cloud provider ID from cspIds", () => {
      const multiManifest = signManifest([{ ...awsReleaseWithoutCsp, cspIds: ["synthetic-aws", "synthetic-other-cloud"] }])
      expect(verify(aws, multiManifest, awsExpected)).toMatchObject({ status: "pass", tier: "Attested", warnings: [] })
      expect(
        verify({ ...aws, certificates: { ...aws.certificates, leaf: signed.wrongCspLeaf } }, multiManifest, awsExpected),
      ).toMatchObject({
        status: "pass",
        tier: "Attested",
        warnings: [],
      })
    })

    it("accepts a single-entry cspIds list matching the bundle", () => {
      const singleManifest = signManifest([{ ...awsReleaseWithoutCsp, cspIds: ["synthetic-aws"] }])
      expect(verify(aws, singleManifest, awsExpected)).toMatchObject({ status: "pass", tier: "Attested", warnings: [] })
    })

    it.each([
      ["unlisted cspId", [{ ...awsReleaseWithoutCsp, cspIds: ["synthetic-region-a", "synthetic-region-b"] }], /provider ID/i],
      ["empty cspIds", [{ ...awsReleaseWithoutCsp, cspIds: [] }], /invalid JSON or required fields/i],
      ["empty entry in cspIds", [{ ...awsReleaseWithoutCsp, cspIds: ["synthetic-aws", ""] }], /invalid JSON or required fields/i],
      ["duplicate entries in cspIds", [{ ...awsReleaseWithoutCsp, cspIds: ["synthetic-aws", "synthetic-aws"] }], /unique/i],
      ["both cspId and cspIds", [{ ...awsReleaseWithoutCsp, cspId: "synthetic-aws", cspIds: ["synthetic-aws"] }], /invalid JSON or required fields/i],
      [
        "duplicate release entries sharing measurement and hostData",
        [
          { ...awsReleaseWithoutCsp, cspId: "synthetic-aws" },
          { ...awsReleaseWithoutCsp, cspId: "synthetic-other-cloud" },
        ],
        /HOST_DATA does not identify a unique release/i,
      ],
    ])("rejects %s", (_label, releases, message) => {
      expect(verify(aws, signManifest(releases))).toMatchObject({ status: "fail", message: expect.stringMatching(message) })
    })
  })
})
