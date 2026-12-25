import { Schema } from "effect"
import { VerificationError } from "./encoding"

const hex = (length: number) => Schema.String.check(Schema.isPattern(new RegExp(`^[0-9a-f]{${length}}$`)))
const version = Schema.Literal(1)
const text = Schema.NonEmptyString
const bundleFields = {
  version,
  report: text,
  certificates: Schema.Struct({ leaf: text, intermediate: text, root: text }),
  nonce: text,
  runtimeData: text,
}
const Bundle = Schema.Union([
  Schema.Struct({ ...bundleFields, provider: Schema.Literal("aws") }),
  Schema.Struct({ ...bundleFields, provider: Schema.Literal("azure"), maaToken: text, ccePolicy: text }),
])

const SignedManifest = Schema.Struct({ version, publicKey: text, payload: text, signature: text })
const releaseFields = {
  product: Schema.Literals(["Milan", "Genoa"]),
  measurement: hex(96),
  hostData: hex(64),
  rootSha256: hex(64),
  intermediateSha256: hex(64),
}
const MaaTrustSchema = Schema.Struct({ issuer: text, keyId: text, publicKey: text })
const Release = Schema.Union([
  Schema.Struct({ ...releaseFields, provider: Schema.Literal("aws"), cspId: text }),
  Schema.Struct({ ...releaseFields, provider: Schema.Literal("aws"), cspIds: Schema.Array(text).check(Schema.isMinLength(1)) }),
  Schema.Struct({ ...releaseFields, provider: Schema.Literal("azure"), maa: MaaTrustSchema }),
])
const Manifest = Schema.Struct({ version, issuedAt: text, expiresAt: text, releases: Schema.Array(Release) })
const RuntimeData = Schema.Struct({
  nonce: text,
  proxy_ca_sha256: Schema.optionalKey(hex(64)),
  settings_sha256: Schema.optionalKey(hex(64)),
  vault_tls_spki_sha256: Schema.optionalKey(hex(64)),
  ui_tls_spki_sha256: Schema.optionalKey(hex(64)),
})
const MaaHeader = Schema.Struct({
  alg: Schema.Literal("RS256"),
  kid: text,
  crit: Schema.optionalKey(Schema.Unknown),
  b64: Schema.optionalKey(Schema.Unknown),
})
const MaaClaims = Schema.Struct({
  iss: text,
  iat: Schema.Int,
  nbf: Schema.Int,
  exp: Schema.Int,
  "x-ms-attestation-type": Schema.Literal("sevsnpvm"),
  "x-ms-compliance-status": Schema.Literal("azure-compliant-uvm"),
  "x-ms-sevsnpvm-hostdata": hex(64),
  "x-ms-sevsnpvm-launchmeasurement": hex(96),
  "x-ms-sevsnpvm-reportdata": hex(128),
  "x-ms-sevsnpvm-reportid": hex(64),
  "x-ms-sevsnpvm-is-debuggable": Schema.Literal(false),
  "x-ms-sevsnpvm-vmpl": Schema.Int,
  "x-ms-sevsnpvm-guestsvn": Schema.Int,
  "x-ms-sevsnpvm-bootloader-svn": Schema.Int,
  "x-ms-sevsnpvm-tee-svn": Schema.Int,
  "x-ms-sevsnpvm-snpfw-svn": Schema.Int,
  "x-ms-sevsnpvm-microcode-svn": Schema.Int,
  "x-ms-sevsnpvm-uvm-endorsement": Schema.Struct({ "x-ms-sevsnpvm-launchmeasurement": hex(96) }),
})

function decodeJson<T>(decode: (json: string) => T, json: string, field: string): T {
  try {
    return decode(json)
  } catch {
    throw new VerificationError(`${field} has invalid JSON or required fields.`)
  }
}

export const readBundle = (json: string) => decodeJson(Schema.decodeUnknownSync(Schema.fromJsonString(Bundle), { onExcessProperty: "error" }), json, "Attestation bundle")
export const readSignedManifest = (json: string) => decodeJson(Schema.decodeUnknownSync(Schema.fromJsonString(SignedManifest), { onExcessProperty: "error" }), json, "Release manifest envelope")
export const readManifest = (json: string) => decodeJson(Schema.decodeUnknownSync(Schema.fromJsonString(Manifest), { onExcessProperty: "error" }), json, "Release manifest payload")
export const readRuntimeData = (json: string) => decodeJson(Schema.decodeUnknownSync(Schema.fromJsonString(RuntimeData), { onExcessProperty: "error" }), json, "SNP runtime data")
export const readMaaHeader = (json: string) => decodeJson(Schema.decodeUnknownSync(Schema.fromJsonString(MaaHeader)), json, "Azure MAA token header")
export const readMaaClaims = (json: string) => decodeJson(Schema.decodeUnknownSync(Schema.fromJsonString(MaaClaims)), json, "Azure MAA token claims")
export type MaaTrust = typeof MaaTrustSchema.Type
