import { Schema } from "effect"

// Schemas for the WebAuthn JSON wire format that `@simplewebauthn/browser` and
// `@simplewebauthn/server` exchange. Each decoded type is assignable to the
// matching SimpleWebAuthn type. Unknown keys are dropped on decode.

const Strings = Schema.mutable(Schema.Array(Schema.String))
const Requirement = Schema.Literals(["discouraged", "preferred", "required"])
const AuthenticatorAttachment = Schema.Literals(["platform", "cross-platform"])
const Hints = Schema.mutable(Schema.Array(Schema.Literals(["hybrid", "security-key", "client-device"])))

const CredentialDescriptor = Schema.Struct({
  id: Schema.String,
  type: Schema.String,
  transports: Schema.optionalKey(Strings),
})

export const CreationOptionsJSON = Schema.Struct({
  rp: Schema.Struct({ id: Schema.optionalKey(Schema.String), name: Schema.String }),
  user: Schema.Struct({ id: Schema.String, name: Schema.String, displayName: Schema.String }),
  challenge: Schema.String,
  pubKeyCredParams: Schema.mutable(
    Schema.Array(Schema.Struct({ alg: Schema.Number, type: Schema.Literal("public-key") })),
  ),
  timeout: Schema.optionalKey(Schema.Number),
  excludeCredentials: Schema.optionalKey(Schema.mutable(Schema.Array(CredentialDescriptor))),
  authenticatorSelection: Schema.optionalKey(
    Schema.Struct({
      authenticatorAttachment: Schema.optionalKey(AuthenticatorAttachment),
      requireResidentKey: Schema.optionalKey(Schema.Boolean),
      residentKey: Schema.optionalKey(Requirement),
      userVerification: Schema.optionalKey(Requirement),
    }),
  ),
  hints: Schema.optionalKey(Hints),
  attestation: Schema.optionalKey(Schema.Literals(["direct", "enterprise", "indirect", "none"])),
  extensions: Schema.optionalKey(Schema.Struct({ credProps: Schema.optionalKey(Schema.Boolean) })),
})
export type CreationOptionsJSON = typeof CreationOptionsJSON.Type

export const RequestOptionsJSON = Schema.Struct({
  challenge: Schema.String,
  timeout: Schema.optionalKey(Schema.Number),
  rpId: Schema.optionalKey(Schema.String),
  allowCredentials: Schema.optionalKey(Schema.mutable(Schema.Array(CredentialDescriptor))),
  userVerification: Schema.optionalKey(Requirement),
  hints: Schema.optionalKey(Hints),
})
export type RequestOptionsJSON = typeof RequestOptionsJSON.Type

export const RegistrationResponseJSON = Schema.Struct({
  id: Schema.String,
  rawId: Schema.String,
  response: Schema.Struct({
    clientDataJSON: Schema.String,
    attestationObject: Schema.String,
    authenticatorData: Schema.optionalKey(Schema.String),
    transports: Schema.optionalKey(Strings),
    publicKeyAlgorithm: Schema.optionalKey(Schema.Number),
    publicKey: Schema.optionalKey(Schema.String),
  }),
  authenticatorAttachment: Schema.optionalKey(AuthenticatorAttachment),
  clientExtensionResults: Schema.Struct({}),
  type: Schema.Literal("public-key"),
})
export type RegistrationResponseJSON = typeof RegistrationResponseJSON.Type

/**
 * An empty `clientExtensionResults`. `Schema.Struct({})` takes any object, an
 * extension result such as `credProps` included, so the keys are counted.
 */
const NoExtensionResults = Schema.Record(Schema.String, Schema.Unknown).check(
  Schema.makeFilter((r) => (Object.keys(r).length === 0 ? undefined : "clientExtensionResults is not empty")),
)

export const AuthenticationResponseJSON = Schema.Struct({
  id: Schema.String,
  rawId: Schema.String,
  response: Schema.Struct({
    clientDataJSON: Schema.String,
    authenticatorData: Schema.String,
    signature: Schema.String,
    userHandle: Schema.optionalKey(Schema.String),
  }),
  authenticatorAttachment: Schema.optionalKey(AuthenticatorAttachment),
  clientExtensionResults: NoExtensionResults,
  type: Schema.Literal("public-key"),
})
export type AuthenticationResponseJSON = typeof AuthenticationResponseJSON.Type
