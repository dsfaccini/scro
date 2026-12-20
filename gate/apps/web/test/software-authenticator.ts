// Test-only. Production code must never import this file; oxlint enforces it.
import { createHash, createPrivateKey, generateKeyPairSync, type KeyObject, randomBytes, sign } from "node:crypto"
import type {
  AuthenticationResponseJSON,
  CreationOptionsJSON,
  RegistrationResponseJSON,
  RequestOptionsJSON,
} from "../src/lib/webauthn-json"

/**
 * A WebAuthn authenticator in software. It answers `create` and `get` the way
 * a browser plus a platform authenticator would: ES256 keys, "none"
 * attestation, a signature counter, and the same JSON that
 * `@simplewebauthn/browser` sends.
 */
export class SoftwareAuthenticator {
  readonly aaguid: string
  /** Whether the next ceremony reports user verification. False means presence only. */
  userVerified: boolean
  readonly #origin: string
  readonly #credentials = new Map<string, Credential>()

  constructor(options: {
    /** The origin the "browser" reports in clientDataJSON. */
    readonly origin: string
    /** Defaults to a random AAGUID. */
    readonly aaguid?: string
    readonly userVerified?: boolean
  }) {
    this.#origin = options.origin
    this.aaguid = options.aaguid ?? formatAaguid(randomBytes(16))
    this.userVerified = options.userVerified ?? true
  }

  get credentialIds(): ReadonlyArray<string> {
    return [...this.#credentials.keys()]
  }

  /** The signature counter of a credential this authenticator holds. */
  signCount(credentialId: string): number | undefined {
    return this.#credentials.get(credentialId)?.signCount
  }

  /**
   * Takes over a passkey another software authenticator made, such as the one
   * `scro-proxy-testkit bootstrap` registers on the vault, so this one signs
   * as it. `privateKey` is PKCS#8 DER, base64url.
   */
  adopt(passkey: {
    readonly credentialId: string
    readonly privateKey: string
    readonly rpId: string
    readonly userHandle: string
    readonly signCount: number
  }): void {
    this.#credentials.set(passkey.credentialId, {
      privateKey: createPrivateKey({ key: Buffer.from(passkey.privateKey, "base64url"), format: "der", type: "pkcs8" }),
      rpId: passkey.rpId,
      userHandle: passkey.userHandle,
      signCount: passkey.signCount,
    })
  }

  /** navigator.credentials.create(). */
  async create(
    options: CreationOptionsJSON,
    overrides: { readonly origin?: string } = {},
  ): Promise<RegistrationResponseJSON> {
    const rpId = options.rp.id ?? new URL(this.#origin).hostname
    for (const excluded of options.excludeCredentials ?? []) {
      if (this.#credentials.has(excluded.id)) {
        throw new Error("InvalidStateError: this authenticator already holds an excluded credential")
      }
    }
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" })
    const rawId = randomBytes(32)
    const id = rawId.toString("base64url")
    const credential: Credential = { privateKey, rpId, userHandle: options.user.id, signCount: 0 }
    this.#credentials.set(id, credential)

    const authData = concat(
      sha256(rpId),
      Uint8Array.of(flags.userPresent | (this.userVerified ? flags.userVerified : 0) | flags.attestedCredential),
      uint32(credential.signCount),
      Buffer.from(this.aaguid.replaceAll("-", ""), "hex"),
      Uint8Array.of(rawId.length >> 8, rawId.length & 0xff),
      rawId,
      coseKey(publicKey),
    )
    const clientDataJSON = this.#clientData("webauthn.create", options.challenge, overrides.origin)
    const attestationObject = cbor(
      new Map<string | number, CborValue>([
        ["fmt", "none"],
        ["attStmt", new Map()],
        ["authData", authData],
      ]),
    )
    return {
      id,
      rawId: id,
      response: {
        clientDataJSON: base64Url(clientDataJSON),
        attestationObject: base64Url(attestationObject),
        authenticatorData: base64Url(authData),
        transports: ["internal"],
        publicKeyAlgorithm: -7,
        publicKey: base64Url(publicKey.export({ type: "spki", format: "der" })),
      },
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      type: "public-key",
    }
  }

  /** navigator.credentials.get(). Picks the first held credential the options allow. */
  async get(
    options: RequestOptionsJSON,
    overrides: { readonly origin?: string } = {},
  ): Promise<AuthenticationResponseJSON> {
    const rpId = options.rpId ?? new URL(this.#origin).hostname
    const allowed = options.allowCredentials?.map((descriptor) => descriptor.id)
    const match = [...this.#credentials].find(
      ([id, credential]) =>
        credential.rpId === rpId && (allowed === undefined || allowed.length === 0 || allowed.includes(id)),
    )
    if (match === undefined) {
      throw new Error("NotAllowedError: no credential on this authenticator matches")
    }
    const [id, credential] = match
    credential.signCount += 1
    const authData = concat(
      sha256(rpId),
      Uint8Array.of(flags.userPresent | (this.userVerified ? flags.userVerified : 0)),
      uint32(credential.signCount),
    )
    const clientDataJSON = this.#clientData("webauthn.get", options.challenge, overrides.origin)
    const signature = sign("sha256", concat(authData, sha256(clientDataJSON)), credential.privateKey)
    return {
      id,
      rawId: id,
      response: {
        clientDataJSON: base64Url(clientDataJSON),
        authenticatorData: base64Url(authData),
        signature: base64Url(signature),
        userHandle: credential.userHandle,
      },
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      type: "public-key",
    }
  }

  #clientData(type: string, challenge: string, origin = this.#origin): Uint8Array {
    return new TextEncoder().encode(JSON.stringify({ type, challenge, origin, crossOrigin: false }))
  }
}

interface Credential {
  readonly privateKey: KeyObject
  readonly rpId: string
  readonly userHandle: string
  signCount: number
}

const flags = { userPresent: 0x01, userVerified: 0x04, attestedCredential: 0x40 }

const sha256 = (data: string | Uint8Array): Uint8Array => createHash("sha256").update(data).digest()

const base64Url = (data: Uint8Array): string => Buffer.from(data).toString("base64url")

const concat = (...parts: ReadonlyArray<Uint8Array>): Uint8Array => Buffer.concat(parts)

const uint32 = (n: number): Uint8Array => Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff)

const formatAaguid = (bytes: Uint8Array): string => {
  const hex = Buffer.from(bytes).toString("hex")
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

/** The P-256 public key as a COSE_Key: kty EC2, alg ES256, crv P-256, x, y. */
const coseKey = (publicKey: KeyObject): Uint8Array => {
  const { x, y } = publicKey.export({ format: "jwk" })
  if (x === undefined || y === undefined) throw new Error("P-256 public key without coordinates")
  return cbor(
    new Map<string | number, CborValue>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, Buffer.from(x, "base64url")],
      [-3, Buffer.from(y, "base64url")],
    ]),
  )
}

// The CBOR subset WebAuthn needs: integers, text, bytes and maps.
type CborValue = number | string | Uint8Array | ReadonlyMap<string | number, CborValue>

const cborHead = (major: number, length: number): Uint8Array => {
  if (length < 24) return Uint8Array.of((major << 5) | length)
  if (length < 0x100) return Uint8Array.of((major << 5) | 24, length)
  if (length < 0x10000) return Uint8Array.of((major << 5) | 25, length >> 8, length & 0xff)
  return concat(Uint8Array.of((major << 5) | 26), uint32(length))
}

const cbor = (value: CborValue): Uint8Array => {
  if (typeof value === "number") return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value)
  if (typeof value === "string") {
    const bytes = new TextEncoder().encode(value)
    return concat(cborHead(3, bytes.length), bytes)
  }
  if (value instanceof Uint8Array) return concat(cborHead(2, value.length), value)
  return concat(cborHead(5, value.size), ...[...value].flatMap(([key, item]) => [cbor(key), cbor(item)]))
}
