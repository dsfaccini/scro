/**
 * The public half of a private key file, which scro names when it offers the
 * sealed file. An OpenSSH file holds it in the clear; for a PEM file Node's
 * crypto derives it.
 */
import { createHash, createPublicKey, type JsonWebKey } from "node:crypto"

export interface SshPublicKey {
  readonly algorithm: string
  readonly blob: Buffer
}

/** Why a file is no key scro can take. */
export interface SshKeyProblem {
  readonly problem: string
}

const openSshMagic = Buffer.from("openssh-key-v1\0", "latin1")

const uint32 = (n: number): Buffer => {
  const out = Buffer.alloc(4)
  out.writeUInt32BE(n)
  return out
}
const field = (bytes: Buffer): Buffer => Buffer.concat([uint32(bytes.length), bytes])
/** An RFC 4251 `mpint` of a positive number. */
const mpint = (bytes: Buffer): Buffer => {
  let at = 0
  while (at < bytes.length && bytes[at] === 0) at++
  const short = bytes.subarray(at)
  return field((short[0] ?? 0) >= 0x80 ? Buffer.concat([Buffer.from([0]), short]) : short)
}

/** The length-prefixed field at `at`, and where the next one starts. */
const take = (bytes: Buffer, at: number): { readonly value: Buffer; readonly next: number } | undefined => {
  if (bytes.length - at < 4) return undefined
  const end = at + 4 + bytes.readUInt32BE(at)
  return end > bytes.length ? undefined : { value: bytes.subarray(at + 4, end), next: end }
}

/** The algorithm a public key blob names. */
export const blobAlgorithm = (blob: Buffer): string | undefined => {
  const name = take(blob, 0)?.value.toString("latin1")
  return name !== undefined && /^[a-z0-9@.-]{1,64}$/.test(name) ? name : undefined
}

export const sshFingerprint = (blob: Buffer): string => `SHA256:${createHash("sha256").update(blob).digest("base64").replace(/=+$/, "")}`

/** The `authorized_keys` line of a key, without a comment. */
export const publicKeyLine = (key: SshPublicKey): string => `${key.algorithm} ${key.blob.toString("base64")}`

const hasPassphrase: SshKeyProblem = {
  problem: "the key has a passphrase. Copy the file, remove the passphrase from the copy with ssh-keygen -p -f COPY, import the copy, then delete it",
}

const ofOpenSsh = (body: Buffer): SshPublicKey | SshKeyProblem => {
  const damaged = { problem: "the OpenSSH private key file is damaged" }
  if (!body.subarray(0, openSshMagic.length).equals(openSshMagic)) return damaged
  const cipher = take(body, openSshMagic.length)
  const kdf = cipher === undefined ? undefined : take(body, cipher.next)
  const options = kdf === undefined ? undefined : take(body, kdf.next)
  if (cipher === undefined || options === undefined) return damaged
  if (cipher.value.toString("latin1") !== "none") return hasPassphrase
  if (body.length - options.next < 4 || body.readUInt32BE(options.next) !== 1) return { problem: "the file must hold one key" }
  const blob = take(body, options.next + 4)?.value
  const algorithm = blob === undefined ? undefined : blobAlgorithm(blob)
  // A copy, as the caller overwrites the file's bytes.
  return blob === undefined || algorithm === undefined ? damaged : { algorithm, blob: Buffer.from(blob) }
}

const curves: Readonly<Record<string, string>> = { "P-256": "nistp256", "P-384": "nistp384", "P-521": "nistp521" }

const ofJwk = (jwk: JsonWebKey): SshPublicKey | undefined => {
  const bytes = (text: string | undefined) => (text === undefined ? undefined : Buffer.from(text, "base64url"))
  const named = (algorithm: string, ...fields: ReadonlyArray<Buffer>) => ({
    algorithm,
    blob: Buffer.concat([field(Buffer.from(algorithm, "latin1")), ...fields]),
  })
  const [x, y, n, exponent] = [bytes(jwk.x), bytes(jwk.y), bytes(jwk.n), bytes(jwk.e)]
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && x !== undefined) return named("ssh-ed25519", field(x))
  if (jwk.kty === "RSA" && n !== undefined && exponent !== undefined) return named("ssh-rsa", mpint(exponent), mpint(n))
  const curve = jwk.kty === "EC" ? curves[jwk.crv ?? ""] : undefined
  if (curve === undefined || x === undefined || y === undefined) return undefined
  return named(`ecdsa-sha2-${curve}`, field(Buffer.from(curve, "latin1")), field(Buffer.concat([Buffer.from([4]), x, y])))
}

/** The public key of a private key file, or why scro cannot take the file. */
export const publicKeyOf = (file: Uint8Array): SshPublicKey | SshKeyProblem => {
  const text = Buffer.from(file.buffer, file.byteOffset, file.byteLength).toString("latin1")
  const openSsh = /-----BEGIN OPENSSH PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END OPENSSH PRIVATE KEY-----/.exec(text)
  if (openSsh !== null) return ofOpenSsh(Buffer.from(openSsh[1] ?? "", "base64"))
  if (/BEGIN ENCRYPTED PRIVATE KEY|^Proc-Type: 4,ENCRYPTED/m.test(text)) return hasPassphrase
  if (!text.includes("PRIVATE KEY-----")) return { problem: "the file holds no private key" }
  try {
    return ofJwk(createPublicKey(text).export({ format: "jwk" })) ?? { problem: "scro takes ECDSA, RSA, Ed25519 and ssh-mldsa44-ed25519 keys" }
  } catch {
    return { problem: "the private key file does not parse; convert a copy with ssh-keygen -p -f COPY" }
  }
}
