import { createHash, createPublicKey } from "node:crypto"

export class VerificationError extends Error {}

export function requireEvidence(condition: unknown, message: string): asserts condition {
  if (!condition) throw new VerificationError(message)
}

export function decodeBase64(value: string, field: string, encoding: "base64" | "base64url" = "base64"): Buffer {
  const bytes = Buffer.from(value, encoding)
  requireEvidence(bytes.length > 0 && bytes.toString(encoding) === value, `${field} is not valid ${encoding}.`)
  return bytes
}

export function decodeUtf8(bytes: Buffer, field: string): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes)
  } catch {
    throw new VerificationError(`${field} is not valid UTF-8.`)
  }
}

export function sha256(bytes: Buffer): Buffer {
  return createHash("sha256").update(bytes).digest()
}

export function publicKey(der: Buffer, field: string) {
  try {
    const key = createPublicKey({ key: der, format: "der", type: "spki" })
    requireEvidence(key.export({ format: "der", type: "spki" }).equals(der), `${field} is not canonical SPKI DER.`)
    return key
  } catch {
    throw new VerificationError(`${field} is not valid SPKI DER.`)
  }
}
