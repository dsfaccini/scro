import { createHash, createHmac, randomBytes } from "node:crypto"
import { Effect } from "effect"

export const randomBase64Url = (bytes: number) => Effect.sync(() => randomBytes(bytes).toString("base64url"))

export const sha256 = (input: string): Uint8Array<ArrayBuffer> =>
  new Uint8Array(createHash("sha256").update(input).digest())

export const sha256Base64Url = (input: string): string => createHash("sha256").update(input).digest("base64url")

export const fromBase64Url = (input: string): Uint8Array<ArrayBuffer> =>
  new Uint8Array(Buffer.from(input, "base64url"))

/**
 * The retry key, which keys every retry digest and fingerprint
 * (`retryDigest`, `requestFingerprint`; spar-13 §4):
 * HMAC-SHA-256 of the label `cram/v1/retry-key` under the seam secret, as
 * `agent/signature.ts` derives the agent key. The gate process derives it in
 * memory, keeping it out of approvals and the audit log so a reader of those
 * records cannot test guesses at a secret member. After a restart, the gate
 * process derives the same key from the same seam secret, so a retry still
 * finds its approval. A new seam secret makes retries open new approvals.
 */
export const retryKey = (seamSecret: string): Uint8Array<ArrayBuffer> =>
  new Uint8Array(createHmac("sha256", seamSecret).update("cram/v1/retry-key").digest())

/**
 * The body key, which keys every body HMAC (`proxy/docs/formats.md`, "Body
 * HMAC"): HMAC-SHA-256 of the label `cram/v1/body-key` under the seam
 * secret, as the proxy process derives it for the request record's
 * `body_hmac`. Like the retry key, it lives only in the environment.
 */
export const bodyKey = (seamSecret: string): Uint8Array<ArrayBuffer> =>
  new Uint8Array(createHmac("sha256", seamSecret).update("cram/v1/body-key").digest())
