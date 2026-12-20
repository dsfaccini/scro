/**
 * The trimmed OpenAPI the Cloudflare gate reads (`docs/design/cloudflare.md`
 * §8.1). `scripts/generate-cloudflare-models.ts` trims Cloudflare's
 * `openapi.json` (`cloudflare/api-schemas`) into `vendor/cloudflare/operations.json`
 * at a pinned commit, and writes `models.gen.ts` from that copy.
 */

export const cloudflareMethods = ["GET", "POST", "PUT", "PATCH", "DELETE"] as const
export type CloudflareMethod = (typeof cloudflareMethods)[number]

export interface CloudflareOperation {
  /** The OpenAPI `operationId`, unique across the document. */
  readonly id: string
  readonly method: CloudflareMethod
  /**
   * The path template after `/client/v4`: `{name}` is one segment, and
   * `{name+}` (`greedyTemplates`) the rest of the path.
   */
  readonly template: string
  /** The query parameter names. */
  readonly query?: ReadonlyArray<string>
  /** The header parameter names, lower case. */
  readonly headers?: ReadonlyArray<string>
  /** `x-api-token-group`: the token permission groups that reach the operation. */
  readonly tokenGroups?: ReadonlyArray<string>
  /**
   * The security requirements, each its schemes joined with `+`; `""` is the
   * empty requirement, which takes no credential. Absent: the document's
   * default.
   */
  readonly security?: ReadonlyArray<string>
  /** The request body's media types; absent: the operation takes no body. */
  readonly requestTypes?: ReadonlyArray<string>
  /** The JSON request body's top-level members. */
  readonly requestMembers?: ReadonlyArray<string>
  /** The secret sweep's hits in the 2xx answers (§8.6), as `.result.client_secret`; `.result` for a string result. */
  readonly secretMembers?: ReadonlyArray<string>
}

export interface CloudflareModel {
  /** The `cloudflare/api-schemas` commit the vendored copy was trimmed at: the pin. */
  readonly commit: string
  readonly operations: ReadonlyArray<CloudflareOperation>
}

/** The member names the secret sweep flags in an answer, outside a `writeOnly` member (§8.6). */
export const secretMemberNames = [
  "secret",
  "client_secret",
  "password",
  "private_key",
  "token",
  "jwt",
  "passphrase",
  "psk",
  "secretAccessKey",
  "sessionToken",
  "credentials_file",
  "streamKey",
  "stream_key",
  "disable_for_time",
  "deploy_hook_uuid",
  "destination_conf",
  "pem",
  "jwk",
  "plaintext",
] as const

/**
 * Member names the sweep flags only under a parent of the given name, since
 * they are common elsewhere: `keys[].value` (Images signing keys) and
 * `configuration.headers` (Workers observability destinations).
 */
export const secretMembersUnder: Readonly<Record<string, string>> = { value: "keys", headers: "configuration" }

/**
 * The templates whose last parameter takes the rest of the path, raw `/`
 * included (§7.7): Workers AI models such as `@cf/meta/llama-3.1-8b-instruct`
 * and R2 object keys, which Wrangler sends unencoded.
 */
export const greedyTemplates: Readonly<Record<string, string>> = {
  "/accounts/{account_id}/ai/run/{model_name}": "model_name",
  "/accounts/{account_id}/r2/buckets/{bucket_name}/objects/{object_key}": "object_key",
}

/** The parameters whose value may hold an encoded `/` (§7.7): KV key names. */
export const encodedSlashParams: ReadonlySet<string> = new Set(["key_name"])
