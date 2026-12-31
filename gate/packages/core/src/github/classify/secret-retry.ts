/**
 * The GitHub `retryRequest` of a secret write (C-secret-write-retry), such as
 * `gh secret set`: `PUT …/secrets/{secret_name}` on a repo, an environment, an
 * org or the user, for Actions, agents, Dependabot and Codespaces.
 *
 * The client seals the value to GitHub's public key with a fresh ephemeral key
 * on each run, so `encrypted_value` differs each time for the same secret, and
 * scro can read neither. The body is the canonical JSON of every other member:
 * `key_id`, `visibility`, `selected_repository_ids` and any member scro does
 * not know. The method, the URL, which names the secret and where it lives,
 * and the headers stay in the digest.
 *
 * `undefined`, so `request_hash` stands, for every other request, a compressed
 * or cut body, and a body that is no strict JSON object with a non-empty
 * `encrypted_value` string.
 */
import { Result } from "effect"
import { type AuthorizeRequest, authorizeRequestBody } from "../../authorize-request"
import { utf8 } from "../../digest"
import type { RetryRequest } from "../../gate-module"
import { canonicalJson } from "../../intent"
import { isJsonObject, parseStrictJson } from "./json"

const segment = "[^/?#]+"
const secretUrl = new RegExp(
  `^https://api\\.github\\.com/(?:${[
    `repos/${segment}/${segment}/(?:actions|agents|codespaces|dependabot)`,
    `repos/${segment}/${segment}/environments/${segment}`,
    `orgs/${segment}/(?:actions|agents|codespaces|dependabot)`,
    "user/codespaces",
  ].join("|")})/secrets/${segment}$`,
)

export const secretRetryRequest = (call: AuthorizeRequest): RetryRequest | undefined => {
  if (call.method !== "PUT" || !secretUrl.test(call.url) || call.body_truncated) return undefined
  const encoding = call.headers["content-encoding"]
  if (encoding !== undefined && encoding.trim().toLowerCase() !== "identity") return undefined
  const body = parseStrictJson(authorizeRequestBody(call))
  if (Result.isFailure(body) || !isJsonObject(body.success)) return undefined
  const { encrypted_value: sealed, ...rest } = body.success
  if (typeof sealed !== "string" || sealed === "") return undefined
  const text = canonicalJson(rest)
  return Result.isFailure(text) ? undefined : { headers: call.headers, body: utf8(text.success) }
}
