/**
 * Google roots on this side: the check `scro add-key gcp` runs before it
 * seals one, by the rules the proxy process applies at `credential.add`
 * (`proxy/internal/gcp` `ParseRoot`), and the secret members `scro setup
 * gcloud` and `scro doctor` look at in a Google credential file.
 */
import { createPrivateKey } from "node:crypto"
import { Option, Result, Schema } from "effect"

/** At most 8 KiB, as `gcp.MaxRootBytes`. */
export const maxRootBytes = 8 << 10

/** The one token URI a root may name (`gcp.TokenURL`). */
export const googleTokenUrl = "https://oauth2.googleapis.com/token"

/** `{l}`: a Vertex AI location, as `gcp.LocationPattern` reads it; the proxy process checks each again. */
export const locationPattern = /^([a-z]+-[a-z]+[0-9]+|us|eu)$/

/**
 * What a credential offer for the preset gcp names of its root, and the vault
 * page shows before the tap: its kind, and its OAuth client id or its service
 * account's email. Neither is a secret.
 */
export type GoogleRootFacts =
  | { readonly type: "authorized_user"; readonly client_id: string }
  | { readonly type: "service_account"; readonly client_email: string }

const JsonObject = Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown))

/** A JSON object's members, or none for any other text. */
export const jsonObject = (text: string): Option.Option<Readonly<Record<string, unknown>>> => Schema.decodeUnknownOption(JsonObject)(text)

/**
 * Member `name` as Go's `json.Unmarshal` into a string reads it: a missing
 * member and `null` are "", anything else not a string is `undefined`.
 */
const member = (m: Readonly<Record<string, unknown>>, name: string): string | undefined => {
  const v = m[name]
  if (v === undefined || v === null) return ""
  return typeof v === "string" ? v : undefined
}

/** One PKCS #8 RSA key of 2048 bits or more in PEM, or why not. */
const keyProblem = (pem: string): string | undefined => {
  if (!/^\s*-----BEGIN PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\s]+-----END PRIVATE KEY-----\s*$/.test(pem)) return "private_key is not one PKCS #8 PEM block"
  const key = Result.try(() => createPrivateKey({ key: pem, format: "pem" }))
  if (Result.isFailure(key)) return "private_key does not parse"
  const bits = key.success.asymmetricKeyDetails?.modulusLength ?? 0
  return key.success.asymmetricKeyType === "rsa" && bits >= 2048 ? undefined : "private_key is not an RSA key of 2048 bits or more"
}

export type RootCheck = { readonly _tag: "Root"; readonly facts: GoogleRootFacts } | { readonly _tag: "Refused"; readonly reason: string }

/**
 * Checks a Google root: 1 byte to 8 KiB of one JSON object whose `type` is
 * `authorized_user` or `service_account`, with that kind's members as
 * strings, a `token_uri` of Google's token URI and a `universe_domain` of
 * googleapis.com when it has them. The reason names the member at fault.
 */
export const checkGoogleRoot = (bytes: Uint8Array): RootCheck => {
  const refused = (reason: string): RootCheck => ({ _tag: "Refused", reason })
  if (bytes.length === 0 || bytes.length > maxRootBytes) return refused(`a root is 1 to ${maxRootBytes} bytes`)
  const parsed = jsonObject(new TextDecoder().decode(bytes))
  if (Option.isNone(parsed)) return refused("not one JSON object")
  const m = parsed.value
  const read = (name: string, required: boolean): Result.Result<string, string> => {
    const v = member(m, name)
    if (v === undefined) return Result.fail(`${name} is not a string`)
    if (required && !(name in m)) return Result.fail(`no ${name}`)
    if (required && v === "") return Result.fail(`${name} is empty`)
    return Result.succeed(v)
  }
  const type = read("type", true)
  if (Result.isFailure(type)) return refused(type.failure)
  const uri = read("token_uri", false)
  if (Result.isFailure(uri)) return refused(uri.failure)
  if (uri.success !== "" && uri.success !== googleTokenUrl) return refused(`token_uri is not ${googleTokenUrl}`)
  const universe = read("universe_domain", false)
  if (Result.isFailure(universe)) return refused(universe.failure)
  if (universe.success !== "" && universe.success !== "googleapis.com") return refused("universe_domain is not googleapis.com")
  const all = (names: ReadonlyArray<string>) => {
    for (const name of names) {
      const v = read(name, true)
      if (Result.isFailure(v)) return v.failure
    }
    return undefined
  }
  if (type.success === "authorized_user") {
    const problem = all(["client_id", "client_secret", "refresh_token"])
    return problem === undefined ? { _tag: "Root", facts: { type: "authorized_user", client_id: member(m, "client_id") ?? "" } } : refused(problem)
  }
  if (type.success === "service_account") {
    const problem = all(["client_email", "private_key_id", "private_key"]) ?? keyProblem(member(m, "private_key") ?? "")
    return problem === undefined ? { _tag: "Root", facts: { type: "service_account", client_email: member(m, "client_email") ?? "" } } : refused(problem)
  }
  return refused(`type ${JSON.stringify(type.success)}; scro takes authorized_user or service_account`)
}

/** The members of a Google credential file that hold a secret, here and in an impersonated credential's `source_credentials`. */
const secretMembers = ["client_secret", "refresh_token", "private_key"]

/** The secret values a Google credential file holds; an empty list for none. */
export const googleSecrets = (m: Readonly<Record<string, unknown>>): ReadonlyArray<string> => {
  const own = secretMembers.flatMap((name) => {
    const v = m[name]
    return typeof v === "string" && v !== "" ? [v] : []
  })
  const source = m["source_credentials"]
  const nested = Option.getOrUndefined(Schema.decodeUnknownOption(Schema.Record(Schema.String, Schema.Unknown))(source))
  return nested === undefined ? own : [...own, ...googleSecrets(nested)]
}

/** A Google credential file's `type`, `""` when it names none. */
export const googleType = (m: Readonly<Record<string, unknown>>): string => member(m, "type") ?? ""
