/**
 * What `scro add-key`, `scro request-key` and `scro setup env` send to and
 * read from the key routes the proxy process serves itself on the agent host
 * (`proxy/internal/proxy/keys.go`, `docs/design/key-onboarding.md` §4).
 */
import { Schema } from "effect"
import { ClientError } from "../client"

export const keyPaths = {
  sealKey: "/v1/seal-key",
  setupLines: "/v1/setup-lines",
  token: "/v1/token",
  agents: "/v1/agents",
  offers: "/v1/credential-offers",
  offerCheck: "/v1/credential-offers/check",
  batch: "/v1/credential-offers/batch",
  batchCheck: "/v1/credential-offers/batch/check",
  offerResult: "/v1/credential-offers/result",
  requests: "/v1/credential-requests",
  requestResult: "/v1/credential-requests/result",
  releases: "/v1/credential-releases",
} as const

/** Opts `GET /v1/setup-lines` into public hostname `NO_PROXY` entries (such as `release-assets.githubusercontent.com`). */
export const setupLinesHeaders = { "x-scro-no-proxy-hosts": "1" } as const

const base64UrlOf = (bytes: number) =>
  Schema.String.check(Schema.isPattern(new RegExp(`^[A-Za-z0-9_-]{${Math.ceil((bytes * 4) / 3)}}$`)))

/** `GET /v1/seal-key`: the P-256 seal key (65 bytes) and, from newer proxies, the MLKEM768-X25519 seal key (1216 bytes). */
export const SealKeyReply = Schema.Struct({
  seal_key: base64UrlOf(65),
  seal_key_mlkem768_x25519: Schema.optionalKey(base64UrlOf(1216)),
})

/** One credential this token uses, as `GET /v1/setup-lines` lists it (`docs/design/credential-prompts.md` §9). */
export const SetupCredential = Schema.Struct({
  id: Schema.String,
  preset: Schema.String,
  label: Schema.String,
  env: Schema.Array(Schema.String),
})
export type SetupCredential = typeof SetupCredential.Type

/** `GET /v1/setup-lines`: the token's setup lines after `HTTPS_PROXY`, and its credentials. */
export const SetupLinesReply = Schema.Struct({
  lines: Schema.Array(Schema.String.check(Schema.isMaxLength(1024))).check(Schema.isMaxLength(512)),
  credentials: Schema.optional(Schema.Array(SetupCredential)),
})

/** `POST /v1/credential-releases` (`docs/design/credential-prompts.md` §4). */
export const ReleaseReply = Schema.Struct({
  agent_id: Schema.String,
  released: Schema.Array(Schema.String),
  not_used: Schema.Array(Schema.String),
  credentials: Schema.Array(Schema.String),
  removed_env: Schema.Array(Schema.String),
})

/** Last upstream HTTP status seen for a vaulted credential since the proxy process started. */
export const TokenUpstream = Schema.Struct({
  last_status: Schema.Int,
  last_at: Schema.String,
  last_401_at: Schema.NullOr(Schema.String),
  last_401_missing_permission: Schema.optionalKey(Schema.String),
})
export type TokenUpstream = typeof TokenUpstream.Type

/** Metadata of the calling capability token from `GET /v1/token`. */
export const TokenInfo = Schema.Struct({
  id: Schema.String,
  agent_id: Schema.String,
  label: Schema.String,
  expires_at: Schema.String,
  bound_at: Schema.NullOr(Schema.String),
})
export type TokenInfo = typeof TokenInfo.Type

/** One credential of the calling capability token from `GET /v1/token`. */
export const TokenCredential = Schema.Struct({
  id: Schema.String,
  status: Schema.Literals(["stored", "deleted"]),
  preset: Schema.optionalKey(Schema.String),
  gate: Schema.optionalKey(Schema.String),
  group: Schema.optionalKey(Schema.String),
  label: Schema.optionalKey(Schema.String),
  env: Schema.optionalKey(Schema.Array(Schema.String)),
  placeholder: Schema.optionalKey(Schema.String),
  hosts: Schema.optionalKey(Schema.Array(Schema.String)),
  updated_at: Schema.optionalKey(Schema.String),
  upstream: Schema.optionalKey(Schema.NullOr(TokenUpstream)),
})
export type TokenCredential = typeof TokenCredential.Type

/** `GET /v1/token`: the calling capability token's metadata and credentials. */
export const TokenReply = Schema.Struct({
  token: TokenInfo,
  credentials: Schema.Array(TokenCredential),
})
export type TokenReply = typeof TokenReply.Type

/** `GET /v1/agents`: the stored tokens' agent ids, sorted and unique, and `SCRO_PROXY_VAULT_ORIGIN` when set. */
export const AgentsReply = Schema.Struct({
  agents: Schema.Array(Schema.String.check(Schema.isMaxLength(128))).check(Schema.isMaxLength(1024)),
  vault_origin: Schema.optionalKey(Schema.String),
})

/** `POST /v1/credential-offers/check` with `{ replace }`: stored credential metadata for `scro key replace`. */
export const ReplaceCheckReply = Schema.Struct({
  id: Schema.String,
  preset: Schema.String,
  label: Schema.String,
  secret_kind: Schema.Literals(["secret", "aws", "r2", "gcp", "google-workspace", "azure", "fly", "fields"]),
  /** With `secret_kind` `fields`: the names of the secret fields the new key holds. */
  secret_fields: Schema.optionalKey(Schema.Array(Schema.String)),
})
export type ReplaceCheckReply = typeof ReplaceCheckReply.Type

/** An allow, ask or deny rule as the proxy process encodes it. */
export const Rule = Schema.Struct({ host: Schema.String, methods: Schema.Array(Schema.String), path: Schema.String })
export type Rule = typeof Rule.Type

/** One named value of a key with several (`proxy/docs/formats.md`, "Credential fields"). A secret field has no `value`. */
export const Field = Schema.Struct({
  name: Schema.String,
  kind: Schema.Literals(["secret", "identifier"]),
  value: Schema.optionalKey(Schema.String),
  env: Schema.optionalKey(Schema.String),
})
export type Field = typeof Field.Type

/** The part of a request that carries fields: `value` is text with `{field}` for each field's value. */
export const Placement = Schema.Struct({
  in: Schema.Literals(["header", "basic", "query"]),
  name: Schema.optionalKey(Schema.String),
  value: Schema.String,
})
export type Placement = typeof Placement.Type

/**
 * How a key is sent on a host, as the vault page's injection lines write it:
 * `host scheme [name]`, or the scheme `fields` with its placements.
 */
export const Injection = Schema.Struct({
  host: Schema.String,
  scheme: Schema.String,
  name: Schema.optionalKey(Schema.String),
  place: Schema.optionalKey(Schema.Array(Placement)),
})
export type Injection = typeof Injection.Type

const fieldName = /^[a-z][a-z0-9_]{0,31}$/

/**
 * A field line of `scro key add custom --field`, as the vault page writes
 * one: `app_key secret` or `client_id identifier VALUE`, each with
 * `env=NAME` after it for the variable a machine sets. The reason, when it
 * does not parse, which never repeats the line: it may hold a secret.
 */
export const parseField = (text: string): Field | string => {
  const words = text.trim().split(/\s+/)
  const last = words.at(-1) ?? ""
  const env = last.startsWith("env=") ? { env: last.slice(4) } : {}
  const [name = "", kind, value, ...rest] = last.startsWith("env=") ? words.slice(0, -1) : words
  if (!fieldName.test(name)) return "--field starts with a name of 1 to 32 of a-z, 0-9 and _, starting with a letter"
  if (kind === "secret" && value === undefined) return { name, kind, ...env }
  if (kind === "secret") return `--field ${name} is secret: leave its value out, and scro asks for it at a hidden prompt`
  if (kind === "identifier" && value !== undefined && rest.length === 0) return { name, kind, value, ...env }
  return `--field takes "app_key secret" or "client_id identifier VALUE", with env=NAME after it to set a variable; got the field ${name}`
}

/** The one secret a key with fields seals: a JSON object of the secret fields' names to `values`, in order. */
export const fieldsSecret = (names: ReadonlyArray<string>, values: ReadonlyArray<string>): string =>
  JSON.stringify(Object.fromEntries(names.map((name, i) => [name, values[i] ?? ""])))

/** The schemes a key for a service with no preset may use; `sigv4` is AWS's, which the preset aws stores. */
const injectSchemes = ["bearer", "token", "key", "basic", "header"]

/**
 * What sends a field: `header NAME <- field`, `query NAME <- field` or
 * `basic user_field:password_field`, after a host or for every host. A value
 * with other text names each field in braces, such as `Key {app_key}`.
 */
const parsePlacement = (text: string): { readonly host: string | undefined; readonly place: Placement } | undefined => {
  const named = /^(?:(\S+)\s+)?(header|query)\s+(\S+)\s*<-\s*(\S.*)$/i.exec(text)
  if (named !== null) {
    const [, host, part = "", name = "", value = ""] = named
    return { host, place: { in: part.toLowerCase() === "query" ? "query" : "header", name, value: fieldName.test(value) ? `{${value}}` : value } }
  }
  const basic = /^(?:(\S+)\s+)?basic\s+([a-z][a-z0-9_]{0,31}):([a-z][a-z0-9_]{0,31})$/i.exec(text)
  if (basic === null) return undefined
  const [, host, user = "", password = ""] = basic
  return { host, place: { in: "basic", value: `{${user}}:{${password}}` } }
}

/** `injections` with the placements of one host in one injection, in order. */
export const mergePlacements = (injections: ReadonlyArray<Injection>): ReadonlyArray<Injection> => {
  const out: Array<Injection> = []
  for (const item of injections) {
    const at = item.place === undefined ? -1 : out.findIndex((other) => other.host === item.host && other.place !== undefined)
    const same = out[at]
    if (same === undefined) out.push(item)
    else out[at] = { ...same, place: [...(same.place ?? []), ...(item.place ?? [])] }
  }
  return out
}

/**
 * An injection line of `scro add-key custom --inject`: `host scheme [name]`
 * as the vault page writes one, or `scheme [name]` for each of `hosts`. A
 * name follows `basic` and `header` only. A line that sends a field is a
 * placement (`parsePlacement`). The reason, when it does not parse.
 */
export const parseInjection = (text: string, hosts: ReadonlyArray<string>): ReadonlyArray<Injection> | string => {
  const placed = parsePlacement(text.trim())
  if (placed !== undefined) {
    return (placed.host === undefined ? hosts : [placed.host.replace(/:$/, "").toLowerCase()]).map((host) => ({ host, scheme: "fields", place: [placed.place] }))
  }
  const words = text.trim().split(/\s+/).filter((w) => w !== "")
  const named = words[0] !== undefined && injectSchemes.includes(words[0].toLowerCase())
  const [host, scheme = "", name] = named ? [undefined, ...words] : words
  if (words.length < 1 || words.length > (named ? 2 : 3) || !injectSchemes.includes(scheme.toLowerCase())) {
    return `--inject takes host scheme [name], as the vault page writes injections, such as "api.example.com bearer" or "api.example.com header x-api-key", or scheme [name] for every --host; the schemes are ${injectSchemes.join(", ")}; got ${JSON.stringify(text)}`
  }
  const one = (h: string): Injection => ({ host: h.replace(/:$/, "").toLowerCase(), scheme: scheme.toLowerCase(), ...(name === undefined ? {} : { name }) })
  return host === undefined ? hosts.map(one) : [one(host)]
}

/** `POST /v1/credential-offers` answers `201`. */
export const OfferReply = Schema.Struct({
  offer_id: base64UrlOf(16),
  code: Schema.String.check(Schema.isPattern(/^[0-9]{4} [0-9]{4}$/)),
  for: Schema.Array(Schema.String),
  expires_at: Schema.String,
  /** The open credential request of the same preset the offer answers, or `null`. */
  answers: Schema.NullOr(Schema.Struct({ request_id: Schema.String, agent_id: Schema.String, asked_at: Schema.String })),
})
export type OfferReply = typeof OfferReply.Type

/** `POST /v1/credential-offers/result`; a closed offer answers `404`. */
export const OfferResult = Schema.Struct({
  state: Schema.Literals(["waiting", "stored"]),
  credential_id: Schema.String,
  agents: Schema.Array(Schema.String),
  env: Schema.Array(Schema.String),
})

/** `POST /v1/credential-offers/batch` answers `201`. */
export const BatchReply = Schema.Struct({
  offer_id: base64UrlOf(16),
  code: Schema.String.check(Schema.isPattern(/^[0-9]{4} [0-9]{4}$/)),
  expires_at: Schema.String,
})

/** What one credential of a stored batch became. */
export const StoredCredential = Schema.Struct({
  credential_id: Schema.String,
  agents: Schema.Array(Schema.String),
  env: Schema.Array(Schema.String),
})
export type StoredCredential = typeof StoredCredential.Type

/** `POST /v1/credential-offers/result` for a batch: `credentials`, in the batch's order, once stored. */
export const BatchResult = Schema.Struct({
  state: Schema.Literals(["waiting", "stored", "rejected"]),
  credentials: Schema.optionalKey(Schema.Array(StoredCredential)),
})

/**
 * `POST /v1/credential-requests` answers `201` for a new request, `200` for the open one.
 * `title` is the preset's title, which an older proxy process leaves out.
 */
export const RequestReply = Schema.Struct({
  request_id: base64UrlOf(16),
  expires_at: Schema.String,
  title: Schema.optional(Schema.String),
  credentials: Schema.optional(Schema.Array(Schema.String)),
  release: Schema.optional(Schema.Array(Schema.String)),
})

/** `POST /v1/credential-requests/result`; a closed request answers `404`. */
export const RequestResult = Schema.Struct({
  state: Schema.Literals(["asked", "answered", "decided"]),
  credential_id: Schema.String,
  env: Schema.Array(Schema.String),
  expires_at: Schema.String,
  agent_id: Schema.optional(Schema.String),
  credentials: Schema.optional(Schema.Array(Schema.String)),
  matched: Schema.optional(Schema.Boolean),
})

/**
 * A rule as the vault page's rule lines write it, `METHODS host/path`, such
 * as `POST api.cloudflare.com/client/v4/accounts/*\/cfd_tunnel/*\/token`:
 * methods separated by spaces or commas, `*` for any. `undefined` when it does
 * not parse.
 */
export const parseRule = (text: string): Rule | undefined => {
  const words = text.trim().split(/[\s,]+/).filter((w) => w !== "")
  const target = words.pop()
  if (target === undefined || words.length === 0) return undefined
  const slash = target.indexOf("/")
  if (slash <= 0) return undefined
  return { host: target.slice(0, slash).toLowerCase(), methods: words.map((m) => m.toUpperCase()), path: target.slice(slash) }
}

/** `HH:MM` on this machine's clock, as the person reads it beside the phone. */
export const clockTime = (at: string | number): string => {
  const date = new Date(at)
  if (Number.isNaN(date.getTime())) return String(at)
  return `${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}`
}

/** Every 2 s, as `scro import` reads its result. */
export const pollMillis = 2_000

export const base64Url = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url")
export const fromBase64Url = (text: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(text, "base64url"))

/** `a`, `a and b`, `a, b and c`. */
export const listed = (items: ReadonlyArray<string>): string =>
  items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1] ?? ""}`

/** A failure worth another read: no answer, or a server error other than the locked vault. Reading a result changes nothing. */
export const transient = (error: ClientError) =>
  error.error !== "vault_locked" && (error.status === undefined || error.status >= 500)

