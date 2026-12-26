/**
 * The model data the Fly gate reads (`docs/design/fly.md` §6.1).
 * `scripts/generate-fly-models.ts` introspects Fly's GraphQL schema with no
 * token and fetches the Machines API's OpenAPI into `vendor/fly/`, each pinned
 * by date and SHA-256, and writes `models.gen.ts` from those copies. Fly
 * publishes neither in a repository, so a pin is a copy's date and hash.
 */

/** The endpoint the schema is introspected from, with no token. */
export const flyGraphqlUrl = "https://api.fly.io/graphql"

/** The Machines API's OpenAPI document. */
export const flyMachinesSpecUrl = "https://docs.fly.io/api/machines/openapi.json"

/** One vendored copy: where it came from, when, and the SHA-256 of the vendored bytes. */
export interface FlyPin {
  readonly url: string
  /** `YYYY-MM-DD`. */
  readonly date: string
  /** Lower-case hex SHA-256 of the vendored file. */
  readonly sha256: string
}

export const flyMethods = ["GET", "POST", "PUT", "PATCH", "DELETE"] as const
export type FlyMethod = (typeof flyMethods)[number]

/** One operation of the Machines API, trimmed from its OpenAPI. */
export interface FlyOperation {
  /** The OpenAPI `operationId`, unique across the document. */
  readonly id: string
  readonly method: FlyMethod
  /** The path template, `/v1/…`: `{name}` is one segment. */
  readonly template: string
  /** The query parameter names. */
  readonly query?: ReadonlyArray<string>
  /** The header parameter names, lower case. */
  readonly headers?: ReadonlyArray<string>
  /** The JSON request body's top-level members; absent: the operation takes no body. */
  readonly requestMembers?: ReadonlyArray<string>
  /** The secret sweep's hits in the 2xx answers (§6.2), as `.secrets[].value`; `.` for a string answer. */
  readonly secretMembers?: ReadonlyArray<string>
}

export interface FlyModel {
  readonly schema: FlyPin
  readonly machines: FlyPin
  /** The normalised SDL of `vendor/fly/schema.graphql`, byte for byte. */
  readonly sdl: string
  readonly operations: ReadonlyArray<FlyOperation>
}

/**
 * The member names the sweep flags in a Machines API answer: a value that is
 * a credential or a secret's plaintext. `value` counts only under `secrets`
 * or as an `AppSecret`'s, where it is a secret's plaintext.
 */
export const flySecretMemberNames: ReadonlySet<string> = new Set(["token", "password", "secret", "private_key", "plaintext", "connection_uri", "pgbouncer_uri"])

/**
 * The GraphQL field-name pattern of the sweep (§6.2): an object field typed
 * `String` or `ID` whose name says token, secret, password, key, certificate,
 * connection string or URL. `decisions.test.ts` checks that each hit sits on
 * a row or on the reviewed list.
 */
export const flySecretFieldPattern = /(token|secret|password|passwd|private_?key|privatekey|priv_?key|pre_?shared_?key|psk|credential|macaroon|cert(ificate)?$|^key$|apikey|dsn|connectionstring|url)/i
