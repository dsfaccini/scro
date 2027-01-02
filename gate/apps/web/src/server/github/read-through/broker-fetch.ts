/**
 * One read-through fetch (`proxy/docs/seam.md` section 2) through
 * `POST /v1/fetch` on the proxy process's fetch listener, which attaches the vaulted
 * GitHub credential: a persisted GraphQL query, or a REST `GET`.
 *
 * The proxy process forwards a `POST` only when the SHA-256 of `query` is in the
 * authorizer's `FETCH_QUERIES` (`deploy/proxy-gate.env.example`), so
 * the body carries `readThroughQueries[name]` byte for byte. It forwards a
 * `GET` only to a path its `FETCH_PATHS` globs match (`broker-env.ts`), with
 * no query string, within the authorizer's `GET` budget (proxy
 * D116–D118). Every refusal (`403`, `429`, `503`) is a failed lookup, never
 * retried inside one authorize call.
 */
import { CredentialStamp } from "@scro/core"
import { LookupAttempt, LookupCredentialSource, type ReadThroughQuery, readThroughQueries } from "@scro/core/github"
import { Clock, Duration, Effect, Option, Redacted, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { fetchProxySeam } from "../../fetch-listener"
import type { BrokerFetchConfig } from "./config"

export const githubApiUrl = "https://api.github.com"
export const githubGraphqlUrl = `${githubApiUrl}/graphql`

/**
 * Why a fetch gave no answer. `detail` goes to the log and to a deny that
 * names why a lookup failed; it never holds a body or the secret.
 * `retryAt`, epoch ms, is when the limit `detail` names frees up.
 */
export class FetchFailed extends Schema.TaggedError<FetchFailed>()("FetchFailed", {
  reason: Schema.Literals(["not-found", "unavailable"]),
  detail: Schema.String,
  retryAt: Schema.optionalKey(Schema.Number),
  retryable: Schema.optionalKey(Schema.Boolean),
  /** Structured fields for the failed fetch. */
  credential: Schema.optionalKey(Schema.String),
  from: Schema.optionalKey(LookupCredentialSource),
  method: Schema.optionalKey(Schema.String),
  /** REST path, or the persisted query name for GraphQL; never the document or variables. */
  path: Schema.optionalKey(Schema.String),
  proxyStatus: Schema.optionalKey(Schema.Int),
  proxyCode: Schema.optionalKey(Schema.String),
  attempts: Schema.optionalKey(Schema.Array(LookupAttempt)),
}) {}

export type GraphqlVariables = Readonly<Record<string, string | number | ReadonlyArray<string>>>

/** Sends one persisted query and returns its `data`. */
export type ReadThroughGraphql = (
  query: ReadThroughQuery,
  variables: GraphqlVariables,
) => Effect.Effect<unknown, FetchFailed>

/** `ReadThroughGraphql` reading with one broker credential. */
export type CredentialGraphql = (credentialId: string) => ReadThroughGraphql

const BrokerAnswer = Schema.fromJsonString(
  Schema.Struct({
    status: Schema.Int,
    headers: Schema.Record(Schema.String, Schema.String),
    body_b64: Schema.StringFromBase64Url,
  }),
)

const BrokerError = Schema.fromJsonString(
  Schema.Struct({ error: Schema.String, code: Schema.optionalKey(Schema.String) }),
)

const GraphqlAnswer = Schema.fromJsonString(
  Schema.Struct({
    data: Schema.optionalKey(Schema.Unknown),
    errors: Schema.optionalKey(Schema.Array(Schema.Struct({ type: Schema.optionalKey(Schema.String) }))),
  }),
)

const unavailable = (detail: string, extra: FetchMeta = {}) => new FetchFailed({ reason: "unavailable", detail, ...extra })

interface FetchMeta {
  readonly credential?: string
  readonly method?: string
  readonly path?: string
  readonly proxyStatus?: number
  readonly proxyCode?: string
  readonly retryable?: boolean
}

const withMeta = (failure: FetchFailed, meta: FetchMeta): FetchFailed =>
  new FetchFailed({
    reason: failure.reason,
    detail: failure.detail,
    ...(failure.retryAt === undefined ? {} : { retryAt: failure.retryAt }),
    ...(failure.retryable !== undefined
      ? { retryable: failure.retryable }
      : meta.retryable === undefined
        ? {}
        : { retryable: meta.retryable }),
    ...(failure.credential !== undefined
      ? { credential: failure.credential }
      : meta.credential === undefined
        ? {}
        : { credential: meta.credential }),
    ...(failure.from === undefined ? {} : { from: failure.from }),
    ...(failure.method !== undefined ? { method: failure.method } : meta.method === undefined ? {} : { method: meta.method }),
    ...(failure.path !== undefined ? { path: failure.path } : meta.path === undefined ? {} : { path: meta.path }),
    ...(failure.proxyStatus !== undefined
      ? { proxyStatus: failure.proxyStatus }
      : meta.proxyStatus === undefined
        ? {}
        : { proxyStatus: meta.proxyStatus }),
    ...(failure.proxyCode !== undefined
      ? { proxyCode: failure.proxyCode }
      : meta.proxyCode === undefined
        ? {}
        : { proxyCode: meta.proxyCode }),
    ...(failure.attempts === undefined ? {} : { attempts: failure.attempts }),
  })

/** Epoch ms `seconds` after `now`, or none when `seconds` is not a whole number of seconds. */
const secondsAfter = (now: number, seconds: string | null | undefined): number | undefined =>
  seconds !== null && seconds !== undefined && /^[0-9]+$/.test(seconds) ? now + Number(seconds) * 1000 : undefined

const rateLimitDetail = "GitHub's rate limit for the vaulted token is spent"

/** Epoch ms from `x-ratelimit-reset`, a whole number of epoch seconds, or none. */
const resetAt = (headers: Readonly<Record<string, string>>): number | undefined => {
  const reset = headers["x-ratelimit-reset"]
  return reset !== undefined && /^[0-9]+$/.test(reset) ? Number(reset) * 1000 : undefined
}

/**
 * GitHub's rate limit refusal of the vaulted token, from the headers the
 * proxy process returns: a `403` or `429` with `x-ratelimit-remaining: 0`
 * frees up at `x-ratelimit-reset`, one with `retry-after` after that many
 * seconds, and a bare `429` after a minute.
 * None for any other answer.
 */
const githubRateLimit = (status: number, headers: Readonly<Record<string, string>>, now: number) => {
  if (status !== 403 && status !== 429) return undefined
  const retryAt =
    (headers["x-ratelimit-remaining"] === "0" ? resetAt(headers) : undefined) ??
    secondsAfter(now, headers["retry-after"]) ??
    (status === 429 ? now + 60_000 : undefined)
  return retryAt === undefined ? undefined : new FetchFailed({ reason: "unavailable", detail: rateLimitDetail, retryAt })
}

/**
 * GitHub's GraphQL rate limit refusal in a `200` answer's `errors` array:
 * a `RATE_LIMIT` or `RATE_LIMITED` error frees up
 * at `x-ratelimit-reset` or after `retry-after`. None for any other errors.
 */
const graphqlRateLimit = (
  errors: ReadonlyArray<{ readonly type?: string }>,
  headers: Readonly<Record<string, string>>,
  now: number,
) => {
  if (!errors.some((e) => e.type === "RATE_LIMIT" || e.type === "RATE_LIMITED")) return undefined
  const retryAt = resetAt(headers) ?? secondsAfter(now, headers["retry-after"])
  return new FetchFailed({ reason: "unavailable", detail: rateLimitDetail, ...(retryAt === undefined ? {} : { retryAt }) })
}

const decode = <S extends Schema.Decoder<unknown>>(schema: S, text: string, what: string, meta: FetchMeta = {}) =>
  Schema.decodeUnknownEffect(schema)(text).pipe(
    Effect.mapError(() => unavailable(`${what} does not decode`, meta)),
  )

/**
 * One fetch envelope but its credential: `xAmzTarget` only for a json
 * protocol host of the sigv4 host table, `expectedBucketOwner` only for an S3
 * subresource `GET`.
 */
export interface FetchEnvelope {
  readonly method: "GET" | "POST"
  readonly url: string
  readonly body?: string
  readonly xAmzTarget?: string
  readonly expectedBucketOwner?: string
}

/** How scro reaches the fetch listener: its resolved target (TCP or Unix socket), the seam secret and the bound on one fetch. */
export type FetchListener = Pick<BrokerFetchConfig, "target" | "secret" | "timeout">

/** Sends one fetch envelope reading with `credentialId`, and returns the proxy process's `200` answer as text, or why it gave none. */
const sendEnvelope = (config: FetchListener, credentialId: string, request: FetchEnvelope, pathLabel?: string) =>
  Effect.gen(function* () {
    const path = pathLabel ?? URL.parse(request.url)?.pathname ?? ""
    const meta: FetchMeta = { credential: credentialId, method: request.method, path }
    const envelope = JSON.stringify({
      credential_id: credentialId,
      method: request.method,
      url: request.url,
      ...(request.body === undefined ? {} : { body_b64: Base64Url.encode(request.body) }),
      ...(request.xAmzTarget === undefined ? {} : { x_amz_target: request.xAmzTarget }),
      ...(request.expectedBucketOwner === undefined ? {} : { expected_bucket_owner: request.expectedBucketOwner }),
    })
    const reply = yield* Effect.tryPromise({
      try: async (signal) => {
        const response = await fetchProxySeam(config.target, {
          method: "POST",
          headers: {
            authorization: `Bearer ${Redacted.value(config.secret)}`,
            "content-type": "application/json",
          },
          body: envelope,
          redirect: "manual",
          signal,
        })
        return { status: response.status, retryAfter: response.headers.get("retry-after"), text: await response.text() }
      },
      catch: (cause) => unavailable(`proxy process unreachable: ${cause instanceof Error ? cause.message : "unknown error"}`, meta),
    }).pipe(
      Effect.timeoutOrElse({
        duration: config.timeout,
        orElse: () => Effect.fail(unavailable(`no proxy process answer within ${Duration.format(config.timeout)}`, meta)),
      }),
    )
    if (reply.status !== 200) {
      const error = Option.getOrUndefined(Schema.decodeUnknownOption(BrokerError)(reply.text))
      const proxyMeta: FetchMeta = {
        ...meta,
        proxyStatus: reply.status,
        ...(error?.code === undefined ? {} : { proxyCode: error.code }),
      }
      // proxy D117: an empty fetch budget answers 429 with Retry-After.
      const retryAt = reply.status === 429 ? secondsAfter(yield* Clock.currentTimeMillis, reply.retryAfter) : undefined
      if (retryAt !== undefined) {
        return yield* new FetchFailed({
          reason: "unavailable",
          detail: "the fetch budget of the gate on the proxy process is spent",
          retryAt,
          ...proxyMeta,
        })
      }
      const detail = `proxy process answered ${reply.status}${error === undefined ? "" : `: ${error.error}`}`
      if (reply.status === 403 || error?.code === "vault_locked") {
        return yield* new FetchFailed({ reason: "unavailable", detail, retryable: false, ...proxyMeta })
      }
      return yield* unavailable(detail, proxyMeta)
    }
    return reply.text
  })

/** Sends one fetch envelope reading with `credentialId`, and returns the upstream status and body as text, or why the proxy process gave none. */
const brokerFetch = (config: FetchListener, credentialId: string, request: FetchEnvelope, pathLabel?: string) =>
  Effect.flatMap(sendEnvelope(config, credentialId, request, pathLabel), (text) =>
    decode(BrokerAnswer, text, "proxy process answer", {
      credential: credentialId,
      method: request.method,
      path: pathLabel ?? URL.parse(request.url)?.pathname ?? "",
    }),
  )

const BrokerAnswerBytes = Schema.fromJsonString(
  Schema.Struct({
    status: Schema.Int,
    headers: Schema.Record(Schema.String, Schema.String),
    body_b64: Schema.String,
    credential_stamp: CredentialStamp,
  }),
)

/**
 * Sends one fetch envelope reading with `credentialId`, and returns the
 * upstream status and body bytes, undecoded, for a reader that checks its
 * own encoding, such as the AWS gate's strict XML reader, and the
 * credential stamp the proxy process signed with (seam §2, C80). An answer
 * without a stamp fails. `retryAt`, epoch ms, is when a `429` with
 * `Retry-After` frees up.
 */
export const brokerFetchBytes = (config: FetchListener, credentialId: string, request: FetchEnvelope) =>
  Effect.gen(function* () {
    const answer = yield* decode(BrokerAnswerBytes, yield* sendEnvelope(config, credentialId, request), "proxy process answer")
    const body = Base64Url.decode(answer.body_b64)
    if (Result.isFailure(body)) return yield* unavailable("proxy process answer body is not base64url")
    const retryAt = answer.status === 429 ? secondsAfter(yield* Clock.currentTimeMillis, answer.headers["retry-after"]) : undefined
    return { status: answer.status, body: body.success, stamp: answer.credential_stamp, ...(retryAt === undefined ? {} : { retryAt }) }
  })

export const brokerGraphql =
  (config: BrokerFetchConfig): CredentialGraphql =>
  (credentialId) =>
  (query, variables) =>
    Effect.gen(function* () {
      const meta: FetchMeta = { credential: credentialId, method: "POST", path: query }
      const answer = yield* brokerFetch(
        config,
        credentialId,
        {
          method: "POST",
          url: githubGraphqlUrl,
          body: JSON.stringify({ query: readThroughQueries[query], variables }),
        },
        query,
      )
      if (answer.status !== 200) {
        const limited = githubRateLimit(answer.status, answer.headers, yield* Clock.currentTimeMillis)
        return yield* limited === undefined ? unavailable(`GitHub answered ${answer.status}`, meta) : withMeta(limited, meta)
      }
      const graphql = yield* decode(GraphqlAnswer, answer.body_b64, "GraphQL answer", meta)
      const errors = graphql.errors ?? []
      if (errors.length > 0) {
        const limited = graphqlRateLimit(errors, answer.headers, yield* Clock.currentTimeMillis)
        if (limited !== undefined) return yield* withMeta(limited, meta)
        return yield* new FetchFailed({
          reason: errors.every((e) => e.type === "NOT_FOUND") ? "not-found" : "unavailable",
          detail: `GraphQL errors: ${errors.map((e) => e.type ?? "untyped").join(", ")}`,
          ...meta,
        })
      }
      if (graphql.data === undefined || graphql.data === null) return yield* unavailable("GraphQL answer has no data", meta)
      return graphql.data
    })

/** Sends one REST `GET` to api.github.com and returns its JSON. `path` starts with `/` and carries no query string. */
export type ReadThroughRest = (path: string) => Effect.Effect<unknown, FetchFailed>

/** `ReadThroughRest` reading with one broker credential. */
export type CredentialRest = (credentialId: string) => ReadThroughRest

export const brokerRest =
  (config: BrokerFetchConfig): CredentialRest =>
  (credentialId) =>
  (path) =>
    Effect.gen(function* () {
      const meta: FetchMeta = { credential: credentialId, method: "GET", path }
      // The globs match the path alone, so a query would read more than they allow; the proxy process refuses one too.
      if (/[?#]/.test(path)) return yield* unavailable("a fetch GET path carries no query string or fragment", meta)
      const answer = yield* brokerFetch(config, credentialId, { method: "GET", url: `${githubApiUrl}${path}` }, path)
      if (answer.status === 404) return yield* new FetchFailed({ reason: "not-found", detail: `GitHub answered 404 for ${path}`, ...meta })
      if (answer.status !== 200) {
        const limited = githubRateLimit(answer.status, answer.headers, yield* Clock.currentTimeMillis)
        return yield* limited === undefined ? unavailable(`GitHub answered ${answer.status}`, meta) : withMeta(limited, meta)
      }
      return yield* decode(Schema.fromJsonString(Schema.Unknown), answer.body_b64, "REST answer", meta)
    })
