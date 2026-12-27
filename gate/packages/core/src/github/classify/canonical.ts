/**
 * Request canonicalization (D22). Runs before classification and denies any
 * request that scro and GitHub could read differently:
 *
 * - URL: `https://` plus one of the three GitHub hosts (an explicit `:443` is
 *   dropped), no userinfo, no fragment.
 * - Path: no empty segment (double or trailing slash), no `.` or `..`, no
 *   `%5C`, control bytes, `;`, or percent-encoding of a character that needs
 *   none (`%61` for `a`, `%2E` for `.`), and valid UTF-8 once decoded. A `%2F`
 *   survives decoding as a `/` inside its segment: route matching lets it bind
 *   only a parameter that spans segments (a ref, branch or file path), the form
 *   `gh` sends for `git/refs/heads%2F<branch>`. Its pieces may not be empty,
 *   `.` or `..`.
 * - Query: no empty pair, no `_method`, valid escapes, and no `;` on a write: a
 *   server that splits pairs on `;` too would read keys scro does not see.
 *   Whether a key is declared is route-dependent; the REST classifier checks it
 *   on writes.
 * - Method: `GET`, `HEAD`, `POST`, `PUT`, `PATCH` or `DELETE`, upper-case.
 * - Headers: no name twice in different case, no method-override header.
 * - Encoding: identity only, except `gzip` on git endpoints.
 * - Body: the base64 decodes, and its SHA-256 matches the proxy process's
 *   `body_sha256` unless truncated. A truncated body is allowed only on git
 *   endpoints and release asset uploads, whose bodies scro never reads past
 *   the prefix.
 *
 * Route-dependent checks (content type, strict JSON, declared query parameters)
 * live with each classifier.
 */
import { Effect, Result } from "effect"
import { Base64Url, Hex } from "effect/encoding"
import { type AuthorizeRequest, effectiveBodyPreviewLimit, formatBodyPreviewLimit } from "../../authorize-request"
import { sha256 } from "../../digest"
import { fold } from "../../fold"
import { ClassifyError, denied } from "./error"
import { decodeUtf8 } from "./json"

export const apiHost = "api.github.com"
export const gitHost = "github.com"
export const uploadsHost = "uploads.github.com"
export type Host = typeof apiHost | typeof gitHost | typeof uploadsHost

/** The hosts the GitHub gate classifies. */
export const githubHosts: ReadonlyArray<Host> = [apiHost, gitHost, uploadsHost]

export const methods = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"] as const
export type Method = (typeof methods)[number]

export const isRead = (method: Method): boolean => method === "GET" || method === "HEAD"

/** Header names that ask a server to treat the request as another method. */
export const methodOverrideHeaders: ReadonlyArray<string> = [
  "x-http-method-override",
  "x-http-method",
  "x-method-override",
]

export interface QueryParam {
  readonly key: string
  readonly value: string
}

export interface CanonicalRequest {
  readonly method: Method
  readonly host: Host
  /**
   * Percent-decoded path segments; `[]` for `/`. A segment holds a `/` only
   * where the request sent `%2F`.
   */
  readonly segments: ReadonlyArray<string>
  readonly query: ReadonlyArray<QueryParam>
  /**
   * The URL with owner and repo segments lower-cased, the input to the request
   * fingerprint. Every other byte is as sent.
   */
  readonly url: string
  /** Lower-case header names. */
  readonly headers: ReadonlyMap<string, string>
  /** Lower-case media type without parameters, or `undefined` when absent. */
  readonly mediaType: string | undefined
  /** Lower-case `content-type` parameters. */
  readonly mediaTypeParams: ReadonlyMap<string, string>
  readonly encoding: "identity" | "gzip"
  /** The body bytes the proxy process sent; compressed when `encoding` is `gzip`. */
  readonly body: Uint8Array
  readonly bodyTruncated: boolean
}

const unreserved = /^[A-Za-z0-9\-._~]$/
/** RFC 3986 pchar minus `;`, plus `%` for escapes. */
const pathChars = /^[A-Za-z0-9\-._~!$&'()*+,=:@%]*$/
const queryChars = /^[A-Za-z0-9\-._~!$&'()*+,;=:@%/?]*$/

const percentDecode = (raw: string, where: string): Result.Result<string, ClassifyError> => {
  const bytes: Array<number> = []
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i]
    if (c !== "%") {
      bytes.push(raw.charCodeAt(i))
      continue
    }
    const hex = raw.slice(i + 1, i + 3)
    if (!/^[0-9A-Fa-f]{2}$/.test(hex)) {
      return Result.fail(denied("bad-percent-escape", `invalid percent escape in the ${where}`))
    }
    const byte = Number.parseInt(hex, 16)
    const char = String.fromCharCode(byte)
    if (unreserved.test(char)) {
      return Result.fail(
        denied("needless-percent-escape", `the ${where} percent-encodes a character that needs none`),
      )
    }
    if (byte === 0x5c) {
      return Result.fail(denied("encoded-backslash", `the ${where} contains an encoded backslash`))
    }
    if (byte < 0x20 || byte === 0x7f) {
      return Result.fail(denied("encoded-control", `the ${where} contains an encoded control byte`))
    }
    bytes.push(byte)
    i += 2
  }
  const text = decodeUtf8(new Uint8Array(bytes))
  return text === undefined
    ? Result.fail(denied("bad-utf8", `the ${where} is not valid UTF-8 once decoded`))
    : Result.succeed(text)
}

interface ParsedUrl {
  readonly host: Host
  readonly rawSegments: ReadonlyArray<string>
  readonly segments: ReadonlyArray<string>
  readonly rawQuery: string | undefined
  readonly query: ReadonlyArray<QueryParam>
}

const parseUrl = (url: string): Result.Result<ParsedUrl, ClassifyError> => {
  if (!url.startsWith("https://")) {
    return Result.fail(denied("bad-url", "the URL must be https"))
  }
  if (url.includes("#")) return Result.fail(denied("bad-url", "the URL carries a fragment"))
  const rest = url.slice("https://".length)
  const pathStart = rest.indexOf("/")
  if (pathStart < 0) return Result.fail(denied("bad-url", "the URL has no path"))
  const authority = rest.slice(0, pathStart).toLowerCase()
  const host = githubHosts.find((h) => authority === h || authority === `${h}:443`)
  if (host === undefined) return Result.fail(denied("unknown-host", "scro only gates GitHub hosts"))
  const target = rest.slice(pathStart)
  const queryStart = target.indexOf("?")
  const path = queryStart < 0 ? target : target.slice(0, queryStart)
  const rawQuery = queryStart < 0 ? undefined : target.slice(queryStart + 1)

  if (!pathChars.test(path.replaceAll("/", ""))) {
    return Result.fail(denied("bad-path-character", "the path contains a character GitHub may read differently"))
  }
  const rawSegments = path === "/" ? [] : path.slice(1).split("/")
  const segments: Array<string> = []
  for (const raw of rawSegments) {
    if (raw === "") {
      return Result.fail(denied("empty-path-segment", "the path has a double or trailing slash"))
    }
    if (raw === "." || raw === "..") {
      return Result.fail(denied("dot-segment", "the path has a dot segment"))
    }
    const decoded = percentDecode(raw, "path")
    if (Result.isFailure(decoded)) return Result.fail(decoded.failure)
    if (decoded.success.split("/").some((p) => p === "" || p === "." || p === "..")) {
      return Result.fail(denied("encoded-slash", "an encoded slash in the path leaves an empty or dot segment"))
    }
    segments.push(decoded.success)
  }

  const query: Array<QueryParam> = []
  if (rawQuery !== undefined) {
    if (!queryChars.test(rawQuery)) {
      return Result.fail(denied("bad-query-character", "the query contains a character GitHub may read differently"))
    }
    for (const pair of rawQuery.split("&")) {
      if (pair === "") return Result.fail(denied("empty-query-pair", "the query has an empty pair"))
      const eq = pair.indexOf("=")
      const rawKey = eq < 0 ? pair : pair.slice(0, eq)
      const rawValue = eq < 0 ? "" : pair.slice(eq + 1)
      const key = percentDecode(rawKey.replaceAll("+", " "), "query")
      if (Result.isFailure(key)) return Result.fail(key.failure)
      const value = percentDecode(rawValue.replaceAll("+", " "), "query")
      if (Result.isFailure(value)) return Result.fail(value.failure)
      if (key.success === "") return Result.fail(denied("empty-query-pair", "the query has an empty key"))
      if (fold(key.success) === "_method") {
        return Result.fail(denied("method-override", "method override parameters are not allowed"))
      }
      query.push({ key: key.success, value: value.success })
    }
  }
  return Result.succeed({ host, rawSegments, segments, rawQuery, query })
}

/** Indexes of the path segments that name an owner or repo, per host. */
const ownerSegmentIndexes = (host: Host, segments: ReadonlyArray<string>): ReadonlyArray<number> => {
  if (host === gitHost) return [0, 1]
  switch (segments[0]) {
    case "repos":
      return [1, 2]
    case "orgs":
    case "users":
      return [1]
    default:
      return []
  }
}

const canonicalUrl = (parsed: ParsedUrl): string => {
  const lower = new Set(ownerSegmentIndexes(parsed.host, parsed.segments))
  const path = parsed.rawSegments.map((s, i) => (lower.has(i) ? s.toLowerCase() : s)).join("/")
  return `https://${parsed.host}/${path}${parsed.rawQuery === undefined ? "" : `?${parsed.rawQuery}`}`
}

const parseMediaType = (
  value: string | undefined,
): Result.Result<{ type: string | undefined; params: ReadonlyMap<string, string> }, ClassifyError> => {
  if (value === undefined) return Result.succeed({ type: undefined, params: new Map() })
  const [type = "", ...rawParams] = value.split(";").map((p) => p.trim())
  if (!/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i.test(type)) {
    return Result.fail(denied("bad-content-type", "the content type is malformed"))
  }
  const params = new Map<string, string>()
  for (const raw of rawParams) {
    const eq = raw.indexOf("=")
    const key = raw.slice(0, eq).trim().toLowerCase()
    const val = raw
      .slice(eq + 1)
      .trim()
      .toLowerCase()
    if (eq <= 0 || params.has(key)) {
      return Result.fail(denied("bad-content-type", "the content type parameters are malformed"))
    }
    params.set(key, val)
  }
  return Result.succeed({ type: type.toLowerCase(), params })
}

/** git smart HTTP endpoints whose bodies may be gzip-encoded and truncated. */
export const isGitRpc = (host: Host, segments: ReadonlyArray<string>): boolean =>
  host === gitHost &&
  segments.length === 3 &&
  (segments[2] === "git-upload-pack" || segments[2] === "git-receive-pack")

/** `gh` file attachments (`--attach`): an opaque file on uploads.github.com. The classifier denies them. */
export const isUserAttachment = (host: Host, segments: ReadonlyArray<string>): boolean =>
  host === uploadsHost && segments.length === 2 && segments[0] === "user-attachments" && segments[1] === "assets"

/**
 * Release asset uploads and file attachments: opaque bodies, often larger than
 * the 64 KiB prefix. A truncated attachment still reaches the classifier, so it
 * is denied for what it is.
 */
const isAssetUpload = (host: Host, segments: ReadonlyArray<string>): boolean =>
  (host === uploadsHost && segments[0] === "repos" && segments[3] === "releases" && segments[5] === "assets") ||
  isUserAttachment(host, segments)

export const canonicalize = (
  request: AuthorizeRequest,
): Effect.Effect<CanonicalRequest, ClassifyError> =>
  Effect.gen(function* () {
    const method = methods.find((m) => m === request.method)
    if (method === undefined) {
      return yield* denied("bad-method", "the method is not one scro classifies")
    }
    const parsed = yield* Effect.fromResult(parseUrl(request.url))
    if (!isRead(method) && parsed.rawQuery?.includes(";") === true) {
      return yield* denied("query-semicolon", "a write's query may not contain `;`")
    }

    const headers = new Map<string, string>()
    for (const [name, value] of Object.entries(request.headers)) {
      const lower = name.toLowerCase()
      if (headers.has(lower)) return yield* denied("duplicate-header", "a header is sent twice")
      headers.set(lower, value)
    }
    if (methodOverrideHeaders.some((h) => headers.has(h))) {
      return yield* denied("method-override", "method override headers are not allowed")
    }

    const media = yield* Effect.fromResult(parseMediaType(headers.get("content-type")))

    const rawEncoding = headers.get("content-encoding")?.trim().toLowerCase()
    const gitRpc = isGitRpc(parsed.host, parsed.segments)
    let encoding: "identity" | "gzip" = "identity"
    if (rawEncoding !== undefined && rawEncoding !== "identity") {
      if (rawEncoding !== "gzip" || !gitRpc) {
        return yield* denied("content-encoding", "only identity encoding is allowed here")
      }
      encoding = "gzip"
    }

    const body = Base64Url.decode(request.body_b64)
    if (Result.isFailure(body)) return yield* denied("bad-body", "the body is not valid base64url")
    if (request.body_truncated) {
      if (!gitRpc && !isAssetUpload(parsed.host, parsed.segments)) {
        return yield* denied(
          "truncated-body",
          `the request body runs past the ${formatBodyPreviewLimit(effectiveBodyPreviewLimit(request))} scro reads, and scro reads this body whole; send a smaller body`,
        )
      }
    } else {
      const digest = Hex.encode(yield* sha256(body.success))
      if (digest !== request.body_sha256) {
        return yield* denied("body-hash-mismatch", "the body does not match the proxy process's body hash")
      }
    }

    return {
      method,
      host: parsed.host,
      segments: parsed.segments,
      query: parsed.query,
      url: canonicalUrl(parsed),
      headers,
      mediaType: media.type,
      mediaTypeParams: media.params,
      encoding,
      body: body.success,
      bodyTruncated: request.body_truncated,
    }
  })

declare const DecompressionStream: new (format: "gzip" | "deflate") => {
  readonly writable: {
    getWriter(): { write(chunk: Uint8Array): Promise<void>; close(): Promise<void> }
  }
  readonly readable: {
    getReader(): {
      read(): Promise<{ readonly done: boolean; readonly value?: Uint8Array }>
      cancel(): Promise<void>
    }
  }
}

/**
 * Decompresses as much of a gzip or zlib (`deflate`) prefix as it holds, up to
 * `limit` bytes. A truncated stream yields what decoded before the cut;
 * corrupt input yields what decoded before the corruption. Callers check that
 * what they need is complete.
 */
export const inflatePrefix = (
  format: "gzip" | "deflate",
  compressed: Uint8Array,
  limit: number,
): Effect.Effect<Uint8Array> =>
  Effect.promise(async () => {
    const stream = new DecompressionStream(format)
    const writer = stream.writable.getWriter()
    const reader = stream.readable.getReader()
    writer.write(compressed).catch(() => undefined)
    writer.close().catch(() => undefined)
    const chunks: Array<Uint8Array> = []
    let total = 0
    try {
      while (total < limit) {
        const { done, value } = await reader.read()
        if (done || value === undefined) break
        chunks.push(value)
        total += value.length
      }
    } catch {
      // Truncated or corrupt input: keep what decoded so far.
    }
    reader.cancel().catch(() => undefined)
    const out = new Uint8Array(Math.min(total, limit))
    let offset = 0
    for (const chunk of chunks) {
      const part = chunk.subarray(0, out.length - offset)
      out.set(part, offset)
      offset += part.length
      if (offset >= out.length) break
    }
    return out
  })
