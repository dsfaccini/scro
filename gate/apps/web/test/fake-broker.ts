// A broker fetch listener for tests: `POST /v1/fetch` on 127.0.0.1 with the
// checks the proxy's `internal/fetch` makes before it reaches GitHub, and
// the allowlists read from the file scro ships. A fetch the real broker
// would refuse is refused here too, so a test fails when scro sends a query
// that is not persisted or a path that is not listed.
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { Effect, Option, Schema, type SchemaAST } from "effect"
import { brokerEnvFile } from "../src/server/github/read-through/broker-env"
import { brokerSecret } from "./harness"

export { brokerSecret }
export const credentialId = "github-main"

/** The allowlists in the shipped file, read the way the proxy process reads its environment. */
export const shippedAllowlists = () => {
  const settings = new Map<string, string>()
  for (const line of readFileSync(new URL(`../../../${brokerEnvFile}`, import.meta.url), "utf8").split("\n")) {
    if (line === "" || line.startsWith("#")) continue
    const at = line.indexOf("=")
    settings.set(line.slice(0, at), line.slice(at + 1))
  }
  const list = (name: string) => {
    const value = settings.get(`SCRO_PROXY_GATE_GITHUB_${name}`) ?? ""
    return value === "" ? [] : value.split(",")
  }
  return { queries: new Set(list("FETCH_QUERIES")), paths: list("FETCH_PATHS") }
}

/** One GraphQL query the proxy process forwarded to GitHub. */
export interface GithubCall {
  readonly operation: string
  readonly variables: Readonly<Record<string, unknown>>
}

export type FakeReply =
  /** GitHub answers this JSON, with `status` (default 200) and the response `headers` the proxy process returns. */
  | { readonly json: unknown; readonly status?: number; readonly headers?: Readonly<Record<string, string>> }
  /** GitHub answers these bytes. */
  | { readonly text: string }
  /** The proxy process answers itself, as for a locked vault, with `Retry-After` for an empty fetch budget and optional refusal `code`. */
  | { readonly brokerStatus: number; readonly error: string; readonly code?: string; readonly retryAfter?: string }
  /** The proxy process answers 200 with this body in place of its envelope. */
  | { readonly brokerBody: string }
  /** No answer until the client gives up. */
  | "hang"

const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }

const Envelope = Schema.fromJsonString(
  Schema.Struct({
    credential_id: Schema.NonEmptyString,
    method: Schema.NonEmptyString,
    url: Schema.NonEmptyString,
    body_b64: Schema.optionalKey(Schema.String),
  }),
)

const GraphqlBody = Schema.fromJsonString(
  Schema.Struct({
    query: Schema.String,
    variables: Schema.optionalKey(Schema.NullOr(Schema.Record(Schema.String, Schema.Unknown))),
    operationName: Schema.optionalKey(Schema.NullOr(Schema.String)),
  }),
)

const isBase64UrlUnpadded = (value: string) =>
  /^[A-Za-z0-9_-]*$/.test(value) && Buffer.from(value, "base64url").toString("base64url") === value

/** The proxy process's path globs, without a `*` inside a segment: `*` is one segment, a final `**` any number. */
const pathMatches = (glob: string, path: string) => {
  const pattern = glob === "/" ? [] : glob.slice(1).split("/")
  const segments = path.split("/").filter((s) => s !== "")
  const open = pattern.at(-1) === "**"
  const fixed = open ? pattern.slice(0, -1) : pattern
  if (open ? segments.length < fixed.length : segments.length !== fixed.length) return false
  return fixed.every((p, i) => p === "*" || p.toLowerCase() === segments[i]?.toLowerCase())
}

const readBody = (request: IncomingMessage) =>
  new Promise<string>((resolve, reject) => {
    const chunks: Array<Buffer> = []
    request.on("data", (chunk: Buffer) => chunks.push(chunk))
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
    request.on("error", reject)
  })

export class FakeBroker {
  /** The queries the proxy process forwarded to GitHub, in order. */
  readonly forwarded: Array<GithubCall> = []
  /** The credential each forwarded query read with, in the same order. */
  readonly readWith: Array<string> = []
  /** The fetches the proxy process refused, with its status and error. */
  readonly refused: Array<{ readonly status: number; readonly error: string }> = []
  readonly #allowlists = shippedAllowlists()

  /** `github` answers each forwarded query; `credentials` are the ids the authorizer may name. */
  constructor(
    readonly github: (call: GithubCall, credential: string) => FakeReply,
    readonly credentials: ReadonlyArray<string> = [credentialId],
  ) {}

  async handle(request: IncomingMessage, response: ServerResponse) {
    const send = (status: number, body: unknown, headers: Readonly<Record<string, string>> = {}) => {
      response.writeHead(status, { "content-type": "application/json", ...headers })
      response.end(JSON.stringify(body))
    }
    const refuse = (status: number, error: string) => {
      this.refused.push({ status, error })
      send(status, { error })
    }
    const raw = await readBody(request)
    if (request.url !== "/v1/fetch") return refuse(404, "not found")
    if (request.method !== "POST") return refuse(405, "method not allowed")
    if (request.headers.authorization !== `Bearer ${brokerSecret}`) return refuse(401, "unauthorized")
    const envelope = Option.getOrUndefined(Schema.decodeUnknownOption(Envelope, strict)(raw))
    if (envelope === undefined) return refuse(400, "request is not strict JSON")
    if (envelope.body_b64 !== undefined && !isBase64UrlUnpadded(envelope.body_b64)) {
      return refuse(400, "body_b64 is not base64url without padding")
    }
    const body = Buffer.from(envelope.body_b64 ?? "", "base64url").toString("utf8")
    if (!this.credentials.includes(envelope.credential_id)) return refuse(403, "forbidden")
    const url = URL.parse(envelope.url)
    if (url === null || url.protocol !== "https:" || url.href !== envelope.url) {
      return refuse(400, "url must be an absolute https URL in normal form")
    }
    if (url.host !== "api.github.com") return refuse(403, "credential allowlist refuses the request")
    let call: GithubCall
    if (envelope.method === "GET") {
      if (body !== "") return refuse(400, "a fetch GET carries no body")
      // proxy D116.
      if (url.search !== "" || envelope.url.includes("?")) return refuse(403, "a fetch GET URL carries no query string")
      if (/^\/graphql(\.|\/|$)/i.test(url.pathname)) return refuse(403, "fetch GET to /graphql is refused")
      // The proxy process's path check refuses a percent-encoded "/", "\", "." or "%" before any glob.
      if (/%(?:2f|5c|2e|25)/i.test(url.pathname)) return refuse(403, "request path refused")
      if (!this.#allowlists.paths.some((glob) => pathMatches(glob, url.pathname))) {
        return refuse(403, "path is not in the authorizer's fetch paths")
      }
      call = { operation: `GET ${url.pathname}`, variables: {} }
    } else if (envelope.method === "POST") {
      if (url.search !== "" || envelope.url.includes("?")) return refuse(403, "a fetch POST URL carries no query string")
      if (url.pathname !== "/graphql") return refuse(403, "a fetch POST goes only to /graphql")
      const graphql = Option.getOrUndefined(Schema.decodeUnknownOption(GraphqlBody, strict)(body))
      if (graphql === undefined) return refuse(400, "body has a key other than query, variables and operationName")
      if (!this.#allowlists.queries.has(createHash("sha256").update(graphql.query).digest("hex"))) {
        return refuse(403, "query is not in the authorizer's fetch queries")
      }
      call = { operation: /^query (\w+)/.exec(graphql.query)?.[1] ?? "", variables: graphql.variables ?? {} }
    } else {
      return refuse(403, "method must be GET or POST")
    }
    this.forwarded.push(call)
    this.readWith.push(envelope.credential_id)
    const reply = this.github(call, envelope.credential_id)
    if (reply === "hang") return
    if ("brokerStatus" in reply) {
      return send(
        reply.brokerStatus,
        { error: reply.error, ...(reply.code === undefined ? {} : { code: reply.code }) },
        reply.retryAfter === undefined ? {} : { "retry-after": reply.retryAfter },
      )
    }
    if ("brokerBody" in reply) {
      response.writeHead(200, { "content-type": "application/json" })
      return response.end(reply.brokerBody)
    }
    const text = "text" in reply ? reply.text : JSON.stringify(reply.json)
    send(200, {
      status: "status" in reply ? (reply.status ?? 200) : 200,
      headers: { "content-type": "application/json; charset=utf-8", ...("headers" in reply ? reply.headers : {}) },
      body_b64: Buffer.from(text, "utf8").toString("base64url"),
    })
  }
}

/** Starts a fake broker on 127.0.0.1 for the scope. Returns it and the base URL of its fetch listener. */
export const fakeBroker = (
  github: (call: GithubCall, credential: string) => FakeReply,
  credentials: ReadonlyArray<string> = [credentialId],
) =>
  Effect.acquireRelease(
    Effect.promise(
      () =>
        new Promise<{ readonly broker: FakeBroker; readonly url: string; readonly close: () => void }>((resolve) => {
          const broker = new FakeBroker(github, credentials)
          const server = createServer((request, response) => void broker.handle(request, response))
          server.listen(0, "127.0.0.1", () => {
            const address = server.address()
            const port = address !== null && typeof address === "object" ? address.port : 0
            resolve({
              broker,
              url: `http://127.0.0.1:${port}`,
              close: () => {
                server.closeAllConnections()
                server.close()
              },
            })
          })
        }),
    ),
    ({ close }) => Effect.sync(close),
  )
