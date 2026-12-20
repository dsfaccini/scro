// The proxy process's fetch listener for the AWS gate's lookups, for tests:
// `POST /v1/fetch` on 127.0.0.1 with the checks `proxy/internal/fetch`
// `checkAWS` and `formAction` make (proxy/docs/design/aws-proxy.md §9), over
// the AWS fetch lists in the file scro ships, and the proxy's floor (C73):
// an operation that is not a Get, List or Describe read, or is on
// `never_fetch` in `proxy/docs/testdata/aws_floor.json` in any case, which
// the proxy reads too. A lookup the proxy process would refuse is refused
// here too, so a test fails when scro sends an operation, path or
// subresource the lists do not name, or an encoding the proxy does not take.
// `expected_bucket_owner` (seam §2, C80) is 12 digits on an S3 subresource
// GET only; the test's AWS answers 403 AccessDenied when it differs. Each
// `200` answer names the credential stamp it signed with (`credential_stamp`,
// C80): `stamp`, which a test sets to play a key pair sealed again, or
// `undefined` to leave it out.
import { readFileSync } from "node:fs"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { Effect } from "effect"
import { brokerEnvFile } from "../src/server/github/read-through/broker-env"
import { brokerSecret } from "./harness"

/** The AWS gate's fetch lists in the shipped file, read the way the proxy process reads its environment. */
export const shippedAwsLists = () => {
  const settings = new Map<string, string>()
  for (const line of readFileSync(new URL(`../../../${brokerEnvFile}`, import.meta.url), "utf8").split("\n")) {
    if (line === "" || line.startsWith("#")) continue
    const at = line.indexOf("=")
    settings.set(line.slice(0, at), line.slice(at + 1))
  }
  const list = (name: string) => {
    const value = settings.get(`SCRO_PROXY_GATE_AWS_${name}`) ?? ""
    return value === "" ? [] : value.split(",")
  }
  return { operations: list("FETCH_OPERATIONS"), paths: list("FETCH_PATHS"), subresources: list("FETCH_SUBRESOURCES"), queries: settings.get("SCRO_PROXY_GATE_AWS_FETCH_QUERIES") }
}

/** The proxy's `never_fetch` list, from the vectors the proxy process pins `sigv4.NeverFetch` to. */
export const neverFetch: ReadonlyArray<string> = (() => {
  const file: unknown = JSON.parse(readFileSync(new URL("../../../../proxy/docs/testdata/aws_floor.json", import.meta.url), "utf8"))
  const list = typeof file === "object" && file !== null && "never_fetch" in file ? file.never_fetch : undefined
  return Array.isArray(list) ? list.filter((x): x is string => typeof x === "string") : []
})()

/** Whether the proxy's floor refuses `{service model}:{Operation}`: not a Get, List or Describe read, or never fetched. */
export const floored = (operation: string): boolean => {
  const name = operation.slice(operation.indexOf(":") + 1)
  return !/^(?:Get|List|Describe)/.test(name) || neverFetch.some((n) => n.toLowerCase() === operation.toLowerCase())
}

/** One lookup the fake proxy forwarded to AWS. */
export interface ForwardedLookup {
  readonly credential: string
  /** `{service model}:{Operation}`, or `s3:?{subresource}` and `bedrock:GET {path}` for a GET. */
  readonly operation: string
  readonly method: string
  readonly url: string
  readonly body: string
  /** `expected_bucket_owner`, which the proxy process sends signed as `x-amz-expected-bucket-owner`. */
  readonly expectedBucketOwner?: string
}

/** AWS's answer: status and body, or the proxy process answering itself. */
export type AwsReply = { readonly status: number; readonly body: string } | { readonly proxyStatus: number; readonly error: string }

interface Row {
  readonly model: string
  readonly protocol: "query" | "json" | "rest-json" | "rest-xml"
  readonly version?: string
  readonly prefix?: string
}

const region = "(?:us|eu|ap|sa|ca|me|af|il|mx)-[a-z]+-[0-9]+"
const rows: ReadonlyArray<readonly [RegExp, Row]> = [
  [/^iam\.amazonaws\.com$/, { model: "iam", protocol: "query", version: "2010-05-08" }],
  [new RegExp(`^sts\\.${region}\\.amazonaws\\.com$`), { model: "sts", protocol: "query", version: "2011-06-15" }],
  [new RegExp(`^secretsmanager\\.${region}\\.amazonaws\\.com$`), { model: "secretsmanager", protocol: "json", prefix: "secretsmanager" }],
  [new RegExp(`^ssm\\.${region}\\.amazonaws\\.com$`), { model: "ssm", protocol: "json", prefix: "AmazonSSM" }],
  [new RegExp(`^bedrock\\.${region}\\.amazonaws\\.com$`), { model: "bedrock", protocol: "rest-json" }],
  [new RegExp(`^s3\\.${region}\\.amazonaws\\.com$`), { model: "s3", protocol: "rest-xml" }],
]

const unreserved = /^[A-Za-z0-9._~-]+$/
const formValue = /^(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})*$/

/** `formAction`: a strict form with one Action and the row's Version; names raw unreserved, each once in any case. */
const formAction = (body: string, version: string): string | undefined => {
  const seen = new Set<string>()
  let action: string | undefined
  let hasVersion = false
  for (const pair of body.split("&")) {
    const eq = pair.indexOf("=")
    if (eq < 0) return undefined
    const name = pair.slice(0, eq)
    const value = pair.slice(eq + 1)
    if (!unreserved.test(name) || !formValue.test(value) || seen.has(name.toLowerCase())) return undefined
    seen.add(name.toLowerCase())
    if (name === "Action") action = decodeURIComponent(value)
    if (name === "Version") hasVersion = decodeURIComponent(value) === version
  }
  return hasVersion ? action : undefined
}

const readBody = (request: IncomingMessage) =>
  new Promise<string>((resolve, reject) => {
    const chunks: Array<Buffer> = []
    request.on("data", (chunk: Buffer) => chunks.push(chunk))
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
    request.on("error", reject)
  })

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value)

const parseJson = (text: string): unknown => {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

const envelopeKeys = new Set(["credential_id", "method", "url", "body_b64", "x_amz_target", "expected_bucket_owner"])

/** The credential stamp the fake proxy signs with until a test changes it. */
export const fakeProxyStamp = "c0".repeat(16)

export class FakeAwsProxy {
  readonly forwarded: Array<ForwardedLookup> = []
  stamp: string | undefined = fakeProxyStamp
  readonly refused: Array<{ readonly status: number; readonly error: string }> = []
  readonly #lists = shippedAwsLists()

  constructor(readonly aws: (lookup: ForwardedLookup) => AwsReply) {}

  async handle(request: IncomingMessage, response: ServerResponse) {
    const send = (status: number, body: unknown) => {
      response.writeHead(status, { "content-type": "application/json" })
      response.end(JSON.stringify(body))
    }
    const refuse = (status: number, error: string) => {
      this.refused.push({ status, error })
      send(status, { error })
    }
    const raw = await readBody(request)
    if (request.url !== "/v1/fetch" || request.method !== "POST") return refuse(404, "not found")
    if (request.headers.authorization !== `Bearer ${brokerSecret}`) return refuse(401, "unauthorized")
    const envelope = parseJson(raw)
    if (!isRecord(envelope) || Object.entries(envelope).some(([k, v]) => !envelopeKeys.has(k) || typeof v !== "string")) {
      return refuse(400, "request is not strict JSON")
    }
    const text = (key: string) => {
      const v = envelope[key]
      return typeof v === "string" ? v : undefined
    }
    const credential = text("credential_id") ?? ""
    const method = text("method") ?? ""
    const rawUrl = text("url") ?? ""
    const target = text("x_amz_target")
    const b64 = text("body_b64")
    const owner = text("expected_bucket_owner")
    if (owner !== undefined && !/^[0-9]{12}$/.test(owner)) return refuse(400, "expected_bucket_owner is not 12 digits")
    if (b64 !== undefined && (!/^[A-Za-z0-9_-]*$/.test(b64) || Buffer.from(b64, "base64url").toString("base64url") !== b64)) {
      return refuse(400, "body_b64 is not base64url without padding")
    }
    const body = Buffer.from(b64 ?? "", "base64url").toString("utf8")
    const url = URL.parse(rawUrl)
    if (url === null || url.protocol !== "https:" || url.href !== rawUrl || url.port !== "") return refuse(400, "url must be an absolute https URL in normal form")
    const row = rows.find(([host]) => host.test(url.host))?.[1]
    if (row === undefined) return refuse(403, "credential allowlist refuses the request")
    if ((target !== undefined) !== (row.protocol === "json")) return refuse(400, "x_amz_target is set exactly for a json protocol host")
    if (owner !== undefined && (row.protocol !== "rest-xml" || method !== "GET")) return refuse(400, "expected_bucket_owner is only for an S3 subresource GET")
    const query = rawUrl.includes("?") ? rawUrl.slice(rawUrl.indexOf("?") + 1) : undefined
    let operation: string
    switch (row.protocol) {
      case "query":
      case "json": {
        if (method !== "POST") return refuse(403, "a fetch to a query or json protocol host must be a POST")
        if (url.pathname !== "/" || query !== undefined) return refuse(403, "an operation fetch goes to / with no query string")
        const op =
          row.protocol === "query"
            ? formAction(body, row.version ?? "")
            : target?.startsWith(`${row.prefix ?? ""}.`) === true && isRecord(parseJson(body))
              ? target.slice((row.prefix ?? "").length + 1)
              : undefined
        if (op === undefined) return refuse(400, "body is not a strict form or object for the host")
        operation = `${row.model}:${op}`
        if (floored(operation)) return refuse(403, "operation is on the proxy's floor")
        if (!this.#lists.operations.includes(operation)) return refuse(403, "operation is not in the gate's fetch operations")
        break
      }
      case "rest-json": {
        if (method !== "GET" || body !== "") return refuse(403, "a fetch to a rest-json host must be a GET with no body")
        if (query !== undefined) return refuse(403, "a fetch GET URL carries no query string")
        if (!this.#lists.paths.includes(`${row.model}:${url.pathname}`)) return refuse(403, "path is not in the gate's fetch paths")
        operation = `${row.model}:GET ${url.pathname}`
        break
      }
      case "rest-xml": {
        if (method !== "GET" || body !== "") return refuse(403, "a fetch to a rest-xml host must be a GET with no body")
        if (query === undefined || !this.#lists.subresources.includes(query)) return refuse(403, "an S3 fetch GET URL's query must be one subresource")
        const [bucket = "", ...key] = url.pathname.slice(1).split("/")
        // The canonical path the S3 signer takes: no encoded `/`, `\`, `.` or `%`, and no `.`, `..` or empty segment.
        if (/%(?:2f|5c|2e|25)/i.test(url.pathname) || url.pathname.includes("\\") || [bucket, ...key].some((s) => s === "" || s === "." || s === "..")) {
          return refuse(400, "the URL has no single canonical form to sign")
        }
        if (key.length > 0 && query !== "acl") return refuse(403, "an S3 fetch GET must name a bucket, and an object key only for acl")
        operation = `s3:?${query}`
        break
      }
    }
    const lookup: ForwardedLookup = { credential, operation, method, url: rawUrl, body, ...(owner === undefined ? {} : { expectedBucketOwner: owner }) }
    this.forwarded.push(lookup)
    const reply = this.aws(lookup)
    if ("proxyStatus" in reply) return send(reply.proxyStatus, { error: reply.error })
    send(200, {
      status: reply.status,
      headers: {},
      body_b64: Buffer.from(reply.body, "utf8").toString("base64url"),
      ...(this.stamp === undefined ? {} : { credential_stamp: this.stamp }),
    })
  }
}

/** Starts the fake proxy on 127.0.0.1 for the scope: it and the base URL of its fetch listener. */
export const fakeAwsProxy = (aws: (lookup: ForwardedLookup) => AwsReply) =>
  Effect.acquireRelease(
    Effect.promise(
      () =>
        new Promise<{ readonly proxy: FakeAwsProxy; readonly url: string; readonly close: () => void }>((resolve) => {
          const proxy = new FakeAwsProxy(aws)
          const server = createServer((request, response) => void proxy.handle(request, response))
          server.listen(0, "127.0.0.1", () => {
            const address = server.address()
            const port = address !== null && typeof address === "object" ? address.port : 0
            resolve({
              proxy,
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
