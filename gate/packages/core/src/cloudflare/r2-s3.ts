/**
 * How the Cloudflare gate reads a call on an account's R2 S3 host
 * (`docs/design/cloudflare.md` §7.8): one of the five requests that upload an
 * object, or a refusal. Pure, and apart from the OpenAPI matcher, since the
 * S3 API names its operations by method and query.
 *
 * - **Host:** `{account}.r2.cloudflarestorage.com`, or its `eu` or `fedramp`
 *   jurisdiction's. The bucket goes in the path.
 * - **Create only:** a `PutObject` and a `CompleteMultipartUpload` carry
 *   `If-None-Match: *`, so R2 refuses one whose key holds an object. Each
 *   approval therefore adds an object and replaces none.
 * - **Digest:** a streamed body reaches the gate as its declared SHA-256,
 *   which the proxy process checks as the bytes pass.
 * - Everything else the S3 API offers, reads, listings, copies and deletes
 *   among them, is refused: `api.cloudflare.com` has a gated route for each.
 */
import { parseCallUrl, parseQuery, pathSegments, type QueryPair } from "../aws/read/url"
import type { CloudflareActionName } from "./actions"
import type { CloudflareAction, CloudflareClassification } from "./classify"
import { type CloudflareCall, refuse } from "./read"

/** One request of the S3 API the gate takes. */
export interface R2S3Operation {
  /** The operation id the intent and an `exact` grant carry. */
  readonly id: string
  /** S3's own name for it, which an SDK may send as `x-id`. */
  readonly name: string
  readonly method: "DELETE" | "POST" | "PUT"
  /** The query parameters that name it, besides `x-id`. */
  readonly query: ReadonlyArray<string>
  readonly action: CloudflareActionName
  /** Whether it must carry `If-None-Match: *`. */
  readonly createOnly: boolean
  /** `object`: the body is an object's bytes, which may stream. `xml`: the list of parts. */
  readonly body: "none" | "object" | "xml"
}

export const r2S3Operations = {
  put: { id: "scro:r2-s3-put-object", name: "PutObject", method: "PUT", query: [], action: "r2.object_create", createOnly: true, body: "object" },
  part: { id: "scro:r2-s3-upload-part", name: "UploadPart", method: "PUT", query: ["partNumber", "uploadId"], action: "r2.upload_part", createOnly: false, body: "object" },
  start: { id: "scro:r2-s3-create-multipart-upload", name: "CreateMultipartUpload", method: "POST", query: ["uploads"], action: "r2.upload_start", createOnly: false, body: "none" },
  complete: { id: "scro:r2-s3-complete-multipart-upload", name: "CompleteMultipartUpload", method: "POST", query: ["uploadId"], action: "r2.object_create", createOnly: true, body: "xml" },
  abort: { id: "scro:r2-s3-abort-multipart-upload", name: "AbortMultipartUpload", method: "DELETE", query: ["uploadId"], action: "r2.upload_abort", createOnly: false, body: "none" },
} as const satisfies Readonly<Record<string, R2S3Operation>>

const operations: ReadonlyArray<R2S3Operation> = Object.values(r2S3Operations)

/** The actions only an R2 S3 host emits. No standing rule is drafted for one: an approval covers one object. */
export const r2S3Actions: ReadonlySet<CloudflareActionName> = new Set(operations.map((o) => o.action))

/** The operation as a person reads it: `POST /{bucket}/{object_key+}?uploads on the R2 S3 host`. */
export const r2S3Template = (op: R2S3Operation): string =>
  `${op.method} /{bucket}/{object_key+}${op.query.length === 0 ? "" : `?${op.query.join("&")}`} on the R2 S3 host`

const hostPattern = /^([0-9a-f]{32})(?:\.(eu|fedramp))?\.r2\.cloudflarestorage\.com$/
const urlPattern = /^https:\/\/([^/:]+)(?::443)?\//

/** The account and jurisdiction of an R2 S3 host; `undefined` for any other host. */
export const r2S3HostOf = (host: string): { readonly account: string; readonly jurisdiction: string } | undefined => {
  const m = hostPattern.exec(host)
  return m?.[1] === undefined ? undefined : { account: m[1], jurisdiction: m[2] ?? "default" }
}

/** Whether `url` is on an R2 S3 host. */
export const isR2S3Url = (url: string): boolean => r2S3HostOf(urlPattern.exec(url)?.[1] ?? "") !== undefined

/** The declared headers on an R2 S3 host: the names of `proxy/docs/testdata/r2_headers.json`. */
export const r2S3DeclaredHeaders: ReadonlyArray<string> = [
  "cache-control",
  "content-disposition",
  "content-language",
  "content-md5",
  "expires",
  "x-amz-checksum-algorithm",
  "x-amz-checksum-crc32",
  "x-amz-checksum-crc32c",
  "x-amz-checksum-crc64nvme",
  "x-amz-checksum-sha1",
  "x-amz-checksum-sha256",
  "x-amz-checksum-type",
  "x-amz-content-sha256",
  "x-amz-mp-object-size",
  "x-amz-sdk-checksum-algorithm",
  "x-amz-storage-class",
]

/** The declared prefixes there: an object's own metadata. */
export const r2S3DeclaredPrefixes: ReadonlyArray<string> = ["x-amz-meta-"]

const digestHeader = "x-amz-content-sha256"

const readHeaders = (headers: Readonly<Record<string, string>>): ReadonlyMap<string, string> => {
  const out = new Map<string, string>()
  for (const [raw, value] of Object.entries(headers)) {
    const name = raw.toLowerCase()
    if (out.has(name)) refuse("repeated-name", `the header ${name} appears twice`)
    out.set(name, value)
    if (name.startsWith("r2-")) refuse("header", `the header ${name} carries an R2 key, which scro does not forward`)
    if (r2S3DeclaredHeaders.includes(name) || r2S3DeclaredPrefixes.some((p) => name.length > p.length && name.startsWith(p))) continue
    if (/^(x-amz|cf|tus|upload)-/.test(name)) refuse("header", `the header ${name} is not one scro forwards to R2`)
  }
  return out
}

const supported = "scro takes PutObject, CreateMultipartUpload, UploadPart, CompleteMultipartUpload and AbortMultipartUpload on this host"

/** The operation `method` and the query name: the names must be exactly its own, with an `x-id` that agrees. */
const operationOf = (method: string, query: ReadonlyArray<QueryPair>): R2S3Operation => {
  const names = query.map((q) => q.name).filter((n) => n !== "x-id")
  const op = operations.find((o) => o.method === method && o.query.length === names.length && o.query.every((n) => names.includes(n)))
  if (op === undefined) {
    return method === "DELETE" && names.length === 0
      ? refuse("no-operation", "this deletes an object. Delete it with wrangler r2 object delete instead")
      : refuse("no-operation", `it is no upload request. ${supported}. Read an object with wrangler r2 object get, and list a bucket's objects with Cloudflare's API`)
  }
  const id = query.find((q) => q.name === "x-id")
  if (id !== undefined && id.value !== op.name) refuse("bad-value", "x-id names another operation")
  return op
}

const bucketPattern = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/
const partPattern = /^[1-9][0-9]{0,4}$/
const maxPart = 10_000
const uploadPattern = /^[A-Za-z0-9._~+/=-]{1,1024}$/

/** What a call uploads, for the facts the approval signs. */
export interface R2S3Upload {
  /** The part's number, on an `UploadPart`. */
  readonly part?: string
  /** The body's SHA-256, on a streamed call: the proxy process refuses other bytes. */
  readonly sha256?: string
  readonly body: R2S3Operation["body"]
}

/** The declared digest of a streamed body, checked against what the operation takes. */
const digestOf = (call: CloudflareCall, op: R2S3Operation, headers: ReadonlyMap<string, string>): string | undefined => {
  const digest = headers.get(digestHeader)
  if (call.body_streamed !== true) return digest === undefined ? undefined : refuse("header", `${digestHeader} on a body the proxy process read whole`)
  if (op.body !== "object") return refuse("streamed", `a streamed body on ${op.name}`)
  return digest !== undefined && /^[0-9a-f]{64}$/.test(digest) ? digest : refuse("streamed", `a streamed body without its SHA-256 in ${digestHeader}`)
}

/** Classifies a call on an R2 S3 host; throws a refusal. */
export const classifyR2S3 = (call: CloudflareCall): CloudflareClassification => {
  const { host, path, query: rawQuery } = parseCallUrl(call.url)
  const at = r2S3HostOf(host) ?? refuse("host", `${host} is not an R2 S3 host`)
  const headers = readHeaders(call.headers)
  const query = parseQuery(rawQuery)
  const [bucket, ...rest] = pathSegments(path, false)
  if (bucket === undefined || rest.length === 0) return refuse("no-operation", `it names no object. ${supported}`)
  if (!bucketPattern.test(bucket)) return refuse("bad-value", "the path's first segment is not an R2 bucket name")
  const op = operationOf(call.method, query)
  const value = (name: string) => query.find((q) => q.name === name)?.value
  if (op.query.includes("uploads") && value("uploads") !== "") refuse("bad-value", "uploads takes no value")
  const part = value("partNumber")
  if (part !== undefined && !(partPattern.test(part) && Number(part) <= maxPart)) refuse("bad-value", `partNumber is not a number from 1 to ${maxPart}`)
  const upload = value("uploadId")
  if (upload !== undefined && !uploadPattern.test(upload)) refuse("bad-value", "uploadId is not an upload id")
  if (op.createOnly && headers.get("if-none-match") !== "*") {
    refuse("header", `${op.name} needs the header If-None-Match: *, so that it replaces no object. Send it again with that header (AWS CLI v2: aws s3 cp --no-overwrite; boto3: IfNoneMatch="*")`)
  }
  const sha256 = digestOf(call, op, headers)
  const empty = call.body_b64 === "" && !call.body_truncated
  if (op.body === "none" && !empty) refuse("unexpected-body", `a body on ${op.name}, which takes none`)
  if (op.body === "xml" && empty) refuse("bad-value", `${op.name} without its list of parts`)
  const action: CloudflareAction = {
    action: op.action,
    operationId: op.id,
    account: at.account,
    zoneId: undefined,
    zone: undefined,
    resource: `bucket/${at.jurisdiction}/${bucket}`,
    object: rest.join("/"),
    ...(upload === undefined ? {} : { upload }),
    unknown: [],
    unresolved: [],
    lookups: [],
  }
  return {
    url: call.url,
    actions: [action],
    operationId: op.id,
    findings: [],
    lookups: [],
    upload: { ...(part === undefined ? {} : { part }), ...(sha256 === undefined ? {} : { sha256 }), body: op.body },
  }
}
