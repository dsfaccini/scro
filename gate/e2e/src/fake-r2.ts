/**
 * The fake R2 of the cloudflare e2e (`docs/design/cloudflare.md` §7.8): the
 * five upload requests of an account's S3 host. It takes only a request
 * signed with the vaulted key pair, whose SigV4 signature it computes itself,
 * and refuses a body that is not the one its `x-amz-content-sha256` names, a
 * create without `If-None-Match: *`, and a key that holds an object, as R2
 * does.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto"
import type { IncomingHttpHeaders } from "node:http"

const sha256 = (data: Buffer | string) => createHash("sha256").update(data).digest("hex")
const hmac = (key: Buffer | string, data: string) => createHmac("sha256", key).update(data).digest()

export interface R2Answer {
  readonly kind: string
  readonly status: number
  readonly body: string
  readonly headers?: Readonly<Record<string, string>>
}

export class FakeR2 {
  /** The vaulted key pair, in the shape the dashboard shows. */
  readonly accessKeyId = randomBytes(16).toString("hex")
  readonly secretAccessKey = randomBytes(32).toString("hex")
  /** Each object's bytes by `bucket/key`. */
  readonly objects = new Map<string, Buffer>()
  readonly #uploads = new Map<string, { readonly at: string; readonly parts: Map<number, Buffer> }>()

  /** The uploads started and neither completed nor aborted. */
  get openUploads(): ReadonlyArray<string> {
    return [...this.#uploads.keys()]
  }

  /** The upload's parts so far, in number order. */
  partSizes(id: string): ReadonlyArray<number> {
    return [...(this.#uploads.get(id)?.parts ?? new Map<number, Buffer>())].toSorted(([a], [b]) => a - b).map(([, part]) => part.length)
  }

  #signed(method: string, host: string, path: string, query: string, headers: IncomingHttpHeaders): boolean {
    const m = /^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/auto\/s3\/aws4_request, ?SignedHeaders=([^,]+), ?Signature=([0-9a-f]{64})$/.exec(headers.authorization ?? "")
    const [, id = "", day = "", names = "", signature = ""] = m ?? []
    const date = headers["x-amz-date"]
    const payload = headers["x-amz-content-sha256"]
    if (id !== this.accessKeyId || typeof date !== "string" || typeof payload !== "string") return false
    const signedHeaders = names.split(";").map((name) => {
      const value = name === "host" ? host : headers[name]
      return `${name}:${Array.isArray(value) ? value.join(",") : (value ?? "").trim()}\n`
    })
    const canonicalQuery = query === "" ? "" : query.split("&").map((pair) => (pair.includes("=") ? pair : `${pair}=`)).toSorted().join("&")
    const canonical = [method, path, canonicalQuery, signedHeaders.join(""), names, payload].join("\n")
    const scope = `${day}/auto/s3/aws4_request`
    const key = ["auto", "s3", "aws4_request"].reduce((k, part) => hmac(k, part), hmac(`AWS4${this.secretAccessKey}`, day))
    return timingSafeEqual(hmac(key, `AWS4-HMAC-SHA256\n${date}\n${scope}\n${sha256(canonical)}`), Buffer.from(signature, "hex"))
  }

  answer(method: string, host: string, path: string, query: string, headers: IncomingHttpHeaders, body: Buffer): R2Answer {
    const fail = (kind: string, status: number, code: string): R2Answer => ({
      kind,
      status,
      body: `<Error><Code>${code}</Code><Message>${code}</Message></Error>`,
      headers: { "content-type": "application/xml" },
    })
    if (!this.#signed(method, host, path, query, headers)) return fail("unauthorized", 403, "SignatureDoesNotMatch")
    if (headers["x-amz-content-sha256"] !== sha256(body)) return fail("r2s3.bad-digest", 400, "XAmzContentSHA256Mismatch")
    const at = decodeURIComponent(path.slice(1))
    const [bucket = "", ...rest] = at.split("/")
    const q = new URLSearchParams(query)
    const id = q.get("uploadId")
    const etag = `"${createHash("md5").update(body).digest("hex")}"`
    const taken = headers["if-none-match"] !== "*" || this.objects.has(at)
    if (method === "POST" && q.has("uploads")) {
      const uploadId = randomBytes(24).toString("base64url")
      this.#uploads.set(uploadId, { at, parts: new Map() })
      return {
        kind: "r2s3.start",
        status: 200,
        body: `<InitiateMultipartUploadResult><Bucket>${bucket}</Bucket><Key>${rest.join("/")}</Key><UploadId>${uploadId}</UploadId></InitiateMultipartUploadResult>`,
        headers: { "content-type": "application/xml" },
      }
    }
    if (method === "PUT" && id === null) {
      if (taken) return fail("r2s3.exists", 412, "PreconditionFailed")
      this.objects.set(at, body)
      return { kind: "r2s3.put", status: 200, body: "", headers: { etag } }
    }
    const upload = id === null ? undefined : this.#uploads.get(id)
    if (id === null || upload === undefined || upload.at !== at) return fail("r2s3.no-upload", 404, "NoSuchUpload")
    if (method === "PUT") {
      upload.parts.set(Number(q.get("partNumber")), body)
      return { kind: "r2s3.part", status: 200, body: "", headers: { etag } }
    }
    if (method === "DELETE") {
      this.#uploads.delete(id)
      return { kind: "r2s3.abort", status: 204, body: "" }
    }
    if (method === "POST") {
      if (taken) return fail("r2s3.exists", 412, "PreconditionFailed")
      this.objects.set(at, Buffer.concat([...upload.parts].toSorted(([a], [b]) => a - b).map(([, part]) => part)))
      this.#uploads.delete(id)
      return {
        kind: "r2s3.complete",
        status: 200,
        body: `<CompleteMultipartUploadResult><Bucket>${bucket}</Bucket><Key>${rest.join("/")}</Key><ETag>${etag}</ETag></CompleteMultipartUploadResult>`,
        headers: { "content-type": "application/xml" },
      }
    }
    return fail("no-route", 405, "MethodNotAllowed")
  }
}
