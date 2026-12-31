/**
 * The Cloudflare deny vectors (`proxy/docs/testdata/cloudflare_denies.json`),
 * read in place, and the deny answer (docs/design/cloudflare.md §7.4).
 * `accepts` mirrors the proxy process's `checkCloudflareDeny`
 * (`proxy/internal/gate/cloudflaredeny.go`) and gives every case its
 * verdict; each accepted body is exactly what `cloudflareErrorBody` rebuilds
 * from its code, message, approval and notes; and every deny
 * `cloudflareDenyAnswer` writes is accepted.
 */
import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { cloudflareDenyAnswer, cloudflareErrorBody, cloudflareMessage, cloudflareStatus, maxMessageLength } from "./answers"

const vectors = new URL("../../../../../../proxy/docs/testdata/cloudflare_denies.json", import.meta.url)

const Case = Schema.Struct({ name: Schema.String, status: Schema.Int, content_type: Schema.String, body: Schema.String })
const file = Schema.decodeUnknownSync(
  Schema.fromJsonString(Schema.Struct({ comment: Schema.String, accepted: Schema.Array(Case), refused: Schema.Array(Case), refusals: Schema.Array(Case) })),
)(readFileSync(vectors, "utf8"))

const request = { requestId: "req_1", method: "DELETE", url: "https://api.cloudflare.com/client/v4/zones/z/dns_records/r", body: new Uint8Array(), signing: null }
const origin = "https://gate.example.com"
const approval = "apr_0123456789abcdef"

const Entry = Schema.Struct({ code: Schema.Int, message: Schema.String, meta: Schema.optionalKey(Schema.Record(Schema.String, Schema.String)) })
const Envelope = Schema.Struct({ success: Schema.Literal(false), errors: Schema.Array(Entry), messages: Schema.Array(Entry), result: Schema.Null })

const exactKeys = (value: unknown, keys: ReadonlyArray<string>): boolean =>
  typeof value === "object" && value !== null && Object.keys(value).every((k) => keys.includes(k))

/** The body's members, when it is the envelope with no other member. */
const read = (body: string) => {
  let raw: unknown
  try {
    raw = JSON.parse(body)
  } catch {
    return undefined
  }
  const decoded = Schema.decodeUnknownOption(Envelope)(raw)
  if (decoded._tag === "None") return undefined
  const top: unknown = raw
  const entries = (key: string): unknown => (typeof top === "object" && top !== null && key in top ? Reflect.get(top, key) : undefined)
  const strictList = (list: unknown) => Array.isArray(list) && list.every((e) => exactKeys(e, ["code", "message", "meta"]))
  return exactKeys(top, ["success", "errors", "messages", "result"]) && strictList(entries("errors")) && strictList(entries("messages")) ? decoded.value : undefined
}

const messageOk = (m: string) => m.startsWith("scro: ") && [...m].length <= maxMessageLength && !/[^\P{Cc}\n]/u.test(m)

/** `checkCloudflareDeny`: the verdict the proxy process gives a cloudflare deny. */
const accepts = (status: number, contentType: string, body: string): boolean => {
  if (status < 400 || status > 499 || status === 429 || contentType !== "application/json") return false
  if (new TextEncoder().encode(body).length > 64 * 1024) return false
  const e = read(body)
  const [error, ...more] = e?.errors ?? []
  if (e === undefined || error === undefined || more.length > 0) return false
  const metaOk =
    error.code === 9428
      ? error.meta !== undefined && Object.keys(error.meta).length === 1 && /^apr_[A-Za-z0-9_-]{16}$/.test(error.meta["approval"] ?? "")
      : error.code === 9403 && error.meta === undefined
  return metaOk && e.messages.every((m) => m.code === error.code && m.meta === undefined) && [error, ...e.messages].every((m) => messageOk(m.message))
}

describe("cloudflare_denies.json", () => {
  it("gives every case the proxy process's verdict", () => {
    assert.isNotEmpty(file.accepted)
    for (const c of file.accepted) assert.isTrue(accepts(c.status, c.content_type, c.body), c.name)
    for (const c of file.refused) assert.isFalse(accepts(c.status, c.content_type, c.body), c.name)
  })

  it("is rebuilt byte for byte by cloudflareErrorBody", () => {
    for (const c of [...file.accepted, ...file.refusals]) {
      const e = read(c.body)
      const [error] = e?.errors ?? []
      if (e === undefined || error === undefined) return assert.fail(c.name)
      const approvalOf = error.meta?.["approval"]
      const rebuilt = cloudflareErrorBody({
        code: error.code,
        message: error.message,
        ...(approvalOf === undefined ? {} : { approval: approvalOf }),
        notes: e.messages.map((m) => m.message),
      })
      assert.strictEqual(rebuilt, c.body, c.name)
    }
  })

  it("is what cloudflareDenyAnswer writes for each accepted deny's reason", () => {
    for (const c of file.accepted) {
      const e = read(c.body)
      const [error] = e?.errors ?? []
      if (e === undefined || error === undefined) return assert.fail(c.name)
      const approvalOf = error.meta?.["approval"]
      const first = approvalOf === undefined ? error.message : error.message.replace(` (approval ${approvalOf}); run scro approval wait ${approvalOf}, then send the request again`, "")
      const answer = cloudflareDenyAnswer(request, {
        status: c.status,
        message: [first, ...e.messages.map((m) => m.message)].join("\n"),
        documentationUrl: `${origin}/approvals/${approvalOf ?? "x"}`,
        origin,
        pendingApproval: approvalOf !== undefined,
      })
      assert.deepStrictEqual(answer, { decision: "deny", status: c.status, content_type: c.content_type, body: c.body }, c.name)
    }
  })

  it("escapes U+2028 as Go's encoder does", () => {
    assert.include(cloudflareErrorBody({ code: 9403, message: "scro: a\u2028b", notes: [] }), "a\\u2028b")
  })
})

describe("the deny answer", () => {
  it("names a pending approval with 9428, its meta and the scro wait step", () => {
    const answer = cloudflareDenyAnswer(request, {
      status: 403,
      message: `scro: dns.record_delete on record/api.example.com (example.com) is waiting for approval\nApprove it at ${origin}/approvals/${approval} (approval ${approval}), then retry the same command within 15 minutes.`,
      documentationUrl: `${origin}/approvals/${approval}`,
      origin,
      pendingApproval: true,
    })
    assert.deepInclude(answer, { decision: "deny", status: 403, content_type: "application/json" })
    assert.isTrue(accepts(answer.status, answer.content_type, answer.body))
    const body = Schema.decodeUnknownSync(Schema.fromJsonString(Envelope))(answer.body)
    assert.deepStrictEqual(body.errors[0], {
      code: 9428,
      message: `scro: dns.record_delete on record/api.example.com (example.com) is waiting for approval (approval ${approval}); run scro approval wait ${approval}, then send the request again`,
      meta: { approval },
    })
    assert.deepStrictEqual(body.messages, [
      { code: 9428, message: `scro: Approve it at ${origin}/approvals/${approval} (approval ${approval}), then retry the same command within 15 minutes.` },
    ])
  })

  it("answers every other deny with 9403 and no meta, even one that links an approval", () => {
    const answer = cloudflareDenyAnswer(request, { status: 403, message: "scro: denied x: the policy denies it", documentationUrl: `${origin}/approvals/${approval}`, origin, pendingApproval: false })
    assert.isTrue(accepts(answer.status, answer.content_type, answer.body))
    const body = Schema.decodeUnknownSync(Schema.fromJsonString(Envelope))(answer.body)
    assert.deepStrictEqual([body.errors[0], body.messages], [{ code: 9403, message: "scro: denied x: the policy denies it" }, []])
  })

  it("answers in S3's XML on an R2 S3 host, with the approval and its wait step", () => {
    const onR2 = { ...request, method: "PUT", url: `https://${"0a".repeat(16)}.eu.r2.cloudflarestorage.com/assets/a.bin` }
    const waiting = cloudflareDenyAnswer(onR2, { status: 503, message: `scro: r2.object_create <a&b> is waiting\nApprove it.`, documentationUrl: `${origin}/approvals/${approval}`, origin, pendingApproval: true })
    assert.deepStrictEqual(waiting, {
      decision: "deny",
      status: 403,
      content_type: "application/xml",
      body: `<Error><Code>ScroApprovalPending</Code><Message>scro: r2.object_create &lt;a&amp;b&gt; is waiting (approval ${approval}); run scro approval wait ${approval}, then send the request again\nApprove it.</Message><RequestId>req_1</RequestId></Error>`,
    })
    const denied = cloudflareDenyAnswer(onR2, { status: 403, message: "scro: denied it", documentationUrl: `${origin}/approvals`, origin, pendingApproval: false })
    assert.strictEqual(denied.body, "<Error><Code>AccessDenied</Code><Message>scro: denied it</Message><RequestId>req_1</RequestId></Error>")
  })

  it("answers the flow's 409, 429 and 5xx as 403, and keeps another 4xx", () => {
    assert.deepStrictEqual([400, 403, 404, 409, 413, 429, 500, 502, 503].map(cloudflareStatus), [400, 403, 404, 403, 413, 403, 403, 403, 403])
    for (const status of [409, 429, 503]) {
      const answer = cloudflareDenyAnswer(request, { status, message: "scro: x", documentationUrl: origin, origin, pendingApproval: false })
      assert.isTrue(accepts(answer.status, answer.content_type, answer.body), String(status))
    }
  })

  it("keeps every message one line starting scro:, without a control character, within the proxy's bound", () => {
    assert.strictEqual(cloudflareMessage("denied\u0007 x\u0000"), "scro: denied x")
    assert.strictEqual(cloudflareMessage(""), "scro: denied the request")
    assert.strictEqual([...cloudflareMessage(`scro: ${"é".repeat(maxMessageLength)}`)].length, maxMessageLength)
    assert.strictEqual(cloudflareMessage("scro: lone \ud800"), "scro: lone \ufffd")
  })
})
