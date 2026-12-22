/**
 * The Google deny vectors (`proxy/docs/testdata/gcp_denies.json` and
 * `googleworkspace_denies.json`, since both gates write their denies here),
 * read in place. `accepts` mirrors the proxy process's `checkGoogleDeny`
 * (`proxy/internal/gate/gcpdeny.go`) and gives every case its verdict; each
 * accepted body is exactly what `googleErrorBody` rebuilds from its status,
 * reason, message and metadata; and every deny `gcpDenyAnswer` writes is
 * accepted.
 */
import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { gcpDenyAnswer, gcpMessage, gcpStatus, googleErrorBody, googleStatusName, type GoogleReason, lockedText, maxMessageLength } from "./answers"


const Case = Schema.Struct({ name: Schema.String, status: Schema.Int, content_type: Schema.String, body: Schema.String })
const vectorsOf = (name: string) =>
  Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ comment: Schema.String, accepted: Schema.Array(Case), refused: Schema.Array(Case) })))(
    readFileSync(new URL(`../../../../../../proxy/docs/testdata/${name}`, import.meta.url), "utf8"),
  )

const Info = Schema.Struct({
  "@type": Schema.String,
  reason: Schema.Literals(["SCRO_DENIED", "SCRO_LOCKED", "SCRO_APPROVAL_PENDING"]),
  domain: Schema.String,
  metadata: Schema.optionalKey(Schema.Record(Schema.String, Schema.String)),
})
const Body = Schema.Struct({
  error: Schema.Struct({ code: Schema.Int, message: Schema.String, status: Schema.String, details: Schema.Array(Info) }),
})

const exactKeys = (value: unknown, keys: ReadonlyArray<string>): boolean =>
  typeof value === "object" && value !== null && Object.keys(value).every((k) => keys.includes(k))

/** The body's fields, when it is one error object of Google's shape and nothing else. */
const read = (body: string) => {
  let raw: unknown
  try {
    raw = JSON.parse(body)
  } catch {
    return undefined
  }
  const decoded = Schema.decodeUnknownOption(Body)(raw)
  if (decoded._tag === "None") return undefined
  const top: unknown = raw
  const error: unknown = typeof top === "object" && top !== null && "error" in top ? top.error : undefined
  const details: unknown = typeof error === "object" && error !== null && "details" in error ? error.details : undefined
  const strict =
    exactKeys(top, ["error"]) &&
    exactKeys(error, ["code", "message", "status", "details"]) &&
    Array.isArray(details) &&
    details.every((d) => exactKeys(d, ["@type", "reason", "domain", "metadata"]))
  return strict ? decoded.value.error : undefined
}

/** `checkGoogleDeny`: the verdict the proxy process gives a gcp deny. */
const accepts = (status: number, contentType: string, body: string): boolean => {
  if (status < 400 || status > 499 || status === 429 || contentType !== "application/json") return false
  if (new TextEncoder().encode(body).length > 64 * 1024) return false
  const e = read(body)
  const info = e?.details[0]
  if (e === undefined || info === undefined || e.details.length !== 1 || e.code !== status || e.status !== googleStatusName(status)) return false
  if (info["@type"] !== "type.googleapis.com/google.rpc.ErrorInfo" || info.domain !== "scro.dev") return false
  const metadata = info.metadata
  if (info.reason === "SCRO_APPROVAL_PENDING") {
    if (metadata === undefined || Object.keys(metadata).length !== 1 || !/^apr_[A-Za-z0-9_-]{16}$/.test(metadata["approval"] ?? "")) return false
  } else if (metadata !== undefined) return false
  const points = [...e.message]
  return e.message.startsWith("scro: ") && points.length >= 1 && points.length <= maxMessageLength && !/[^\P{Cc}\n]/u.test(e.message)
}

describe.each(["gcp_denies.json", "googleworkspace_denies.json"])("the Google deny vectors, %s", (name) => {
  const file = vectorsOf(name)

  it("gives each case its verdict", () => {
    for (const c of file.accepted) assert.isTrue(accepts(c.status, c.content_type, c.body), c.name)
    for (const c of file.refused) assert.isFalse(accepts(c.status, c.content_type, c.body), c.name)
  })

  it("rebuilds each accepted body byte for byte from its status, reason, message and metadata", () => {
    for (const c of file.accepted) {
      const e = read(c.body)
      const info = e?.details[0]
      if (e === undefined || info === undefined) throw new Error(c.name)
      const approval = info.metadata?.["approval"]
      const reason: GoogleReason = info.reason
      assert.strictEqual(googleErrorBody({ code: c.status, reason, message: e.message, ...(approval === undefined ? {} : { approval }) }), c.body, c.name)
    }
  })
})

describe("gcpDenyAnswer", () => {
  const request = { requestId: "r", method: "POST", url: "https://aiplatform.googleapis.com/v1/x", body: new Uint8Array(), signing: null }
  const origin = "https://scro.example"
  const answer = (status: number, message: string, approval?: string) =>
    gcpDenyAnswer(request, {
      status,
      message,
      origin,
      documentationUrl: approval === undefined ? `${origin}/approvals` : `${origin}/approvals/${approval}`,
      pendingApproval: approval !== undefined,
    })

  it("writes a deny every status and message makes acceptable", () => {
    const messages = ["scro: denied", "no prefix", "", "scro: a\u0000b\u0007c\u0085d\u2028e\u2029f\nnext line", `scro: ${"x".repeat(5000)}`, "scro: \ud800 lone"]
    for (const status of [400, 403, 404, 409, 429, 503]) {
      for (const message of messages) {
        for (const approval of [undefined, "apr_0123456789abcdef"]) {
          const a = answer(status, message, approval)
          assert.isTrue(a.decision === "deny" && accepts(a.status, a.content_type, a.body), `${status} ${message.slice(0, 20)} ${approval ?? ""}`)
        }
      }
    }
    assert.deepStrictEqual([409, 429, 503, 400, 404].map(gcpStatus), [403, 403, 403, 400, 404])
  })

  it("answers an ask refusal with its approval and the next step, a lock with SCRO_LOCKED, the rest with SCRO_DENIED", () => {
    const pending = read(answer(403, "scro: object.read on gs://bkt/a is waiting for approval", "apr_0123456789abcdef").body)
    assert.deepStrictEqual(pending?.details[0], {
      "@type": "type.googleapis.com/google.rpc.ErrorInfo",
      reason: "SCRO_APPROVAL_PENDING",
      domain: "scro.dev",
      metadata: { approval: "apr_0123456789abcdef" },
    })
    assert.include(pending?.message ?? "", "\nRun scro approval wait apr_0123456789abcdef, then send the same request again.")
    assert.strictEqual(read(answer(403, `scro: denied iam.credential_write (iam.projects.serviceAccounts.keys.create)${lockedText}`).body)?.details[0]?.reason, "SCRO_LOCKED")
    assert.strictEqual(read(answer(403, "scro: denied project.delete: the policy denies it").body)?.details[0]?.reason, "SCRO_DENIED")
    // A pending deny whose link names no approval the proxy would take is a plain deny.
    assert.strictEqual(read(answer(403, "scro: waiting", "apr_short").body)?.details[0]?.reason, "SCRO_DENIED")
  })

  it("escapes U+2028 and U+2029 as Go's encoder does", () => {
    assert.include(googleErrorBody({ code: 403, reason: "SCRO_DENIED", message: "scro: a\u2028b\u2029c" }), String.raw`"scro: a\u2028b\u2029c"`)
  })

  it("keeps a message within the proxy's bounds", () => {
    assert.strictEqual([...gcpMessage(`scro: ${"é".repeat(5000)}`)].length, maxMessageLength)
    assert.strictEqual(gcpMessage("scro: a\rb\u0000c\nd"), "scro: abc\nd")
  })
})
