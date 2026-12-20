/**
 * The Railway deny vectors (`proxy/docs/testdata/railway_denies.json`), read
 * in place, and the deny answer (`docs/design/railway.md` §7.2). `accepts`
 * mirrors the proxy process's `checkRailwayDeny`
 * (`proxy/internal/gate/railwaydeny.go`) and gives every case its verdict;
 * each accepted body and each refusal is exactly what `railwayErrorBody` or
 * `railwayUpErrorBody` rebuilds from its fields; each accepted deny is what
 * `railwayDenyAnswer` writes for its reason; and every deny it writes is
 * accepted, a name that holds a phrase the CLI misreads among them.
 */
import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { parseStrictJsonText } from "@scro/core/github"
import { Result, Schema } from "effect"
import {
  breakPhrases,
  maxMessageLength,
  railwayDenyAnswer,
  railwayErrorBody,
  railwayMessage,
  railwayStatus,
  railwayUpErrorBody,
  railwayUpRoute,
} from "./answers"

const vectors = new URL("../../../../../../proxy/docs/testdata/railway_denies.json", import.meta.url)

const Case = Schema.Struct({ name: Schema.String, method: Schema.String, url: Schema.String, status: Schema.Int, content_type: Schema.String, body: Schema.String })
const file = Schema.decodeUnknownSync(
  Schema.fromJsonString(Schema.Struct({ comment: Schema.String, accepted: Schema.Array(Case), refused: Schema.Array(Case), refusals: Schema.Array(Case) })),
)(readFileSync(vectors, "utf8"))

const origin = "https://gate.example.com"
const approval = "apr_0123456789abcdef"
const graphqlUrl = "https://backboard.railway.com/graphql/v2"
const upUrl = "https://backboard.railway.com/project/0b1e6f0c-1d4a-4c2b-9a7e-3f5d2c1b0a99/environment/7c2d1e0f-8a9b-4c3d-b2e1-0f9e8d7c6b5a/up?serviceId=&message=deploy"
const requestTo = (url: string) => ({ requestId: "req_1", method: "POST", url, body: new Uint8Array(), signing: null })

const Extensions = Schema.Struct({ code: Schema.String, approval: Schema.optionalKey(Schema.String) })
const Envelope = Schema.Struct({ data: Schema.Null, errors: Schema.Array(Schema.Struct({ message: Schema.String, extensions: Extensions })) })
const UpBody = Schema.Struct({ message: Schema.String })

const keysAre = (value: unknown, keys: ReadonlyArray<string>): boolean =>
  typeof value === "object" && value !== null && !Array.isArray(value) && Object.keys(value).length === keys.length && Object.keys(value).every((k) => keys.includes(k))

/** The body as JSON, refusing a key twice as the proxy process's strict reader does. */
const strictJson = (body: string): unknown => {
  const parsed = parseStrictJsonText(body)
  return Result.isSuccess(parsed) ? parsed.success : undefined
}

/** Go's `strings.ToLower` as far as it reaches ASCII: U+0130 and the Kelvin sign too. */
const goLower = (text: string): string => [...text].map((c) => (c === "\u0130" ? "i" : c === "\u212a" ? "k" : c.toLowerCase())).join("")

const misread = (message: string): boolean => ["not authorized", "project token not found"].some((p) => goLower(message).includes(p))

const messageOk = (m: string) => m.startsWith("scro: ") && [...m].length <= maxMessageLength && !/[^\P{Cc}\n]/u.test(m) && !misread(m)

/** `checkRailwayDeny`: the verdict the proxy process gives a railway deny. */
const accepts = (method: string, url: string, status: number, contentType: string, body: string): boolean => {
  const up = railwayUpRoute(method, url)
  if (up && status !== 400) return false
  if (status < 400 || status > 499 || status === 429 || contentType !== "application/json") return false
  if (new TextEncoder().encode(body).length > 64 * 1024) return false
  const raw = strictJson(body)
  if (up) {
    const decoded = Schema.decodeUnknownOption(UpBody)(raw)
    return keysAre(raw, ["message"]) && decoded._tag === "Some" && messageOk(decoded.value.message)
  }
  const decoded = Schema.decodeUnknownOption(Envelope)(raw)
  if (decoded._tag === "None" || !keysAre(raw, ["data", "errors"])) return false
  const [error, ...more] = decoded.value.errors
  const rawErrors: unknown = typeof raw === "object" && raw !== null ? Reflect.get(raw, "errors") : undefined
  const rawError: unknown = Array.isArray(rawErrors) ? rawErrors[0] : undefined
  if (error === undefined || more.length > 0 || !keysAre(rawError, ["message", "extensions"])) return false
  const { code, approval: named } = error.extensions
  const extensionsOk =
    code === "SCRO_APPROVAL_PENDING"
      ? named !== undefined && /^apr_[A-Za-z0-9_-]{16}$/.test(named)
      : code === "SCRO_DENIED" && named === undefined
  return extensionsOk && messageOk(error.message)
}

const graphqlParts = (body: string) => {
  const decoded = Schema.decodeUnknownOption(Envelope)(JSON.parse(body))
  const [error] = decoded._tag === "Some" ? decoded.value.errors : []
  return error
}

describe("railway_denies.json", () => {
  it("gives every case the proxy process's verdict", () => {
    assert.isNotEmpty(file.accepted)
    for (const c of file.accepted) assert.isTrue(accepts(c.method, c.url, c.status, c.content_type, c.body), c.name)
    for (const c of file.refused) assert.isFalse(accepts(c.method, c.url, c.status, c.content_type, c.body), c.name)
  })

  it("is rebuilt byte for byte by railwayErrorBody and railwayUpErrorBody", () => {
    for (const c of [...file.accepted, ...file.refusals]) {
      if (railwayUpRoute(c.method, c.url)) {
        assert.strictEqual(railwayUpErrorBody(Schema.decodeUnknownSync(Schema.fromJsonString(UpBody))(c.body).message), c.body, c.name)
        continue
      }
      const error = graphqlParts(c.body)
      if (error === undefined) return assert.fail(c.name)
      const { code, approval: named } = error.extensions
      assert.strictEqual(railwayErrorBody({ code, message: error.message, ...(named === undefined ? {} : { approval: named }) }), c.body, c.name)
    }
  })

  it("is what railwayDenyAnswer writes for each accepted deny's reason", () => {
    for (const c of file.accepted) {
      const up = railwayUpRoute(c.method, c.url)
      const message = up ? Schema.decodeUnknownSync(Schema.fromJsonString(UpBody))(c.body).message : (graphqlParts(c.body)?.message ?? "")
      const named = up ? (/\(approval (apr_[A-Za-z0-9_-]{16})\)/.exec(message)?.[1] ?? undefined) : graphqlParts(c.body)?.extensions.approval
      // The flow's ask refusal: the headline, then the line that links the approval, which the answer folds into one message.
      const reason = named === undefined ? message : `${message.slice(0, message.indexOf(" (approval "))}\nApprove it at ${origin}/approvals/${named} (approval ${named}), then retry the same command within 15 minutes.`
      const answer = railwayDenyAnswer(requestTo(c.url), {
        status: c.status,
        message: reason,
        documentationUrl: `${origin}/approvals/${named ?? "x"}`,
        origin,
        pendingApproval: named !== undefined,
      })
      assert.deepStrictEqual(answer, { decision: "deny", status: c.status, content_type: c.content_type, body: c.body }, c.name)
    }
  })
})

describe("the deny answer", () => {
  it("names a pending approval with SCRO_APPROVAL_PENDING, the scro wait step and the URL in one message", () => {
    const answer = railwayDenyAnswer(requestTo(graphqlUrl), {
      status: 403,
      message: `scro: service.deploy on "api" ("production") in "shop" is waiting for approval\nApprove it at ${origin}/approvals/${approval} (approval ${approval}), then retry the same command within 15 minutes.`,
      documentationUrl: `${origin}/approvals/${approval}`,
      origin,
      pendingApproval: true,
    })
    assert.isTrue(accepts("POST", graphqlUrl, answer.status, answer.content_type, answer.body))
    assert.deepStrictEqual(graphqlParts(answer.body), {
      message: `scro: service.deploy on "api" ("production") in "shop" is waiting for approval (approval ${approval}); run scro approval wait ${approval}, then send the request again. Approve at ${origin}/approvals/${approval}`,
      extensions: { code: "SCRO_APPROVAL_PENDING", approval },
    })
  })

  it("answers the upload route with 400 and its message, whatever the flow's status", () => {
    for (const status of [403, 409, 429, 503]) {
      const answer = railwayDenyAnswer(requestTo(upUrl), { status, message: "scro: denied service.deploy (up): the policy denies it", documentationUrl: origin, origin, pendingApproval: false })
      assert.deepStrictEqual([answer.status, answer.body], [400, '{"message":"scro: denied service.deploy (up): the policy denies it"}'], String(status))
      assert.isTrue(accepts("POST", upUrl, answer.status, answer.content_type, answer.body))
    }
  })

  it("answers every other deny with SCRO_DENIED and no approval, even one that links an approval, keeping every line", () => {
    const answer = railwayDenyAnswer(requestTo(graphqlUrl), { status: 403, message: "scro: denied x: the policy denies it\nsecond line", documentationUrl: `${origin}/approvals/${approval}`, origin, pendingApproval: false })
    assert.isTrue(accepts("POST", graphqlUrl, answer.status, answer.content_type, answer.body))
    assert.deepStrictEqual(graphqlParts(answer.body), { message: "scro: denied x: the policy denies it\nsecond line", extensions: { code: "SCRO_DENIED" } })
  })

  it("answers the flow's 409, 429 and 5xx as 403, and keeps another 4xx", () => {
    assert.deepStrictEqual([400, 403, 404, 409, 413, 429, 500, 502, 503].map(railwayStatus), [400, 403, 404, 403, 413, 403, 403, 403, 403])
    for (const status of [409, 429, 503]) {
      const answer = railwayDenyAnswer(requestTo(graphqlUrl), { status, message: "scro: x", documentationUrl: origin, origin, pendingApproval: false })
      assert.isTrue(accepts("POST", graphqlUrl, answer.status, answer.content_type, answer.body), String(status))
    }
  })

  it("breaks each phrase the CLI misreads, in any case, in a name Railway gave (R§18)", () => {
    for (const name of ["Not Authorized Users", "NOT AUTHORIZED", "not author\u0130zed", "Project Token Not Found", "project token not found here"]) {
      const answer = railwayDenyAnswer(requestTo(graphqlUrl), { status: 403, message: `scro: denied service.delete on "${name}": the policy denies it`, documentationUrl: origin, origin, pendingApproval: false })
      assert.isTrue(accepts("POST", graphqlUrl, answer.status, answer.content_type, answer.body), name)
    }
    assert.strictEqual(breakPhrases("scro: Not Authorized"), "scro: Not\u00a0Authorized")
    assert.strictEqual(breakPhrases("scro: fine"), "scro: fine")
  })

  it("keeps every message starting scro:, without a control character but LF, within the proxy's bound", () => {
    assert.strictEqual(railwayMessage("denied\u0007 x\u0000"), "scro: denied x")
    assert.strictEqual(railwayMessage(""), "scro: denied the request")
    assert.strictEqual([...railwayMessage(`scro: ${"é".repeat(maxMessageLength)}`)].length, maxMessageLength)
    assert.strictEqual(railwayMessage("scro: lone \ud800"), "scro: lone \ufffd")
    assert.strictEqual(railwayMessage("scro: a\nb"), "scro: a\nb")
    assert.include(railwayErrorBody({ code: "SCRO_DENIED", message: "scro: a\u2028b" }), "a\\u2028b")
  })
})
