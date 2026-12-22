/**
 * The Azure deny vectors (`proxy/docs/testdata/azure_denies.json`), read in
 * place: `accepts` mirrors the proxy process's `checkAzureDeny`, each
 * accepted body is what `azureErrorBody` rebuilds byte for byte, and every
 * deny `azureDenyAnswer` writes is accepted.
 */
import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { azureDenyAnswer, azureErrorBody, azureMessage, lockedText, maxMessageLength } from "./answers"

const vectors = new URL("../../../../../../proxy/docs/testdata/azure_denies.json", import.meta.url)

const Case = Schema.Struct({ name: Schema.String, status: Schema.Int, content_type: Schema.String, body: Schema.String })
const file = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ comment: Schema.String, accepted: Schema.Array(Case), refused: Schema.Array(Case) })))(
  readFileSync(vectors, "utf8"),
)

const Body = Schema.Struct({ error: Schema.Struct({ code: Schema.Literals(["ScroDenied", "ScroLocked", "ScroApprovalPending"]), message: Schema.String }) })

/** The body's error, when it is one of Azure's shape and nothing else. */
const read = (body: string) => {
  const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(Body), { onExcessProperty: "error" })(body)
  return decoded._tag === "None" ? undefined : decoded.value.error
}

const accepts = (status: number, contentType: string, body: string): boolean => {
  const error = read(body)
  if (status !== 403 || contentType !== "application/json" || error === undefined || new TextEncoder().encode(body).length > 64 * 1024) return false
  // Only the one spelling Go writes passes: a repeated member or other spacing does not.
  if (azureErrorBody(error.code, error.message) !== body) return false
  const points = [...error.message]
  return error.message.startsWith("scro: ") && points.length <= maxMessageLength && !/[^\P{Cc}\n]/u.test(error.message)
}

describe("the Azure deny vectors", () => {
  it("get their verdicts, and each accepted body is rebuilt byte for byte", () => {
    for (const c of file.accepted) {
      assert.isTrue(accepts(c.status, c.content_type, c.body), c.name)
      const error = read(c.body)
      if (error === undefined) return assert.fail(c.name)
      assert.strictEqual(azureErrorBody(error.code, error.message), c.body, c.name)
    }
    for (const c of file.refused) assert.isFalse(accepts(c.status, c.content_type, c.body), c.name)
  })
})

describe("azureDenyAnswer", () => {
  const request = { requestId: "r", method: "PUT", url: "https://management.azure.com/x", body: new Uint8Array(), signing: null }
  const origin = "https://scro.example"
  const answer = (status: number, message: string, approval?: string) =>
    azureDenyAnswer(request, {
      status,
      message,
      origin,
      documentationUrl: approval === undefined ? `${origin}/approvals` : `${origin}/approvals/${approval}`,
      pendingApproval: approval !== undefined,
    })

  it("writes a deny the proxy process accepts for every status and message", () => {
    const messages = ["scro: denied", "no prefix", "", "scro: a\u0000b\u0007c\u0085d\u2028e\u2029f\nnext line", `scro: ${"x".repeat(5000)}`, "scro: \ud800 lone"]
    for (const status of [400, 403, 409, 429, 503]) {
      for (const message of messages) {
        for (const approval of [undefined, "apr_0123456789abcdef"]) {
          const a = answer(status, message, approval)
          assert.isTrue(a.decision === "deny" && accepts(a.status, a.content_type, a.body), `${status} ${message.slice(0, 20)}`)
        }
      }
    }
  })

  it("codes a pending approval, a lock and any other deny", () => {
    const code = (message: string, approval?: string) => read(answer(403, message, approval).body)?.code
    assert.strictEqual(code("scro: waiting", "apr_0123456789abcdef"), "ScroApprovalPending")
    assert.strictEqual(code(`scro: denied access.grant_broad${lockedText}`), "ScroLocked")
    assert.strictEqual(code("scro: denied"), "ScroDenied")
    assert.strictEqual(code("scro: waiting", "apr_short"), "ScroDenied")
  })

  it("keeps a message within the proxy process's bounds", () => {
    assert.strictEqual([...azureMessage(`scro: ${"é".repeat(5000)}`)].length, maxMessageLength)
    assert.strictEqual(azureMessage("scro: a\rb\u0000c\nd"), "scro: abc\nd")
  })
})
