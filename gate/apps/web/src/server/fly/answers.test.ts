/**
 * The Fly deny vectors (`proxy/docs/testdata/fly_denies.json`) and declared
 * headers (`proxy/docs/testdata/fly_headers.json`), read in place, and the
 * deny answer (`docs/design/fly.md` §5.3). `accepts` mirrors the proxy
 * process's `checkFlyDeny` (`proxy/internal/gate/flydeny.go`): the route's
 * status, then a body the route's encoder rebuilds byte for byte from its
 * message and approval, then the message rules. Every deny `flyDenyAnswer`
 * writes is accepted.
 */
import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { flyDeclaredHeaders } from "@scro/core/fly"
import { Schema } from "effect"
import { flyDenyAnswer, flyGraphqlErrorBody, flyMessage, flyRegistryErrorBody, flyRestErrorBody, flySurface, maxMessageLength } from "./answers"

const testdata = (name: string) => readFileSync(new URL(`../../../../../../proxy/docs/testdata/${name}`, import.meta.url), "utf8")

const Case = Schema.Struct({ name: Schema.String, method: Schema.String, url: Schema.String, status: Schema.Int, content_type: Schema.String, body: Schema.String })
const file = Schema.decodeUnknownSync(
  Schema.fromJsonString(Schema.Struct({ comment: Schema.String, accepted: Schema.Array(Case), refused: Schema.Array(Case), refusals: Schema.Array(Case) })),
)(testdata("fly_denies.json"))

const origin = "https://gate.example.com"
const approval = "apr_0123456789abcdef"

const graphqlUrl = "https://api.fly.io/graphql"
const machinesUrl = "https://api.machines.dev/v1/apps/shop/machines/148e/exec"
const restUrl = "https://api.fly.io/api/v1/builds/depot_builder"
const registryUrl = "https://registry.fly.io/v2/shop/manifests/deployment-01"

const requestFor = (url: string) => ({ requestId: "req_1", method: "POST", url, body: new Uint8Array(), signing: null })

const member = (value: unknown, key: string | number): unknown => (typeof value === "object" && value !== null ? Reflect.get(value, key) : undefined)
const text = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined)

/** The message and the approval a body names on its route's shape, read loosely; `accepts` rebuilds the body to hold it exact. */
const read = (url: string, body: string): { readonly message: string; readonly approval: string | undefined } | undefined => {
  let raw: unknown
  try {
    raw = JSON.parse(body)
  } catch {
    return undefined
  }
  const surface = flySurface(url)
  const first = member(member(raw, "errors"), 0)
  const message = text(surface === "rest" ? member(raw, "error") : member(first, "message"))
  const approvalOf = text(surface === "graphql" ? member(member(first, "extensions"), "approval") : surface === "registry" ? member(member(first, "detail"), "approval") : member(raw, "approval"))
  return message === undefined ? undefined : { message, approval: approvalOf }
}

const rebuild = (url: string, message: string, approvalOf: string | undefined): string => {
  const surface = flySurface(url)
  return surface === "graphql" ? flyGraphqlErrorBody(message, approvalOf) : surface === "registry" ? flyRegistryErrorBody(message, approvalOf) : flyRestErrorBody(message, approvalOf)
}

const messageOk = (m: string) => m.startsWith("scro: ") && [...m].length <= maxMessageLength && !/[^\P{Cc}\n]/u.test(m)

/** `checkFlyDeny`: the verdict the proxy process gives a deny of the gate fly. */
const accepts = (url: string, status: number, contentType: string, body: string): boolean => {
  if (status !== (flySurface(url) === "graphql" ? 200 : 403) || contentType !== "application/json") return false
  if (new TextEncoder().encode(body).length > 64 * 1024) return false
  const named = read(url, body)
  if (named === undefined || rebuild(url, named.message, named.approval) !== body) return false
  return messageOk(named.message) && (named.approval === undefined || /^apr_[A-Za-z0-9_-]{16}$/.test(named.approval))
}

describe("fly_denies.json", () => {
  it("gives every case the proxy process's verdict", () => {
    assert.isNotEmpty(file.accepted)
    for (const c of file.accepted) assert.isTrue(accepts(c.url, c.status, c.content_type, c.body), c.name)
    for (const c of file.refused) assert.isFalse(accepts(c.url, c.status, c.content_type, c.body), c.name)
  })

  it("is rebuilt byte for byte by the route's encoder, the proxy's own refusals too", () => {
    for (const c of [...file.accepted, ...file.refusals]) {
      const named = read(c.url, c.body)
      if (named === undefined) return assert.fail(c.name)
      assert.strictEqual(rebuild(c.url, named.message, named.approval), c.body, c.name)
    }
  })

  it("is what flyDenyAnswer writes for each accepted deny that names no approval", () => {
    for (const c of file.accepted) {
      const named = read(c.url, c.body)
      if (named === undefined) return assert.fail(c.name)
      if (named.approval !== undefined) continue
      const answer = flyDenyAnswer(requestFor(c.url), { status: 403, message: named.message, documentationUrl: `${origin}/approvals`, origin, pendingApproval: false })
      assert.deepStrictEqual(answer, { decision: "deny", status: c.status, content_type: c.content_type, body: c.body }, c.name)
    }
  })

  it("escapes U+2028 as Go's encoder does", () => {
    assert.include(flyRestErrorBody("scro: a\u2028b"), "a\\u2028b")
  })
})

describe("fly_headers.json", () => {
  it("names the gate's declared headers", () => {
    const names = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ names: Schema.Array(Schema.String) })))(testdata("fly_headers.json")).names
    assert.deepStrictEqual([...flyDeclaredHeaders], [...names])
  })
})

describe("the deny answer", () => {
  it("names a pending approval in each route's shape, with the scro wait step", () => {
    for (const url of [graphqlUrl, machinesUrl, restUrl, registryUrl]) {
      const answer = flyDenyAnswer(requestFor(url), {
        status: 409,
        message: `scro: machine.write on machine/148e (shop) is waiting for approval\nApprove it at ${origin}/approvals/${approval}`,
        documentationUrl: `${origin}/approvals/${approval}`,
        origin,
        pendingApproval: true,
      })
      assert.isTrue(accepts(url, answer.status, answer.content_type, answer.body), url)
      assert.deepStrictEqual(read(url, answer.body), {
        message: `scro: machine.write on machine/148e (shop) is waiting for approval (approval ${approval}); run scro approval wait ${approval}, then send the request again\nApprove it at ${origin}/approvals/${approval}`,
        approval,
      })
    }
  })

  it("answers GraphQL 200 and every other route 403, whatever the flow's status", () => {
    for (const status of [400, 403, 409, 429, 503]) {
      for (const url of [graphqlUrl, machinesUrl, registryUrl]) {
        const answer = flyDenyAnswer(requestFor(url), { status, message: "scro: denied x", documentationUrl: `${origin}/approvals/${approval}`, origin, pendingApproval: false })
        assert.strictEqual(answer.status, url === graphqlUrl ? 200 : 403)
        assert.isTrue(accepts(url, answer.status, answer.content_type, answer.body), `${status} ${url}`)
        assert.isUndefined(read(url, answer.body)?.approval)
      }
    }
  })

  it("keeps every message starting scro:, with LF the only control character, within the proxy's bound", () => {
    assert.strictEqual(flyMessage("denied\u0007 x\u0000\nnext"), "scro: denied x\nnext")
    assert.strictEqual(flyMessage(""), "scro: denied the request")
    assert.strictEqual([...flyMessage(`scro: ${"é".repeat(maxMessageLength)}`)].length, maxMessageLength)
    assert.strictEqual(flyMessage("scro: lone \ud800"), "scro: lone �")
  })
})
