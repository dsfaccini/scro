import { mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { staticMiddleware } from "srvx/static"
import { robotsResponse, robotsTxt, withSecurityHeaders } from "./security-headers"

describe("withSecurityHeaders", () => {
  it("sets the security headers and keeps the response's own", () => {
    const response = withSecurityHeaders(Response.redirect("http://localhost:3000/login", 302), "abc")
    assert.strictEqual(response.status, 302)
    assert.strictEqual(response.headers.get("location"), "http://localhost:3000/login")
    const csp = response.headers.get("content-security-policy") ?? ""
    assert.include(csp, "frame-ancestors 'none'")
    assert.include(csp, "script-src 'self' 'nonce-abc'")
    assert.strictEqual(
      response.headers.get("permissions-policy"),
      "publickey-credentials-get=(), publickey-credentials-create=()",
    )
    assert.strictEqual(response.headers.get("x-content-type-options"), "nosniff")
    assert.strictEqual(response.headers.get("referrer-policy"), "no-referrer")
    assert.strictEqual(response.headers.get("x-robots-tag"), "noindex, nofollow")
  })

  it("sets the headers on a static file response without copying it", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-static-"))
    writeFileSync(join(dir, "small.js"), "export {}\n")
    const served = await staticMiddleware({ dir })(
      new Request("http://localhost:3000/small.js"),
      () => new Response(null, { status: 404 }),
    )
    const response = withSecurityHeaders(served, "n")
    assert.strictEqual(response, served)
    assert.strictEqual(response.headers.get("x-content-type-options"), "nosniff")
    assert.strictEqual(await response.text(), "export {}\n")
  })

  it("keeps every Set-Cookie header", () => {
    const original = new Response(null, { status: 204 })
    original.headers.append("set-cookie", "a=1")
    original.headers.append("set-cookie", "b=2")
    assert.deepStrictEqual(withSecurityHeaders(original, "n").headers.getSetCookie(), ["a=1", "b=2"])
  })

  it("answers GET /robots.txt with disallow-all text/plain and leaves other paths alone", async () => {
    const got = robotsResponse(new Request("http://localhost:3000/robots.txt"))
    assert.isNotNull(got)
    if (got === null) return
    assert.strictEqual(got.status, 200)
    assert.strictEqual(got.headers.get("content-type"), "text/plain; charset=utf-8")
    assert.strictEqual(await got.text(), robotsTxt)
    const head = robotsResponse(new Request("http://localhost:3000/robots.txt", { method: "HEAD" }))
    assert.isNotNull(head)
    assert.strictEqual(head?.status, 200)
    assert.strictEqual(await head?.text(), "")
    assert.isNull(robotsResponse(new Request("http://localhost:3000/robots.txt", { method: "POST" })))
    assert.isNull(robotsResponse(new Request("http://localhost:3000/login")))
  })
})
