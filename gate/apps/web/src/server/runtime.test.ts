import { assert, describe, it } from "@effect/vitest"
import { withNoStore } from "./runtime"

describe("withNoStore", () => {
  it("marks a response no-store without changing its status, body or other headers", async () => {
    const marked = withNoStore(Response.json({ ok: true }, { status: 201, headers: { "x-test": "kept" } }))
    assert.strictEqual(marked.status, 201)
    assert.strictEqual(marked.headers.get("cache-control"), "no-store")
    assert.strictEqual(marked.headers.get("x-test"), "kept")
    assert.deepStrictEqual(await marked.json(), { ok: true })
  })
})
