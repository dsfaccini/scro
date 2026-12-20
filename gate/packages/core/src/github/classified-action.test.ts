import { assert, describe, it } from "@effect/vitest"
import { Result, Schema } from "effect"
import { ClassifiedAction, ownerOf } from "./classified-action"

const decode = Schema.decodeUnknownSync(ClassifiedAction)

describe("ClassifiedAction", () => {
  it("decodes a merge pinned to its head SHA", () => {
    const action = decode({
      action: "pr.merge",
      targets: { repo: "o/r", pr: 12, headSha: "a".repeat(40) },
      unresolved: ["base"],
    })
    assert.strictEqual(action.targets.pr, 12)
    assert.deepStrictEqual(action.unresolved, ["base"])
  })

  it("requires an operation id on write.other (D23)", () => {
    const action = decode({
      action: "write.other",
      operation: "repos/create-dispatch-event",
      targets: { repo: "o/r" },
      unresolved: [],
    })
    assert.strictEqual(action.operation, "repos/create-dispatch-event")
    assert.throws(() => decode({ action: "write.other", targets: {}, unresolved: [] }))
  })

  it("forbids an operation id on named actions", () => {
    assert.throws(() =>
      decode({ action: "pr.merge", operation: "x", targets: {}, unresolved: [] }),
    )
  })

  it("rejects a repo that is not lower-case owner/name (D22)", () => {
    for (const repo of ["O/r", "o", "o/r/x", "o/"]) {
      const result = Schema.decodeUnknownResult(ClassifiedAction)({
        action: "read",
        targets: { repo },
        unresolved: [],
      })
      assert.isTrue(Result.isFailure(result), repo)
    }
  })

  it("rejects an unknown target key in unresolved", () => {
    assert.throws(() => decode({ action: "read", targets: {}, unresolved: ["title"] }))
  })
})

describe("ownerOf", () => {
  it("reads the owner from the repo, else from the owner target", () => {
    assert.strictEqual(ownerOf({ repo: "acme/web" }), "acme")
    assert.strictEqual(ownerOf({ owner: "acme" }), "acme")
    assert.strictEqual(ownerOf({}), undefined)
  })
})
