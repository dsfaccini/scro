import { assert, describe, it } from "@effect/vitest"
import { isNowPath } from "./Nav"

describe("isNowPath", () => {
  it("takes the Now page with and without a trailing slash, and no other page", () => {
    for (const path of ["/approvals", "/approvals/"]) assert.isTrue(isNowPath(path), path)
    for (const path of ["/", "/approvals/apr_1", "/approvals//", "/policy", "/approvalsx"]) assert.isFalse(isNowPath(path), path)
  })
})
