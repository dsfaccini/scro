import { assert, describe, it } from "@effect/vitest"
import { extractMcpApprovalId } from "./extensions"

describe("extractMcpApprovalId", () => {
  // An id is `apr_` and base64url, so it can end in any of its characters.
  it("reads the whole approval id from a gate message", () => {
    const messages: ReadonlyArray<readonly [string, string]> = [
      ["is waiting for approval (approval apr_AAAAAAAAAAAAAAA-)", "apr_AAAAAAAAAAAAAAA-"],
      ["is waiting for approval (approval apr_AAAAAAAAAAAAAAA_)", "apr_AAAAAAAAAAAAAAA_"],
      ["run scro approval wait apr_AAAAAAAAAAAAAAA-, then retry", "apr_AAAAAAAAAAAAAAA-"],
      ["pending apr_AAAAAAAAAAAAAAA-.", "apr_AAAAAAAAAAAAAAA-"],
      ["pending apr_AAAAAAAAAAAAAAAA; retry", "apr_AAAAAAAAAAAAAAAA"],
    ]
    for (const [text, id] of messages) {
      assert.strictEqual(extractMcpApprovalId(text), id, text)
    }
    assert.isUndefined(extractMcpApprovalId("no approval"))
  })
})
