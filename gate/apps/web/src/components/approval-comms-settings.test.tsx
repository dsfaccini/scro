import { assert, describe, it } from "@effect/vitest"
import { renderToStaticMarkup } from "react-dom/server"
import { ApprovalCommsSettings, syncedDraft } from "./ApprovalCommsSettings"

const render = (isOwner: boolean) =>
  renderToStaticMarkup(
    <ApprovalCommsSettings
      isOwner={isOwner}
      agentNoteMaxChars={500}
      defaultReplyTimeoutSeconds={45}
      orgMaxReplyTimeoutSeconds={300}
      onSaved={() => undefined}
    />,
  )

describe("ApprovalCommsSettings", () => {
  it("lets the owner edit, and shows anyone else the values alone", () => {
    const owner = render(true)
    assert.strictEqual(owner.match(/<input/g)?.length, 3)
    assert.notInclude(owner, "disabled")
    assert.include(owner, "Save")

    const other = render(false)
    assert.notMatch(other, /<input|<button/)
    for (const shown of ["500", "45 seconds", "300 seconds", "Vault owner"]) assert.include(other, shown)
  })

  it("follows a new server value and keeps what the person typed", () => {
    assert.strictEqual(syncedDraft("500", 500, 900), "900")
    assert.strictEqual(syncedDraft("0500", 500, 900), "900")
    assert.strictEqual(syncedDraft("600", 500, 900), "600")
    assert.strictEqual(syncedDraft("", 0, 900), "")
    assert.strictEqual(syncedDraft("abc", 500, 900), "abc")
  })
})
