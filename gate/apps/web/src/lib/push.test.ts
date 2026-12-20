import { assert, describe, it } from "@effect/vitest"
import { errorMessage } from "./client"
import { notificationError } from "./push"

describe("notification errors", () => {
  it("a refused notification permission reads as a notification problem, not a passkey one", () => {
    const refused = new DOMException("Registration failed - permission denied", "NotAllowedError")
    const shown = errorMessage(notificationError(refused))
    assert.include(shown, "Notifications are blocked for this site")
    assert.notInclude(shown, "passkey")
  })

  it("leaves any other failure as it is", () => {
    const failed = new TypeError("Failed to fetch")
    assert.strictEqual(notificationError(failed), failed)
  })
})
