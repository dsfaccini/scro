import { assert, describe, it } from "@effect/vitest"
import type { SessionStatus } from "./api"
import { vaultLock } from "./vault-lock"

const status = (vault: SessionStatus["vault"], passkeysAvailable: boolean): SessionStatus => ({
  setupRequired: false,
  passkeysAvailable,
  vault,
  signedIn: false,
  vaultUrl: "https://vault.example/",
})

describe("vaultLock", () => {
  it("names what a locked vault stops: agents' requests, and every passkey tap until the first unlock since a start", () => {
    assert.strictEqual(vaultLock(status("unlocked", true)), "open")
    assert.strictEqual(vaultLock(status("locked", true)), "locked")
    assert.strictEqual(vaultLock(status("locked", false)), "lockedSinceStart")
    // A state the gate cannot read, or a vault not set up, leads to no unlock.
    assert.strictEqual(vaultLock(status(null, false)), "open")
    assert.strictEqual(vaultLock(status("uninitialized", true)), "open")
  })
})
