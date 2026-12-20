import { assert, describe, it } from "@effect/vitest"
import { approvalTitle, operationWords, renderBounds } from "./render-model"

describe("operation words", () => {
  it("read an operation's name as words, a capital first and acronyms in capitals", () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      ["DeleteSecret", "Delete secret"],
      ["PutSecretValue", "Put secret value"],
      ["CreateOpenIDConnectProvider", "Create open ID connect provider"],
      ["AssumeRoleWithSAML", "Assume role with SAML"],
      ["delete-repo-secret", "Delete repo secret"],
      ["create-or-update-repo-secret", "Create or update repo secret"],
      ["deleteLabel", "Delete label"],
      ["setIamPolicy", "Set IAM policy"],
      ["secrets-store-secret-delete-by-id", "Secrets store secret delete by ID"],
      ["d1-delete-database", "D1 delete database"],
    ]
    for (const [name, words] of cases) assert.strictEqual(operationWords(name), words, name)
  })

  it("title an approval with them, or with the action's description when the gate names no operation", () => {
    assert.strictEqual(approvalTitle("Delete repo secret", "Set or delete a secret"), "Delete repo secret")
    assert.strictEqual(approvalTitle(undefined, "Create or move a branch"), "Create or move a branch")
    assert.strictEqual(approvalTitle("", "Create or move a branch"), "Create or move a branch")
    assert.lengthOf(approvalTitle("x".repeat(200), ""), renderBounds.title)
  })
})
