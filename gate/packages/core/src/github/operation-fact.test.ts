import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { mutationType } from "./classify/github-schema.fixture"
import { restOperations } from "./classify/rest-routes.gen"
import { unpublishedOperations } from "./classify/rest-routes-unpublished"
import { request } from "./classify/test-request"
import { requestOperations } from "./classify"
import { buildIntent, githubOperationWords, intentOperationWords, operationFact, operationFactKey } from "./intent-schema"

const repo = "https://api.github.com/repos/octo/hello"

const intentWith = (operations: ReadonlyArray<string>) =>
  buildIntent({
    agentId: "laptop-claude",
    request: { method: "DELETE", url: `${repo}/actions/secrets/API_KEY`, sentUrl: `${repo}/actions/secrets/API_KEY`, bodyHmac: "1".repeat(64), bodyTruncated: false },
    decision: { mode: "ask", actions: [{ action: { action: "secret.write", targets: { repo: "octo/hello", secret: "API_KEY" }, unresolved: [] }, mode: "ask", because: { _tag: "NoRule" } }] },
    facts: operationFact(operations),
    agentText: [],
    credential: { id: "github-main" },
  })

describe("the GitHub operation fact", () => {
  it.effect("names the REST operation a write calls, so a delete and a set of one secret differ", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* requestOperations(yield* request("DELETE", `${repo}/actions/secrets/API_KEY`)), ["actions/delete-repo-secret"])
      assert.deepStrictEqual(yield* requestOperations(yield* request("PUT", `${repo}/actions/secrets/API_KEY`, { body: { encrypted_value: "x", key_id: "1" } })), [
        "actions/create-or-update-repo-secret",
      ])
    }),
  )

  it.effect("names each mutation field of a GraphQL write, and nothing for a read or a git request", () =>
    Effect.gen(function* () {
      const graphql = (query: string) => request("POST", "https://api.github.com/graphql", { body: { query } })
      assert.deepStrictEqual(yield* requestOperations(yield* graphql('mutation { deleteLabel(input: {id: "L_1"}) { clientMutationId } }')), ["deleteLabel"])
      assert.deepStrictEqual(yield* requestOperations(yield* graphql("query { viewer { login } }")), [])
      assert.deepStrictEqual(yield* requestOperations(yield* request("GET", `${repo}/actions/secrets`)), [])
      assert.deepStrictEqual(yield* requestOperations(yield* request("POST", "https://github.com/octo/hello.git/git-receive-pack")), [])
    }),
  )

  it("reads in GitHub's OpenAPI summary, adding the area when two operations share one", () => {
    const cases: ReadonlyArray<readonly [ReadonlyArray<string>, string]> = [
      [["actions/delete-repo-secret"], "Delete an Actions repository secret"],
      [["agents/delete-repo-secret"], "Delete an agents repository secret"],
      [["codespaces/delete-repo-secret"], "Delete a Codespaces repository secret"],
      [["dependabot/delete-repo-secret"], "Delete a Dependabot repository secret"],
      [["actions/create-or-update-repo-secret"], "Create or update an Actions repository secret"],
      [["actions/remove-selected-repo-from-org-secret"], "Remove selected repository from an Actions organization secret"],
      [["actions/delete-repo-variable"], "Delete an Actions repository variable"],
      [["agents/delete-repo-variable"], "Delete an agents repository variable"],
      [["orgs/delete-attestations-bulk"], "Delete organization attestations in bulk"],
      [["users/delete-attestations-bulk"], "Delete user attestations in bulk"],
      [["pulls/merge"], "Merge a pull request"],
      [["gists/delete"], "Delete a gist"],
      [["gists/create-comment"], "Create a gist comment"],
      [["issues/create-comment"], "Create an issue comment"],
      [["deleteLabel", "addComment"], "Delete label, add comment"],
      [["addLabelsToLabelable"], "Add labels"],
      [["removeLabelsFromLabelable"], "Remove labels"],
      [["clearLabelsFromLabelable"], "Clear labels"],
      [["lockLockable"], "Lock conversation"],
      [["unlockLockable"], "Unlock conversation"],
      [["addAssigneesToAssignable"], "Add assignees"],
      [["removeAssigneesFromAssignable"], "Remove assignees"],
      [["replaceActorsForAssignable"], "Replace assignees"],
    ]
    for (const [operations, words] of cases) assert.strictEqual(intentOperationWords(intentWith(operations)), words, operations.join())
    assert.isUndefined(intentOperationWords(intentWith([])))
    assert.deepStrictEqual(
      intentWith(["actions/delete-repo-secret"]).facts.map((f) => [f.key, f.label, f.value]),
      [[operationFactKey, "GitHub operation", "actions/delete-repo-secret"]],
    )
  })

  it("names every GitHub operation an approval can show distinctly", () => {
    const seen = new Map<string, string>()
    const collisions: Array<string> = []
    const check = (operation: string) => {
      const label = githubOperationWords(operation)
      assert.isTrue(label.length > 0, `empty label for ${operation}`)
      const key = label.toLowerCase()
      const existing = seen.get(key)
      if (existing !== undefined && existing !== operation) {
        collisions.push(`${JSON.stringify(label)}: ${existing} vs ${operation}`)
      } else {
        seen.set(key, operation)
      }
    }

    for (const op of [...restOperations, ...unpublishedOperations]) {
      if (op.method === "GET") continue
      assert.isDefined(op.summary, `REST write ${op.operationId} has no OpenAPI summary`)
      check(op.operationId)
    }

    for (const field of Object.values(mutationType.getFields())) check(field.name)

    assert.deepStrictEqual(collisions, [])
  })
})
