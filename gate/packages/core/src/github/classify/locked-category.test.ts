/**
 * The locked-category gate (D23, D24). Every OpenAPI operation under a tag or
 * path for keys, deploy keys, hooks, runners, codespaces, invitations,
 * collaborators, secrets, tokens or transfer must be decided by hand in
 * `rest-actions.ts`. When a regenerated route table brings a new one, this
 * test fails until someone decides it.
 */
import { assert, describe, it } from "@effect/vitest"
import { actions, type ActionName } from "../actions"
import {
  categoryActions,
  lockedCategories,
  operationActions,
} from "./rest-actions"
import { routeOperations } from "./rest-match"
import { type RestOperation, restOperations } from "./rest-routes.gen"
import { unpublishedOperations } from "./rest-routes-unpublished"

const gatedCategories: ReadonlyArray<string> = [
  "deploy-keys/",
  "users/keys",
  "users/gpg-keys",
  "users/ssh-signing-keys",
  "repos/webhooks",
  "orgs/webhooks",
  "apps/apps",
  "apps/installations",
  "apps/oauth-applications",
  "apps/webhooks",
  "credentials/",
  "actions/self-hosted-runners",
  "actions/self-hosted-runner-groups",
  "actions/hosted-runners",
  "codespaces/",
  "collaborators/",
  "copilot-spaces/collaborators",
  "orgs/members",
  "orgs/outside-collaborators",
  "orgs/personal-access-tokens",
  "orgs/security-managers",
  "orgs/organization-roles",
  "actions/secrets",
  "dependabot/secrets",
  "agents/secrets",
  "private-registries/",
]

const gatedPath =
  /\/(keys|gpg_keys|ssh_signing_keys|hooks|runners|runner-groups|hosted-runners|codespaces|invitations|repository_invitations|collaborators|outside_collaborators|secrets|transfer|members|memberships|access_tokens|token|personal-access-tokens|personal-access-token-requests|security-managers|organization-roles|installations)(\/|$)/

const gated = routeOperations.filter(
  (o) => gatedCategories.some((c) => o.category.startsWith(c)) || gatedPath.test(o.path),
)

const isLockedCategory = (category: string): boolean => lockedCategories.some((c) => category.startsWith(c))

describe("locked-category gate (D23)", () => {
  it("finds the gated operations", () => {
    assert.isAbove(gated.length, 200)
    assert.isTrue(gated.some((o) => o.operationId === "repos/transfer"))
  })

  it("decides every gated operation by hand", () => {
    const undecided = gated
      .filter((o) => !isLockedCategory(o.category) && !(o.operationId in operationActions))
      .map((o) => `${o.method} ${o.path} ${o.operationId}`)
    assert.deepStrictEqual(undecided, [])
  })

  it("never lets a gated write land on an allow-by-default action", () => {
    const loose = gated
      .filter((o) => o.method !== "GET" && !isLockedCategory(o.category))
      .filter((o) => {
        const rule = operationActions[o.operationId]
        return typeof rule !== "string" || actions[rule].defaultMode === "allow"
      })
      .map((o) => o.operationId)
    assert.deepStrictEqual(loose, [])
  })

  it("keeps gated reads to read or a locked action", () => {
    const loose = gated
      .filter((o) => o.method === "GET" && !isLockedCategory(o.category))
      .filter((o) => {
        const rule = operationActions[o.operationId]
        return typeof rule !== "string" || (rule !== "read" && !actions[rule].locked)
      })
      .map((o) => o.operationId)
    assert.deepStrictEqual(loose, [])
  })

  it("locks every codespaces operation, reads included (D24)", () => {
    const codespaces = routeOperations.filter((o) => o.category.startsWith("codespaces/"))
    assert.isAbove(codespaces.length, 40)
    assert.isTrue(codespaces.every((o) => isLockedCategory(o.category)))
  })

  it("locks every credential-minting operation", () => {
    const minting = routeOperations.filter((o) =>
      /registration-token|remove-token|generate-jitconfig|access_tokens|\/token(\/|$)|\/keys$|gpg_keys$|ssh_signing_keys$/.test(o.path),
    )
    // A delete or a check of a token hands none out: `credential.remove`, which asks (C34).
    const notLocked = minting
      .filter((o) => o.method !== "GET")
      .filter((o) => !(operationActions[o.operationId] === "credential.remove" && (o.method === "DELETE" || o.operationId === "apps/check-token")))
      .filter((o) => {
        const rule = operationActions[o.operationId]
        return typeof rule !== "string" || !actions[rule].locked
      })
      .map((o) => o.operationId)
    assert.deepStrictEqual(notLocked, [])
  })
})

describe("rest-actions tables", () => {
  it("C184: keeps by hand only routes the generated table lacks", () => {
    const route = (o: RestOperation) => `${o.host ?? "api.github.com"} ${o.method} ${o.path.replace(/\{\w+\}/g, "{}")}`
    const published = new Set(restOperations.map(route))
    assert.deepStrictEqual(unpublishedOperations.filter((o) => published.has(route(o))).map((o) => o.operationId), [])
    const ids = routeOperations.map((o) => o.operationId)
    assert.strictEqual(new Set(ids).size, ids.length)
  })

  it("names only operations the route table has", () => {
    const ids = new Set(routeOperations.map((o) => o.operationId))
    assert.deepStrictEqual(
      Object.keys(operationActions).filter((id) => !ids.has(id)),
      [],
    )
    const categories = new Set(routeOperations.map((o) => o.category))
    assert.deepStrictEqual(
      Object.keys(categoryActions).filter((c) => !categories.has(c)),
      [],
    )
  })

  it("reads a write as read only where it was decided to compute a response", () => {
    const asRead = routeOperations
      .filter((o) => o.method !== "GET" && operationActions[o.operationId] === "read")
      .map((o) => o.operationId)
      .sort()
    assert.deepStrictEqual(asRead, [
      "markdown/render",
      "markdown/render-raw",
      "orgs/list-attestations-bulk",
      "repos/generate-release-notes",
      "users/list-attestations-bulk",
    ])
  })

  it("leaves to write.other only the reviewed writes of routes that make an agent or a bot act", () => {
    const undecided = routeOperations
      .filter((o) => o.method !== "GET" && /^\/agents\/|\/(copilot[^/]*|agents|agentic-autofixes|dependabot)(\/|$)/.test(o.path))
      .filter((o) => !isLockedCategory(o.category) && !(o.operationId in operationActions) && !(o.category in categoryActions))
      .map((o) => o.operationId)
      .sort()
    assert.deepStrictEqual(undecided, [
      "agent-automations/attach-automation-tag",
      "agent-automations/create-repo-automation",
      "agent-automations/create-repo-automation-tag",
      "agent-automations/delete-repo-automation",
      "agent-automations/delete-repo-automation-tag",
      "agent-automations/detach-automation-tag",
      "agent-automations/edit-repo-automation",
      "agent-automations/update-repo-automation-tag",
      "agent-tasks/create-task-in-repo",
      "copilot-spaces/create-for-org",
      "copilot-spaces/create-for-user",
      "copilot-spaces/create-resource-for-org",
      "copilot-spaces/create-resource-for-user",
      "copilot-spaces/delete-for-org",
      "copilot-spaces/delete-for-user",
      "copilot-spaces/delete-resource-for-org",
      "copilot-spaces/delete-resource-for-user",
      "copilot-spaces/update-for-org",
      "copilot-spaces/update-for-user",
      "copilot-spaces/update-resource-for-org",
      "copilot-spaces/update-resource-for-user",
      "dependabot/update-alert",
    ])
  })

  it("maps categories only to deny-by-default actions that are not locked", () => {
    const loose = Object.entries(categoryActions).filter(
      ([, action]: [string, ActionName]) => actions[action].defaultMode !== "deny" || actions[action].locked,
    )
    assert.deepStrictEqual(loose, [])
  })
})
