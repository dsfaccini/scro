import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import { classifyAzureCall } from "./classify"
import { armCall, authorizeCall, deploy, group, owner, reader, type Sent, template } from "./requests.fixture"

const classify = (sent: Sent) => classifyAzureCall(authorizeCall(sent))
const actions = (sent: Sent) => {
  const out = classify(sent)
  return Result.isFailure(out) ? assert.fail(out.failure.message) : out.success.actions.map((a) => a.action)
}
const site = `${group}/providers/Microsoft.Web/sites/a`
const assignmentBy = (key: string, keys: Readonly<Record<string, string>>) =>
  deploy(
    template(
      [
        {
          type: "Microsoft.Authorization/roleAssignments",
          apiVersion: "2022-04-01",
          name: "11111111-1111-1111-1111-111111111111",
          properties: {
            roleDefinitionId: `[subscriptionResourceId('Microsoft.Authorization/roleDefinitions', variables('m')[${key}])]`,
            principalId: "22222222-2222-2222-2222-222222222222",
          },
        },
      ],
      { variables: { m: keys } },
    ),
  )

describe("what a template could hide", () => {
  it.each([
    ["format('{{0}}','a')", { "{0}": owner, "{a}": reader }],
    ["format('{0,5}','a')", { "    a": owner, "{0,5}": reader }],
    ["string(9007199254740993)", { "9007199254740993": owner, "9007199254740992": reader }],
  ])("locks a role picked by %s, which scro cannot tell as Azure does", (key, keys) => {
    assert.include(actions(assignmentBy(key, keys)), "access.grant_broad")
  })
})

describe("paths and bodies that hand out more than they look", () => {
  it.each([
    "providers/Microsoft.DocumentDB/databaseAccounts/a/readonlykeys",
    "providers/Microsoft.Network/connections/a/sharedkey",
    "providers/Microsoft.Web/sites/a/functions/admin/token",
    "providers/Microsoft.Web/sites/a/slots/s/functions/admin/token",
    "providers/Microsoft.Web/sourcecontrols/GitHub",
  ])("GET %s is a credential read", (path) => {
    assert.deepStrictEqual(actions(armCall("GET", `${group}/${path}`)), ["credential.read"])
  })

  it.each(["GET", "PUT"])("refuses %s on a function app's host runtime", (method) => {
    assert.isTrue(Result.isFailure(classify(armCall(method, `${site}/hostruntime/admin/vfs/index.js`))))
  })

  it("asks for more than a write where the body or the answer gives access", () => {
    assert.include(actions(armCall("PUT", `${site}/host/default/functionKeys/k`)), "credential.rotate")
    assert.include(actions(armCall("PATCH", `${group}/providers/Microsoft.KeyVault/vaults/v`, { properties: { enableRbacAuthorization: true } })), "vault.access_write")
    assert.include(actions(armCall("PATCH", `${group}/providers/Microsoft.Cache/redis/r`, { properties: {} })), "credential.read")
    assert.include(actions(armCall("PATCH", `${group}/providers/Microsoft.Sql/servers/s`, { properties: { administrators: { sid: "x" } } })), "access.grant")
    assert.include(actions(armCall("PUT", `${group}/providers/Microsoft.ContainerService/managedClusters/c`, { properties: { aadProfile: { adminGroupObjectIDs: ["x"] } } })), "access.grant")
  })
})
