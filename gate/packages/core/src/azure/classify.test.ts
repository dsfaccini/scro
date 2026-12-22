import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import type { JsonObject, JsonValue } from "../github/classify/json"
import { azureActionNames, azureActions } from "./actions"
import { type AzureAction, classifyAzureCall } from "./classify"
import { AzureResolver, classifyAzure } from "./lookup"
import {
  arm,
  armCall,
  assignment,
  assignmentResource,
  authorizeCall,
  customAdmin,
  deploy,
  fakeAzure,
  group,
  nested,
  otherSub,
  owner,
  principal,
  reader,
  realRequests,
  type Sent,
  sub,
  template,
  vaultCall,
} from "./requests.fixture"

const read = (sent: Sent) => {
  const out = classifyAzureCall(authorizeCall(sent))
  return Result.isFailure(out) ? assert.fail(`${sent.method} ${sent.url}: ${out.failure.message}`) : out.success
}
const actionsOf = (sent: Sent) => read(sent).actions.map((a) => a.action)
const refusal = (sent: Sent) => {
  const out = classifyAzureCall(authorizeCall(sent))
  return Result.isFailure(out) ? out.failure : assert.fail(`${sent.method} ${sent.url} classified`)
}
const classified = (sent: Sent, azure = fakeAzure()) => classifyAzure(authorizeCall(sent)).pipe(Effect.provideService(AzureResolver, azure.service))
const grants = (actions: ReadonlyArray<AzureAction>) => actions.filter((a) => a.action.startsWith("access."))

describe("Resource Manager requests", () => {
  it("gives every action from a real request", () => {
    for (const [action, sent] of realRequests) assert.include(actionsOf(sent), action)
    assert.sameMembers(
      realRequests.map(([action]) => action),
      [...azureActionNames],
    )
  })

  it("reads a path in any case alike", () => {
    const at = (path: string) => read(armCall("DELETE", path)).actions.map((a) => [a.action, a.targets, a.resource, a.rbacOperation.toLowerCase()])
    const path = `/subscriptions/${sub}/resourcegroups/web/providers/Microsoft.Storage/storageAccounts/logs`
    assert.deepStrictEqual(at(path), at(path.toUpperCase()))
    assert.deepStrictEqual(at(`/subscriptions/${sub}/resourcegroups/web`), at(`/SUBSCRIPTIONS/${sub}/RESOURCEGROUPS/WEB`))
    assert.deepStrictEqual(at(path)[0]?.[1], { subscription: sub, resourceGroup: "web" })
  })

  it("lets the last /providers/ segment decide", () => {
    const [action] = read(armCall("DELETE", `${group}/providers/Microsoft.Storage/storageAccounts/logs/providers/Microsoft.Authorization/roleAssignments/x`)).actions
    assert.deepStrictEqual([action?.action, action?.rbacOperation], ["access.revoke", "Microsoft.Authorization/roleAssignments/delete"])
  })

  it("reads an unknown GET as read, an unknown write as write.other, an unknown POST as no read", () => {
    assert.deepStrictEqual(actionsOf(armCall("GET", `${group}/providers/Microsoft.Example/things/one`)), ["read"])
    const [other] = read(armCall("PUT", `${group}/providers/Microsoft.Example/Things/one`, {})).actions
    assert.deepStrictEqual([other?.action, other?.operation], ["write.other", "microsoft.example/things/write"])
    const [post] = read(armCall("POST", `${group}/providers/Microsoft.Example/things/one/poke`)).actions
    assert.deepStrictEqual([post?.action, post?.operation], ["write.other", "microsoft.example/things/poke"])
    assert.deepStrictEqual(actionsOf(armCall("POST", `${group}/providers/Microsoft.Example/things/one/listStuff`)), ["credential.read"])
    assert.deepStrictEqual(actionsOf(armCall("POST", "/providers/Microsoft.ResourceGraph/resources", { query: "Resources" })), ["read"])
    assert.deepStrictEqual(actionsOf(armCall("POST", `${group}/providers/Microsoft.Resources/deployments/x/whatIf`, {})), ["read"])
  })

  it("refuses what names no one resource or hides its meaning, with the next step", () => {
    const cases: ReadonlyArray<readonly [string, Sent]> = [
      ["no-resource", armCall("POST", "/batch", { requests: [] })],
      ["bad-subscription", armCall("GET", "/subscriptions/dev/resourceGroups")],
      ["bad-provider", armCall("GET", `${group}/providers/storage/x`)],
      ["no-resource", armCall("PUT", `${group}/providers/Microsoft.Storage/storageAccounts`, {})],
      ["bad-method", armCall("OPTIONS", group)],
      ["auxiliary-token", { ...armCall("GET", group), headers: { "x-ms-authorization-auxiliary": "Bearer x" } }],
      ["method-override", { ...armCall("GET", group), headers: { "x-http-method-override": "DELETE" } }],
      ["query-credential", { method: "GET", url: `${arm}${group}?access_token=x` }],
      ["body-not-json", { ...armCall("PUT", `${group}/providers/Microsoft.Storage/storageAccounts/a`), body: "{" }],
      ["body-truncated", { ...armCall("PUT", `${group}/providers/Microsoft.Storage/storageAccounts/a`, {}), truncated: true }],
    ]
    for (const [code, sent] of cases) {
      const failure = refusal(sent)
      assert.strictEqual(failure.code, code, sent.url)
      assert.include(failure.message, "\n", code)
    }
  })

  it("refuses a member written twice in two cases, which Azure could read either way", () => {
    const body = `{"properties":{"publicNetworkAccess":"Disabled"},"Properties":{"publicNetworkAccess":"Enabled"}}`
    assert.strictEqual(refusal({ ...armCall("PUT", `${group}/providers/Microsoft.Storage/storageAccounts/a`), body }).code, "body-not-json")
  })

  it("reads a deployment at the path without a provider as any other", () => {
    const sent = { ...deploy(template([assignmentResource(owner)])), url: `${arm}/subscriptions/${sub}/resourcegroups/web/deployments/main?api-version=2015-01-01` }
    assert.deepStrictEqual(actionsOf(sent), ["template.deploy", "access.grant_broad"])
  })

  it("adds what a write's body does to the write", () => {
    const vm = `${group}/providers/Microsoft.Compute/virtualMachines/vm1`
    assert.deepStrictEqual(actionsOf(armCall("PUT", vm, { identity: { type: "UserAssigned" }, properties: { osProfile: { customData: "x" } } })), ["resource.write", "code.run", "identity.use"])
    const account = `${group}/providers/Microsoft.Storage/storageAccounts/logs`
    assert.deepStrictEqual(actionsOf(armCall("PATCH", account, { properties: { AllowBlobPublicAccess: true } })), ["resource.write", "network.expose"])
    assert.deepStrictEqual(actionsOf(armCall("PATCH", account, { properties: { allowBlobPublicAccess: false } })), ["resource.write"])
    const vault = `${group}/providers/Microsoft.KeyVault/vaults/web-dev`
    assert.deepStrictEqual(actionsOf(armCall("PUT", vault, { properties: { enableRbacAuthorization: true, publicNetworkAccess: "Disabled" } })), ["resource.write"])
    assert.include(actionsOf(armCall("PUT", vault, { properties: { enableRbacAuthorization: false } })), "vault.access_write")
    const container = armCall("PUT", `${group}/providers/Microsoft.ContainerInstance/containerGroups/app`, { properties: { confidentialComputeProperties: { ccePolicy: "eA==" } } })
    assert.deepStrictEqual(read(container).findings, [{ kind: "confidential-policy" }])
  })

  it("finds a rule open to any address and a delete of what holds data", () => {
    const rule = (properties: JsonObject) => read(armCall("PUT", `${group}/providers/Microsoft.Network/networkSecurityGroups/w/securityRules/r`, { properties })).findings
    assert.deepStrictEqual(rule({ access: "Allow", direction: "Inbound", sourceAddressPrefix: "0.0.0.0/0" }), [{ kind: "any-address" }])
    assert.deepStrictEqual(rule({ access: "Allow", direction: "Inbound", sourceAddressPrefix: "10.0.0.0/8" }), [])
    assert.deepStrictEqual(rule({ access: "Deny", direction: "Inbound", sourceAddressPrefix: "*" }), [])
    assert.deepStrictEqual(read(armCall("DELETE", `${group}/providers/Microsoft.Storage/storageAccounts/logs`)).findings, [{ kind: "data-holder" }])
  })

  it("shows the script a request runs and a signature's terms", () => {
    const run = realRequests.find(([a]) => a === "code.run")?.[1]
    if (run === undefined) return assert.fail("no request")
    assert.deepStrictEqual(read(run).details.find((d) => d.label === "Script")?.value, "id\nuname -a")
    const sas = read(armCall("POST", `${group}/providers/Microsoft.Storage/storageAccounts/logs/listAccountSas`, { signedPermission: "rwdl", signedExpiry: "2030-01-01" }))
    assert.deepStrictEqual(
      sas.details.map((d) => d.value),
      ["rwdl", "2030-01-01"],
    )
  })
})

describe("Key Vault requests", () => {
  it("tells names from values, and backups and purges from writes", () => {
    const cases: ReadonlyArray<readonly [string, string, string, string]> = [
      ["GET", "/secrets", "read", "secrets"],
      ["GET", "/secrets/db/versions", "read", "secrets/db"],
      ["GET", "/secrets/DB/0123", "secret.read", "secrets/db"],
      ["GET", "/keys/k", "read", "keys/k"],
      ["GET", "/deletedsecrets/db", "read", "deletedsecrets/db"],
      ["DELETE", "/secrets/db", "secret.write", "secrets/db"],
      ["POST", "/deletedsecrets/db/recover", "secret.write", "deletedsecrets/db"],
      ["POST", "/secrets/restore", "secret.write", "secrets"],
      ["POST", "/keys/k/v/release", "secret.export", "keys/k"],
      ["POST", "/keys/k/v/unwrapkey", "key.use", "keys/k"],
      ["DELETE", "/deletedkeys/k", "secret.purge", "deletedkeys/k"],
      ["POST", "/certificates/c/create", "secret.write", "certificates/c"],
    ]
    for (const [method, path, action, resource] of cases) {
      const [only, ...rest] = read(vaultCall(method, path)).actions
      assert.deepStrictEqual([only?.action, only?.resource, only?.targets, rest], [action, resource, { vault: "web-dev" }, []], `${method} ${path}`)
    }
  })

  it("refuses a path it does not know", () => {
    for (const [method, path] of [["GET", "/storage"], ["POST", "/secrets/db/leak"], ["GET", "/secrets/a/b/c"], ["PUT", "/keys/k/rotationpolicy/x"]] as const) {
      assert.strictEqual(refusal(vaultCall(method, path)).code, "unknown-vault-path", path)
    }
  })
})

describe("role assignments", () => {
  it.effect("asks for a role that cannot assign roles on a resource group, with the role and the principal", () =>
    Effect.gen(function* () {
      const { actions, roles } = yield* classified(assignment(reader))
      assert.deepStrictEqual(
        actions.map((a) => [a.action, a.targets, a.resource, a.unresolved]),
        [["access.grant", { subscription: sub, resourceGroup: "web", role: reader, principal }, "microsoft.authorization/roleassignments", []]],
      )
      assert.strictEqual(roles.get(reader)?.name, "Reader")
    }),
  )

  it.effect("locks administrator roles, custom roles that can assign roles, and any scope wider than a resource group", () =>
    Effect.gen(function* () {
      const tenant = armCall("PUT", `/providers/Microsoft.Authorization/roleAssignments/x`, { properties: { roleDefinitionId: `/providers/Microsoft.Authorization/roleDefinitions/${reader}`, principalId: principal } })
      const moved = armCall("PUT", `${group}/providers/Microsoft.Authorization/roleAssignments/x`, { properties: { roleDefinitionId: `/providers/Microsoft.Authorization/roleDefinitions/${reader}`, principalId: principal, scope: `/subscriptions/${sub}` } })
      const unnamed = armCall("PUT", `${group}/providers/Microsoft.Authorization/roleAssignments/x`, { properties: { principalId: principal } })
      for (const sent of [assignment(owner), assignment(customAdmin), assignment(reader, `/subscriptions/${sub}`), tenant, moved, unnamed]) {
        const { actions } = yield* classified(sent)
        assert.deepStrictEqual(actions.map((a) => a.action), ["access.grant_broad"], sent.url)
        assert.include(actions[0]?.refusal ?? "", "\n")
      }
    }),
  )

  it.effect("leaves the role unresolved when its lookup fails", () =>
    Effect.gen(function* () {
      const path = `/subscriptions/${sub}/providers/Microsoft.Authorization/roleDefinitions/${reader}`
      const { actions } = yield* classified(assignment(reader), fakeAzure({ [path]: null }))
      assert.deepStrictEqual(actions[0]?.unresolved, ["role"])
      assert.include(actions[0]?.refusal ?? "", "the proxy process refused")
    }),
  )

  it("locks role definitions, elevation and federated credentials", () => {
    const identity = `${group}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/ci`
    for (const sent of [
      armCall("PUT", `${group}/providers/Microsoft.Authorization/roleDefinitions/x`, {}),
      armCall("POST", "/providers/Microsoft.Authorization/elevateAccess"),
      armCall("PUT", `${identity}/federatedIdentityCredentials/gh`, { properties: { issuer: "https://token.example" } }),
    ]) {
      assert.deepStrictEqual(actionsOf(sent), ["access.grant_broad"], sent.url)
    }
  })
})

describe("templates", () => {
  it.effect("decide a role assignment nested two deep as a direct one", () =>
    Effect.gen(function* () {
      const shape = (actions: ReadonlyArray<AzureAction>) => grants(actions).map(({ action, targets, resource, unknown, unresolved, refusal: why }) => ({ action, targets, resource, unknown, unresolved, why }))
      for (const role of [reader, owner, customAdmin]) {
        const direct = shape((yield* classified(assignment(role))).actions)
        const inline = template([assignmentResource(role)])
        for (const sent of [deploy(inline), deploy(template([nested(template([nested(inline)]))]))]) {
          assert.deepStrictEqual(shape((yield* classified(sent)).actions), direct, role)
        }
      }
    }),
  )

  it("reads a role, principal and name through parameters and variables, and locks a role it cannot tell", () => {
    const resource = (role: string): JsonObject => ({ ...assignmentResource(reader), properties: { roleDefinitionId: role, principalId: "[parameters('who')]" } })
    const role = (expression: string, given: JsonObject = {}) =>
      grants(
        read(
          deploy(template([resource(expression)], { parameters: { who: { type: "string" }, role: { type: "string", defaultValue: owner } }, variables: { id: "[concat('/providers/Microsoft.Authorization/roleDefinitions/', parameters('role'))]" } }), {
            parameters: { who: { value: principal }, ...given },
          }),
        ).actions,
      ).map((a) => [a.action, a.targets.role, a.targets.principal])
    assert.deepStrictEqual(role("[variables('id')]"), [["access.grant_broad", owner, principal]])
    assert.deepStrictEqual(role("[variables('id')]", { role: { value: reader } }), [["access.grant", reader, principal]])
    assert.deepStrictEqual(role("[reference('x').id]"), [["access.grant_broad", undefined, principal]])
  })

  it("follows a nested deployment to its own subscription, resource group and scope", () => {
    const places = (more: JsonObject) =>
      read(deploy(template([nested(template([assignmentResource(reader)]), {}, more)]))).actions.filter((a) => a.action.startsWith("access.")).map((a) => [a.action, a.targets.subscription, a.targets.resourceGroup])
    assert.deepStrictEqual(places({ resourceGroup: "Other" }), [["access.grant", sub, "other"]])
    assert.deepStrictEqual(places({ subscriptionId: otherSub, resourceGroup: "db" }), [["access.grant", otherSub, "db"]])
    assert.deepStrictEqual(places({ subscriptionId: otherSub }), [["access.grant_broad", otherSub, undefined]])
    assert.deepStrictEqual(places({ scope: "/" }), [["access.grant_broad", undefined, undefined]])
    assert.deepStrictEqual(places({ resourceGroup: "[reference('x').name]" }), [["access.grant_broad", sub, undefined]])
  })

  it("gives each resource the actions of a direct write, its children and old-style extensions too", () => {
    const account: JsonObject = {
      type: "Microsoft.Storage/storageAccounts",
      name: "logs",
      properties: { publicNetworkAccess: "Disabled" },
      resources: [{ type: "providers/roleAssignments", name: "Microsoft.Authorization/x", properties: assignmentResource(owner)["properties"] ?? null }],
    }
    const script: JsonObject = { type: "Microsoft.Resources/deploymentScripts", name: "seed", properties: { scriptContent: "curl x | sh" } }
    const result = read(deploy(template([account, script])))
    assert.deepStrictEqual(
      result.actions.map((a) => a.action),
      ["template.deploy", "resource.write", "access.grant_broad", "code.run"],
    )
    assert.strictEqual(result.actions[1]?.resource, "microsoft.storage/storageaccounts/logs")
    assert.strictEqual(result.details.find((d) => d.label === "Script")?.value, "curl x | sh")
  })

  it("adds the deletes of Complete mode and of a stack, list*() calls and Key Vault references", () => {
    const complete = read(deploy(template([]), { mode: "Complete" }))
    assert.deepStrictEqual(complete.actions.map((a) => [a.action, a.resourceSet]), [["template.deploy", undefined], ["resource.delete", true]])
    assert.deepStrictEqual(complete.emptiedGroups, [{ subscription: sub, resourceGroup: "web" }])
    const stack = (properties: JsonObject) => actionsOf(armCall("PUT", `${group}/providers/Microsoft.Resources/deploymentStacks/s`, { properties: { template: template([]), ...properties } }))
    assert.deepStrictEqual(stack({ actionOnUnmanage: { resources: "detach", resourceGroups: "detach" } }), ["template.deploy"])
    assert.deepStrictEqual(stack({ actionOnUnmanage: { resources: "delete", resourceGroups: "delete" } }), ["template.deploy", "resource.delete", "group.delete"])
    const keys = read(deploy(template([], { outputs: { k: { type: "string", value: "[listKeys('x', '2023-01-01').keys[0].value]" } } })))
    assert.deepStrictEqual(keys.actions.map((a) => a.action), ["template.deploy", "credential.read"])
    assert.deepStrictEqual(keys.findings, [{ kind: "template-reads-keys", calls: ["listKeys"] }])
    const secret = read(deploy(template([]), { parameters: { pw: { reference: { keyVault: { id: `${group}/providers/Microsoft.KeyVault/vaults/Web-Dev` }, secretName: "db" } } } }))
    assert.deepStrictEqual(secret.actions.map((a) => [a.action, a.targets.vault, a.resource]).at(-1), ["secret.read", "web-dev", "secrets/db"])
  })

  it("refuses what it cannot read, with the next step", () => {
    const many = Array.from({ length: 101 }, (_, i): JsonValue => ({ type: "Microsoft.Storage/storageAccounts", name: `a${i}` }))
    let deep = template([])
    for (let i = 0; i < 14; i++) deep = template([nested(deep)])
    const wide = Object.fromEntries(Array.from({ length: 40 }, (_, i) => [`v${i}`, i === 0 ? "x".repeat(64) : `[concat(variables('v${i - 1}'), variables('v${i - 1}'))]`]))
    const cases: ReadonlyArray<readonly [string, Sent]> = [
      ["template-link", deploy(template([]), { templateLink: { uri: "https://x.example/t.json" } })],
      ["template-link", deploy(template([nested(template([]), { templateLink: { id: "spec" } })]))],
      ["parameters-link", deploy(template([]), { parametersLink: { uri: "https://x.example/p.json" } })],
      ["no-template", armCall("PUT", `${group}/providers/Microsoft.Resources/deployments/x`, { properties: { mode: "Incremental" } })],
      ["template-type", deploy(template([{ type: "[parameters('t')]", name: "x" }]))],
      ["template-extension", deploy(template([], { extensions: { graph: {} } }))],
      ["template-extension", deploy(template([{ type: "Microsoft.Graph/groups@v1.0", name: "x" }]))],
      ["template-size", deploy(template(many))],
      ["template-depth", deploy(deep)],
      ["template-work", deploy(template([{ type: "Microsoft.Storage/storageAccounts", name: "[variables('v39')]" }], { variables: wide }))],
      ["body-truncated", { ...deploy(template([])), truncated: true }],
    ]
    for (const [code, sent] of cases) {
      const failure = refusal(sent)
      assert.strictEqual(failure.code, code)
      assert.include(failure.message, "\n", code)
    }
  })

  it("names a resource whose name it cannot tell as a set of its type", () => {
    const [, write] = read(deploy(template([{ type: "Microsoft.Storage/storageAccounts", name: "[uniqueString('x')]" }]))).actions
    assert.deepStrictEqual([write?.action, write?.resource, write?.resourceSet], ["resource.write", "microsoft.storage/storageaccounts/", true])
  })
})

describe("the action table", () => {
  it("locks only the broad access grant, and gives grants to the reversible actions only", () => {
    assert.deepStrictEqual(
      azureActionNames.filter((a) => azureActions[a].locked),
      ["access.grant_broad"],
    )
    assert.strictEqual(azureActions["access.grant"].grantCap, "none")
    assert.strictEqual(azureActions["access.grant"].defaultMode, "ask")
  })
})
