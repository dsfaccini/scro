import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { canonicalJson } from "../intent"
import { azureActionNames, azureActions } from "./actions"
import type { AzureAction } from "./classify"
import { type AzureGrantWidth, azureGrantContains, azureGrantCovers, azureGrantScopeFor, checkedAzureGrant, offeredAzureGrantWidths } from "./grant"
import { azureIntentAction, azureIntentSignedActions, azureIntentSummary, azureRetryRequest, buildAzureIntent, gatherAzureIntent, parseAzureIntent } from "./intent"
import { AzureResolver, classifyAzure } from "./lookup"
import { azureDefaultPolicy, AzurePolicy, AzureRule, evaluateAzure } from "./policy"
import { azureAgentProposalIssue, azureChangeLines, azureDiffLoosens, azurePolicyDiff } from "./policy-diff"
import { azureApprovalContext, azureGrantOffer, azureOperationWords, azurePresenter, azureResourceTypeName } from "./present"
import { azureRecheckDifference, azureStandingDenyKey } from "./recheck"
import { armCall, assignment, authorizeCall, deploy, fakeAzure, group, reader, realRequests, type Sent, sub, template, vaultCall } from "./requests.fixture"
import { azureLetsThrough, azurePolicyEnds, azureRuleChip, azureRuleReach, azureStopAskingDrafts } from "./stop-asking"

const storage = `${group}/providers/Microsoft.Storage/storageAccounts/logs`
const write = armCall("PUT", storage, { location: "westeurope", properties: { publicNetworkAccess: "Disabled" } })
const secret = vaultCall("GET", "/secrets/db")

const policyOf = (...rules: ReadonlyArray<AzureRule>): AzurePolicy => ({ rules: [...azureDefaultPolicy.rules, ...rules], grantCaps: [] })

const classified = (sent: Sent, azure = fakeAzure()) => classifyAzure(authorizeCall(sent)).pipe(Effect.provideService(AzureResolver, azure.service))
const modes = (policy: AzurePolicy, sent: Sent) => Effect.map(classified(sent), ({ actions }) => evaluateAzure(policy, { agentId: "laptop", actions }).actions.map((a) => a.mode))
const only = (sent: Sent) => Effect.map(classified(sent), ({ actions: [action] }): AzureAction => action ?? assert.fail("no action"))

const intentOf = (sent: Sent, policy: AzurePolicy = azureDefaultPolicy, azure = fakeAzure()) =>
  Effect.gen(function* () {
    const call: AuthorizeRequest = authorizeCall(sent)
    const { url, actions } = yield* classifyAzure(call)
    const decision = evaluateAzure(policy, { agentId: call.agent_id, actions })
    const gathered = yield* gatherAzureIntent(call, decision, policy)
    return { gathered, intent: buildAzureIntent({ call, url, decision, gathered, credential: { id: "azure-main" }, bodyHmac: "1".repeat(64) }) }
  }).pipe(Effect.provideService(AzureResolver, azure.service))

describe("the Azure policy", () => {
  it.effect("decides each action's default", () =>
    Effect.gen(function* () {
      for (const [action, sent] of realRequests) {
        const { actions } = yield* classified(sent)
        const decided = evaluateAzure(azureDefaultPolicy, { agentId: "laptop", actions }).actions.find((a) => a.action.action === action)
        assert.strictEqual(decided?.mode, azureActions[action].defaultMode, action)
      }
    }),
  )

  it.effect("matches a scope in any case, and an allow never on a scope the request does not tell", () =>
    Effect.gen(function* () {
      const allow = policyOf({ action: "resource.write", subscription: sub.toUpperCase(), resourceGroup: "WEB", resource: "Microsoft.Storage/*", mode: "allow" })
      assert.deepStrictEqual(yield* modes(allow, write), ["allow"])
      const other = armCall("PUT", storage.replace("/web/", "/db/"), { properties: { publicNetworkAccess: "Disabled" } })
      assert.deepStrictEqual(yield* modes(allow, other), ["ask"])
      const reads = policyOf({ action: "secret.read", subscription: sub, mode: "allow" })
      assert.deepStrictEqual(yield* modes(reads, secret), ["ask"])
      assert.deepStrictEqual(yield* modes(policyOf({ action: "secret.read", subscription: sub, mode: "deny" }), secret), ["deny"])
      assert.deepStrictEqual(yield* modes(policyOf({ action: "secret.read", vault: "web-*", resource: "secrets/db", mode: "allow" }), secret), ["allow"])
    }),
  )

  it.effect("needs an allow to cover a whole set, and lets a deny on one resource stop it", () =>
    Effect.gen(function* () {
      const complete = deploy(template([]), { mode: "Complete" })
      const part = policyOf({ action: "resource.delete", resourceGroup: "web", resource: "microsoft.storage/*", mode: "allow" })
      assert.deepStrictEqual(yield* modes(part, complete), ["ask", "ask"])
      assert.deepStrictEqual(yield* modes(policyOf({ action: "resource.delete", resourceGroup: "web", resource: "microsoft.storage/storageaccounts/logs", mode: "deny" }), complete), ["ask", "deny"])
      assert.deepStrictEqual(yield* modes(policyOf({ action: "resource.delete", resourceGroup: "web", mode: "allow" }), complete), ["ask", "allow"])
    }),
  )

  it.effect("denies an assignment whose role lookup failed under a policy that allows it", () =>
    Effect.gen(function* () {
      const path = `/subscriptions/${sub}/providers/Microsoft.Authorization/roleDefinitions/${reader}`
      const { actions } = yield* classified(assignment(reader), fakeAzure({ [path]: null }))
      assert.strictEqual(evaluateAzure(policyOf({ action: "*", mode: "allow" }), { agentId: "laptop", actions }).mode, "deny")
    }),
  )

  it("refuses a rule that allows the locked action, and an operation not in lower case", () => {
    const decode = Schema.decodeUnknownResult(AzureRule)
    assert.isTrue(Result.isFailure(decode({ action: "access.grant_broad", mode: "allow" })))
    assert.isTrue(Result.isFailure(decode({ action: "write.other:Microsoft.Example/things/write", mode: "allow" })))
    assert.isTrue(Result.isFailure(decode({ action: "write.other:microsoft.example/things/poke/action", mode: "allow" })))
    assert.isTrue(Result.isSuccess(decode({ action: "write.other:microsoft.example/things/write", mode: "allow" })))
  })

  it("shows what a new version loosens, and keeps high-impact allows alone", () => {
    const next = policyOf({ action: "resource.write", resourceGroup: "web", mode: "allow" })
    const diff = azurePolicyDiff(azureDefaultPolicy, next)
    assert.isTrue(azureDiffLoosens(diff))
    assert.isTrue(azureChangeLines(diff).some((l) => l.text.startsWith("resource.write (resource group web") && l.text.endsWith("ask → allow")), JSON.stringify(azureChangeLines(diff)))
    assert.isFalse(azureDiffLoosens(azurePolicyDiff(azureDefaultPolicy, policyOf({ action: "resource.write", vault: "x", mode: "deny" }))))
    assert.isDefined(azureAgentProposalIssue(azureDefaultPolicy, policyOf({ action: "access.grant", resourceGroup: "web", mode: "allow" })))
  })
})

describe("Azure grants", () => {
  const limit = { minutes: 15, uses: 5 }
  const grantOf = (action: AzureAction, width: AzureGrantWidth) => {
    const scope = azureGrantScopeFor(azureDefaultPolicy, { agentId: "laptop", action, limit, width })
    return Result.isSuccess(scope) ? { id: "g", scope: scope.success, createdAt: 0, used: 0 } : assert.fail(scope.failure.message)
  }
  const covers = (grant: ReturnType<typeof grantOf>, action: AzureAction) => azureGrantCovers(azureDefaultPolicy, grant, { agentId: "laptop", action, now: 1 })

  it.effect("reach this resource, any of its type in the group, or any of the action in the group", () =>
    Effect.gen(function* () {
      const action = yield* only(write)
      const sibling = yield* only(armCall("PUT", `${storage}2`, { properties: { publicNetworkAccess: "Disabled" } }))
      const site = yield* only(armCall("PUT", `${group}/providers/Microsoft.Web/serverfarms/p`, {}))
      const elsewhere = yield* only(armCall("PUT", storage.replace("/web/", "/db/"), { properties: { publicNetworkAccess: "Disabled" } }))
      assert.deepStrictEqual(offeredAzureGrantWidths(azureDefaultPolicy, action), ["exact", "anyOfType", "anyInGroup"])
      const reach = (width: AzureGrantWidth) => [action, sibling, site, elsewhere].map((a) => covers(grantOf(action, width), a))
      assert.deepStrictEqual(reach("exact"), [true, false, false, false])
      assert.deepStrictEqual(reach("anyOfType"), [true, true, false, false])
      assert.deepStrictEqual(reach("anyInGroup"), [true, true, true, false])
      assert.isTrue(azureGrantContains(grantOf(action, "anyInGroup").scope, grantOf(action, "exact").scope))
      assert.isFalse(azureGrantContains(grantOf(action, "exact").scope, grantOf(action, "anyOfType").scope))
    }),
  )

  it.effect("are never offered for an uncapped action, and reach no wider than the resource outside a group", () =>
    Effect.gen(function* () {
      for (const [name, sent] of realRequests) {
        const { actions } = yield* classified(sent)
        const action = actions.find((a) => a.action === name)
        if (action === undefined) return assert.fail(name)
        if (azureActions[name].grantCap === "none") assert.deepStrictEqual(offeredAzureGrantWidths(azureDefaultPolicy, action), [], name)
      }
      const wide = yield* only(armCall("PUT", `/subscriptions/${sub}/providers/Microsoft.Insights/diagnosticSettings/x`, {}))
      assert.deepStrictEqual(offeredAzureGrantWidths(azureDefaultPolicy, wide), ["exact"])
    }),
  )

  it.effect("pass only as the signed text of the scope the policy offers", () =>
    Effect.gen(function* () {
      const action = yield* only(secret)
      const { scope } = grantOf(action, "exact")
      const text = Result.getOrElse(canonicalJson(scope), () => "")
      const check = (signed: string) => Result.isSuccess(checkedAzureGrant(azureDefaultPolicy, { agentId: "laptop", action }, scope, signed))
      assert.deepStrictEqual([check(text), check(text.replace("secrets/db", "secrets/*"))], [true, false])
    }),
  )
})

describe("Azure approvals", () => {
  it.effect("sign every action's request and show each signed value's place", () =>
    Effect.gen(function* () {
      for (const [name, sent] of realRequests) {
        const { intent, gathered } = yield* intentOf(sent)
        assert.deepStrictEqual(gathered.unreviewable, [], name)
        const text = canonicalJson(intent)
        if (Result.isFailure(text)) return assert.fail(name)
        assert.isTrue(Result.isSuccess(parseAzureIntent(text.success)), name)
        for (const { ref } of azurePresenter.approval(intent).flatMap((s) => s.items)) {
          const value = ref
            .split("/")
            .slice(1)
            .reduce<unknown>((at, key) => (typeof at === "object" && at !== null ? Object.entries(at).find(([k]) => k === key)?.[1] : undefined), intent)
          assert.isDefined(value, `${name} ${ref}`)
        }
      }
    }),
  )

  it.effect("never hold a secret's value, and name the members they leave unseen", () =>
    Effect.gen(function* () {
      const { intent } = yield* intentOf(vaultCall("PUT", "/secrets/db", { value: "hunter2" }))
      assert.notInclude(JSON.stringify(intent), "hunter2")
      const { intent: account } = yield* intentOf(armCall("PUT", storage, { location: "westeurope", properties: { adminPassword: "hunter2" } }))
      assert.notInclude(JSON.stringify(account), "hunter2")
      assert.include(JSON.stringify(account.facts), "properties.adminPassword")
    }),
  )

  it.effect("show the subscription's and role's names, and that a principal is known by its id only", () =>
    Effect.gen(function* () {
      const { intent } = yield* intentOf(assignment(reader))
      const facts = new Map(intent.facts.map((f) => [f.key, f.value]))
      assert.strictEqual(facts.get(`azure:subscription:${sub}`), "Dev")
      assert.strictEqual(facts.get(`azure:role:${reader}`), "Reader")
      assert.isTrue(facts.has("azure:principal-note"))
      assert.strictEqual(azureGrantOffer(azureDefaultPolicy, intent), null)
      assert.isTrue(azureApprovalContext(azureDefaultPolicy, intent, null).some((l) => l.label === "No grant"))
    }),
  )

  it.effect("list what a group's delete takes, and open none when scro cannot list it", () =>
    Effect.gen(function* () {
      const remove = armCall("DELETE", group)
      const { intent } = yield* intentOf(remove)
      assert.include(JSON.stringify(intent.facts), "Microsoft.Web/sites api")
      const { gathered } = yield* intentOf(remove, azureDefaultPolicy, fakeAzure({ [`/subscriptions/${sub}/resourceGroups/web/resources`]: null }))
      assert.strictEqual(gathered.unreviewable.length, 1)
      const { gathered: named } = yield* intentOf(remove, azureDefaultPolicy, fakeAzure({ [`/subscriptions/${sub}`]: null }))
      assert.deepStrictEqual(named.unreviewable, [])
    }),
  )

  it("say the operation in words and map Key Vault rng and resource type nouns cleanly", () => {
    assert.deepStrictEqual(
      ["Microsoft.Storage/storageAccounts/listKeys/action", "Microsoft.Storage/storageAccounts/write", "Microsoft.ContainerRegistry/registries/delete", "Microsoft.Compute/virtualMachines/restart/action"].map(azureOperationWords),
      ["List keys of storage account", "Create or change storage account", "Delete registry", "Restart virtual machine"],
    )
    assert.strictEqual(azureResourceTypeName("Microsoft.Storage/storageAccounts/write"), "storage account")
    assert.strictEqual(azureResourceTypeName("microsoft.storage/storageaccounts/write"), "storage account")
    assert.strictEqual(azureResourceTypeName("microsoft.keyvault/vaults/secrets/getsecret/action"), "secret")
    assert.strictEqual(azureResourceTypeName("Microsoft.Compute/virtualMachines/restart/action"), "virtual machine")
  })

  it.effect("titles Key Vault POST /rng as Generate random bytes and names concrete resource types on anyOfType offers", () =>
    Effect.gen(function* () {
      const { intent: rngIntent } = yield* intentOf(vaultCall("POST", "/rng", { count: 32 }))
      assert.strictEqual(azurePresenter.approval(rngIntent)[0]?.title, "Generate random bytes")

      const { intent: storageIntent } = yield* intentOf(write)
      const storageOffer = azureGrantOffer(azureDefaultPolicy, storageIntent)
      assert.strictEqual(
        storageOffer?.choices.find((c) => c.width === "anyOfType")?.label,
        "This operation on any storage account in resource group web",
      )

      const { intent: secretIntent } = yield* intentOf(secret)
      const secretOffer = azureGrantOffer(azureDefaultPolicy, secretIntent)
      assert.strictEqual(
        secretOffer?.choices.find((c) => c.width === "anyOfType")?.label,
        "This operation on any secret in vault web-dev",
      )
    }),
  )

  it.effect("re-check the same call as the same, and find a role that gained the right to assign roles", () =>
    Effect.gen(function* () {
      const { intent } = yield* intentOf(assignment(reader))
      const signed = azureIntentSignedActions(intent)
      const retry = yield* classified(assignment(reader, group, "eeeeeeee-0000-4000-8000-000000000001"))
      assert.isUndefined(azureRecheckDifference(signed, retry.actions))
      const path = `/subscriptions/${sub}/providers/Microsoft.Authorization/roleDefinitions/${reader}`
      const widened = yield* classified(assignment(reader), fakeAzure({ [path]: { properties: { roleName: "Reader", permissions: [{ actions: ["*"], notActions: [] }] } } }))
      assert.isDefined(azureRecheckDifference(signed, widened.actions))
      const { intent: other } = yield* intentOf(assignment(reader, storage))
      assert.notStrictEqual(azureStandingDenyKey("laptop", signed), azureStandingDenyKey("laptop", azureIntentSignedActions(other)))
    }),
  )

  it("leave the headers az fills afresh out of a retry", () => {
    const headers = { "User-Agent": "AZURECLI/2.80", CommandName: "group create", ParameterSetName: "-n", "x-ms-client-request-id": "1", accept: "application/json" }
    assert.deepStrictEqual(azureRetryRequest({ headers }).headers, { accept: "application/json" })
  })
})

describe("from now on on Azure", () => {
  it.effect("drafts the resource and its group, or a vault's item and the vault, always with the subscription", () =>
    Effect.gen(function* () {
      const drafts = (sent: Sent) => Effect.map(intentOf(sent), ({ intent }) => azureStopAskingDrafts(azureDefaultPolicy, intent))
      const resource = "microsoft.storage/storageaccounts/logs"
      const place = { subscription: sub, resourceGroup: "web" }
      const arms = yield* drafts(write)
      assert.deepStrictEqual(arms.map((d) => [d.reach, d.rule]), [
        ["resource", { action: "resource.write", ...place, resource, mode: "allow" }],
        ["resourceGroup", { action: "resource.write", ...place, mode: "allow" }],
      ])
      assert.deepStrictEqual(arms.map((d) => azureRuleChip(d.rule)), ["storageaccounts/logs", "resource group web"])
      assert.strictEqual(azureRuleReach(arms[1]?.rule ?? assert.fail("no draft")), `do resource.write on anything in resource group web of subscription ${sub}`)
      assert.deepStrictEqual((yield* drafts(secret)).map((d) => d.reach), ["resource", "vault"])
      assert.deepStrictEqual(yield* drafts(assignment(reader)), [])
    }),
  )

  it.effect("settles an approval the new policy allows, and ends a yes it denies", () =>
    Effect.gen(function* () {
      const { intent } = yield* intentOf(write)
      const allow = policyOf({ action: "resource.write", resourceGroup: "web", mode: "allow" })
      const deny = policyOf({ action: "resource.write", resourceGroup: "web", mode: "deny" })
      assert.deepStrictEqual([azureLetsThrough(allow, intent, [], 1), azureLetsThrough(azureDefaultPolicy, intent, [], 1)], [true, false])
      assert.strictEqual(azurePolicyEnds(deny, intent, null, 1), "forbidden")
      assert.strictEqual(azureIntentSummary(intent), "resource.write on microsoft.storage/storageaccounts/logs in resource group web")
      const [first] = intent.actions
      if (first === undefined) return assert.fail("no action")
      assert.deepStrictEqual(azureIntentAction(first).unresolved, [])
    }),
  )
})

it("names no action the policy schema refuses by default", () => {
  assert.isTrue(Schema.is(AzurePolicy)(azureDefaultPolicy))
  assert.strictEqual(azureDefaultPolicy.rules.length, azureActionNames.length - 1)
})
