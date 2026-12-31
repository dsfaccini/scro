/**
 * Unit tests for Azure approval page sentences, grant text, and target chips:
 * - Concrete resource type nouns on `anyOfType` grants (no `"any resource of its type"`).
 * - Omitted `"on (none)"` when `scope.resource === ""` (resource group / subscription scopes).
 * - Looked-up subscription and role names in `azureTargetChips` and zero raw 36-char subscription UUIDs in mobile hero sentences.
 * - Key Vault item names (`secrets/...`, `keys/...`), ARM `resource`/`role`/`principal` chips, and `POST /rng` ("Generate random bytes").
 */
import { assert, describe, it } from "@effect/vitest"
import { sentenceText } from "@scro/core"
import {
  azureDefaultPolicy,
  azureGrantScopeOf,
  type AzurePolicy,
  AzureResolver,
  buildAzureIntent,
  classifyAzure,
  evaluateAzure,
  gatherAzureIntent,
} from "@scro/core/azure"
import { Effect } from "effect"
import {
  armCall,
  assignment,
  authorizeCall,
  fakeAzure,
  group,
  principal,
  reader,
  type Sent,
  sub,
  vaultCall,
} from "../../../../../packages/core/src/azure/requests.fixture"
import { saidOf } from "../../../test/sentence"
import { azureApprovalPages, azureGrantText, azureTargetChips } from "./pages"

const intentOf = (sent: Sent, policy: AzurePolicy = azureDefaultPolicy, azure = fakeAzure()) =>
  Effect.gen(function* () {
    const call = authorizeCall(sent)
    const { url, actions } = yield* classifyAzure(call)
    const decision = evaluateAzure(policy, { agentId: call.agent_id, actions })
    const gathered = yield* gatherAzureIntent(call, decision, policy)
    return buildAzureIntent({ call, url, decision, gathered, credential: { id: "azure-main" }, bodyHmac: "1".repeat(64) })
  }).pipe(Effect.provideService(AzureResolver, azure.service))

const storage = `${group}/providers/Microsoft.Storage/storageAccounts/logs`
const storageWrite = armCall("PUT", storage, { location: "westeurope", properties: { publicNetworkAccess: "Disabled" } })

describe("Azure approval pages: sentences, grant text, and target chips", () => {
  it.effect("uses concrete resource type nouns on anyOfType grants and keeps raw subscription UUIDs out of hero sentences", () =>
    Effect.gen(function* () {
      const storageIntent = yield* intentOf(storageWrite)
      const storageOptions = azureApprovalPages.options(azureDefaultPolicy, storageIntent)
      assert.isNotNull(storageOptions)
      if (storageOptions !== null) {
        const says = saidOf("azure", azureApprovalPages, storageIntent, storageOptions)
        assert.strictEqual(says.request, "create or change storage account on microsoft.storage/storageaccounts/logs in resource group web")
        assert.strictEqual(says.width("anyOfType"), "create or change storage account on any storage account in resource group web")
        assert.strictEqual(says.width("anyInGroup"), "manage resources in resource group web")
        assert.strictEqual(
          storageOptions.forAWhile?.widths.find((w) => w.key === "anyInGroup")?.scopeDetail,
          "Covers creating or changing any resource or tag.",
        )
        assert.deepStrictEqual(says.reaches, [
          "create or change microsoft.storage/storageaccounts/logs in resource group web",
          "manage resources in resource group web",
        ])
        for (const text of [says.request ?? "", ...says.widths, ...says.reaches]) {
          assert.notInclude(text, "any resource of its type")
          assert.notInclude(text, sub)
        }
      }

      const secretIntent = yield* intentOf(vaultCall("GET", "/secrets/db-password"))
      const secretOptions = azureApprovalPages.options(azureDefaultPolicy, secretIntent)
      assert.isNotNull(secretOptions)
      if (secretOptions !== null) {
        const says = saidOf("azure", azureApprovalPages, secretIntent, secretOptions)
        assert.strictEqual(says.width("anyOfType"), "get secret on any secret in vault web-dev")
        assert.strictEqual(says.width("anyInGroup"), "read any secret in vault web-dev")
        assert.notInclude(says.width("anyOfType"), "any resource of its type")
      }

      const [storageAction] = (yield* classifyAzure(authorizeCall(storageWrite)).pipe(Effect.provideService(AzureResolver, fakeAzure().service))).actions
      if (storageAction === undefined) return assert.fail("expected storage action")
      const anyOfTypeScope = azureGrantScopeOf({ agentId: "laptop", action: storageAction, limit: { minutes: 15, uses: 5 }, width: "anyOfType" })
      if (anyOfTypeScope === undefined) return assert.fail("expected scope")
      assert.strictEqual(
        azureGrantText(anyOfTypeScope),
        `resource.write (microsoft.storage/storageaccounts/write) on any storage account in resource group web of subscription ${sub}`,
      )
    }),
  )

  it.effect("omits 'on (none)' when scope.resource is empty on resource group and subscription grants", () =>
    Effect.gen(function* () {
      const rgWrite = armCall("PUT", group, { location: "westeurope" })
      const [rgAction] = (yield* classifyAzure(authorizeCall(rgWrite)).pipe(Effect.provideService(AzureResolver, fakeAzure().service))).actions
      if (rgAction === undefined) return assert.fail("expected resource group action")
      const rgScope = azureGrantScopeOf({ agentId: "laptop", action: rgAction, limit: { minutes: 15, uses: 5 }, width: "exact" })
      if (rgScope === undefined) return assert.fail("expected resource group scope")
      assert.strictEqual(rgScope.resource, "")
      const rgText = azureGrantText(rgScope)
      assert.notInclude(rgText, "(none)")
      assert.strictEqual(rgText, `resource.write (microsoft.resources/subscriptions/resourcegroups/write) on resource group web of subscription ${sub}`)

      const subText = azureGrantText({
        agentId: "laptop",
        action: "resource.write",
        width: "exact",
        rbacOperation: "microsoft.resources/subscriptions/providers/register/action",
        place: { subscription: sub },
        resource: "",
        limit: { minutes: 15, uses: 5 },
      })
      assert.notInclude(subText, "(none)")
      assert.strictEqual(subText, `resource.write (microsoft.resources/subscriptions/providers/register/action) on subscription ${sub}`)
    }),
  )

  it.effect("uses looked-up subscription names (or 'this subscription') on subscription-scoped hero sentences", () =>
    Effect.gen(function* () {
      const subDiag = armCall("PUT", `/subscriptions/${sub}/providers/Microsoft.Insights/diagnosticSettings/x`, {})
      const namedIntent = yield* intentOf(subDiag)
      const namedText = sentenceText(azureApprovalPages.requestSentence?.(namedIntent) ?? [])
      assert.include(namedText, "subscription Dev")
      assert.notInclude(namedText, sub)

      const unlookedIntent = yield* intentOf(subDiag, azureDefaultPolicy, fakeAzure({ [`/subscriptions/${sub}`]: null }))
      const unlookedText = sentenceText(azureApprovalPages.requestSentence?.(unlookedIntent) ?? [])
      assert.include(unlookedText, "this subscription")
      assert.notInclude(unlookedText, sub)
    }),
  )

  it.effect("prefers looked-up subscription and role names and includes Key Vault item and ARM resource/role/principal chips", () =>
    Effect.gen(function* () {
      // ARM storage account write: looked-up subscription name + resource chip, ignoring agentText (D29).
      const storageIntent = yield* intentOf(storageWrite)
      assert.deepStrictEqual(
        azureTargetChips({ ...storageIntent, agentText: [{ key: "agent:note", label: "Note", text: "spoofed" }] }),
        [
          { tone: "a", label: "Resource group", text: "web" },
          { tone: "b", label: "Subscription", text: "Dev" },
          { tone: "a", label: "Resource", text: "microsoft.storage/storageaccounts/logs" },
          { tone: "c", label: "Operation", text: "storageAccounts/write" },
        ],
      )

      // Failed subscription lookup falls back to raw subscription ID (never "not looked up: ...").
      const fallbackIntent = yield* intentOf(storageWrite, azureDefaultPolicy, fakeAzure({ [`/subscriptions/${sub}`]: null }))
      assert.isDefined(azureTargetChips(fallbackIntent).find((c) => c.label === "Subscription" && c.text === sub))

      // ARM role assignment: looked-up subscription + looked-up role name + principal + resource.
      const roleIntent = yield* intentOf(assignment(reader))
      assert.deepStrictEqual(azureTargetChips(roleIntent), [
        { tone: "a", label: "Resource group", text: "web" },
        { tone: "b", label: "Subscription", text: "Dev" },
        { tone: "a", label: "Resource", text: "microsoft.authorization/roleassignments" },
        { tone: "a", label: "Role", text: "Reader" },
        { tone: "b", label: "Principal", text: principal },
        { tone: "c", label: "Operation", text: "roleAssignments/write" },
      ])

      // Key Vault secret read: includes item name secrets/db-password.
      const secretIntent = yield* intentOf(vaultCall("GET", "/secrets/db-password"))
      assert.deepStrictEqual(azureTargetChips(secretIntent), [
        { tone: "a", label: "Vault", text: "web-dev" },
        { tone: "b", label: "Resource", text: "secrets/db-password" },
        { tone: "c", label: "Operation", text: "secrets/getSecret" },
      ])

      // Key Vault key sign: includes item name keys/k.
      const keyIntent = yield* intentOf(vaultCall("POST", "/keys/k/sign", { alg: "RS256", value: "abc" }))
      assert.deepStrictEqual(azureTargetChips(keyIntent), [
        { tone: "a", label: "Vault", text: "web-dev" },
        { tone: "b", label: "Resource", text: "keys/k" },
        { tone: "c", label: "Operation", text: "keys/sign" },
      ])

      // Key Vault POST /rng renders "generate random bytes", not "run Rng vault".
      const rngIntent = yield* intentOf(vaultCall("POST", "/rng", { count: 32 }))
      assert.strictEqual(sentenceText(azureApprovalPages.requestSentence?.(rngIntent) ?? []), "generate random bytes on rng in vault web-dev")
      assert.deepStrictEqual(azureTargetChips(rngIntent), [
        { tone: "a", label: "Vault", text: "web-dev" },
        { tone: "b", label: "Resource", text: "rng" },
        { tone: "c", label: "Operation", text: "vaults/rng" },
      ])
    }),
  )
})
