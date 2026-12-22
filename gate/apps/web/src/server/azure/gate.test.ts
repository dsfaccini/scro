// The Azure gate through the authorize flow: each action's default from a
// real request; a held ask answered past the hold, approved on the vault page
// with a grant that covers its reruns and nothing else; the lock under a
// signed policy that allows `*`; failed lookups; refusals that name the next
// step.
import type { AuthorizeRequest, AuthorizeResponse } from "@scro/core"
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { azureActions } from "@scro/core/azure"
import { Effect, Fiber, Schema } from "effect"
import { armCall, assignment, fakeAzure, group, owner, reader, realRequests, type Sent, sub } from "../../../../../packages/core/src/azure/requests.fixture"
import { azureCall, testAzure, testAzureGate, withAzureGate } from "../../../test/azure-gate"
import { approvalDetail, approve, newAuthenticator, pendingApprovals, queue, runOutHold, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { handlerFor } from "../authorize/flow"
import { evaluateScopeMode } from "../bundles/floor"
import { createPolicyDraft } from "../policy/handlers"

const flow = handlerFor(testAzureGate)
const layer = () => worldLayer(new TestWorld(), undefined, withAzureGate)

const decide = (call: AuthorizeRequest, signal: AbortSignal = new AbortController().signal) =>
  Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, signal)
    return yield* flow.answer(call, outcome)
  })

const Body = Schema.fromJsonString(Schema.Struct({ error: Schema.Struct({ code: Schema.String, message: Schema.String }) }))

const denied = (answer: AuthorizeResponse) => {
  if (answer.decision !== "deny") return assert.fail(`a deny, not ${answer.decision}`)
  assert.deepStrictEqual([answer.status, answer.content_type], [403, "application/json"])
  const { error } = Schema.decodeUnknownSync(Body)(answer.body)
  assert.match(error.message, /^scro: /)
  return { ...error, pending: answer.pending_approval === true }
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const write = (name: string): Sent => armCall("PUT", `${group}/providers/Microsoft.Storage/storageAccounts/${name}`, { properties: { publicNetworkAccess: "Disabled" } })

describe("the Azure gate", () => {
  beforeEach(() => testAzure.reset())

  it.effect("decides each action's default from a real request, and each deny names a next step", () =>
    Effect.gen(function* () {
      for (const [i, [action, sent]] of realRequests.entries()) {
        const { defaultMode, locked } = azureActions[action]
        const aborted = new AbortController()
        if (defaultMode !== "allow") aborted.abort()
        const answer = yield* decide(azureCall(sent, { agentId: `agent-${i}` }), aborted.signal)
        if (defaultMode === "allow") {
          assert.deepStrictEqual(answer.decision === "allow" ? answer.credential_id : answer, "azure-main", action)
          continue
        }
        const d = denied(answer)
        assert.deepStrictEqual([d.code, d.pending], defaultMode === "ask" ? ["ScroApprovalPending", true] : [locked ? "ScroLocked" : "ScroDenied", false], `${action}: ${d.message}`)
        assert.include(d.message, "\n", action)
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("holds an ask, then lets the reruns through on the grant the person gave, and nothing else", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const held = yield* Effect.forkChild(decide(azureCall(write("logs"))))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      const refusal = denied(yield* Fiber.join(held))
      assert.strictEqual(refusal.code, "ScroApprovalPending")
      assert.include(refusal.message, `\nRun scro approval wait ${id}, then send the same request again.`)
      const { options } = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(
        options?.stopAsking?.reaches.map((r) => r.reach),
        ["resource", "resourceGroup"],
      )
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 15, uses: 5, width: "anyOfType" })).status, 200)
      for (const name of ["logs", "media"]) assert.strictEqual((yield* decide(azureCall(write(name)))).decision, "allow", name)
      const aborted = new AbortController()
      aborted.abort()
      const site = armCall("PUT", `${group}/providers/Microsoft.Web/serverfarms/plan`, {})
      assert.strictEqual(denied(yield* decide(azureCall(site), aborted.signal)).code, "ScroApprovalPending")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("asks for a narrow role with no grant, and says how to send the same request again", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const held = yield* Effect.forkChild(decide(azureCall(assignment(reader))))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      assert.include(denied(yield* Fiber.join(held)).message, "--name <guid>")
      const { options } = yield* approvalDetail(browser, id)
      assert.deepStrictEqual([options?.forAWhile ?? null, options?.stopAsking ?? null], [null, null])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("denies an administrator role under a signed policy that allows *", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "azure", base: null, policy: { rules: [{ action: "*", mode: "allow" }], grantCaps: [] } })
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
      assert.strictEqual((yield* decide(azureCall(write("logs")))).decision, "allow")
      const locked = denied(yield* decide(azureCall(assignment(owner))))
      assert.strictEqual(locked.code, "ScroLocked")
      assert.include(locked.message, "Owner can assign roles\nAssign a role that cannot assign roles")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("denies an assignment whose role, and a group's delete whose contents, it cannot look up, and opens no approval", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      testAzure.azure = fakeAzure({
        [`/subscriptions/${sub}/providers/Microsoft.Authorization/roleDefinitions/${reader}`]: null,
        [`/subscriptions/${sub}/resourceGroups/web/resources`]: null,
      })
      assert.include(denied(yield* decide(azureCall(assignment(reader)))).message, `scro could not look up role ${reader}`)
      assert.include(denied(yield* decide(azureCall(armCall("DELETE", group)))).message, "scro could not list what it holds")
      assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals), [])
    }).pipe(Effect.provide(layer())),
  )

  it.effect("denies an unclassified call and several candidates", () =>
    Effect.gen(function* () {
      const batch = denied(yield* decide(azureCall(armCall("POST", "/batch", { requests: [] }))))
      assert.match(batch.message, /^scro: denied POST management\.azure\.com\/batch: /)
      const several = denied(yield* decide(azureCall(write("logs"), { candidates: ["azure-a", "azure-b"] })))
      assert.include(several.message, "several Azure credentials (azure-a, azure-b)")
    }).pipe(Effect.provide(layer())),
  )

  it("gives a bundle's grant scope the policy's mode", () => {
    const place = { subscription: sub, resourceGroup: "web" }
    const mode = (mode: "ask" | "deny", scope: Record<string, unknown>) => evaluateScopeMode("azure", { rules: [{ action: "resource.write", mode: "ask" }, { action: "resource.write", resourceGroup: "web", resource: "microsoft.web/*", mode }], grantCaps: [] }, "laptop", scope)
    assert.strictEqual(mode("deny", { action: "resource.write", width: "anyInGroup", place }), "deny")
    assert.strictEqual(mode("deny", { action: "resource.write", width: "exact", rbacOperation: "microsoft.cache/redis/write", resource: "microsoft.cache/redis/a", place }), "ask")
  })
})
