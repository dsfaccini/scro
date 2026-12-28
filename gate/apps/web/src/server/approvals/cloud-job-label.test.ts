// C-cloud-job-label: an approval calls the name of a cloud job "Cloud job", on the approval page and the vault page.
import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy } from "@scro/core/github"
import { Effect, Fiber, Result } from "effect"
import { type AgentRequest, approvalDetail, begin, brokerCall, newAuthenticator, pendingApprovals, setUp, signPolicy, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"

const shaA = "a".repeat(40)

const merge: AgentRequest = {
  method: "PUT",
  url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
  body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
}

const shown = (request: AgentRequest) => {
  const world = new TestWorld("signed")
  world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] })
  world.github.defaultBranches.push({ repo: "octo/hello", branch: "main" })
  return Effect.gen(function* () {
    const browser = new TestBrowser()
    const phone = newAuthenticator()
    yield* setUp(browser, phone)
    yield* signPolicy(browser, phone, { base: null, policy: defaultPolicy(["octo"]), confirmLoosening: true })
    const held = yield* Effect.forkChild(brokerCall(request))
    const [id = ""] = yield* pendingApprovals(browser)
    const { view } = yield* approvalDetail(browser, id)
    const label = view.flatMap((section) => section.items).find((item) => item.ref === "/agentId")?.label
    const vault = JSON.stringify(Result.getOrThrow(yield* begin("approval.begin", { approval_id: id })).model)
    yield* Fiber.interrupt(held)
    return { label, vault }
  }).pipe(Effect.provide(worldLayer(world)))
}

describe("the label of an approval's agentId", () => {
  it.effect("is Cloud job for a run of a cloud job, in the request and in each grant choice", () =>
    Effect.gen(function* () {
      const { label, vault } = yield* shown({ ...merge, instanceId: "jwt:ci:repo:octo/hello:run:42" })
      assert.strictEqual(label, "Cloud job")
      assert.include(vault, "Cloud job")
      assert.notInclude(vault, "Machine name")
    }),
  )

  it.effect("stays Machine name for a machine and for a session group of one", () =>
    Effect.gen(function* () {
      for (const request of [merge, { ...merge, instanceId: "fw:AAECAwQFBgc:g_sess01" }]) {
        const { label, vault } = yield* shown(request)
        assert.strictEqual(label, "Machine name")
        assert.notInclude(vault, "Cloud job")
      }
    }),
  )
})
