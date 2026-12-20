/**
 * The probes of `docs/reviews/spar-05-rest-authorizer.md`, each turned around:
 * every probe asserted the wrong reading on `3287273`, and each test here
 * asserts the reading that closes the finding.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { defaultChatops, defaultPolicy, evaluate } from "../policy"
import { ChatopsCommands } from "./chatops"
import { classify } from "./index"
import { featureSha, request, type RequestOptions, resolverLayer } from "./test-request"

const r = "https://api.github.com/repos/acme/web"
const policy = defaultPolicy(["acme"])
const run = (method: string, url: string, body?: RequestOptions["body"]) =>
  Effect.gen(function* () {
    const actions = yield* classify(yield* request(method, url, body === undefined ? {} : { body }))
    return { actions, mode: evaluate(policy, { agentId: "laptop-claude", actions }).mode }
  }).pipe(Effect.provide(resolverLayer), Effect.provideService(ChatopsCommands, defaultChatops))

describe("spar-05 probes", () => {
  it.effect("§1: a contents PUT to branch HEAD is denied; main still asks", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(run("PUT", `${r}/contents/README.md`, { message: "x", content: "eA==", branch: "HEAD" }))
      assert.strictEqual(error.code, "bad-ref")
      assert.strictEqual((yield* run("PUT", `${r}/contents/README.md`, { message: "x", content: "eA==", branch: "main" })).mode, "ask")
    }),
  )

  it.effect("§2: a mid-line chatops command in a REST comment is also the command's action, and asks", () =>
    Effect.gen(function* () {
      const c = yield* run("POST", `${r}/issues/12/comments`, { body: "ok, /deploy now" })
      assert.deepStrictEqual(c.actions.map((a) => a.action), ["comment.create", "deployment.create"])
      assert.strictEqual(c.mode, "ask")
    }),
  )

  it.effect("§4: re-running a push run asks, and the rerun names the run's workflow, event and branch", () =>
    Effect.gen(function* () {
      const c = yield* run("POST", `${r}/actions/runs/124/rerun`, {})
      assert.deepStrictEqual(c.actions.map((a) => [a.action, a.targets.workflow, a.targets.event, a.targets.ref]), [
        ["workflow.rerun", "deploy.yml", "push", "main"],
      ])
      assert.strictEqual(c.mode, "ask")
    }),
  )

  it.effect("§6: renaming a label to a gate label also adds the gate label, and asks", () =>
    Effect.gen(function* () {
      const c = yield* run("PATCH", `${r}/labels/bug`, { new_name: "lgtm" })
      assert.deepStrictEqual(c.actions.map((a) => [a.action, a.targets.label, a.targets.renamedFrom]), [
        ["label.manage", "bug", undefined],
        ["label.manage", "lgtm", undefined],
        ["label.add", "lgtm", "bug"],
      ])
      assert.strictEqual(c.mode, "ask")
    }),
  )

  it.effect("§3: a published release names its target by the commit the branch points to", () =>
    Effect.gen(function* () {
      const c = yield* run("POST", `${r}/releases`, { tag_name: "v9", target_commitish: "feature" })
      assert.deepStrictEqual(c.actions.map((a) => [a.action, a.targets.sha]), [["release.publish", featureSha]])
      assert.strictEqual(c.mode, "ask")
    }),
  )
})
