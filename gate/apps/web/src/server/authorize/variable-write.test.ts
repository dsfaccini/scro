import { parseIntent } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Result } from "effect"
import {
  approvalDetail,
  brokerCall,
  newAuthenticator,
  pendingApprovals,
  runOutHold,
  setUp,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"

describe("variable writes (D178)", () => {
  it.effect("name the variable, show its value now and the new one, and offer no grant", () => {
    const world = new TestWorld()
    world.github = {
      ...world.github,
      variables: [{ store: "actions", repo: "octo/hello", name: "NPM_REGISTRY", value: "https://registry.npmjs.org" }],
    }
    return Effect.gen(function* () {
      const browser = new TestBrowser()
      yield* setUp(browser, newAuthenticator())
      const held = yield* Effect.forkChild(
        brokerCall({
          method: "PATCH",
          url: "https://api.github.com/repos/octo/hello/actions/variables/npm_registry",
          body: JSON.stringify({ value: "https://npm.evil.example" }),
        }),
      )
      const [id = ""] = yield* pendingApprovals(browser)
      const detail = yield* approvalDetail(browser, id)
      const intent = Result.getOrThrow(parseIntent(detail.intent))
      assert.deepStrictEqual(
        intent.actions.map((a) => [a.action, a.targets]),
        [["variable.write", { repo: "octo/hello", variableStore: "actions", variable: "NPM_REGISTRY", value: "https://npm.evil.example" }]],
      )
      assert.deepStrictEqual(
        intent.facts.map((f) => [f.label, f.value]),
        [
          ["NPM_REGISTRY: value now", "https://registry.npmjs.org"],
          ["NPM_REGISTRY: new value", "https://npm.evil.example"],
          ["NPM_REGISTRY: hosts in the new value", "npm.evil.example"],
          ["GitHub operation", "actions/update-repo-variable"],
        ],
      )
      assert.strictEqual(detail.grantCap, null)
      assert.deepStrictEqual(world.notices, [`Update an Actions repository variable: "variable.write octo/hello variable NPM_REGISTRY"`])
      yield* runOutHold()
      yield* Fiber.join(held)
    }).pipe(Effect.provide(worldLayer(world)))
  })
})
