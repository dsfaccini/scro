import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { Resolver } from "./resolver"

const head = "b".repeat(40)

const layer = Resolver.layerInMemory({
  nodes: [
    { id: "PR_1", type: "PullRequest", repo: "o/r", number: 12 },
    { id: "REF_1", type: "Ref", repo: "o/r", name: "refs/heads/main" },
    { id: "U_1", type: "User", login: "ada" },
  ],
  pullRequests: [{ repo: "o/r", number: 12, base: "main", headSha: head, title: "Fix", labels: ["lgtm"] }],
  issues: [{ repo: "o/r", number: 3, labels: ["bug"] }],
  defaultBranches: [{ repo: "o/r", branch: "main" }],
  labels: [
    { id: "LA_1", name: "bug" },
    { id: "LA_2", name: "safe-to-test" },
  ],
  releases: [{ repo: "o/r", id: 7, draft: true, tag: "v1.0.0", targetCommitish: "main", assets: [] }],
  commits: [{ repo: "o/r", sha: head }],
  refs: [{ repo: "o/r", ref: "refs/heads/main", sha: head }],
  viewer: "ada",
})

describe("Resolver.layerInMemory", () => {
  it.effect("answers every lookup from its data", () =>
    Effect.gen(function* () {
      const resolver = yield* Resolver
      assert.deepStrictEqual(yield* resolver.node("PR_1"), {
        type: "PullRequest",
        repo: "o/r",
        number: 12,
      })
      assert.strictEqual((yield* resolver.pullRequest("o/r", 12)).base, "main")
      assert.deepStrictEqual(yield* resolver.issueLabels("o/r", 3), ["bug"])
      assert.deepStrictEqual(yield* resolver.issueLabels("o/r", 12), ["lgtm"])
      assert.strictEqual(yield* resolver.defaultBranch("o/r"), "main")
      assert.deepStrictEqual(yield* resolver.labelNames(["LA_2", "LA_1"]), ["safe-to-test", "bug"])
      assert.deepStrictEqual(yield* resolver.release("o/r", 7), {
        draft: true,
        tag: "v1.0.0",
        targetCommitish: "main",
        assets: [],
      })
      assert.strictEqual(yield* resolver.refCommit("o/r", "refs/heads/main"), head)
      assert.isTrue(yield* resolver.commitExists("o/r", head))
      assert.isFalse(yield* resolver.commitExists("o/r", "c".repeat(40)))
      assert.deepStrictEqual(yield* resolver.node("REF_1"), {
        type: "Ref",
        repo: "o/r",
        name: "refs/heads/main",
      })
      assert.deepStrictEqual(yield* resolver.node("U_1"), { type: "User", login: "ada" })
      assert.strictEqual(yield* resolver.viewer(), "ada")
    }).pipe(Effect.provide(layer)),
  )

  it.effect("fails with not-found for missing entries", () =>
    Effect.gen(function* () {
      const resolver = yield* Resolver
      const errors = yield* Effect.all([
        Effect.flip(resolver.node("nope")),
        Effect.flip(resolver.pullRequest("o/r", 99)),
        Effect.flip(resolver.defaultBranch("o/x")),
        Effect.flip(resolver.labelNames(["LA_1", "LA_9"])),
        Effect.flip(resolver.release("o/r", 8)),
        Effect.flip(resolver.refCommit("o/r", "refs/tags/v1.0.0")),
      ])
      for (const error of errors) assert.strictEqual(error.reason, "not-found")
      assert.strictEqual(errors[3].key, "LA_9")
    }).pipe(Effect.provide(layer)),
  )
})
